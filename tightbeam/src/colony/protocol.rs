//! The protocol messages of the colony control and work planes.
//!
//! - [`ClusterRequest`] is the envelope of every frame sent to a cluster
//!   gateway: hive registration, scaling updates, client work, peer
//!   advertisements, and gossip.
//! - [`ClusterCommand`] carries a heartbeat or a management request from a
//!   cluster to a hive, and [`ClusterCommandResponse`] answers it.
//! - [`ReplyShape`] decides the alternative and the priority of a command's reply.

use core::{fmt, slice};
use std::sync::Arc;

#[cfg(not(all(test, tightbeam_loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(test, tightbeam_loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use super::work::{ClusterWorkRequest, ClusterWorkRequestRef, FrameOctets};
use crate::asn1::admission::DerAdmission;
use crate::asn1::{ArrivedElement, Frame};
use crate::basis_points::BasisPoints;
use crate::builder::{FrameBuilder, LentMessage, TypeBuilder};
use crate::clock::{Clock, UnixMillis};
use crate::cms::signed_data::SignerIdentifier;
use crate::colony::cluster::GossipDigest;
use crate::crypto::x509::utils::SignerIdentifierRef;
use crate::der::asn1::{ContextSpecificRef, OctetStringRef};
use crate::der::{
	Choice, Decode, Encode, EncodeValue, Enumerated, FixedTag, Length, Sequence, Tag, TagMode, TagNumber, Tagged,
	Writer,
};
use crate::policy::TransitStatus;
use crate::urn::Urn;
use crate::wire::{default_field, octets_ref, octets_seq_refs, wire_sequence, SequenceOfRef};
use crate::{Beamable, Message, MessagePriority, TightBeamError, Version};

/// The inbound message envelope for the cluster gateway, an ASN.1 CHOICE.
///
/// Every frame sent to a cluster carries exactly one of these variants.
/// The context-specific tag discriminates the type in the encoding, so the
/// gateway decodes once and matches.
#[derive(Debug, Beamable, Choice, Clone, PartialEq)]
pub enum ClusterRequest {
	/// A hive's announcement of its servlets [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	RegisterHive(RegisterHiveRequest),
	/// A hive's scaling notification [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	ServletAddressUpdate(ServletAddressUpdate),
	/// A client's work submission [context 2].
	#[asn1(context_specific = "2", constructed = "true")]
	Work(ClusterWorkRequest),
	/// A peer gateway's advertisement of its exported servlet types
	/// [context 3].
	#[asn1(context_specific = "3", constructed = "true")]
	AdvertisePeer(PeerAdvertisement),
	/// A peer gateway's relay of an origin-signed rumor frame to one member
	/// of its flood [context 4].
	#[asn1(context_specific = "4", constructed = "true")]
	Gossip(GossipRelay),
	/// A local publisher's request that the gateway it names flood one rumor
	/// [context 5].
	#[asn1(context_specific = "5", constructed = "true")]
	PublishGossip(GossipPublish),
	/// An anti-entropy digest summary from a peer gateway [context 6].
	#[asn1(context_specific = "6", constructed = "true")]
	ReconcileGossip(GossipReconciliation),
}

/// A [`ClusterRequest`] that the gateway reads in place from the body of its
/// frame. It borrows its octet strings and the audience it names, and it
/// owns the parts that the gateway keeps.
///
/// - Each alternative decodes the DER of the owned alternative, under the same context tag.
/// - It refuses what the owned request refuses, except an audience that is no [`SignerIdentifier`].
/// - The request admission of the gateway ([`admit_request`]) is the one refusal of that audience.
///
/// `a_read_request_encodes_the_owned_request` and
/// `a_read_request_refuses_what_the_owned_request_refuses` pin the two decodes.
///
/// [`admit_request`]: crate::colony::cluster::runtime::bounds::GatewayRuntimeCtx::admit_request
#[derive(Debug, Choice, PartialEq)]
pub(crate) enum ClusterRequestRef<'a> {
	/// A read [`RegisterHiveRequest`] [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	RegisterHive(RegisterHiveRequestRef<'a>),
	/// A read [`ServletAddressUpdate`] [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	ServletAddressUpdate(ServletAddressUpdateRef<'a>),
	/// A read [`ClusterWorkRequest`] [context 2].
	#[asn1(context_specific = "2", constructed = "true")]
	Work(ClusterWorkRequestRef<'a>),
	/// A read [`PeerAdvertisement`] [context 3].
	#[asn1(context_specific = "3", constructed = "true")]
	AdvertisePeer(PeerAdvertisementRef<'a>),
	/// A read [`GossipRelay`] [context 4].
	#[asn1(context_specific = "4", constructed = "true")]
	Gossip(GossipRelayRef<'a>),
	/// A read [`GossipPublish`] [context 5].
	#[asn1(context_specific = "5", constructed = "true")]
	PublishGossip(GossipPublishRef<'a>),
	/// A read [`GossipReconciliation`] [context 6].
	#[asn1(context_specific = "6", constructed = "true")]
	ReconcileGossip(GossipReconciliationRef<'a>),
}

impl<'a> ClusterRequestRef<'a> {
	/// The audience that this request names, for an alternative that names
	/// one: the gateway of a hive request or a publish, and the member of a
	/// relay.
	pub(crate) fn audience(&self) -> Option<ArrivedElement<'a>> {
		match self {
			Self::RegisterHive(request) => Some(request.gateway),
			Self::ServletAddressUpdate(update) => Some(update.gateway),
			Self::Gossip(relay) => Some(relay.member),
			Self::PublishGossip(publish) => Some(publish.gateway),
			Self::Work(_) | Self::AdvertisePeer(_) | Self::ReconcileGossip(_) => None,
		}
	}
}

impl<'a> ArrivedMessage<'a> for ClusterRequestRef<'a> {
	type Owned = ClusterRequest;
}

/// A form of the owned message [`Self::Owned`] that reads its parts in place
/// from the body of a frame.
///
/// [`Self::read`] refuses each frame that [`Frame::decode_message`] refuses
/// for the owned message, except a [`ClusterRequestRef`] whose audience is no
/// [`SignerIdentifier`]. The request admission of the gateway
/// ([`admit_request`]) refuses that one.
///
/// [`admit_request`]: crate::colony::cluster::runtime::bounds::GatewayRuntimeCtx::admit_request
pub(crate) trait ArrivedMessage<'a>: Decode<'a> {
	/// The owned message whose requirements a carrier of this form meets.
	type Owned: Message;

	/// Reads the body of `frame` in place, once the frame meets the
	/// requirements of [`Self::Owned`].
	///
	/// # Errors
	///
	/// - The errors of [`Frame::decode_message`] for [`Self::Owned`].
	fn read(frame: &'a Frame) -> Result<Self, TightBeamError> {
		let arrived = frame.cleartext_shape().map_err(TightBeamError::OpaqueBody)?;
		arrived.admit::<Self::Owned>()?;
		Ok(DerAdmission::SetOrder.decode(frame.message())?)
	}
}

/// The request that registers a hive with a cluster.
///
/// A hive sends it to a cluster controller to announce its availability and
/// its servlets, with the address of each one. It names the gateway it goes
/// to, so one signed registration applies at that gateway alone.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct RegisterHiveRequest {
	/// The address that the cluster reaches this hive on for heartbeats.
	pub hive_addr: Vec<u8>,
	/// The hive's servlet instances and their addresses, for direct routing.
	pub servlet_addresses: Vec<ServletInfo>,
	/// Opaque metadata about the hive, when the hive sends any.
	pub metadata: Option<Vec<u8>>,
	/// The `SignerIdentifier` of the certificate that the gateway presented on
	/// the dial. A gateway refuses a request that names another gateway.
	pub gateway: SignerIdentifier,
}

wire_sequence!(RegisterHiveRequest {
	hive_addr: octets,
	servlet_addresses: plain,
	metadata: octets_opt,
	gateway: plain,
});

/// A [`RegisterHiveRequest`] that the gateway reads in place. It owns the
/// servlets and the metadata, which the membership step keeps.
#[derive(Debug, PartialEq)]
pub(crate) struct RegisterHiveRequestRef<'a> {
	/// The address that the cluster reaches the hive on for heartbeats.
	pub(crate) hive_addr: OctetStringRef<'a>,
	/// The servlet instances of the hive and their addresses.
	pub(crate) servlet_addresses: Vec<ServletInfo>,
	/// Opaque metadata about the hive, when the hive sends any.
	pub(crate) metadata: Option<Vec<u8>>,
	/// The gateway that the request names as its audience.
	pub(crate) gateway: ArrivedElement<'a>,
}

wire_sequence!(RegisterHiveRequestRef<'a> {
	hive_addr: plain,
	servlet_addresses: plain,
	metadata: octets_opt,
	gateway: plain,
});

/// The response to a hive registration.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct RegisterHiveResponse {
	/// The status of the registration request.
	pub status: TransitStatus,
	/// The hive identity URN that the cluster assigned, such as
	/// `urn:tightbeam::hive:10.0.0.5:9000`.
	pub hive_id: Option<Urn<'static>>,
}

impl RegisterHiveResponse {
	/// Whether the gateway that sent this answer holds the hive.
	///
	/// A gateway that accepts the registration holds the hive. A gateway that
	/// answers `Aborted` holds a newer frame of the hive, such as one from an
	/// earlier run whose clock read ahead of this one, so a later registration
	/// lands once the clock of the hive passes that frame.
	#[must_use]
	pub(crate) fn holds_the_hive(&self) -> bool {
		matches!(self.status, TransitStatus::Ok | TransitStatus::Aborted)
	}
}

/// A hive's notice to the cluster that its servlet addresses changed.
///
/// A hive sends it when auto-scaling spawns or stops a servlet instance, so
/// the cluster registry updates by push. It names the gateway it goes to, as
/// a [`RegisterHiveRequest`] does.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct ServletAddressUpdate {
	/// The hive identity URN, which matches the one assigned at registration.
	pub hive_id: Urn<'static>,
	/// The newly spawned servlet instances and their addresses.
	pub added: Vec<ServletInfo>,
	/// The instance URNs of the removed servlets. An update names instances
	/// in both directions, as `added` does.
	pub removed: Vec<Urn<'static>>,
	/// The `SignerIdentifier` of the certificate that the gateway presented on
	/// the dial. A gateway refuses an update that names another gateway.
	pub gateway: SignerIdentifier,
}

/// A [`ServletAddressUpdate`] that the gateway reads in place. It owns the
/// changed servlets, which the route write keeps.
#[derive(Debug, PartialEq)]
pub(crate) struct ServletAddressUpdateRef<'a> {
	/// The hive identity URN, which matches the one assigned at registration.
	pub(crate) hive_id: Urn<'static>,
	/// The newly spawned servlet instances and their addresses.
	pub(crate) added: Vec<ServletInfo>,
	/// The instance URNs of the removed servlets.
	pub(crate) removed: Vec<Urn<'static>>,
	/// The gateway that the update names as its audience.
	pub(crate) gateway: ArrivedElement<'a>,
}

wire_sequence!(ServletAddressUpdateRef<'a> { hive_id: plain, added: plain, removed: plain, gateway: plain });

/// One servlet instance that enters or leaves a hive's slate.
///
/// The encoded update carries an instance under `added` and a bare URN under
/// `removed`. A variant names the direction, so the choice of field stays
/// with the value it applies to.
pub(crate) enum ServletChange {
	/// An instance that joined the slate, with the address that reaches it.
	Added(ServletInfo),
	/// An instance that left the slate, named by its instance URN.
	Removed(Urn<'static>),
}

impl ServletChange {
	/// The address update that announces this change on behalf of `hive_id`
	/// to `gateway`. The update borrows the change, `hive_id`, and `gateway`.
	pub(crate) fn update<'a>(
		&'a self,
		hive_id: &'a Urn<'static>,
		gateway: SignerIdentifierRef<'a>,
	) -> LentAddressUpdate<'a> {
		let (added, removed): (&[ServletInfo], &[Urn<'static>]) = match self {
			Self::Added(servlet) => (slice::from_ref(servlet), &[]),
			Self::Removed(servlet_id) => (&[], slice::from_ref(servlet_id)),
		};

		LentAddressUpdate { hive_id, added, removed, gateway }
	}
}

/// A [`ClusterRequest`] whose alternative borrows its parts.
///
/// Each alternative encodes the alternative of the owned request that holds
/// the same parts, under the same context tag.
/// `a_lent_registration_encodes_the_owned_request`,
/// `a_lent_update_encodes_the_owned_request`, and
/// `a_lent_gossip_request_encodes_the_owned_request` pin the encodings.
pub(crate) enum LentRequest<'a> {
	/// A lent [`RegisterHiveRequest`] [context 0].
	RegisterHive(LentRegistration<'a>),
	/// A lent [`ServletAddressUpdate`] [context 1].
	ServletAddressUpdate(LentAddressUpdate<'a>),
	/// A lent [`PeerAdvertisement`] [context 3].
	AdvertisePeer(LentAdvertisement<'a>),
	/// A lent [`GossipRelay`] [context 4].
	Gossip(LentRelay<'a>),
	/// A lent [`GossipReconciliation`] [context 6].
	ReconcileGossip(LentReconciliation<'a>),
}

impl LentMessage<ClusterRequest> for LentRequest<'_> {}

/// The tag of an alternative is `EXPLICIT`, so its content is the whole
/// encoding of the alternative (X.690 § 8.14).
impl EncodeValue for LentRequest<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		match self {
			Self::RegisterHive(registration) => registration.encoded_len(),
			Self::ServletAddressUpdate(update) => update.encoded_len(),
			Self::AdvertisePeer(advertisement) => advertisement.encoded_len(),
			Self::Gossip(relay) => relay.encoded_len(),
			Self::ReconcileGossip(reconciliation) => reconciliation.encoded_len(),
		}
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		match self {
			Self::RegisterHive(registration) => registration.encode(writer),
			Self::ServletAddressUpdate(update) => update.encode(writer),
			Self::AdvertisePeer(advertisement) => advertisement.encode(writer),
			Self::Gossip(relay) => relay.encode(writer),
			Self::ReconcileGossip(reconciliation) => reconciliation.encode(writer),
		}
	}
}

impl Tagged for LentRequest<'_> {
	fn tag(&self) -> Tag {
		let number = match self {
			Self::RegisterHive(_) => TagNumber::N0,
			Self::ServletAddressUpdate(_) => TagNumber::N1,
			Self::AdvertisePeer(_) => TagNumber::N3,
			Self::Gossip(_) => TagNumber::N4,
			Self::ReconcileGossip(_) => TagNumber::N6,
		};

		Tag::ContextSpecific { constructed: true, number }
	}
}

/// A [`RegisterHiveRequest`] that borrows its parts.
///
/// It encodes the layout that `wire_sequence!` gives the owned request.
pub(crate) struct LentRegistration<'a> {
	/// The address that the cluster reaches the hive on for heartbeats.
	pub(crate) hive_addr: &'a [u8],
	/// The servlet instances of the hive and their addresses.
	pub(crate) servlet_addresses: &'a [ServletInfo],
	/// Opaque metadata about the hive, when the hive sends any.
	pub(crate) metadata: Option<&'a [u8]>,
	/// The `SignerIdentifier` of the certificate that the gateway presented on
	/// the dial, read in place.
	pub(crate) gateway: SignerIdentifierRef<'a>,
}

impl EncodeValue for LentRegistration<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		let hive_addr = octets_ref(self.hive_addr)?;
		let servlet_addresses = SequenceOfRef(self.servlet_addresses);
		let metadata = self.metadata.map(OctetStringRef::new).transpose()?;
		hive_addr.encoded_len()?
			+ servlet_addresses.encoded_len()?
			+ metadata.encoded_len()?
			+ self.gateway.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		let hive_addr = octets_ref(self.hive_addr)?;
		let servlet_addresses = SequenceOfRef(self.servlet_addresses);
		let metadata = self.metadata.map(OctetStringRef::new).transpose()?;

		hive_addr.encode(writer)?;
		servlet_addresses.encode(writer)?;
		metadata.encode(writer)?;

		self.gateway.encode(writer)
	}
}

impl FixedTag for LentRegistration<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// A [`ServletAddressUpdate`] that borrows its parts, which
/// [`ServletChange::update`] lends.
///
/// It encodes the layout that the `Sequence` derive gives the owned update.
pub(crate) struct LentAddressUpdate<'a> {
	hive_id: &'a Urn<'static>,
	added: &'a [ServletInfo],
	removed: &'a [Urn<'static>],
	gateway: SignerIdentifierRef<'a>,
}

impl EncodeValue for LentAddressUpdate<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		let (added, removed) = (SequenceOfRef(self.added), SequenceOfRef(self.removed));
		self.hive_id.encoded_len()? + added.encoded_len()? + removed.encoded_len()? + self.gateway.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		let (added, removed) = (SequenceOfRef(self.added), SequenceOfRef(self.removed));

		self.hive_id.encode(writer)?;

		added.encode(writer)?;
		removed.encode(writer)?;

		self.gateway.encode(writer)
	}
}

impl FixedTag for LentAddressUpdate<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The response to a servlet address update.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct ServletAddressUpdateResponse {
	/// The status of the update, where `Ok` means the update applied.
	pub status: TransitStatus,
}

/// A peer gateway's advertisement of the servlet types its colony exports.
///
/// The colony that receives it learns which types the peer serves and
/// forwards work there. It carries type URNs alone, and `gateway_addr` is the
/// one address for the whole peer colony.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct PeerAdvertisement {
	/// The address peers dial to reach the sending gateway.
	pub gateway_addr: Vec<u8>,
	/// The servlet type URNs that the sender's colony exports.
	pub advertised_types: Vec<Urn<'static>>,
}

wire_sequence!(PeerAdvertisement { gateway_addr: octets, advertised_types: plain });

/// A [`PeerAdvertisement`] that the gateway reads in place. It owns the
/// advertised types, which the slate keeps.
#[derive(Debug, PartialEq)]
pub(crate) struct PeerAdvertisementRef<'a> {
	/// The address peers dial to reach the sending gateway.
	pub(crate) gateway_addr: OctetStringRef<'a>,
	/// The servlet type URNs that the colony of the sender exports.
	pub(crate) advertised_types: Vec<Urn<'static>>,
}

wire_sequence!(PeerAdvertisementRef<'a> { gateway_addr: plain, advertised_types: plain });

/// A [`PeerAdvertisement`] that borrows its parts.
///
/// It encodes the layout that `wire_sequence!` gives the owned advertisement.
pub(crate) struct LentAdvertisement<'a> {
	/// The address peers dial to reach the sending gateway.
	pub(crate) gateway_addr: &'a [u8],
	/// The servlet type URNs that the colony of the sender exports.
	pub(crate) advertised_types: &'a [Urn<'static>],
}

impl EncodeValue for LentAdvertisement<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		let gateway_addr = octets_ref(self.gateway_addr)?;
		gateway_addr.encoded_len()? + SequenceOfRef(self.advertised_types).encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		octets_ref(self.gateway_addr)?.encode(writer)?;
		SequenceOfRef(self.advertised_types).encode(writer)
	}
}

impl FixedTag for LentAdvertisement<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The response to a peer advertisement.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct PeerAdvertisementResponse {
	/// The status of the advertisement. `Ok` means the routes installed.
	pub status: TransitStatus,
}

/// How the gateway that receives an admitted rumor consumes its payload.
///
/// The kind travels inside the signed rumor body, so a relay cannot
/// reinterpret an application payload as routing control.
#[derive(Enumerated, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GossipRumorKind {
	/// An opaque application payload, delivered through the ingress policy.
	#[default]
	Application = 0,
	/// The bytes of an origin-signed peer advertisement frame, which the
	/// receiver applies to its peer routing state for transitive discovery.
	PeerAdvertisement = 1,
}

/// The signed content of one gossip rumor: an opaque payload, and the kind
/// that names how a gateway consumes it.
///
/// # Roles
///
/// - A publisher sends it in a [`GossipPublish`] to ask a gateway for a flood.
/// - The origin gateway embeds the same DER as the `message` of a rumor
///   [`Frame`] it signs with its cluster key. That signature covers the
///   version, the metadata, and the message, so it binds the payload at every
///   later hop.
///
/// # Scope
///
/// The flood scope is the namespace: a rumor travels between gateways that
/// peer trust admits and whose certificates carry a colony URN of it. The
/// rumor names no destination and carries no scope bytes, which, unsigned,
/// would be weaker than the certificate binding (CWE-345).
///
/// Local delivery is the receiver's policy: its optional ingress servlet
/// receives the origin-signed frame.
///
/// # Frame fields
///
/// - The rumor frame's `metadata.id` is the rumor identity, and its
///   `metadata.order` the issue time in Unix milliseconds. The origin gateway
///   copies both from the publish frame.
/// - The rumor frame's `metadata.lifetime`, a field of V2 and later, MUST
///   carry the reach that the origin chose, by the rule of
///   [`GOSSIP_FLOOD_LIFETIME`]. The origin signature binds it, so no relay can
///   change it (CWE-345).
///
/// [`GOSSIP_FLOOD_LIFETIME`]: crate::constants::GOSSIP_FLOOD_LIFETIME
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct GossipRumor {
	/// The opaque payload: an application payload for the ingress policy, or
	/// the bytes of a peer advertisement frame, as `kind` names.
	pub payload: Vec<u8>,
	/// How the receiver consumes `payload`. The common application kind is the
	/// DER DEFAULT, so the encoding omits it.
	pub kind: GossipRumorKind,
}

wire_sequence!(GossipRumor { payload: octets, kind: default(GossipRumorKind::Application) });

impl GossipRumor {
	/// An application rumor, delivered through the ingress policy.
	#[must_use]
	pub fn application(payload: impl Into<Vec<u8>>) -> Self {
		Self { payload: payload.into(), kind: GossipRumorKind::Application }
	}

	/// An advertisement rumor that carries an origin-signed ad frame's DER
	/// bytes for transitive peer discovery.
	#[must_use]
	pub fn peer_advertisement(ad_frame: impl Into<Vec<u8>>) -> Self {
		Self { payload: ad_frame.into(), kind: GossipRumorKind::PeerAdvertisement }
	}
}

/// The owned rumor lends itself, so a test composes a rumor frame of it.
#[cfg(test)]
impl LentMessage<GossipRumor> for GossipRumor {}

/// A [`GossipRumor`] that the gateway reads in place from a publish.
///
/// It encodes the layout of the owned rumor, so it lends itself to the
/// rumor frame that the gateway signs.
#[derive(Debug, PartialEq)]
pub(crate) struct GossipRumorRef<'a> {
	/// The opaque payload, as `kind` names it.
	pub(crate) payload: OctetStringRef<'a>,
	/// How the receiver consumes `payload`.
	pub(crate) kind: GossipRumorKind,
}

wire_sequence!(GossipRumorRef<'a> { payload: plain, kind: default(GossipRumorKind::Application) });

impl LentMessage<GossipRumor> for GossipRumorRef<'_> {}

/// A [`GossipRumor`] whose payload `P` is lent in place of the bytes that the
/// owned rumor holds.
///
/// It encodes the layout that `wire_sequence!` gives the owned rumor.
pub(crate) struct LentRumor<P> {
	payload: P,
	kind: GossipRumorKind,
}

impl<'a> LentRumor<FrameOctets<'a>> {
	/// The advertisement rumor that carries `ad_frame`, an origin-signed ad
	/// frame, which encodes into the rumor in place.
	pub(crate) fn peer_advertisement(ad_frame: &'a Frame) -> Self {
		Self { payload: FrameOctets(ad_frame), kind: GossipRumorKind::PeerAdvertisement }
	}
}

impl<P: Encode> LentMessage<GossipRumor> for LentRumor<P> {}

impl<P: Encode> EncodeValue for LentRumor<P> {
	fn value_len(&self) -> crate::der::Result<Length> {
		let kind = default_field(&self.kind, GossipRumorKind::Application);
		self.payload.encoded_len()? + kind.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		let kind = default_field(&self.kind, GossipRumorKind::Application);
		self.payload.encode(writer)?;
		kind.encode(writer)
	}
}

impl<P> FixedTag for LentRumor<P> {
	const TAG: Tag = Tag::Sequence;
}

/// A publisher's request that one gateway flood one rumor.
///
/// The gateway signs the rumor as its origin, so a publish that applied at a
/// second gateway would flood the payload again under a second origin. It
/// names the gateway it goes to, as a [`RegisterHiveRequest`] does.
#[derive(Debug, Sequence, Clone, PartialEq)]
pub struct GossipPublish {
	/// The rumor that the gateway signs and floods.
	pub rumor: GossipRumor,
	/// The `SignerIdentifier` of the certificate that the gateway presented on
	/// the dial. A gateway refuses a publish that names another gateway.
	pub gateway: SignerIdentifier,
}

/// The relay of one origin-signed rumor to one member of a flood.
///
/// The relay frame that carries it is a control frame of the relaying
/// gateway: it states an issue order, and the replay guard of the member
/// admits it once. It names the member it goes to, so no member can replay it
/// to another member (CWE-294).
#[derive(Debug, Sequence, Clone, PartialEq)]
pub struct GossipRelay {
	/// The rumor frame, under the signature of its origin. It is boxed,
	/// because a nested [`Frame`] would make this the largest variant of
	/// [`ClusterRequest`] by far. The box leaves the DER encoding as it is.
	pub rumor: Box<Frame>,
	/// The `SignerIdentifier` of the certificate that the member presented on
	/// the dial. A member refuses a relay that names another member.
	pub member: SignerIdentifier,
}

/// A [`GossipPublish`] that the gateway reads in place.
#[derive(Debug, PartialEq)]
pub(crate) struct GossipPublishRef<'a> {
	/// The rumor that the gateway signs and floods.
	pub(crate) rumor: GossipRumorRef<'a>,
	/// The gateway that the publish names as its audience.
	pub(crate) gateway: ArrivedElement<'a>,
}

wire_sequence!(GossipPublishRef<'a> { rumor: plain, gateway: plain });

/// A [`GossipRelay`] that the member reads in place. It owns the rumor frame,
/// which the journal keeps.
#[derive(Debug, PartialEq)]
pub(crate) struct GossipRelayRef<'a> {
	/// The rumor frame, under the signature of its origin, boxed as the owned
	/// relay boxes it.
	pub(crate) rumor: Box<Frame>,
	/// The member that the relay names as its audience.
	pub(crate) member: ArrivedElement<'a>,
}

wire_sequence!(GossipRelayRef<'a> { rumor: plain, member: plain });

/// A [`GossipRelay`] that borrows the rumor frame, and that reads the member
/// in place from the certificate the member presented.
///
/// It encodes the layout that the `Sequence` derive gives the owned relay.
pub(crate) struct LentRelay<'a> {
	/// The rumor frame, under the signature of its origin.
	pub(crate) rumor: &'a Frame,
	/// The member that the relay names.
	pub(crate) member: SignerIdentifierRef<'a>,
}

impl EncodeValue for LentRelay<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		self.rumor.encoded_len()? + self.member.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		self.rumor.encode(writer)?;
		self.member.encode(writer)
	}
}

impl FixedTag for LentRelay<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The response to a gossip rumor.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct GossipResponse {
	/// The status of the rumor, where `Ok` means the receiver accepted the
	/// rumor, delivered it, and considered it for a reflood.
	///
	/// On a relayed rumor, `Unauthenticated` means the receiver's trust does
	/// not hold the rumor's origin, and it tells the sender to withhold that
	/// origin from this receiver. A frame with no signature answers the same
	/// status.
	pub status: TransitStatus,
}

impl GossipResponse {
	/// Whether the receiver refused the rumor because its trust does not hold
	/// the rumor's origin.
	///
	/// A gateway signs every frame it relays, so on the reply to its own relay
	/// `Unauthenticated` names the origin. It is the one reading of that
	/// status, for the reflood and the repair push.
	#[must_use]
	pub(crate) fn refuses_origin(&self) -> bool {
		self.status == TransitStatus::Unauthenticated
	}
}

/// A summary of the rumors a gateway retains, sent so a peer can pull the
/// ones it lacks.
///
/// It is the anti-entropy backstop to the best-effort flood: a stateless,
/// unordered set difference over content digests. A receiver drops an entry
/// of the wrong length (CWE-20).
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct GossipReconciliation {
	/// The content digests the sender retains.
	pub held: Vec<Vec<u8>>,
}

wire_sequence!(GossipReconciliation { held: octets_seq });

/// A [`GossipReconciliation`] that the gateway reads in place.
#[derive(Debug, PartialEq)]
pub(crate) struct GossipReconciliationRef<'a> {
	/// The content digests the sender retains.
	pub(crate) held: Vec<OctetStringRef<'a>>,
}

wire_sequence!(GossipReconciliationRef<'a> { held: plain });

/// A [`GossipReconciliation`] that reads each held digest in place.
///
/// It encodes the layout that `wire_sequence!` gives the owned summary.
pub(crate) struct LentReconciliation<'a> {
	/// The content digests that the sender retains.
	pub(crate) held: &'a [GossipDigest],
}

impl EncodeValue for LentReconciliation<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		HeldDigests(self.held).encoded_len()
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		HeldDigests(self.held).encode(writer)
	}
}

impl FixedTag for LentReconciliation<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// Digests as an encodable `SEQUENCE OF OCTET STRING`, each read in place.
struct HeldDigests<'a>(&'a [GossipDigest]);

impl EncodeValue for HeldDigests<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		self.0.iter().try_fold(Length::ZERO, |length, digest| {
			length + octets_ref(digest.as_bytes())?.encoded_len()?
		})
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		self.0
			.iter()
			.try_for_each(|digest| octets_ref(digest.as_bytes())?.encode(writer))
	}
}

impl FixedTag for HeldDigests<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// One peer shared over peer exchange, as an identity and where to dial it.
///
/// A sharer only exchanges peers it verified itself, yet the entry is an
/// unverified hint to its receiver:
///
/// - Admission is bounded per address prefix.
/// - Only a probe dial whose handshake certificate proves flood membership makes the peer a dial target.
/// - The fingerprint is advisory identity for deduplication, and trust never
///   derives from exchanged bytes (CWE-345).
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct PeerGossip {
	/// The certificate fingerprint that the sharer verified the peer under.
	pub peer_id: Vec<u8>,
	/// The address that the sharer dialed the peer gateway at.
	pub gateway_addr: Vec<u8>,
}

wire_sequence!(PeerGossip { peer_id: octets, gateway_addr: octets });

/// A [`PeerGossip`] entry read in place, from a reply or from the state that
/// a sharer lends to its own reply.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PeerGossipRef<'a> {
	/// The certificate fingerprint that the sharer verified the peer under.
	pub(crate) peer_id: OctetStringRef<'a>,
	/// The address that the sharer dialed the peer gateway at.
	pub(crate) gateway_addr: OctetStringRef<'a>,
}

wire_sequence!(PeerGossipRef<'a> { peer_id: plain, gateway_addr: plain });

/// The reply to a [`GossipReconciliation`], which names the digests the
/// peer lacks and wants as [`ClusterRequest::Gossip`] rumors.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct GossipWant {
	/// The content digests that the replier lacks and requests.
	pub want: Vec<Vec<u8>>,
	/// A peer-exchange sample of verified peers, which the replier shares so
	/// a seed-bootstrapped requester can discover the flood's gateways. It
	/// holds at most [`MAX_PEX_SAMPLE`] peers in both directions.
	///
	/// [`MAX_PEX_SAMPLE`]: crate::constants::MAX_PEX_SAMPLE
	pub pex: Vec<PeerGossip>,
}

wire_sequence!(GossipWant { want: octets_seq, pex: plain });

/// A [`GossipWant`] that the requester reads in place from the reply.
#[derive(Debug, PartialEq)]
pub(crate) struct GossipWantRef<'a> {
	/// The content digests that the replier lacks and requests.
	pub(crate) want: Vec<OctetStringRef<'a>>,
	/// The peer-exchange sample of the replier.
	pub(crate) pex: Vec<PeerGossipRef<'a>>,
}

wire_sequence!(GossipWantRef<'a> { want: plain, pex: plain });

impl<'a> ArrivedMessage<'a> for GossipWantRef<'a> {
	type Owned = GossipWant;
}

/// A [`GossipWant`] whose peer exchange is lent in place of owned entries.
///
/// It encodes the layout that `wire_sequence!` gives the owned reply.
pub(crate) struct LentWant<'a> {
	/// The content digests that the replier lacks and requests.
	pub(crate) want: &'a [Vec<u8>],
	/// The peer-exchange sample of the replier.
	pub(crate) pex: &'a [PeerGossipRef<'a>],
}

impl LentMessage<GossipWant> for LentWant<'_> {}

impl EncodeValue for LentWant<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		octets_seq_refs(self.want)?.encoded_len()? + SequenceOfRef(self.pex).encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		octets_seq_refs(self.want)?.encode(writer)?;
		SequenceOfRef(self.pex).encode(writer)
	}
}

impl FixedTag for LentWant<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The request that activates a servlet on a hive.
///
/// A cluster controller sends it to instruct a hive to take on a specific
/// servlet configuration.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct ActivateServletRequest {
	/// The instance URN of the servlet to activate.
	pub servlet_id: Urn<'static>,
	/// The servlet's configuration data, when the request carries any.
	pub config: Option<Vec<u8>>,
}

wire_sequence!(ActivateServletRequest { servlet_id: plain, config: octets_opt });

/// The response to a servlet activation.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct ActivateServletResponse {
	/// The status of the activation request.
	pub status: TransitStatus,
	/// The address of the activated servlet, on success.
	pub servlet_address: Option<Vec<u8>>,
}

wire_sequence!(ActivateServletResponse { status: plain, servlet_address: octets_opt });

impl ActivateServletResponse {
	/// Creates an `Ok` response that carries the activated servlet's address.
	#[inline]
	pub fn ok(address: impl Into<Vec<u8>>) -> Self {
		let address: Vec<u8> = address.into();
		Self { status: TransitStatus::Ok, servlet_address: Some(address) }
	}

	/// Creates a refusal that carries `status` and no address.
	#[inline]
	pub fn err(status: TransitStatus) -> Self {
		Self { status, servlet_address: None }
	}
}

/// One servlet instance, the address that reaches it, and the identity it
/// answers under.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct ServletInfo {
	/// The servlet instance URN, which is the type URN with a `/{addr}` tail.
	pub servlet_id: Urn<'static>,
	/// The address that reaches the servlet.
	pub address: Vec<u8>,
	/// The [`SignerIdentifier`] that names the certificate the servlet
	/// presents in its handshake (RFC 5652 §5.3), encoded as its own DER.
	///
	/// A gateway that dials the servlet admits only the certificate this
	/// signer names, so a party that answers at the address under another
	/// identity receives no frame (CWE-346).
	pub signer: SignerIdentifier,
}

wire_sequence!(ServletInfo { servlet_id: plain, address: octets, signer: plain });

#[cfg(any(test, feature = "testing-fdr"))]
impl ServletInfo {
	/// The signer of the certificate on the fixed test key, which a fixture
	/// servlet that serves under that key presents.
	#[cfg_attr(
		not(test),
		expect(
			clippy::expect_used,
			reason = "a fixture aborts the test run on a broken fixed input"
		)
	)]
	pub(crate) fn fixture_signer() -> SignerIdentifier {
		use crate::crypto::x509::utils::CertificateExt;
		use crate::testing::TestCertificate;

		let certificate = TestCertificate::insecure_fixed();
		certificate.signer_identifier().expect("the fixture certificate names its key")
	}
}

#[cfg(test)]
impl ServletInfo {
	/// The servlet `ping` at `addr`, whose locator names that same address and
	/// whose signer is [`Self::fixture_signer`].
	pub(crate) fn fixture(addr: impl AsRef<str>) -> Self {
		let addr = addr.as_ref();
		let servlet_id = crate::colony::urn::ColonyNamespace::instance_fixture("ping", addr);
		let address = addr.as_bytes().to_vec();
		ServletInfo { servlet_id, address, signer: ServletInfo::fixture_signer() }
	}
}

/// The hive management request, an ASN.1 CHOICE.
///
/// The context-specific tag names the one request the value carries, and the
/// encoding is the chosen alternative alone (X.690 § 8.13), so a request
/// names exactly one alternative.
///
/// # Examples
///
/// ```
/// use tightbeam::colony::protocol::{HiveManagement, ListServletsParams};
/// use tightbeam::{decode, encode};
///
/// let list = HiveManagement::List(ListServletsParams { filter: None });
///
/// let encoded = encode(&list)?;
/// assert_eq!(encoded, [0xa1, 0x02, 0x30, 0x00]);
/// assert_eq!(decode::<HiveManagement>(&encoded)?, list);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Beamable, Choice, Clone, PartialEq)]
pub enum HiveManagement {
	/// Spawn one servlet instance [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	Spawn(SpawnServletParams),
	/// List the active servlets [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	List(ListServletsParams),
	/// Stop one servlet instance [context 2].
	#[asn1(context_specific = "2", constructed = "true")]
	Stop(StopServletParams),
}

/// The hive management response, an ASN.1 CHOICE.
///
/// The context-specific tag names the one result the value carries, and the
/// encoding is the chosen alternative alone (X.690 § 8.13). A result answers
/// in the alternative of its request.
///
/// # Examples
///
/// ```
/// use tightbeam::colony::protocol::HiveManagementOutcome;
/// use tightbeam::{decode, encode};
///
/// let stopped = HiveManagementOutcome::stop_ok();
///
/// let encoded = encode(&stopped)?;
/// assert_eq!(encoded, [0xa2, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00]);
/// assert_eq!(decode::<HiveManagementOutcome>(&encoded)?, stopped);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Beamable, Choice, Clone, PartialEq)]
pub enum HiveManagementOutcome {
	/// The result of a spawn [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	Spawn(SpawnServletResult),
	/// The result of a list [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	List(ListServletsResult),
	/// The result of a stop [context 2].
	#[asn1(context_specific = "2", constructed = "true")]
	Stop(StopServletResult),
}

/// The management alternative that answers a manage command.
///
/// The cluster decodes a management response in the alternative it asked
/// in, so a refusal to a spawn answers in the spawn alternative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManageShape {
	/// Answer in the spawn alternative.
	Spawn,
	/// Answer in the list alternative.
	List,
	/// Answer in the stop alternative.
	Stop,
}

/// The reply shape that answers a cluster command.
///
/// A sender decodes the response in the shape it asked in, so a refusal
/// answered in another one reads as a malformed response and counts toward
/// eviction. The shape is a property of the command body, so every refusal
/// site reads it here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyShape {
	/// Answer in the heartbeat alternative.
	Heartbeat,
	/// Answer in the named management alternative.
	Manage(ManageShape),
}

impl HiveManagement {
	/// The management alternative a reply to this request must use.
	#[must_use]
	pub fn reply_shape(&self) -> ManageShape {
		match self {
			Self::Spawn(_) => ManageShape::Spawn,
			Self::List(_) => ManageShape::List,
			Self::Stop(_) => ManageShape::Stop,
		}
	}
}

/// The record of a command that a hive carried out: the name of the command
/// and the instance it changed, which render its label as
/// `<command>/<instance>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AcceptedRecord<'a> {
	/// The name of the command, such as `Spawn`.
	name: &'static str,
	/// The instance that the command changed. The record of a spawn whose
	/// answer names no instance renders the name of the command alone.
	instance: Option<&'a Urn<'static>>,
}

impl fmt::Display for AcceptedRecord<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self.instance {
			Some(instance) => write!(f, "{}/{instance}", self.name),
			None => f.write_str(self.name),
		}
	}
}

impl ClusterCommand {
	/// The shape a reply to this command must use.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::{ClusterCommand, ClusterStatus, HeartbeatParams, ReplyShape};
	///
	/// let heartbeat = ClusterCommand::Heartbeat(HeartbeatParams { cluster_status: ClusterStatus::Healthy });
	/// assert_eq!(heartbeat.reply_shape(), ReplyShape::Heartbeat);
	/// ```
	#[must_use]
	pub fn reply_shape(&self) -> ReplyShape {
		match self {
			Self::Heartbeat(_) => ReplyShape::Heartbeat,
			Self::Manage(manage) => ReplyShape::Manage(manage.reply_shape()),
		}
	}

	/// Whether a hive under drain or backpressure refuses this command.
	///
	/// The reply shape decides it, and the reply priority reads the same
	/// answer, so a command that survives load is one whose reply leads the
	/// queue.
	pub(crate) fn yields_to_load(&self) -> bool {
		self.reply_shape().yields_to_load()
	}

	/// The record of this command once the hive carries it out and answers it
	/// with `answer`.
	///
	/// A spawn names the instance `answer` names, a stop names its own, and a
	/// command that reads the hive has no record.
	pub(crate) fn accepted<'a>(&'a self, answer: &'a impl CommandAnswer) -> Option<AcceptedRecord<'a>> {
		match self {
			Self::Manage(HiveManagement::Spawn(_)) => {
				let instance = answer.spawned();
				Some(AcceptedRecord { name: "Spawn", instance })
			}
			Self::Manage(HiveManagement::Stop(stop)) => {
				let instance = Some(&stop.servlet_id);
				Some(AcceptedRecord { name: "Stop", instance })
			}
			Self::Heartbeat(_) | Self::Manage(HiveManagement::List(_)) => None,
		}
	}
}

impl ReplyShape {
	/// The shape a reply to `body` must use.
	///
	/// A body that does not decode as a command has no shape of its own, so
	/// its reply uses the stop alternative. It carries only a status, the one
	/// thing a refusal of an unreadable command can report.
	#[must_use]
	pub fn of(body: Option<&ClusterCommand>) -> Self {
		body.map_or(Self::Manage(ManageShape::Stop), ClusterCommand::reply_shape)
	}

	/// Whether a command answered in this shape yields to load.
	///
	/// A liveness command, the heartbeat, survives drain and backpressure,
	/// and its reply leads the queue, so a health check reports even under
	/// load. A management command yields to both.
	fn yields_to_load(self) -> bool {
		match self {
			Self::Heartbeat => false,
			Self::Manage(_) => true,
		}
	}

	/// The form a reply in this shape travels in.
	///
	/// The reply to a command that survives load travels at
	/// [`MessagePriority::NetworkControl`], and the reply to one that yields
	/// at the default priority.
	fn form(self) -> ReplyForm {
		if self.yields_to_load() {
			ReplyForm::Plain
		} else {
			ReplyForm::Prioritized(MessagePriority::NetworkControl)
		}
	}

	/// Answers the frame `id` with `response` in this shape, at the priority
	/// the shape names.
	///
	/// # Errors
	///
	/// - [`TightBeamError::SerializationError`] -- `response` does not encode.
	/// - [`TightBeamError::BuildError`] -- the reply metadata fails validation.
	pub fn reply(
		self,
		id: impl AsRef<[u8]>,
		response: ClusterCommandResponse,
	) -> Result<Option<Frame>, TightBeamError> {
		self.form().reply(id, response)
	}

	/// Answers the frame `id` with `response`, a lent form of the response, in
	/// this shape, at the priority the shape names.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the frame builder refuses the frame, such as when `response` fails to encode.
	pub(crate) fn lent_reply(
		self,
		id: impl AsRef<[u8]>,
		response: &impl LentMessage<ClusterCommandResponse>,
	) -> Result<Option<Frame>, TightBeamError> {
		self.form().lent_reply::<ClusterCommandResponse>(id, response)
	}

	/// Refuses the frame `id` with `status` in this shape.
	///
	/// The refusal body is [`ClusterCommandResponse::refusal`] and the
	/// frame is [`ReplyShape::reply`], so every refusal site shares one
	/// body and one priority rule.
	///
	/// # Errors
	///
	/// - [`TightBeamError::SerializationError`] -- the refusal body does not encode.
	/// - [`TightBeamError::BuildError`] -- the reply metadata fails validation.
	pub fn refuse(self, id: impl AsRef<[u8]>, status: TransitStatus) -> Result<Option<Frame>, TightBeamError> {
		self.reply(id, ClusterCommandResponse::refusal(self, status))
	}
}

/// How a colony reply frame travels.
///
/// A reply echoes the id of its request at order 0. Its priority decides its
/// version, because a V2 frame is the first to carry a priority field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyForm {
	/// A V0 frame at the default priority.
	Plain,
	/// A V2 frame at the priority it names.
	Prioritized(MessagePriority),
}

impl ReplyForm {
	/// Answers the frame `id` with `message` in this form.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the frame builder refuses the frame, such as when `message` fails to encode.
	pub(crate) fn reply<M: Message>(self, id: impl AsRef<[u8]>, message: M) -> Result<Option<Frame>, TightBeamError> {
		let frame = self.compose(id).with_message(message).build()?;
		Ok(Some(frame))
	}

	/// Answers the frame `id` with `message`, a lent form of `M`, in this
	/// form.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the frame builder refuses the frame, such as when `message` fails to encode.
	pub(crate) fn lent_reply<M: Message>(
		self,
		id: impl AsRef<[u8]>,
		message: &impl LentMessage<M>,
	) -> Result<Option<Frame>, TightBeamError> {
		let frame = self.compose(id).with_lent_message(message).build()?;
		Ok(Some(frame))
	}

	/// The builder of a reply in this form under `id`, at order 0.
	fn compose<M: Message>(self, id: impl AsRef<[u8]>) -> FrameBuilder<M> {
		match self {
			Self::Plain => Version::V0.compose().with_id(id).with_order(0),
			Self::Prioritized(priority) => Version::V2.compose().with_priority(priority).with_id(id).with_order(0),
		}
	}
}

/// The parameters of a request that spawns one servlet instance.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct SpawnServletParams {
	/// The type URN of the servlet to spawn, such as
	/// `urn:tightbeam::servlet:worker`.
	pub servlet_type: Urn<'static>,
	/// The servlet's configuration data, when the request carries any.
	pub config: Option<Vec<u8>>,
}

wire_sequence!(SpawnServletParams { servlet_type: plain, config: octets_opt });

/// The parameters of a request that lists servlets.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct ListServletsParams {
	/// A filter that is reserved for future use.
	pub filter: Option<Vec<u8>>,
}

wire_sequence!(ListServletsParams { filter: octets_opt });

/// The parameters of a request that stops a servlet.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct StopServletParams {
	/// The instance URN of the servlet to stop.
	pub servlet_id: Urn<'static>,
}

/// The result of a spawn request.
#[derive(Debug, Beamable, Clone, PartialEq)]
pub struct SpawnServletResult {
	/// The status of the spawn request.
	pub status: TransitStatus,
	/// The address of the newly spawned servlet, on success.
	pub servlet_address: Option<Vec<u8>>,
	/// The instance URN of the spawned servlet, such as
	/// `urn:tightbeam::servlet:worker/127.0.0.1:8080`.
	pub servlet_id: Option<Urn<'static>>,
}

wire_sequence!(SpawnServletResult { status: plain, servlet_address: octets_opt, servlet_id: plain });

/// The `Ok` answer to a spawn, lent in place of the [`ClusterCommandResponse`]
/// that [`HiveManagementOutcome::spawn_ok`] builds. It borrows the address and
/// the instance of the spawned servlet.
///
/// It encodes the layout that the `Choice` derives and `wire_sequence!` give
/// the owned answer. `a_lent_spawn_encodes_the_owned_answer` pins the
/// encoding.
pub(crate) struct LentSpawned<'a> {
	/// The address that the spawned servlet answers at.
	pub(crate) address: &'a [u8],
	/// The instance URN of the spawned servlet.
	pub(crate) instance: &'a Urn<'static>,
}

impl LentMessage<ClusterCommandResponse> for LentSpawned<'_> {}

impl CommandAnswer for LentSpawned<'_> {
	fn spawned(&self) -> Option<&Urn<'static>> {
		Some(self.instance)
	}
}

impl<'a> LentSpawned<'a> {
	/// The `Ok` spawn result that names the address and the instance.
	fn result(&self) -> crate::der::Result<LentSpawnResult<'a>> {
		let address = octets_ref(self.address)?;
		Ok(LentSpawnResult { address, instance: self.instance })
	}
}

/// The tags of [`ClusterCommandResponse::Manage`] and
/// [`HiveManagementOutcome::Spawn`] are `EXPLICIT`, so the content is the
/// whole encoding of the spawn alternative (X.690 § 8.14).
impl EncodeValue for LentSpawned<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		self.result()?.alternative().encoded_len()
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		self.result()?.alternative().encode(writer)
	}
}

impl FixedTag for LentSpawned<'_> {
	const TAG: Tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N1 };
}

/// An `Ok` [`SpawnServletResult`] that borrows the address and the instance
/// of the spawned servlet.
///
/// It encodes the layout that `wire_sequence!` gives the owned result.
struct LentSpawnResult<'a> {
	address: OctetStringRef<'a>,
	instance: &'a Urn<'static>,
}

impl LentSpawnResult<'_> {
	/// This result under the `EXPLICIT` tag of the spawn alternative of
	/// [`HiveManagementOutcome`].
	fn alternative(&self) -> ContextSpecificRef<'_, Self> {
		ContextSpecificRef { tag_number: TagNumber::N0, tag_mode: TagMode::Explicit, value: self }
	}
}

impl EncodeValue for LentSpawnResult<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		TransitStatus::Ok.encoded_len()? + self.address.encoded_len()? + self.instance.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		TransitStatus::Ok.encode(writer)?;
		self.address.encode(writer)?;
		self.instance.encode(writer)
	}
}

impl FixedTag for LentSpawnResult<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The result of a list request.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct ListServletsResult {
	/// The status of the request.
	pub status: TransitStatus,
	/// The servlets that are active on the hive.
	pub servlets: Vec<ServletInfo>,
}

/// The result of a stop request.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct StopServletResult {
	/// The status of the stop request.
	pub status: TransitStatus,
}

impl HiveManagementOutcome {
	/// Creates an `Ok` spawn result that names the spawned servlet's address
	/// and instance URN.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::HiveManagementOutcome;
	/// use tightbeam::colony::urn::ColonyNamespace;
	/// use tightbeam::policy::TransitStatus;
	///
	/// let worker = ColonyNamespace::default().servlet("worker")?;
	/// let instance = worker.servlet_instance("127.0.0.1:8080")?;
	///
	/// let spawned = HiveManagementOutcome::spawn_ok("127.0.0.1:8080", instance);
	/// assert!(matches!(spawned, HiveManagementOutcome::Spawn(result) if result.status == TransitStatus::Ok));
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	#[inline]
	pub fn spawn_ok(address: impl Into<Vec<u8>>, servlet_id: Urn<'static>) -> Self {
		let address: Vec<u8> = address.into();
		let result = SpawnServletResult {
			status: TransitStatus::Ok,
			servlet_address: Some(address),
			servlet_id: Some(servlet_id),
		};

		Self::Spawn(result)
	}

	/// Creates an `Ok` list result that carries the hive's active `servlets`.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::HiveManagementOutcome;
	///
	/// let listed = HiveManagementOutcome::list_ok([]);
	/// assert!(matches!(listed, HiveManagementOutcome::List(result) if result.servlets.is_empty()));
	/// ```
	#[inline]
	pub fn list_ok(servlets: impl IntoIterator<Item = ServletInfo>) -> Self {
		let servlets: Vec<ServletInfo> = servlets.into_iter().collect();
		Self::List(ListServletsResult { status: TransitStatus::Ok, servlets })
	}

	/// Creates an `Ok` stop result.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::HiveManagementOutcome;
	/// use tightbeam::policy::TransitStatus;
	///
	/// let stopped = HiveManagementOutcome::stop_ok();
	/// assert!(matches!(stopped, HiveManagementOutcome::Stop(result) if result.status == TransitStatus::Ok));
	/// ```
	#[inline]
	pub fn stop_ok() -> Self {
		Self::Stop(StopServletResult { status: TransitStatus::Ok })
	}

	/// Refuses a management request with `status` in the alternative that
	/// `shape` names.
	///
	/// A spawn refusal names no address and no instance, and a list refusal
	/// names no servlets, so the sender reads the status and nothing else.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::{HiveManagementOutcome, ManageShape};
	/// use tightbeam::policy::TransitStatus;
	///
	/// let refused = HiveManagementOutcome::refusal(ManageShape::Spawn, TransitStatus::Unavailable);
	/// assert!(matches!(refused, HiveManagementOutcome::Spawn(result) if result.servlet_id.is_none()));
	/// ```
	#[must_use]
	pub fn refusal(shape: ManageShape, status: TransitStatus) -> Self {
		match shape {
			ManageShape::Spawn => Self::Spawn(SpawnServletResult { status, servlet_address: None, servlet_id: None }),
			ManageShape::List => Self::List(ListServletsResult { status, servlets: Vec::new() }),
			ManageShape::Stop => Self::Stop(StopServletResult { status }),
		}
	}
}

/// The status that a cluster reports in a heartbeat.
///
/// A hive may use it to adjust its behavior, such as a lower capacity while
/// the cluster drains.
#[derive(Enumerated, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClusterStatus {
	/// The cluster operates normally.
	#[default]
	Healthy = 0,
	/// The cluster is partly degraded, and some services are unavailable.
	Degraded = 1,
	/// The cluster is overloaded, with high utilization.
	Overloaded = 2,
	/// The cluster drains before it shuts down.
	Draining = 3,
}

/// The cluster command message, an ASN.1 CHOICE.
///
/// It carries one command from the cluster to a hive. The context-specific
/// tag names the command, and the encoding is the chosen alternative alone
/// (X.690 § 8.13). The management alternative tags its own CHOICE
/// explicitly, as X.680 § 31.2.9 requires of a tagged CHOICE.
///
/// # Security
///
/// - A command requires a nonrepudiation signature and frame integrity. A
///   hive refuses a frame without them as `Unauthenticated`. Only a signature
///   that fails to verify counts toward the circuit breaker.
/// - Freshness binds to `Frame.metadata.order` (unix milliseconds), so hives
///   reject commands outside their freshness window and replays of
///   already-seen signatures within it (CWE-294).
///
/// # Examples
///
/// ```
/// use tightbeam::colony::protocol::{ClusterCommand, ClusterStatus, HeartbeatParams};
/// use tightbeam::{decode, encode};
///
/// let heartbeat = ClusterCommand::Heartbeat(HeartbeatParams { cluster_status: ClusterStatus::Healthy });
///
/// let encoded = encode(&heartbeat)?;
/// assert_eq!(encoded, [0xa0, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00]);
/// assert_eq!(decode::<ClusterCommand>(&encoded)?, heartbeat);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Beamable, Choice, Clone, PartialEq)]
#[beam(frame_integrity)]
pub enum ClusterCommand {
	/// A heartbeat request [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	Heartbeat(HeartbeatParams),
	/// A hive management request [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	Manage(HiveManagement),
}

/// The parameters of a heartbeat.
///
/// The payload is minimal because the certificate in the frame's
/// nonrepudiation signature establishes identity.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct HeartbeatParams {
	/// The cluster's current operational status.
	pub cluster_status: ClusterStatus,
}

/// The cluster command response, an ASN.1 CHOICE.
///
/// A hive answers a cluster command with it, in the alternative of the
/// command. The context-specific tag names the answer, and the encoding is the
/// chosen alternative alone (X.690 § 8.13).
///
/// # Examples
///
/// ```
/// use tightbeam::colony::protocol::{ClusterCommandResponse, HiveManagementOutcome};
/// use tightbeam::{decode, encode};
///
/// let stopped = ClusterCommandResponse::Manage(HiveManagementOutcome::stop_ok());
///
/// let encoded = encode(&stopped)?;
/// assert_eq!(encoded, [0xa1, 0x07, 0xa2, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00]);
/// assert_eq!(decode::<ClusterCommandResponse>(&encoded)?, stopped);
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Beamable, Choice, Clone, PartialEq)]
pub enum ClusterCommandResponse {
	/// The heartbeat answer [context 0].
	#[asn1(context_specific = "0", constructed = "true")]
	Heartbeat(HeartbeatResult),
	/// The management answer [context 1].
	#[asn1(context_specific = "1", constructed = "true")]
	Manage(HiveManagementOutcome),
}

impl ClusterCommand {
	/// The one command `frame` carries, or [`None`] for a frame that is no
	/// carrier of one ([`Frame::decode_message`]).
	///
	/// A frame that carries no command is the sender's own fault, so a
	/// refusal reads its reply shape from this answer through
	/// [`ReplyShape::of`].
	#[must_use]
	pub(crate) fn choice_of(frame: &Frame) -> Option<Self> {
		frame.decode_message::<Self>().ok()
	}
}

/// The heartbeat answer, with the hive's health status.
#[derive(Debug, Beamable, Sequence, Clone, PartialEq)]
pub struct HeartbeatResult {
	/// The overall status: `Ok` when the hive is healthy, `ResourceExhausted`
	/// when it is at capacity, and the refusal status when the hive refuses
	/// the heartbeat.
	pub status: TransitStatus,
	/// The current aggregate utilization across all servlets.
	pub utilization: BasisPoints,
	/// The number of active servlet instances.
	pub active_servlets: u32,
}

impl HeartbeatResult {
	/// The utilization of a hive that answered alive.
	///
	/// A hive at capacity answers `ResourceExhausted` and stays alive, because
	/// it still serves the work it holds.
	///
	/// # Errors
	///
	/// - [`TransitStatus`] -- the status of a hive that answered any status but `Ok` or `ResourceExhausted`.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::basis_points::BasisPoints;
	/// use tightbeam::colony::protocol::HeartbeatResult;
	/// use tightbeam::policy::TransitStatus;
	///
	/// let full = HeartbeatResult {
	///     status: TransitStatus::ResourceExhausted,
	///     utilization: BasisPoints::MAX,
	///     active_servlets: 2,
	/// };
	/// assert_eq!(full.liveness(), Ok(BasisPoints::MAX));
	///
	/// let refused = HeartbeatResult { status: TransitStatus::PermissionDenied, ..full };
	/// assert_eq!(refused.liveness(), Err(TransitStatus::PermissionDenied));
	/// ```
	pub fn liveness(&self) -> Result<BasisPoints, TransitStatus> {
		match self.status {
			TransitStatus::Ok | TransitStatus::ResourceExhausted => Ok(self.utilization),
			status => Err(status),
		}
	}
}

impl ClusterCommandResponse {
	/// Answers a heartbeat with the hive's status, utilization, and servlet
	/// count.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::basis_points::BasisPoints;
	/// use tightbeam::colony::protocol::ClusterCommandResponse;
	/// use tightbeam::policy::TransitStatus;
	///
	/// let alive = ClusterCommandResponse::heartbeat(TransitStatus::Ok, BasisPoints::default(), 2);
	/// assert!(matches!(alive, ClusterCommandResponse::Heartbeat(result) if result.active_servlets == 2));
	/// ```
	#[inline]
	pub fn heartbeat(status: TransitStatus, utilization: BasisPoints, active_servlets: u32) -> Self {
		Self::Heartbeat(HeartbeatResult { status, utilization, active_servlets })
	}

	/// Refuses a command with `status` in the alternative that `shape` names.
	///
	/// It is the one refusal constructor, so a refusal answers in the
	/// alternative its sender decodes. A heartbeat refusal reports no
	/// capacity, and a management refusal is
	/// [`HiveManagementOutcome::refusal`] in its own alternative.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::colony::protocol::{ClusterCommandResponse, ReplyShape};
	/// use tightbeam::policy::TransitStatus;
	///
	/// let refused = ClusterCommandResponse::refusal(ReplyShape::Heartbeat, TransitStatus::PermissionDenied);
	/// assert!(matches!(refused, ClusterCommandResponse::Heartbeat(result) if result.active_servlets == 0));
	/// ```
	#[must_use]
	pub fn refusal(shape: ReplyShape, status: TransitStatus) -> Self {
		match shape {
			ReplyShape::Heartbeat => Self::heartbeat(status, BasisPoints::default(), 0),
			ReplyShape::Manage(manage) => Self::Manage(HiveManagementOutcome::refusal(manage, status)),
		}
	}
}

/// A hive's answer to a cluster command that it carried out, owned or lent.
///
/// [`ClusterCommand::accepted`] reads the instance that an answer names, so
/// the record of a spawn names the instance of its reply.
pub(crate) trait CommandAnswer: LentMessage<ClusterCommandResponse> {
	/// The instance that this answer names as spawned, for the answer to a
	/// spawn.
	fn spawned(&self) -> Option<&Urn<'static>>;
}

/// The owned response lends itself, so an owned and a lent answer reply
/// through [`ReplyShape::lent_reply`] alike.
impl LentMessage<ClusterCommandResponse> for ClusterCommandResponse {}

impl CommandAnswer for ClusterCommandResponse {
	fn spawned(&self) -> Option<&Urn<'static>> {
		let Self::Manage(HiveManagementOutcome::Spawn(spawned)) = self else {
			return None;
		};

		spawned.servlet_id.as_ref()
	}
}

/// The issue time a colony frame states.
///
/// The frame layer leaves `metadata.order` protocol-opaque. Colony control
/// frames, rumors, and advertisements all put their issue time there as unix
/// milliseconds. It is the one place that reads it, so every freshness and
/// replay decision compares the same instant.
pub(crate) trait IssuedAt {
	/// The issue time this frame states.
	fn issued_at(&self) -> UnixMillis;
}

impl IssuedAt for Frame {
	fn issued_at(&self) -> UnixMillis {
		UnixMillis::new(self.metadata().order())
	}
}

/// The issue times one sender stamps on the signed control frames it sends.
///
/// Each stamp is the clock's reading, or one millisecond past the stamp
/// before it while the clock has not passed that stamp. The stamps of one
/// sender so increase strictly, and a receiver, whose replay guard refuses a
/// second frame of one signer at one order, admits each frame the sender
/// issues.
pub(crate) struct IssueClock {
	clock: Arc<dyn Clock>,
	/// The least instant the next stamp may take.
	floor: AtomicU64,
}

impl IssueClock {
	/// A sender's stamps on `clock`.
	pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
		Self { clock, floor: AtomicU64::new(0) }
	}

	/// The issue time of the next control frame: the later of the clock's
	/// reading and the floor that the stamp before it left.
	pub(crate) fn issue(&self) -> IssuedOrder {
		let now = self.clock.unix().get();
		let advance = |floor: u64| Some(now.max(floor).saturating_add(1));

		// The closure returns `Some` for every floor, so the update lands, and
		// either arm carries the floor it replaced.
		let (Ok(floor) | Err(floor)) = self.floor.fetch_update(Ordering::AcqRel, Ordering::Acquire, advance);

		IssuedOrder(UnixMillis::new(now.max(floor)))
	}

	/// Issues the order of the next control frame, and then reads the content
	/// of that frame with `read`.
	///
	/// A change that `read` misses lands after the stamp. The sender issues
	/// the order of that change after it lands, so that order passes this
	/// one, and a receiver that applies the frames of one sender in their
	/// order applies the change after the content that missed it (CWE-362).
	pub(crate) fn stamped<T>(&self, read: impl FnOnce() -> T) -> (IssuedOrder, T) {
		let order = self.issue();
		let content = read();

		(order, content)
	}
}

/// An issue time that an [`IssueClock`] stamped, which a signed control frame
/// states in `metadata.order`.
///
/// [`IssueClock::issue`] alone makes one, so a control frame that a builder
/// stamps from it takes the strictly increasing order of its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IssuedOrder(UnixMillis);

impl IssuedOrder {
	/// The instant of this stamp.
	pub(crate) const fn instant(self) -> UnixMillis {
		self.0
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::asn1::admission::fixtures::{der_refusal, elements_of, tlv};
	use crate::asn1::Version;
	use crate::builder::{FrameBuilder, TypeBuilder};
	use crate::clock::ManualClock;
	use crate::colony::urn::ColonyNamespace;
	use crate::colony::work::ClusterWorkResponse;
	use crate::constants::DEFAULT_HOP_BUDGET;
	use crate::crypto::hash::Sha3_256;
	use crate::crypto::x509::Certificate;
	use crate::der::{DecodeOwned, Encode, ErrorKind, Tag, TagNumber};
	use crate::tb_cases;
	use crate::testing::fixtures::{der_round_trip, TestClock};
	use crate::testing::{TestCertificate, TestResult};
	use crate::utils::{decode, encode};

	/// An issue clock over a manual clock, beside that clock.
	fn issue_clock() -> (IssueClock, Arc<ManualClock>) {
		let clock = TestClock::manual();
		(IssueClock::new(TestClock::erased(&clock)), clock)
	}

	/// Two control frames issued at one clock reading take two orders, one
	/// millisecond apart, so a receiver admits both.
	#[test]
	fn two_frames_issued_at_one_instant_take_two_orders() {
		let (issue, clock) = issue_clock();
		let stamps = (issue.issue().instant(), issue.issue().instant());
		let next = clock.unix().saturating_add(core::time::Duration::from_millis(1));
		assert_eq!(stamps, (clock.unix(), next));
	}

	/// A stamp after the clock passes the floor is the clock's reading.
	#[test]
	fn a_stamp_after_the_clock_moves_on_is_its_reading() {
		let (issue, clock) = issue_clock();
		let _first = issue.issue();
		clock.advance(core::time::Duration::from_secs(1));
		assert_eq!(issue.issue().instant(), clock.unix());
	}

	fn work_frame() -> Frame {
		Frame::v0(b"work-1", vec![0x02, 0x01, 0x2A])
	}

	/// The work request of `ping` that carries [`work_frame`].
	fn work_request() -> ClusterWorkRequest {
		let request = ClusterWorkRequest::new(ColonyNamespace::servlet_fixture("ping"), &work_frame());
		request.expect("the fixture frame encodes")
	}

	/// The DER of [`work_request`], with no envelope tag around it.
	fn work_request_der() -> Vec<u8> {
		encode(&work_request()).expect("the fixture request encodes")
	}

	/// A V1 frame whose body is `body`, beside the frame integrity digest that
	/// a carrier of a `ClusterCommand` requires.
	fn witnessed_frame(body: impl Into<Vec<u8>>) -> Frame {
		let heartbeat = ClusterCommand::Heartbeat(healthy());
		let builder = FrameBuilder::from(Version::V1)
			.with_id(b"command-1")
			.with_order(1)
			.with_message(heartbeat);
		let witnessed = builder
			.with_witness_hasher::<Sha3_256>()
			.build()
			.expect("a witnessed command builds");

		let (metadata, integrity) = (witnessed.metadata().clone(), witnessed.integrity().cloned());
		Frame::assemble(Version::V1, metadata, body, integrity).expect("a V1 frame carries frame integrity")
	}

	/// A frame whose body is the DER encoding of `command`.
	fn command_frame(command: &ClusterCommand) -> Frame {
		let body = encode(command).expect("a cluster command encodes");
		witnessed_frame(body)
	}

	/// The parameters of a heartbeat from a healthy cluster.
	fn healthy() -> HeartbeatParams {
		HeartbeatParams { cluster_status: ClusterStatus::Healthy }
	}

	/// The DER of a heartbeat command from a healthy cluster: the `[0]`
	/// alternative around `HeartbeatParams`, a SEQUENCE of one ENUMERATED 0.
	const HEARTBEAT_COMMAND: [u8; 7] = [0xa0, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00];

	/// The DER of a list request: the `[1]` alternative around
	/// `ListServletsParams`, an empty SEQUENCE.
	const LIST_REQUEST: [u8; 4] = [0xa1, 0x02, 0x30, 0x00];

	/// The DER of an `Ok` stop result: the `[2]` alternative around
	/// `StopServletResult`, a SEQUENCE of one ENUMERATED 0.
	const STOP_OUTCOME: [u8; 7] = [0xa2, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00];

	/// A frame that carries one command reads as that command.
	#[test]
	fn choice_of_reads_the_one_command_a_frame_carries() {
		let frame = command_frame(&ClusterCommand::Heartbeat(healthy()));
		let choice = ClusterCommand::choice_of(&frame);
		assert_eq!(choice, Some(ClusterCommand::Heartbeat(healthy())));
	}

	// A frame carries a command only when its body is one command and the
	// frame carries the integrity digest that `ClusterCommand` requires.
	tb_cases! {
		fn choice_of_finds_no_command(frame: Frame) {
			let choice = ClusterCommand::choice_of(&frame);
			assert_eq!(choice, None);
		}
		cases {
			/// A CHOICE value is one alternative, so a body that spells a
			/// second alternative after the first holds trailing data.
			in_a_body_that_names_two_commands => witnessed_frame(
				[HEARTBEAT_COMMAND.as_slice(), [0xa1, 0x04].as_slice(), LIST_REQUEST.as_slice()].concat(),
			),
			in_a_body_that_is_no_command => witnessed_frame(work_frame().message()),
			/// A frame without frame integrity carries no command, whatever
			/// its body holds.
			in_a_command_frame_without_frame_integrity => Frame::v0(b"command-1", HEARTBEAT_COMMAND),
		}
	}

	/// The rumor frame of an application payload, issued at order 1,000.
	fn gossip_frame() -> Frame {
		let rumor_body = GossipRumor::application(vec![0x02, 0x01, 0x2A]);
		let rumor = FrameBuilder::from(Version::V0)
			.with_id("rumor-1")
			.with_order(1_000)
			.with_message(rumor_body)
			.build();

		rumor.expect("an unsigned rumor builds")
	}

	// Each request alternative decodes to the request it encodes.
	tb_cases! {
		fn a_cluster_request_round_trips(request: ClusterRequest) {
			assert_eq!(der_round_trip(&request), request);
		}
		cases {
			register_hive => ClusterRequest::RegisterHive(RegisterHiveRequest {
				hive_addr: b"127.0.0.1:9000".to_vec(),
				servlet_addresses: vec![ServletInfo::fixture("127.0.0.1:9001")],
				metadata: None,
				gateway: ServletInfo::fixture_signer(),
			}),
			servlet_address_update => ClusterRequest::ServletAddressUpdate(ServletAddressUpdate {
				hive_id: ColonyNamespace::hive_fixture("127.0.0.1:9000"),
				added: vec![],
				removed: vec![ColonyNamespace::instance_fixture("ping", "127.0.0.1:9100")],
				gateway: ServletInfo::fixture_signer(),
			}),
			work => ClusterRequest::Work(work_request()),
			advertise_peer => ClusterRequest::AdvertisePeer(PeerAdvertisement {
				gateway_addr: b"127.0.0.1:9000".to_vec(),
				advertised_types: vec![ColonyNamespace::servlet_fixture("ping")],
			}),
			gossip => ClusterRequest::Gossip(GossipRelay {
				rumor: Box::new(gossip_frame()),
				member: ServletInfo::fixture_signer(),
			}),
			publish_gossip => ClusterRequest::PublishGossip(GossipPublish {
				rumor: GossipRumor::application(vec![0x02, 0x01, 0x2A]),
				gateway: ServletInfo::fixture_signer(),
			}),
			reconcile_gossip => ClusterRequest::ReconcileGossip(GossipReconciliation {
				held: vec![vec![0xAAu8; 32], vec![0xBBu8; 32]],
			}),
			reconcile_gossip_empty => ClusterRequest::ReconcileGossip(GossipReconciliation { held: vec![] }),
		}
	}

	/// A registration of the hive `127.0.0.1:9000` to the fixture gateway.
	fn registration(servlet_addresses: Vec<ServletInfo>, metadata: Option<&[u8]>) -> RegisterHiveRequest {
		let hive_addr = b"127.0.0.1:9000".to_vec();
		let metadata = metadata.map(<[u8]>::to_vec);
		RegisterHiveRequest { hive_addr, servlet_addresses, metadata, gateway: ServletInfo::fixture_signer() }
	}

	/// The lent form of `owned`, which borrows each of its parts, and reads
	/// its gateway in place from `gateway`, the certificate that the owned
	/// request names.
	///
	/// The pattern names each field, so a field that the owned request gains
	/// fails the build of this test until the lent form carries it.
	fn lent_registration<'a>(owned: &'a RegisterHiveRequest, gateway: &'a Certificate) -> LentRequest<'a> {
		let RegisterHiveRequest { hive_addr, servlet_addresses, metadata, gateway: _ } = owned;
		let gateway = SignerIdentifierRef::try_from(gateway).expect("the fixture certificate names its key");
		let metadata = metadata.as_deref();
		LentRequest::RegisterHive(LentRegistration { hive_addr, servlet_addresses, metadata, gateway })
	}

	/// An address update of the hive `127.0.0.1:9000` to the fixture gateway.
	fn address_update(added: Vec<ServletInfo>, removed: Vec<Urn<'static>>) -> ServletAddressUpdate {
		let hive_id = ColonyNamespace::hive_fixture("127.0.0.1:9000");
		ServletAddressUpdate { hive_id, added, removed, gateway: ServletInfo::fixture_signer() }
	}

	// A lent registration encodes the request that owns its parts, with or
	// without servlets and metadata.
	tb_cases! {
		fn a_lent_registration_encodes_the_owned_request(owned: RegisterHiveRequest) -> TestResult {
			let gateway = TestCertificate::insecure_fixed();
			let lent = encode(&lent_registration(&owned, &gateway))?;
			assert_eq!(lent, encode(&ClusterRequest::RegisterHive(owned))?);
			Ok(())
		}
		cases {
			of_two_servlets_and_metadata => registration(
				vec![ServletInfo::fixture("127.0.0.1:9001"), ServletInfo::fixture("127.0.0.1:9002")],
				Some(b"hive"),
			),
			of_an_empty_slate => registration(vec![], None),
		}
	}

	// A lent update encodes the update that owns its parts, and the servlet of
	// the change takes the side of its direction. The pattern names each
	// field, so a field that the owned update gains fails the build of this
	// test until the lent form carries it.
	tb_cases! {
		fn a_lent_update_encodes_the_owned_request((change, owned): (ServletChange, ServletAddressUpdate)) -> TestResult {
			let ServletAddressUpdate { hive_id, added: _, removed: _, gateway: _ } = &owned;
			let gateway = TestCertificate::insecure_fixed();

			let lent = change.update(hive_id, SignerIdentifierRef::try_from(&gateway)?);
			let lent = encode(&LentRequest::ServletAddressUpdate(lent))?;
			assert_eq!(lent, encode(&ClusterRequest::ServletAddressUpdate(owned))?);
			Ok(())
		}
		cases {
			added => (
				ServletChange::Added(ServletInfo::fixture("127.0.0.1:9001")),
				address_update(vec![ServletInfo::fixture("127.0.0.1:9001")], vec![]),
			),
			removed => (
				ServletChange::Removed(ColonyNamespace::instance_fixture("ping", "127.0.0.1:9001")),
				address_update(vec![], vec![ColonyNamespace::instance_fixture("ping", "127.0.0.1:9001")]),
			),
		}
	}

	/// A frame composed from a lent request is the frame that the owned
	/// request composes.
	#[test]
	fn a_lent_request_builds_the_frame_of_the_owned_request() -> TestResult {
		let owned = registration(vec![ServletInfo::fixture("127.0.0.1:9001")], Some(b"hive"));
		let gateway = TestCertificate::insecure_fixed();
		let composed = || {
			Version::V1
				.compose::<ClusterRequest>()
				.with_id(b"hive-registration")
				.with_order(1)
		};

		let lent = composed().with_lent_message(&lent_registration(&owned, &gateway)).build()?;
		let typed = composed().with_message(ClusterRequest::RegisterHive(owned)).build()?;
		assert_eq!(lent, typed);
		Ok(())
	}

	/// A rumor that states the application kind, its DER default, is refused
	/// as non-canonical, so one rumor has one signed encoding.
	#[test]
	fn a_rumor_that_states_its_default_kind_is_refused() {
		let kind = GossipRumorKind::Application as u8;
		let fields = [tlv(Tag::OctetString, &[0x2A]), tlv(Tag::Enumerated, &[kind])];
		let stated = tlv(Tag::Sequence, &fields.concat());

		let noncanonical = Some(ErrorKind::Noncanonical { tag: Tag::Enumerated });
		assert_eq!(decode_refusal::<GossipRumor>(&stated), noncanonical);
	}

	// A want list decodes to the want list it encodes, with or without a
	// peer exchange.
	tb_cases! {
		fn a_gossip_want_round_trips(want: GossipWant) {
			assert_eq!(der_round_trip(&want), want);
		}
		cases {
			with_pex => GossipWant {
				want: vec![vec![0xAAu8; 32]],
				pex: vec![PeerGossip { peer_id: vec![1, 2, 3], gateway_addr: b"127.0.0.1:9100".to_vec() }],
			},
			empty => GossipWant { want: vec![], pex: vec![] },
		}
	}

	// A request read in place encodes the DER that it was read from, which is
	// the DER of the owned request, in each alternative.
	tb_cases! {
		fn a_read_request_encodes_the_owned_request(owned: ClusterRequest) -> TestResult {
			let der = encode(&owned)?;
			let read: ClusterRequestRef<'_> = decode(&der)?;
			assert_eq!(encode(&read)?, der);
			Ok(())
		}
		cases {
			register_hive => ClusterRequest::RegisterHive(registration(
				vec![ServletInfo::fixture("127.0.0.1:9001")],
				Some(b"hive"),
			)),
			servlet_address_update => ClusterRequest::ServletAddressUpdate(address_update(
				vec![ServletInfo::fixture("127.0.0.1:9001")],
				vec![ColonyNamespace::instance_fixture("ping", "127.0.0.1:9100")],
			)),
			work => ClusterRequest::Work(work_request()),
			advertise_peer => ClusterRequest::AdvertisePeer(PeerAdvertisement {
				gateway_addr: b"127.0.0.1:9000".to_vec(),
				advertised_types: vec![ColonyNamespace::servlet_fixture("ping")],
			}),
			gossip => ClusterRequest::Gossip(GossipRelay {
				rumor: Box::new(gossip_frame()),
				member: ServletInfo::fixture_signer(),
			}),
			publish_gossip => ClusterRequest::PublishGossip(GossipPublish {
				rumor: GossipRumor::peer_advertisement(vec![0x02, 0x01, 0x2A]),
				gateway: ServletInfo::fixture_signer(),
			}),
			reconcile_gossip => ClusterRequest::ReconcileGossip(GossipReconciliation {
				held: vec![vec![0xAAu8; 32], vec![0xBBu8; 32]],
			}),
		}
	}

	/// The constructed context tag `[number]` around `contents`.
	fn alternative(number: TagNumber, contents: &[u8]) -> Vec<u8> {
		tlv(Tag::ContextSpecific { constructed: true, number }, contents)
	}

	/// The `[number]` alternative around the SEQUENCE of the fields of
	/// `owned`, with `stated` after them.
	fn with_field(number: TagNumber, owned: &impl Encode, stated: &[u8]) -> Vec<u8> {
		let mut fields = elements_of(encode(owned).expect("the owned value encodes"));
		fields.push(stated.to_vec());
		alternative(number, &tlv(Tag::Sequence, &fields.concat()))
	}

	/// A publish whose rumor states the application kind, its DER default.
	fn publish_that_states_its_kind() -> Vec<u8> {
		let kind = GossipRumorKind::Application as u8;
		let rumor = tlv(
			Tag::Sequence,
			&[tlv(Tag::OctetString, &[0x2A]), tlv(Tag::Enumerated, &[kind])].concat(),
		);
		let gateway = encode(&ServletInfo::fixture_signer()).expect("the fixture signer encodes");
		alternative(TagNumber::N5, &tlv(Tag::Sequence, &[rumor, gateway].concat()))
	}

	// A request read in place refuses each encoding that the owned request
	// refuses, with the same kind of error. The audience is the one part that
	// the read takes as one TLV, and the dispatch refuses it.
	tb_cases! {
		fn a_read_request_refuses_what_the_owned_request_refuses(der: Vec<u8>) {
			let owned = decode_refusal::<ClusterRequest>(&der);
			let read = der_refusal(ClusterRequestRef::from_der(&der));
			assert_eq!((read.is_some(), read), (true, owned));
		}
		cases {
			a_bare_work_request => work_request_der(),
			an_unknown_alternative => alternative(TagNumber::N7, &tlv(Tag::Sequence, &[])),
			a_work_request_that_states_its_default_budget => with_field(
				TagNumber::N2,
				&ClusterWorkRequest {
					servlet_type: ColonyNamespace::servlet_fixture("ping"),
					payload: vec![0x2A],
					hops_remaining: DEFAULT_HOP_BUDGET,
				},
				&encode(&DEFAULT_HOP_BUDGET).expect("a budget encodes"),
			),
			a_publish_that_states_its_default_kind => publish_that_states_its_kind(),
			an_advertisement_with_a_trailing_field => with_field(
				TagNumber::N3,
				&PeerAdvertisement { gateway_addr: b"127.0.0.1:9000".to_vec(), advertised_types: vec![] },
				&[0x05, 0x00],
			),
		}
	}

	/// The DER of a lent request, which reads its member from `member`, the
	/// fixture certificate, beside the owned request that holds its parts.
	type LentAndOwned = fn(&Certificate) -> Result<(Vec<u8>, ClusterRequest), TightBeamError>;

	// Each lent gossip request encodes the owned request that holds its parts.
	tb_cases! {
		fn a_lent_gossip_request_encodes_the_owned_request(lent_and_owned: LentAndOwned) -> TestResult {
			let (lent, owned) = lent_and_owned(&TestCertificate::insecure_fixed())?;
			assert_eq!(lent, encode(&owned)?);
			Ok(())
		}
		cases {
			advertisement => |_| {
				let advertised_types = vec![ColonyNamespace::servlet_fixture("ping")];
				let lent = LentAdvertisement { gateway_addr: b"127.0.0.1:9000", advertised_types: &advertised_types };
				let lent = encode(&LentRequest::AdvertisePeer(lent))?;

				let owned = PeerAdvertisement { gateway_addr: b"127.0.0.1:9000".to_vec(), advertised_types };
				Ok((lent, ClusterRequest::AdvertisePeer(owned)))
			},
			relay => |member| {
				let rumor = gossip_frame();
				let lent = LentRelay { rumor: &rumor, member: SignerIdentifierRef::try_from(member)? };
				let lent = encode(&LentRequest::Gossip(lent))?;

				let owned = GossipRelay { rumor: Box::new(rumor), member: ServletInfo::fixture_signer() };
				Ok((lent, ClusterRequest::Gossip(owned)))
			},
			reconciliation => |_| {
				let held = vec![vec![0xAAu8; 32], vec![0xBBu8; 32]];
				let digests: Option<Vec<GossipDigest>> = held.iter().map(GossipDigest::read::<Sha3_256>).collect();
				let digests = digests.expect("each fixture digest is SHA3-256 wide");
				let lent = encode(&LentRequest::ReconcileGossip(LentReconciliation { held: &digests }))?;

				Ok((lent, ClusterRequest::ReconcileGossip(GossipReconciliation { held })))
			},
		}
	}

	/// A lent rumor encodes the rumor that owns the DER of its frame.
	#[test]
	fn a_lent_rumor_encodes_the_owned_rumor() -> TestResult {
		let ad_frame = gossip_frame();
		let lent = encode(&LentRumor::peer_advertisement(&ad_frame))?;
		assert_eq!(lent, encode(&GossipRumor::peer_advertisement(encode(&ad_frame)?))?);
		Ok(())
	}

	/// A lent want list encodes the want list that owns its entries.
	#[test]
	fn a_lent_want_encodes_the_owned_want() -> TestResult {
		let (peer_id, gateway_addr) = ([1u8, 2, 3], b"127.0.0.1:9100");
		let peer = PeerGossip { peer_id: peer_id.to_vec(), gateway_addr: gateway_addr.to_vec() };
		let owned = GossipWant { want: vec![vec![0xAAu8; 32]], pex: vec![peer] };

		let lent_peer = PeerGossipRef {
			peer_id: OctetStringRef::new(&peer_id)?,
			gateway_addr: OctetStringRef::new(gateway_addr)?,
		};
		let lent = encode(&LentWant { want: &owned.want, pex: &[lent_peer] })?;
		assert_eq!(lent, encode(&owned)?);
		Ok(())
	}

	/// A lent spawn answer encodes the owned answer that names the same
	/// address and instance.
	#[test]
	fn a_lent_spawn_encodes_the_owned_answer() -> TestResult {
		let address: &[u8] = b"127.0.0.1:8080";
		let instance = ColonyNamespace::instance_fixture("worker", "127.0.0.1:8080");
		let lent = encode(&LentSpawned { address, instance: &instance })?;

		let owned = HiveManagementOutcome::spawn_ok(address, instance);
		assert_eq!(lent, encode(&ClusterCommandResponse::Manage(owned))?);
		Ok(())
	}

	// A reply composed from a lent message is the reply that the owned
	// message composes, in each form.
	tb_cases! {
		fn a_lent_reply_is_the_reply_of_the_owned_message(form: ReplyForm) -> TestResult {
			let owned = GossipWant { want: vec![vec![0xAAu8; 32]], pex: Vec::new() };
			let lent = form.lent_reply::<GossipWant>(b"reply-1", &LentWant { want: &owned.want, pex: &[] })?;
			assert_eq!(lent, form.reply(b"reply-1", owned)?);
			Ok(())
		}
		cases {
			plain => ReplyForm::Plain,
			prioritized => ReplyForm::Prioritized(MessagePriority::NetworkControl),
		}
	}

	/// A plain reply is the V0 frame of the encoded message under the id of
	/// the request, so a relay of the encoded bytes answers as the reply does.
	#[test]
	fn a_plain_reply_is_the_v0_frame_of_its_encoded_message() -> TestResult {
		let response = ClusterWorkResponse::ok(vec![0x2A]);
		let encoded = encode(&response)?;
		let reply = ReplyForm::Plain.reply(b"reply-1", response)?;
		assert_eq!(reply, Some(Frame::v0(b"reply-1", encoded)));
		Ok(())
	}

	/// The DER of `value`, beside what that DER decodes to.
	fn known_answer<T: Encode + DecodeOwned>(value: &T) -> (Vec<u8>, T) {
		let encoded = encode(value).expect("the value encodes");
		let decoded = decode(&encoded).expect("what the encoder wrote, the decoder reads");
		(encoded, decoded)
	}

	// A command encodes as its chosen alternative, an EXPLICIT context tag
	// around the alternative's own encoding (X.690 § 8.13, § 8.14). The
	// management alternative tags the management CHOICE explicitly, so its
	// encoding nests the request's own tag (X.680 § 31.2.9).
	tb_cases! {
		fn a_command_round_trips_through_its_known_answer((command, der): (ClusterCommand, Vec<u8>)) {
			assert_eq!(known_answer(&command), (der, command));
		}
		cases {
			heartbeat => (ClusterCommand::Heartbeat(healthy()), HEARTBEAT_COMMAND.to_vec()),
			manage => (
				ClusterCommand::Manage(HiveManagement::List(ListServletsParams { filter: None })),
				[[0xa1, 0x04].as_slice(), LIST_REQUEST.as_slice()].concat(),
			),
		}
	}

	/// A management request encodes to its known answer and decodes back.
	#[test]
	fn a_management_request_round_trips_through_its_known_answer() {
		let request = HiveManagement::List(ListServletsParams { filter: None });
		assert_eq!(known_answer(&request), (LIST_REQUEST.to_vec(), request));
	}

	/// A management outcome encodes to its known answer and decodes back.
	#[test]
	fn a_management_outcome_round_trips_through_its_known_answer() {
		let outcome = HiveManagementOutcome::stop_ok();
		assert_eq!(known_answer(&outcome), (STOP_OUTCOME.to_vec(), outcome));
	}

	/// The DER of the `HeartbeatResult` of an `Ok` beat at zero utilization
	/// and zero servlets: a SEQUENCE of an ENUMERATED status and two INTEGER
	/// fields.
	const HEARTBEAT_RESULT: [u8; 11] = [0x30, 0x09, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];

	// A response encodes as its alternative, an EXPLICIT context tag around
	// the result it carries.
	tb_cases! {
		fn a_command_response_round_trips_through_its_known_answer(
			(response, der): (ClusterCommandResponse, Vec<u8>)
		) {
			assert_eq!(known_answer(&response), (der, response));
		}
		cases {
			heartbeat => (
				ClusterCommandResponse::heartbeat(TransitStatus::Ok, BasisPoints::default(), 0),
				[[0xa0, 0x0b].as_slice(), HEARTBEAT_RESULT.as_slice()].concat(),
			),
			manage => (
				ClusterCommandResponse::Manage(HiveManagementOutcome::stop_ok()),
				[[0xa1, 0x07].as_slice(), STOP_OUTCOME.as_slice()].concat(),
			),
		}
	}

	/// The kind of error a decode of `bytes` as `T` meets.
	fn decode_refusal<T: DecodeOwned>(bytes: &[u8]) -> Option<ErrorKind> {
		der_refusal(T::from_der(bytes))
	}

	/// The refusal a CHOICE decoder gives a SEQUENCE where it reads an
	/// alternative tag.
	fn sequence_refused() -> Option<ErrorKind> {
		Some(ErrorKind::TagUnexpected { expected: None, actual: Tag::Sequence })
	}

	/// A decode of bytes as one CHOICE type, which returns the kind of its
	/// error.
	type RefusalOf = fn(&[u8]) -> Option<ErrorKind>;

	// A CHOICE spelled as a SEQUENCE of OPTIONAL fields decodes as no value,
	// whether it names none, one, or each of its alternatives, at the top
	// and inside an alternative. A bare request without the alternative tag
	// of its envelope is the same SEQUENCE.
	tb_cases! {
		fn a_value_of_the_sequence_shape_fails_to_decode((refusal_of, sequence): (RefusalOf, Vec<u8>)) {
			assert_eq!(refusal_of(&sequence), sequence_refused());
		}
		cases {
			command_naming_none => (decode_refusal::<ClusterCommand>, vec![0x30, 0x00]),
			command_naming_the_heartbeat => (
				decode_refusal::<ClusterCommand>,
				[[0x30, 0x07].as_slice(), HEARTBEAT_COMMAND.as_slice()].concat(),
			),
			command_naming_both => (
				decode_refusal::<ClusterCommand>,
				[
					[0x30, 0x0f].as_slice(),
					HEARTBEAT_COMMAND.as_slice(),
					[0xa1, 0x06, 0x30, 0x04].as_slice(),
					LIST_REQUEST.as_slice(),
				]
				.concat(),
			),
			/// The SEQUENCE fails inside the `[1]` alternative.
			manage_command_around_a_management_sequence => (
				decode_refusal::<ClusterCommand>,
				[[0xa1, 0x06, 0x30, 0x04].as_slice(), LIST_REQUEST.as_slice()].concat(),
			),
			management_request => (
				decode_refusal::<HiveManagement>,
				[[0x30, 0x04].as_slice(), LIST_REQUEST.as_slice()].concat(),
			),
			management_outcome => (
				decode_refusal::<HiveManagementOutcome>,
				[[0x30, 0x07].as_slice(), STOP_OUTCOME.as_slice()].concat(),
			),
			/// A SEQUENCE around a management SEQUENCE.
			response => (
				decode_refusal::<ClusterCommandResponse>,
				[[0x30, 0x0b, 0xa1, 0x09, 0x30, 0x07].as_slice(), STOP_OUTCOME.as_slice()].concat(),
			),
			bare_work_request_without_its_envelope_tag => (decode_refusal::<ClusterRequest>, work_request_der()),
		}
	}

	/// The refusal a CHOICE decoder gives the constructed context tag
	/// `[number]` where none of its alternatives carries that tag.
	fn unknown_alternative(number: TagNumber) -> Option<ErrorKind> {
		let actual = Tag::ContextSpecific { constructed: true, number };
		Some(ErrorKind::TagUnexpected { expected: None, actual })
	}

	// A command that names an alternative its CHOICE does not define decodes
	// as no command, at the top and inside the `[1]` management alternative
	// (X.690 § 8.13).
	tb_cases! {
		fn a_command_of_an_unknown_alternative_fails_to_decode((body, number): (Vec<u8>, TagNumber)) {
			assert_eq!(decode_refusal::<ClusterCommand>(&body), unknown_alternative(number));
		}
		cases {
			at_the_command => (vec![0xa2, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x00], TagNumber::N2),
			inside_the_management_alternative => (vec![0xa1, 0x04, 0xa3, 0x02, 0x30, 0x00], TagNumber::N3),
		}
	}

	// A field after the one value an alternative holds is trailing data,
	// inside the EXPLICIT `[0]` tag and inside `HeartbeatParams` alike
	// (X.690 § 8.14).
	tb_cases! {
		fn a_command_with_a_trailing_field_fails_to_decode(body: Vec<u8>) {
			let refused = decode_refusal::<ClusterCommand>(&body);
			assert!(matches!(refused, Some(ErrorKind::TrailingData { .. })));
		}
		cases {
			inside_the_heartbeat_alternative => vec![0xa0, 0x07, 0x30, 0x03, 0x0a, 0x01, 0x00, 0x05, 0x00],
			inside_the_heartbeat_parameters => vec![0xa0, 0x07, 0x30, 0x05, 0x0a, 0x01, 0x00, 0x05, 0x00],
		}
	}

	/// The shape a sender would read `response` in, with the status it
	/// carries.
	fn answered_shape(response: ClusterCommandResponse) -> (ReplyShape, TransitStatus) {
		match response {
			ClusterCommandResponse::Heartbeat(heartbeat) => (ReplyShape::Heartbeat, heartbeat.status),
			ClusterCommandResponse::Manage(HiveManagementOutcome::Spawn(spawn)) => {
				(ReplyShape::Manage(ManageShape::Spawn), spawn.status)
			}
			ClusterCommandResponse::Manage(HiveManagementOutcome::List(list)) => {
				(ReplyShape::Manage(ManageShape::List), list.status)
			}
			ClusterCommandResponse::Manage(HiveManagementOutcome::Stop(stop)) => {
				(ReplyShape::Manage(ManageShape::Stop), stop.status)
			}
		}
	}

	// A liveness command survives drain and backpressure, and a management
	// command yields to both.
	tb_cases! {
		fn a_command_yields_to_load_by_its_kind((command, yields): (ClusterCommand, bool)) {
			assert_eq!(command.yields_to_load(), yields);
		}
		cases {
			heartbeat => (ClusterCommand::Heartbeat(healthy()), false),
			manage => (ClusterCommand::Manage(HiveManagement::List(ListServletsParams { filter: None })), true),
		}
	}

	// A refusal answers in the one alternative its shape names, so the
	// sender decodes it in the shape it asked in.
	tb_cases! {
		fn a_refusal_answers_in_the_alternative_its_shape_names(shape: ReplyShape) {
			let status = TransitStatus::ResourceExhausted;
			let refusal = ClusterCommandResponse::refusal(shape, status);
			assert_eq!(answered_shape(refusal), (shape, status));
		}
		cases {
			heartbeat => ReplyShape::Heartbeat,
			spawn => ReplyShape::Manage(ManageShape::Spawn),
			list => ReplyShape::Manage(ManageShape::List),
			stop => ReplyShape::Manage(ManageShape::Stop),
		}
	}

	// A command names its own alternative, so a refusal of it answers
	// where the sender reads its result.
	tb_cases! {
		fn a_command_names_its_own_alternative((command, shape): (ClusterCommand, ReplyShape)) {
			assert_eq!(ReplyShape::of(Some(&command)), shape);
		}

		cases {
			heartbeat => (ClusterCommand::Heartbeat(healthy()), ReplyShape::Heartbeat),
			spawn => (
				ClusterCommand::Manage(HiveManagement::Spawn(SpawnServletParams {
					servlet_type: ColonyNamespace::servlet_fixture("ping"),
					config: None,
				})),
				ReplyShape::Manage(ManageShape::Spawn),
			),
			list => (
				ClusterCommand::Manage(HiveManagement::List(ListServletsParams { filter: None })),
				ReplyShape::Manage(ManageShape::List),
			),
			stop => (
				ClusterCommand::Manage(HiveManagement::Stop(StopServletParams {
					servlet_id: ColonyNamespace::instance_fixture("ping", "127.0.0.1:9001"),
				})),
				ReplyShape::Manage(ManageShape::Stop),
			),
		}
	}

	/// The reply to a body that decodes as no command uses the stop
	/// alternative, which carries only the status a refusal has to report.
	#[test]
	fn an_unreadable_command_is_answered_in_the_stop_alternative() {
		assert_eq!(ReplyShape::of(None), ReplyShape::Manage(ManageShape::Stop));
	}

	/// The reply frame that `shape` builds around `response`.
	fn reply_of(shape: ReplyShape, response: ClusterCommandResponse) -> Frame {
		let reply = shape.reply(b"reply", response).expect("a reply frame builds");
		reply.expect("a reply shape answers a response")
	}

	// A heartbeat reply travels on a V2 frame at network-control priority, so
	// a health check answered under load leads the queue. A management reply
	// travels on a V0 frame, which has no priority field.
	tb_cases! {
		fn a_reply_travels_at_its_shape_priority(
			(shape, response, priority): (ReplyShape, ClusterCommandResponse, Option<MessagePriority>)
		) {
			let reply = reply_of(shape, response);
			assert_eq!(reply.metadata().priority(), priority);
		}
		cases {
			heartbeat => (
				ReplyShape::Heartbeat,
				ClusterCommandResponse::heartbeat(TransitStatus::Ok, BasisPoints::default(), 0),
				Some(MessagePriority::NetworkControl),
			),
			manage => (
				ReplyShape::Manage(ManageShape::Stop),
				ClusterCommandResponse::Manage(HiveManagementOutcome::stop_ok()),
				None,
			),
		}
	}

	/// The utilization of a live hive, or the status of a failed beat.
	type Liveness = core::result::Result<BasisPoints, TransitStatus>;

	// A hive that answers `Ok` or `ResourceExhausted` is alive at the
	// utilization it reports, and any other status fails the beat with that
	// status.
	tb_cases! {
		fn a_heartbeat_answer_is_alive_by_its_status((status, expected): (TransitStatus, Liveness)) {
			let answer = HeartbeatResult { status, utilization: crate::bps!(4000), active_servlets: 1 };
			assert_eq!(answer.liveness(), expected);
		}
		cases {
			healthy => (TransitStatus::Ok, Ok(crate::bps!(4000))),
			at_capacity => (TransitStatus::ResourceExhausted, Ok(crate::bps!(4000))),
			refused => (TransitStatus::Unavailable, Err(TransitStatus::Unavailable)),
		}
	}

	// A gateway that accepts a registration, or that holds a newer frame of
	// the hive, holds the hive. A gateway that denies or fails it does not.
	tb_cases! {
		fn a_gateway_holds_the_hive_by_its_answer((status, expected): (TransitStatus, bool)) {
			let answer = RegisterHiveResponse { status, hive_id: None };
			assert_eq!(answer.holds_the_hive(), expected);
		}
		cases {
			accepted => (TransitStatus::Ok, true),
			newer_frame_held => (TransitStatus::Aborted, true),
			denied => (TransitStatus::PermissionDenied, false),
			unreached => (TransitStatus::Unavailable, false),
		}
	}
}

/// The loom model of a stamped read. A hive reads its slate under a stamp
/// while a scaling step changes the slate and issues the order of the change.
#[cfg(all(test, tightbeam_loom))]
mod loom_models {
	use std::collections::HashSet;

	use loom::sync::Mutex;
	use loom::thread;

	use super::*;
	use crate::testing::fixtures::TestClock;
	use crate::testing::loom_model::{joined, outcomes_of};

	/// A read under a stamp races a change that issues its order once it
	/// lands. A read that misses the change takes the lower order, so a
	/// receiver that applies the two in their order ends at the change. The
	/// race reaches a read on each side of the change.
	#[test]
	fn a_stamped_read_that_misses_a_change_takes_the_lower_order() {
		let outcomes = outcomes_of(|| {
			let issuer = Arc::new(IssueClock::new(TestClock::erased(&TestClock::manual())));
			let slate = Arc::new(Mutex::new(false));

			let changer = Arc::clone(&issuer);
			let changed = Arc::clone(&slate);
			let change = thread::spawn(move || {
				*changed.lock().expect("no model thread panics") = true;
				changer.issue()
			});

			let (stamp, saw) = issuer.stamped(|| *slate.lock().expect("no model thread panics"));
			let change = joined(change);
			assert!(saw || stamp.instant() < change.instant());

			saw
		});

		assert_eq!(outcomes, HashSet::from([false, true]));
	}
}

/// Code proofs of the issue times of one sender, which `cargo kani` runs over
/// every floor, every earlier stamp below it, and every clock reading.
#[cfg(kani)]
mod proofs {
	use super::*;
	use crate::clock::proofs::HeldClock;

	/// The clock of an issue clock that reads `reading`.
	fn held_at(reading: u64) -> Arc<dyn Clock> {
		Arc::new(HeldClock(UnixMillis::new(reading)))
	}

	/// The rule of the stamps of one sender over any run of issues, which the
	/// doc of [`IssueClock`] states. [`IssueClock::issue`] and its control
	/// decide it for any floor and any clock reading, a step back included:
	///
	/// - The stamp is the clock reading when the clock has reached the floor, and the floor when it has not.
	/// - The floor after the stamp lies past it, while the stamp is below `u64::MAX`.
	///
	/// Each earlier stamp lies below the floor, so the stamps of one sender
	/// rise strictly while they stay below `u64::MAX`.
	fn each_stamp_rises_past_the_stamps_before(issue: impl Fn(&IssueClock) -> IssuedOrder) {
		let floor: u64 = kani::any();
		let reading: u64 = kani::any();

		kani::cover!(reading > floor, "a clock past the floor");
		kani::cover!(reading == floor, "a clock at the floor");
		kani::cover!(reading < floor, "a clock short of the floor");
		kani::cover!(floor == u64::MAX, "the last floor");

		let issuer = IssueClock { clock: held_at(reading), floor: AtomicU64::new(floor) };
		let stamp = issue(&issuer).instant().get();
		let next_floor = issuer.floor.load(Ordering::Acquire);

		kani::cover!(stamp == u64::MAX, "a stamp at the last instant");

		if reading >= floor {
			assert!(stamp == reading);
		} else {
			assert!(stamp == floor);
		}

		assert!(stamp == u64::MAX || stamp < next_floor);
	}

	/// The stamps of a sender hold the rule of
	/// [`each_stamp_rises_past_the_stamps_before`].
	#[kani::proof]
	#[kani::unwind(3)]
	fn each_stamp_lies_past_the_one_before() {
		each_stamp_rises_past_the_stamps_before(IssueClock::issue);
	}

	/// The control: an issue that leaves the floor at its own stamp, so that a
	/// second issue at one reading repeats the stamp, breaks the rule.
	#[kani::proof]
	#[kani::unwind(3)]
	#[kani::should_panic]
	fn an_issue_that_keeps_the_floor_at_its_stamp_breaks_the_rule() {
		each_stamp_rises_past_the_stamps_before(|issuer: &IssueClock| {
			let stamp = issuer.clock.unix().get().max(issuer.floor.load(Ordering::Acquire));
			issuer.floor.store(stamp, Ordering::Release);
			IssuedOrder(UnixMillis::new(stamp))
		});
	}

	/// The rule of the first stamp of a sender, as [`IssueClock::new`] and its
	/// control decide it: a sender at its start holds no earlier stamp, so it
	/// starts in a state of [`each_stamp_rises_past_the_stamps_before`], and
	/// its first stamp is the clock reading at every reading.
	fn a_starting_sender_stamps_the_clock_reading(new: impl Fn(Arc<dyn Clock>) -> IssueClock) {
		let reading: u64 = kani::any();

		kani::cover!(reading == 0, "a clock at the epoch");
		kani::cover!(reading == u64::MAX, "a clock at the last instant");

		let issuer = new(held_at(reading));
		let stamp = issuer.issue().instant().get();
		assert!(stamp == reading);
	}

	/// A sender at its start holds the rule of
	/// [`a_starting_sender_stamps_the_clock_reading`].
	#[kani::proof]
	#[kani::unwind(3)]
	fn a_first_stamp_is_the_clock_reading() {
		a_starting_sender_stamps_the_clock_reading(IssueClock::new);
	}

	/// The control: a sender that starts at a floor of 1 breaks the rule.
	#[kani::proof]
	#[kani::unwind(3)]
	#[kani::should_panic]
	fn a_sender_that_starts_at_a_floor_of_one_breaks_the_rule() {
		a_starting_sender_stamps_the_clock_reading(|clock| IssueClock { clock, floor: AtomicU64::new(1) });
	}
}
