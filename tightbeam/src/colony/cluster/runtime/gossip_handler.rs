//! The request handlers for a peer ad, a gossip relay, a publish, and a
//! reconcile round.

use std::sync::Arc;

use crate::builder::TypeBuilder;
use crate::colony::cluster::gossip::RumorReach;
use crate::colony::cluster::peer::AdmittedPeerAd;
use crate::colony::cluster::runtime::bounds::{ColonyConfig, ColonyDialProtocol, ColonyDigest, GatewayRuntimeCtx};
use crate::colony::cluster::runtime::gossip_tasks::{GossipOrigin, GossipPipelineCtx, HintSource};
use crate::colony::cluster::runtime::refuse::Refusal;
use crate::colony::cluster::runtime::verify::RequestAudit;
use crate::colony::cluster::{ClusterConfig, ClusterError, PeerCaps, ServletRegistry, VerifiedRumor};
use crate::colony::cluster::{GossipDigest, RouteKind, ServletEntry, WantList};
use crate::colony::protocol::{
	GossipPublishRef, GossipReconciliationRef, GossipRelayRef, GossipWant, PeerAdvertisementRef,
	PeerAdvertisementResponse, ReplyForm,
};
use crate::colony::protocol::{LentWant, PeerGossip, PeerGossipRef};
use crate::constants::{MAX_GOSSIP_LOG, MAX_PEX_SAMPLE};
use crate::der::asn1::OctetStringRef;
use crate::instrumentation::events::{CLUSTER_PEER_ADVERTISED, CLUSTER_RECONCILE_ANSWERED};
use crate::policy::TransitStatus;
use crate::transport::Protocol;
use crate::Frame;
use crate::TightBeamError;

impl<P: Protocol> GatewayRuntimeCtx<P> {
	/// Admits one directly dialed peer advertisement and reconciles its slate.
	///
	/// It records the hint it learns from the advertiser, the routes the slate
	/// installs and withdraws, and the admission, each before the reply.
	pub(crate) async fn handle_peer_ad(
		&self,
		frame: &Frame,
		advertisement: PeerAdvertisementRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError> {
		let verified = match self.config.verify_peer(frame) {
			Ok(verified) => verified,
			Err(refusal) => {
				return Refusal::to(frame, audit).peer_ad(refusal.into());
			}
		};
		let advertiser_id = verified.fingerprint();
		let refusal = Refusal::to(frame, audit).by(&advertiser_id);

		let signature = verified.signature();
		let freshness_status = self.replay_guard.admits(frame, signature);
		if freshness_status != TransitStatus::Ok {
			return refusal.peer_ad(freshness_status);
		}

		// `admit` binds the signer fingerprint to the dial address, so the
		// rest of this handler reads one bound pair.
		let admitted = match AdmittedPeerAd::admit(&verified, &advertisement, &self.config) {
			Ok(admitted) => admitted,
			Err(status) => {
				return refusal.peer_ad_release(&self.replay_guard, signature, status);
			}
		};

		// A verified advertiser is also a discovery hint, so the beat graph
		// runs in both directions, and this gateway's own probe dials a
		// seed-bootstrapped node.
		let advertiser = Arc::clone(&admitted.peer_hive_id);
		let hint = admitted.discovery_hint();
		let learned_at = self.config.clock.unix();
		let source = HintSource::Advertiser(advertiser.as_ref());
		let learned = self.config.learn_hints(&self.trace, source, [hint], learned_at);
		if let Err(fault) = learned {
			let error = fault.local()?;
			return refusal.peer_ad_fault_release(&self.replay_guard, signature, &error);
		}

		// The advertiser reads `PermissionDenied` for a slate it got wrong, and
		// `Unavailable` for a registry this gateway cannot write.
		let change = match self.servlet_registry.reconcile_peer_slate(admitted, PeerCaps::default()) {
			Ok(change) => change,
			Err(error) if error.blames_the_advertiser() => {
				let denied = TransitStatus::PermissionDenied;
				return refusal.peer_ad_release(&self.replay_guard, signature, denied);
			}
			Err(error) => {
				return refusal.peer_ad_fault_release(&self.replay_guard, signature, &error);
			}
		};

		change.record_direct(&self.trace, advertiser.as_ref())?;
		self.trace.emit_marker(CLUSTER_PEER_ADVERTISED)?;

		ReplyForm::Plain.reply(frame.metadata().id(), PeerAdvertisementResponse { status: TransitStatus::Ok })
	}
}

impl<P: ColonyDialProtocol> GossipPipelineCtx<P> {
	/// Admits a peer-relayed origin-signed rumor and continues the flood.
	///
	/// The relay frame passes three checks before its rumor costs the relay
	/// anything:
	///
	/// 1. The relay MUST be a member of the flood of this gateway.
	/// 2. The relay MUST name this gateway as its member, so a member that
	///    received it cannot replay it to another member.
	/// 3. The relay ledger of the replay guard MUST admit the relay frame, so
	///    one relay frame spends one token of its relay at most (CWE-294,
	///    CWE-770).
	pub(crate) async fn relay(
		self,
		frame: &Frame,
		relay: GossipRelayRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError> {
		let GossipRelayRef { rumor, member } = relay;
		let rumor = *rumor;
		// The flood is scoped (CWE-668), so the relay peer MUST be a member of
		// it. A peer outside it is a policy refusal, so the relay's score stays
		// as it is.
		let Some(flood) = self.config.flood() else {
			return Refusal::to(frame, audit).gossip(TransitStatus::PermissionDenied);
		};

		let verified = match self.config.verify_peer(frame) {
			Ok(verified) => verified,
			Err(refusal) => {
				return Refusal::to(frame, audit).gossip(refusal.into());
			}
		};

		let relay_id = verified.fingerprint();
		let refusal = Refusal::to(frame, audit).by(&relay_id);
		if let Err(status) = flood.member(verified.signer_cert()) {
			return refusal.gossip(status);
		}

		if let Err(error) = self.config.refuse_other_audience(member) {
			return refusal.gossip_refused(&error);
		}

		let freshness_status = self.replay_guard.admits_relay(frame, verified.signature());
		if freshness_status != TransitStatus::Ok {
			return refusal.gossip(freshness_status);
		}

		// The origin signature verifies on the peer trust plane, and the
		// refusal settles what an unverifiable rumor costs the relay. An
		// origin outside the flood is a policy refusal, as for the relay.
		let (rumor_signer, signature) = match self.config.verify_peer(&rumor) {
			Ok(verified) => {
				if let Err(status) = flood.member(verified.signer_cert()) {
					return refusal.gossip(status);
				}

				(verified.fingerprint(), verified.into_signature())
			}
			Err(origin_refusal) => {
				let settled = origin_refusal.settle_origin(&self, frame, &relay_id);
				return refusal.gossip_settled(settled);
			}
		};

		let rumor = VerifiedRumor::new(rumor, signature);

		// The freshness of a relayed rumor is its issue time, which admission
		// checks against the seen window (`seen_ttl`) in place of the control
		// window. Admission also reads the reach that the origin signed, and a
		// refusal scores the relay.
		let ran = self.run(GossipOrigin::Relay, frame, rumor, relay_id, Some(rumor_signer));
		ran.await
	}

	/// Signs and floods origin gossip from a local hive-plane publisher.
	///
	/// The publish MUST name this gateway, so a holder of the publish cannot
	/// make a second gateway flood the payload again under its own signature.
	pub(crate) async fn publish(
		self,
		frame: &Frame,
		publish: GossipPublishRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError> {
		let GossipPublishRef { rumor: body, gateway } = publish;
		let publisher = match self.config.verify_hive(frame) {
			Ok(verified) => verified.fingerprint(),
			Err(refusal) => return Refusal::to(frame, audit).gossip(refusal.into()),
		};

		let refusal = Refusal::to(frame, audit).by(&publisher);
		if let Err(error) = self.config.refuse_other_audience(gateway) {
			return refusal.gossip_refused(&error);
		}
		// An origin rumor travels in this gateway's flood, so a gateway in no
		// flood has nowhere to publish.
		if self.config.flood().is_none() {
			return refusal.gossip(TransitStatus::PermissionDenied);
		}

		// The rumor carries the reach that the publish asks for.
		let reach = RumorReach::requested(frame.metadata().lifetime());

		// The rumor copies the id and order of the publish frame, so a
		// replayed publish rebuilds an identical digest (CWE-294).
		let kind = body.kind;
		let (id, order) = (frame.metadata().id(), frame.metadata().order());
		let rumor = self.config.rumor_frame(id, order, reach, &body).build();
		let mut rumor = match rumor {
			Ok(rumor) => rumor,
			Err(error) => {
				return refusal.gossip_error(&ClusterError::Frame(error));
			}
		};

		let signing = rumor.sign_with_provider(self.config.tls.identity()).await;
		if let Err(error) = signing {
			return refusal.gossip_error(&ClusterError::Frame(error));
		}

		// The rumor's digest covers its signature, so `verify_own` verifies
		// the signature this gateway made and pairs the two.
		let rumor = match self.config.tls.verify_own(rumor) {
			Ok(rumor) => rumor,
			Err(error) => return refusal.gossip_error(&error),
		};

		// A local peer-ad apply names the signer that the signature above
		// proved. A hive-plane publish floods even when peer trust holds no
		// anchor for this gateway, and the signer is then `None`.
		let rumor_signer = kind.origin_signer(|| {
			let verified = self.config.verify_peer(rumor.frame());
			verified.map(|verified| verified.fingerprint()).ok()
		});

		let ran = self.run(GossipOrigin::Origin, frame, rumor, publisher, rumor_signer);
		ran.await
	}
}

impl ClusterConfig {
	/// The peer-exchange sample of a reconcile reply.
	///
	/// Probe-verified peers from the discovery table merge with live peer
	/// routes installed from signed advertisements.
	///
	/// - The sample deduplicates by dial address and holds at most [`MAX_PEX_SAMPLE`] entries.
	/// - Both sources name flood members: a probe proved each table entry, and
	///   a member's signed advertisement installed each route.
	/// - A route outlives an expel, so the sample shares a route's address
	///   only while the peer table holds it.
	/// - The receiver treats every entry as an unverified hint until its own probe proves membership.
	///
	/// # Sources
	///
	/// - CWE-770, allocation of resources without limits or throttling:
	///   <https://cwe.mitre.org/data/definitions/770.html>
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the discovery table or the route registry is poisoned.
	fn pex_sample(&self, servlet_registry: &ServletRegistry) -> Result<PexSample, ClusterError> {
		let sampled = self.peer.table.sample_for_pex(MAX_PEX_SAMPLE)?;
		let verified = sampled.into_iter().map(|record| PeerGossip {
			peer_id: record.peer_id.unwrap_or_default(),
			gateway_addr: record.gateway_addr.to_string().into_bytes(),
		});
		let verified = verified.collect();

		// Only direct routes qualify, because a relay trail pairs the origin's
		// identity with the relay's dial address, a pair that names no dialable
		// peer.
		let mut routes = servlet_registry.peer_entries()?;
		routes.retain(|entry| entry.route_kind() == RouteKind::Peer);

		// A route outlives an expel, so the table says which advertised sockets
		// it holds, and the sample shares those alone.
		let advertised = routes.iter().filter_map(|entry| entry.dial_target().as_socket().copied());
		let held = self.peer.table.held_among(advertised)?;
		routes.retain(|entry| entry.dial_target().as_socket().is_some_and(|socket| held.contains(socket)));

		Ok(PexSample { verified, routes })
	}
}

/// The sources of the peer-exchange sample of one reconcile reply, which the
/// entries of the reply borrow.
struct PexSample {
	/// The probe-verified peers of the discovery table, each rendered once.
	verified: Vec<PeerGossip>,
	/// The live direct routes whose dial address the discovery table holds.
	routes: Vec<Arc<ServletEntry>>,
}

impl PexSample {
	/// The entries of the sample, the verified peers first, deduplicated by
	/// dial address, and at most [`MAX_PEX_SAMPLE`] of them.
	///
	/// The sample holds at most `MAX_PEX_SAMPLE` entries, so a linear scan
	/// deduplicates by dial address with no set allocation per entry.
	///
	/// # Errors
	///
	/// - [`crate::der::Error`] -- an identity or an address is too long for an `OCTET STRING`.
	fn entries(&self) -> crate::der::Result<Vec<PeerGossipRef<'_>>> {
		let verified = self
			.verified
			.iter()
			.map(|peer| (peer.peer_id.as_slice(), peer.gateway_addr.as_slice()));
		let routes = self
			.routes
			.iter()
			.map(|entry| (entry.owner_id().as_ref(), entry.dial_target().as_bytes()));

		let mut pex: Vec<PeerGossipRef<'_>> = Vec::new();
		for (peer_id, gateway_addr) in verified.chain(routes) {
			if pex.len() == MAX_PEX_SAMPLE {
				break;
			}
			if !pex.iter().any(|shared| shared.gateway_addr.as_bytes() == gateway_addr) {
				let (peer_id, gateway_addr) = (OctetStringRef::new(peer_id)?, OctetStringRef::new(gateway_addr)?);
				pex.push(PeerGossipRef { peer_id, gateway_addr });
			}
		}

		Ok(pex)
	}
}

impl<P: Protocol> ColonyConfig<P> {
	/// The digests of a peer's `advertised` list that this gateway lacks
	/// beside its `held` digests, under the colony digest, by the rule of
	/// [`WantList::against`].
	fn want_against<'w>(
		&self,
		advertised: impl IntoIterator<Item = &'w [u8]>,
		held: impl AsRef<[GossipDigest]>,
	) -> WantList {
		WantList::against_entries::<ColonyDigest<P>>(advertised, held)
	}
}

impl<P: Protocol> GatewayRuntimeCtx<P> {
	/// Answers one anti-entropy reconcile round from a flood member.
	///
	/// The reply names the digests this gateway lacks, beside a peer-exchange
	/// sample. An answered round records [`CLUSTER_RECONCILE_ANSWERED`] with
	/// the count it wants, and a refused round records `CLUSTER_GOSSIP_REFUSED`
	/// with its cause's status.
	pub(crate) async fn handle_reconcile(
		&self,
		frame: &Frame,
		reconciliation: GossipReconciliationRef<'_>,
		audit: &RequestAudit,
	) -> Result<Option<Frame>, TightBeamError> {
		// A gateway in no flood has no rumors to reconcile, so it refuses as it
		// refuses a relay.
		let Some(flood) = self.config.flood() else {
			return Refusal::to(frame, audit).reconcile(TransitStatus::PermissionDenied);
		};
		let verified = match self.config.verify_peer(frame) {
			Ok(verified) => verified,
			Err(refusal) => return Refusal::to(frame, audit).reconcile(refusal.into()),
		};

		let requester = verified.fingerprint();
		let refusal = Refusal::to(frame, audit).by(&requester);
		if let Err(status) = flood.member(verified.signer_cert()) {
			return refusal.reconcile(status);
		}

		let freshness_status = self.replay_guard.admits(frame, verified.signature());
		if freshness_status != TransitStatus::Ok {
			return refusal.reconcile(freshness_status);
		}

		// The handler caps the held digest list at journal capacity (CWE-770).
		// A requester that follows the protocol holds no more, so a longer
		// list is malformed whatever this gateway holds.
		if reconciliation.held.len() > MAX_GOSSIP_LOG {
			return refusal.reconcile(TransitStatus::InvalidArgument);
		}

		// A journal, table, or registry this gateway cannot read refuses the
		// round, so the requester repairs from a member that can answer.
		let held = match self.config.gossip.journal.held_digests(self.config.clock.unix()) {
			Ok(held) => held,
			Err(error) => return refusal.reconcile_fault(&error),
		};

		let advertised = reconciliation.held.iter().map(OctetStringRef::as_bytes);
		let want = self.config.want_against(advertised, &held).into_wire();

		// The reply carries the peer-exchange sample, the GossipSub v1.1 PX
		// piggyback shape. A seed-bootstrapped requester discovers the
		// colony graph on the beat it already runs, with no extra round trip.
		let sample = match self.config.pex_sample(&self.servlet_registry) {
			Ok(sample) => sample,
			Err(error) => return refusal.reconcile_fault(&error),
		};

		let wanted = want.len();
		let payload = Some(requester.as_shared().as_ref());
		self.trace
			.emit_event_with_value_and_evidence(CLUSTER_RECONCILE_ANSWERED, "", wanted, payload)?;

		let pex = sample.entries()?;
		let reply = LentWant { want: &want, pex: &pex };
		ReplyForm::Plain.lent_reply::<GossipWant>(frame.metadata().id(), &reply)
	}
}

#[cfg(all(test, feature = "instrument"))]
mod tests {
	use super::*;
	use crate::cms::signed_data::SignerIdentifier;
	use crate::colony::cluster::runtime::bounds::fixtures::Audited;
	use crate::colony::protocol::{
		ClusterRequest, GossipPublish, GossipReconciliation, GossipRelay, GossipResponse, GossipRumor,
	};
	use crate::colony::urn::ColonyNamespace;
	use crate::crypto::x509::store::CertificateTrust;
	use crate::instrumentation::events::{CLUSTER_GOSSIP_REFUSED, CLUSTER_PEER_ADVERTISE_REFUSED};
	use crate::policy::SessionContext;
	use crate::tb_cases;
	use crate::testing::fixtures::{TestIdentity, TestStore, TestTrace};
	use crate::testing::{TestCertificate, TestFrame, TestKey, TestResult};
	use crate::transport::TokioListener;

	/// The gateway socket the test advertisement claims, which the default
	/// dial policy admits.
	const AD_GATEWAY: &[u8] = b"192.0.2.7:9000";

	/// The label of each [`CLUSTER_PEER_ADVERTISE_REFUSED`] that `gateway`
	/// records as it answers one advertisement that it signed itself.
	async fn refused_labels(gateway: &GatewayRuntimeCtx<TokioListener>) -> Result<Vec<Option<String>>, TightBeamError> {
		let types = vec![ColonyNamespace::servlet_fixture("ping")];
		let signed = gateway.config.mint_ad_frame(AD_GATEWAY, types.clone()).await?;
		let gateway_addr = OctetStringRef::new(AD_GATEWAY)?;
		let advertisement = PeerAdvertisementRef { gateway_addr, advertised_types: types };
		let audit = gateway.audit(&SessionContext::default());
		gateway.handle_peer_ad(signed.frame(), advertisement, &audit).await?;

		Ok(TestTrace::labels(&gateway.trace, CLUSTER_PEER_ADVERTISE_REFUSED))
	}

	/// A step that poisons one store of a gateway.
	type Poison = fn(&GatewayRuntimeCtx<TokioListener>);

	// A peer table that cannot record the advertiser's hint, or a route
	// registry that cannot install the advertiser's slate, is this gateway's
	// own fault, and the refusal names that fault in its record (CWE-778).
	tb_cases! {
		async fn an_advertisement_refused_by_a_poisoned_store_names_the_fault(poison: Poison) -> TestResult {
			let audited = Audited::of(ClusterConfig::self_peering());
			poison(&audited.gateway);

			let labels = refused_labels(&audited.gateway).await?;
			assert_eq!(labels, [Some(String::from("Unavailable/lock-poisoned"))]);
			Ok(())
		}
		cases {
			table => |gateway| gateway.config.peer.table.poison(),
			registry => |gateway| gateway.servlet_registry.poison_routes(),
		}
	}

	/// The label of each [`CLUSTER_GOSSIP_REFUSED`] that `gateway` records as
	/// it answers one reconcile round that it signed itself, which names no
	/// digest.
	async fn reconcile_refusal_labels(
		gateway: &GatewayRuntimeCtx<TokioListener>,
	) -> Result<Vec<Option<String>>, TightBeamError> {
		let request = ClusterRequest::ReconcileGossip(GossipReconciliation { held: Vec::new() });
		let frame = gateway.config.self_signed(b"gossip-reconcile", request);
		let reconciliation = GossipReconciliationRef { held: Vec::new() };
		let audit = gateway.audit(&SessionContext::default());

		gateway.handle_reconcile(&frame, reconciliation, &audit).await?;

		Ok(TestTrace::labels(&gateway.trace, CLUSTER_GOSSIP_REFUSED))
	}

	/// A peer table that cannot draw the peer-exchange sample is this
	/// gateway's own fault, and the refusal of the reconcile round names that
	/// fault in its record (CWE-778).
	#[tokio::test]
	async fn a_reconcile_refused_by_a_poisoned_table_names_the_fault() -> TestResult {
		let audited = Audited::of(ClusterConfig::self_peering());
		audited.gateway.config.peer.table.poison();

		let labels = reconcile_refusal_labels(&audited.gateway).await?;
		assert_eq!(labels, [Some(String::from("Unavailable/lock-poisoned"))]);
		Ok(())
	}

	/// The relay frame that `gateway` signs at its next relay order, which
	/// carries a rumor of an origin outside its peer trust to `member`.
	fn stranger_relay(gateway: &GatewayRuntimeCtx<TokioListener>, member: SignerIdentifier) -> Frame {
		let config = &gateway.config;
		let stranger = TestIdentity::of(&TestKey::fixed(0x09));
		let body = GossipRumor::application(b"rumor of a stranger".to_vec());
		let rumor = config.rumor_frame(b"stranger-rumor", config.clock.unix().get(), RumorReach::Local, &body);
		let rumor = TestFrame::signed_by(rumor.build().expect("a rumor frame builds"), &stranger);

		let request = ClusterRequest::Gossip(GossipRelay { rumor: Box::new(rumor), member });
		let built = config.control_frame(b"gossip-relay", config.relay_order(), request).build();
		TestFrame::signed_by(built.expect("a relay frame builds"), config.tls.identity())
	}

	/// The status that `gateway` answers the gossip `frame` with.
	async fn gossip_status(
		gateway: &GatewayRuntimeCtx<TokioListener>,
		frame: Frame,
	) -> Result<TransitStatus, TightBeamError> {
		let reply = gateway.clone().handle_request(frame, SessionContext::default()).await?;
		let reply = reply.ok_or(TightBeamError::MissingResponse)?;
		Ok(reply.decode_message::<GossipResponse>()?.status)
	}

	/// The first copy of a relay frame reaches the settlement of its origin,
	/// and the replay guard refuses the second copy before the origin
	/// settles, so a member that holds the frame cannot drain the bucket of
	/// the relay (CWE-294, CWE-770).
	#[tokio::test]
	async fn a_relay_frame_applies_once() -> TestResult {
		let audited = Audited::of(ClusterConfig::self_peering());
		let gateway = &audited.gateway;
		let relay = stranger_relay(gateway, gateway.config.tls.audience().clone());

		let first = gossip_status(gateway, relay.clone()).await?;
		let replayed = gossip_status(gateway, relay).await?;
		assert_eq!(
			(first, replayed),
			(TransitStatus::Unauthenticated, TransitStatus::PermissionDenied)
		);
		Ok(())
	}

	/// A relay frame spends its slot in the ledger of relay frames, so the
	/// control frames of its relay keep every slot of their own ledger.
	#[tokio::test]
	async fn a_relay_frame_spends_no_slot_of_a_control_frame() -> TestResult {
		let audited = Audited::of(ClusterConfig::self_peering());
		let gateway = &audited.gateway;
		let relay = stranger_relay(gateway, gateway.config.tls.audience().clone());
		let verified = gateway.config.verify_peer(&relay);
		let signature = verified.expect("the gateway trusts its own signature").into_signature();

		let relayed = gossip_status(gateway, relay.clone()).await?;
		let control = gateway.replay_guard.admits(&relay, &signature);
		assert_eq!((relayed, control), (TransitStatus::Unauthenticated, TransitStatus::Ok));
		Ok(())
	}

	// A relay that names this gateway reaches the settlement of its origin,
	// and a relay that names another member is refused before it, so a
	// member that received a relay frame cannot replay it to another member.
	// The record of each refusal names its cause (CWE-778).
	tb_cases! {
		async fn a_relay_reaches_the_member_it_names_alone(
			(member, expected, label): (SignerIdentifier, TransitStatus, &'static str)
		) -> TestResult {
			let audited = Audited::of(ClusterConfig::self_peering());
			let relay = stranger_relay(&audited.gateway, member);

			let status = gossip_status(&audited.gateway, relay).await?;
			let labels = TestTrace::labels(&audited.trace, CLUSTER_GOSSIP_REFUSED);
			assert_eq!((status, labels), (expected, vec![Some(String::from(label))]));
			Ok(())
		}
		cases {
			this_member => (
				ClusterConfig::self_peering().tls.audience().clone(),
				TransitStatus::Unauthenticated,
				"Unauthenticated",
			),
			another_member => (
				TestIdentity::of(&TestKey::fixed(0x0a)).signer_identifier().clone(),
				TransitStatus::PermissionDenied,
				"PermissionDenied/audience-mismatch",
			),
		}
	}

	/// The key byte of the publisher of these tests, which a gateway of
	/// [`publishing_gateway`] trusts on its hive plane.
	const PUBLISHER: u8 = 0x0b;

	/// A gateway in a flood, whose hive trust holds the certificate of the
	/// publisher of these tests.
	fn publishing_gateway() -> Audited {
		let publisher = TestCertificate::self_signed(&TestKey::fixed(PUBLISHER));
		let hive_trust: Arc<dyn CertificateTrust> = Arc::new(TestStore::holding([publisher]));
		let mut config = ClusterConfig::self_peering();
		config.tls.hive_trust = Some(hive_trust);
		Audited::of(config)
	}

	/// A publish of one application rumor to `audience`, which the publisher
	/// of these tests signs at the next order of `gateway`.
	fn publish_to(gateway: &GatewayRuntimeCtx<TokioListener>, audience: SignerIdentifier) -> Frame {
		let config = &gateway.config;
		let rumor = GossipRumor::application(b"published rumor".to_vec());
		let request = ClusterRequest::PublishGossip(GossipPublish { rumor, gateway: audience });

		let built = config.control_frame(b"gossip-publish", config.issue_order(), request).build();
		let publisher = TestIdentity::of(&TestKey::fixed(PUBLISHER));
		TestFrame::signed_by(built.expect("a publish frame builds"), &publisher)
	}

	// A publish that names this gateway floods, and the gateway refuses a
	// publish that names another gateway before it signs the rumor, so a
	// holder of the publish cannot flood it again under a second origin. The
	// record of the refusal names its cause (CWE-778).
	tb_cases! {
		async fn a_publish_floods_at_the_gateway_it_names_alone(
			(audience, expected, labels): (SignerIdentifier, TransitStatus, Vec<Option<String>>)
		) -> TestResult {
			let audited = publishing_gateway();
			let publish = publish_to(&audited.gateway, audience);

			let status = gossip_status(&audited.gateway, publish).await?;
			let refused = TestTrace::labels(&audited.trace, CLUSTER_GOSSIP_REFUSED);
			assert_eq!((status, refused), (expected, labels));
			Ok(())
		}
		cases {
			this_gateway => (ClusterConfig::self_peering().tls.audience().clone(), TransitStatus::Ok, vec![]),
			another_gateway => (
				TestIdentity::of(&TestKey::fixed(0x0a)).signer_identifier().clone(),
				TransitStatus::PermissionDenied,
				vec![Some(String::from("PermissionDenied/audience-mismatch"))],
			),
		}
	}
}
