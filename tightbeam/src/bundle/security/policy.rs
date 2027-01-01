//! The policy that says what a bundle must prove to a node.

#[cfg(not(feature = "std"))]
use alloc::{borrow::Cow, collections::BTreeMap, sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::{borrow::Cow, collections::BTreeMap, sync::Arc};

use core::fmt;

use crate::bundle::block::PAYLOAD_NUMBER;
use crate::bundle::security::admission::{Claim, ProofKind};
use crate::bundle::security::{
	ConfidentialityContext, ContextId, Coverage, IntegrityContext, SecurityRefusal, SecurityService, VerifiedOperation,
};
use crate::bundle::{Bundle, NodeId};

#[cfg(feature = "signature")]
use crate::crypto::x509::store::CertificateTrust;

/// How a bundle came to this node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Arrival {
	/// An application of this node made the bundle.
	Local,
	/// The bundle came over a link from another node.
	Link,
}

/// A security operation that a bundle needs for its admission.
///
/// - A demand names the payload and the node of the bundle source by default.
/// - Only an operation that this node verified meets it, and only one that
///   binds its target to this bundle ([`Coverage::Bundle`]).
/// - With the feature `signature`, a frame that the source signed for this
///   bundle meets a demand for integrity too, and it alone meets
///   [`Demand::signature`].
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::Demand;
/// # use tightbeam::bundle::BundleRefusal;
///
/// // The source proves the payload, under a shared key or a certificate.
/// let from_source = Demand::integrity();
///
/// // A gateway encrypts the payload on behalf of the source.
/// let from_gateway = Demand::confidentiality().with_source("ipn:15.0".parse()?);
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[must_use]
pub struct Demand {
	proof: ProofKind,
	target: u64,
	source: Option<NodeId>,
}

impl Demand {
	const fn of(proof: ProofKind) -> Self {
		Self { proof, target: PAYLOAD_NUMBER, source: None }
	}

	/// An operation that proves who made the target. An operation that encrypts
	/// the target meets the demand too, because it authenticates the target.
	pub const fn integrity() -> Self {
		Self::of(ProofKind::Integrity)
	}

	/// An operation that encrypts the target.
	pub const fn confidentiality() -> Self {
		Self::of(ProofKind::Confidentiality)
	}

	/// The signature that the source made for this bundle under its
	/// certificate.
	///
	/// A frame of [`BundleBuilder::with_frame`] meets the demand when it
	/// verifies under [`SecurityPolicy::frame_trust`]. No operation of a
	/// security block does, because each holder of a shared key can make one. A
	/// demand for another block or another node refuses each bundle.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::bundle::security::{Demand, RulePolicy};
	///
	/// // The source signs its frame, and encrypts it.
	/// let policy = RulePolicy::new()
	///     .with_demand(Demand::confidentiality())
	///     .with_demand(Demand::signature());
	/// ```
	///
	/// [`BundleBuilder::with_frame`]: crate::bundle::BundleBuilder::with_frame
	#[cfg(feature = "signature")]
	pub const fn signature() -> Self {
		Self::of(ProofKind::Signature)
	}

	/// Names the block `target`, in place of the payload.
	pub const fn with_target(mut self, target: u64) -> Self {
		self.target = target;
		self
	}

	/// Names the node that adds the operation, in place of the node of the
	/// bundle source.
	pub fn with_source(mut self, source: NodeId) -> Self {
		self.source = Some(source);
		self
	}

	/// The service that the bundle needs. A signature gives integrity.
	#[must_use]
	pub const fn service(&self) -> SecurityService {
		self.proof.service()
	}

	/// The number of the block that needs the service.
	#[must_use]
	pub const fn target(&self) -> u64 {
		self.target
	}

	/// Whether the demand is for the proof of `claim` in a bundle from the node
	/// `sender`. Each kind of proof gives integrity.
	///
	/// A bundle with no source has no `sender`, so only a demand that names a
	/// node is for one of its operations.
	pub(super) fn is_for(&self, sender: Option<&NodeId>, claim: &Claim) -> bool {
		let is_proof = self.proof == ProofKind::Integrity || self.proof == claim.kind;
		is_proof && claim.target == self.target && self.source.as_ref().or(sender) == Some(&claim.source)
	}

	/// Whether one of the operations `verified`, of a bundle from the node
	/// `sender`, meets the demand.
	pub(super) fn is_met(&self, sender: Option<&NodeId>, verified: &[VerifiedOperation]) -> bool {
		verified
			.iter()
			.any(|operation| operation.coverage() == Coverage::Bundle && self.is_for(sender, operation.claim()))
	}

	/// Why a bundle from the node `sender` that does not meet the demand is
	/// refused. `unchecked` gives the claims of the bundle that this node
	/// cannot check.
	pub(super) fn refusal(&self, sender: Option<&NodeId>, unchecked: &[Claim]) -> SecurityRefusal {
		match unchecked.iter().find(|claim| self.is_for(sender, claim)) {
			Some(claim) => claim.unchecked(),
			None => SecurityRefusal::MissingOperation { service: self.service(), target: self.target },
		}
	}
}

/// Says what a bundle must prove to this node, and which security contexts the
/// node has.
///
/// A bundle that meets each demand passes, and each other bundle is refused. An
/// operation whose context and key this node has, and that fails its check,
/// refuses the bundle under each policy.
///
/// # Examples
///
/// A node that takes a clear payload from its own applications alone:
///
/// ```
/// use std::borrow::Cow;
///
/// use tightbeam::bundle::security::{
///     Arrival, BcbAesGcm, ConfidentialityContext, ContextId, Demand, IntegrityContext, SecurityPolicy,
/// };
/// use tightbeam::bundle::Bundle;
///
/// struct EncryptedLinks {
///     from_a_link: [Demand; 1],
///     context: BcbAesGcm,
/// }
///
/// impl SecurityPolicy for EncryptedLinks {
///     fn demands(&self, _bundle: &Bundle, arrival: &Arrival) -> Cow<'_, [Demand]> {
///         match arrival {
///             Arrival::Local => Cow::Borrowed(&[]),
///             Arrival::Link => Cow::Borrowed(&self.from_a_link),
///         }
///     }
///
///     fn integrity_context(&self, _id: ContextId) -> Option<&dyn IntegrityContext> {
///         None
///     }
///
///     fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext> {
///         if id == self.context.id() {
///             Some(&self.context)
///         } else {
///             None
///         }
///     }
/// }
/// ```
pub trait SecurityPolicy: Send + Sync {
	/// What `bundle` must prove. A bundle passes a policy with no demand.
	///
	/// [`Bundle::admit`] asks about the bundle as it arrived, and
	/// [`Bundle::open`] about the decrypted one.
	///
	/// A field of the bundle is a claim, unless one of the demands proves it.
	/// Each demand of a claimed source is therefore for an operation that
	/// proves the source, which [`Demand`] is by default.
	fn demands(&self, bundle: &Bundle, arrival: &Arrival) -> Cow<'_, [Demand]>;

	/// The integrity context `id`, or `None` when this node does not have it.
	fn integrity_context(&self, id: ContextId) -> Option<&dyn IntegrityContext>;

	/// The confidentiality context `id`, or `None` when this node does not have
	/// it.
	fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext>;

	/// The trust that names the certificate of each source which signs a frame
	/// for its bundle, or `None` when this node has none.
	///
	/// The certificate must name the node of the bundle source in an other name
	/// of the form [`BUNDLE_EID`](crate::oids::BUNDLE_EID). A trust that
	/// admits a certificate therefore lets its holder send as that node.
	#[cfg(feature = "signature")]
	fn frame_trust(&self) -> Option<&dyn CertificateTrust> {
		None
	}
}

/// A [`SecurityPolicy`] with the same demands for each bundle, apart from the
/// sources that have demands of their own.
///
/// A bundle must meet each demand. A new policy demands a proof of the source,
/// [`Demand::integrity`], until a call sets its demands.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use tightbeam::bundle::security::{
///     BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy, SecurityRefusal,
/// };
///
/// let mut keys = KeyRing::default();
/// let key = ConfidentialityKey::wrapping([0x42; 32])?;
/// keys.add_confidentiality_key("ipn:10.0".parse()?, Destinations::Each, key)?;
///
/// // Only bundles that a node of the key ring encrypted.
/// let policy = RulePolicy::new()
///     .with_demand(Demand::confidentiality())
///     .with_confidentiality_context(BcbAesGcm::new(Arc::new(keys)));
/// # Ok::<(), SecurityRefusal>(())
/// ```
///
/// # Key changes
///
/// A clone shares the contexts and keeps the demands. A node that changes a key
/// replaces the context of that key in a clone. One that bars a node with
/// [`KeyRing::remove_source`] replaces both contexts, and the trust for frames.
///
/// [`KeyRing::remove_source`]: crate::bundle::security::KeyRing::remove_source
#[derive(Clone)]
#[must_use]
pub struct RulePolicy {
	/// `None` until a call sets the demands.
	common: Option<Vec<Demand>>,
	by_source: BTreeMap<NodeId, Vec<Demand>>,
	integrity: BTreeMap<ContextId, Arc<dyn IntegrityContext>>,
	confidentiality: BTreeMap<ContextId, Arc<dyn ConfidentialityContext>>,
	#[cfg(feature = "signature")]
	frame_trust: Option<Arc<dyn CertificateTrust>>,
}

impl RulePolicy {
	/// What a policy demands until a call sets its demands.
	const DEFAULT_DEMANDS: &'static [Demand] = &[Demand::integrity()];

	/// A policy that demands a proof of the source from each bundle, and that
	/// has no security context.
	pub const fn new() -> Self {
		Self {
			common: None,
			by_source: BTreeMap::new(),
			integrity: BTreeMap::new(),
			confidentiality: BTreeMap::new(),
			#[cfg(feature = "signature")]
			frame_trust: None,
		}
	}

	/// Adds a demand for each bundle whose source has no demand of its own. The
	/// first call replaces the demand of a new policy.
	pub fn with_demand(mut self, demand: Demand) -> Self {
		self.common.get_or_insert_default().push(demand);
		self
	}

	/// Takes a bundle with no proof, as a relay that has no key does. The
	/// demands of [`RulePolicy::with_source_demand`] stay.
	pub fn without_demand(mut self) -> Self {
		self.common = Some(Vec::new());
		self
	}

	/// Adds a demand for the bundles whose source is an endpoint of `node`, in
	/// place of the common demands. A second call for the same node adds a
	/// second demand.
	///
	/// Another node can claim this source, and only `demand` refuses it then.
	pub fn with_source_demand(mut self, node: NodeId, demand: Demand) -> Self {
		self.by_source.entry(node).or_default().push(demand);
		self
	}

	/// Adds an integrity context, in place of one with the same identifier.
	pub fn with_integrity_context(mut self, context: impl IntegrityContext + 'static) -> Self {
		self.integrity.insert(context.id(), Arc::new(context));
		self
	}

	/// Adds a confidentiality context, in place of one with the same
	/// identifier.
	pub fn with_confidentiality_context(mut self, context: impl ConfidentialityContext + 'static) -> Self {
		self.confidentiality.insert(context.id(), Arc::new(context));
		self
	}

	/// Checks each frame that its source signed for the bundle under `trust`,
	/// in place of an earlier one. [`Demand::signature`] demands such a frame.
	#[cfg(feature = "signature")]
	pub fn with_frame_trust(mut self, trust: Arc<dyn CertificateTrust>) -> Self {
		self.frame_trust = Some(trust);
		self
	}

	/// The demands for a bundle whose source has none of its own.
	fn common(&self) -> &[Demand] {
		self.common.as_deref().unwrap_or(Self::DEFAULT_DEMANDS)
	}
}

impl Default for RulePolicy {
	fn default() -> Self {
		Self::new()
	}
}

impl SecurityPolicy for RulePolicy {
	fn demands(&self, bundle: &Bundle, _arrival: &Arrival) -> Cow<'_, [Demand]> {
		let of_source = bundle.source().node().and_then(|node| self.by_source.get(&node));
		Cow::Borrowed(of_source.map_or_else(|| self.common(), Vec::as_slice))
	}

	fn integrity_context(&self, id: ContextId) -> Option<&dyn IntegrityContext> {
		self.integrity.get(&id).map(|context| &**context)
	}

	fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext> {
		self.confidentiality.get(&id).map(|context| &**context)
	}

	#[cfg(feature = "signature")]
	fn frame_trust(&self) -> Option<&dyn CertificateTrust> {
		self.frame_trust.as_deref()
	}
}

/// Shows the demands, the identifier of each context, and whether the policy
/// has a trust for frames.
impl fmt::Debug for RulePolicy {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let integrity: Vec<&ContextId> = self.integrity.keys().collect();
		let confidentiality: Vec<&ContextId> = self.confidentiality.keys().collect();
		let mut shown = f.debug_struct("RulePolicy");
		shown
			.field("common", &self.common())
			.field("by_source", &self.by_source)
			.field("integrity", &integrity)
			.field("confidentiality", &confidentiality);
		#[cfg(feature = "signature")]
		shown.field("has_frame_trust", &self.frame_trust.is_some());
		shown.finish()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::bundle::fixtures::{decode, flag, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::{
		gateway, keys, policy, source, BCB_OF_PAYLOAD, BIB_OF_PAYLOAD, CIPHERTEXT, PAYLOAD,
	};
	use crate::bundle::security::{BcbAesGcm, BibHmacSha2, ContextKeys, KeyRing};
	use crate::tb_cases;

	/// A bundle from `ipn:11.1`.
	const ANOTHER: RawPrimary = RawPrimary { source: "ipn:11.1", report_to: "dtn:none", ..RawPrimary::DATA };

	/// A demand for encryption, and another one for the bundles of [`source`].
	fn with_a_source() -> RulePolicy {
		RulePolicy::new()
			.with_demand(Demand::confidentiality())
			.with_source_demand(source(), Demand::integrity())
	}

	tb_cases! {
		fn each_call_sets_the_common_demands(
			(policy, demands): (RulePolicy, &[Demand])
		) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(ANOTHER, &[RawBlock::PAYLOAD]))?;
			assert_eq!(&*policy.demands(&bundle, &Arrival::Link), demands);
			Ok(())
		}
		cases {
			of_a_new_policy => (RulePolicy::new(), &[Demand::integrity()]),
			of_a_default_policy => (RulePolicy::default(), &[Demand::integrity()]),
			of_a_new_policy_with_a_source_demand => (
				RulePolicy::new().with_source_demand(source(), Demand::confidentiality()),
				&[Demand::integrity()],
			),
			with_one_demand => (
				RulePolicy::new().with_demand(Demand::confidentiality()),
				&[Demand::confidentiality()],
			),
			with_two_demands => (
				RulePolicy::new().with_demand(Demand::confidentiality()).with_demand(Demand::integrity()),
				&[Demand::confidentiality(), Demand::integrity()],
			),
			without_demand => (RulePolicy::new().without_demand(), &[]),
			without_demand_after_one => (
				RulePolicy::new().with_demand(Demand::confidentiality()).without_demand(),
				&[],
			),
			with_a_demand_after_none => (
				RulePolicy::new().without_demand().with_demand(Demand::confidentiality()),
				&[Demand::confidentiality()],
			),
		}
	}

	tb_cases! {
		fn a_source_with_its_own_demands_takes_no_common_ones(
			(primary, policy, demands): (RawPrimary, RulePolicy, &[Demand])
		) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(primary, &[RawBlock::PAYLOAD]))?;
			assert_eq!(&*policy.demands(&bundle, &Arrival::Link), demands);
			Ok(())
		}
		cases {
			and_its_bundle_has_its_own => (RawPrimary::DATA, with_a_source(), &[Demand::integrity()]),
			and_two_calls_for_it_join => (
				RawPrimary::DATA,
				with_a_source().with_source_demand(source(), Demand::integrity().with_target(0)),
				&[Demand::integrity(), Demand::integrity().with_target(0)],
			),
			and_a_policy_without_demand_keeps_them => (
				RawPrimary::DATA,
				with_a_source().without_demand(),
				&[Demand::integrity()],
			),
			and_another_source_has_the_common_ones => (ANOTHER, with_a_source(), &[Demand::confidentiality()]),
			and_an_anonymous_bundle_has_the_common_ones => (
				RawPrimary { source: "dtn:none", flags: flag::MUST_NOT_FRAGMENT, ..RawPrimary::DATA },
				with_a_source(),
				&[Demand::confidentiality()],
			),
			and_a_bundle_to_it_has_the_common_ones => (
				RawPrimary { destination: "ipn:10.1", ..ANOTHER },
				with_a_source(),
				&[Demand::confidentiality()],
			),
			and_a_bundle_that_reports_to_it_has_the_common_ones => (
				RawPrimary { report_to: "ipn:10.1", ..ANOTHER },
				with_a_source(),
				&[Demand::confidentiality()],
			),
		}
	}

	#[test]
	fn a_demand_gives_its_service_and_its_target() {
		let demand = Demand::confidentiality().with_target(9);
		assert_eq!(demand.service(), SecurityService::Confidentiality);
		assert_eq!(demand.target(), 9);
		assert_eq!(Demand::integrity().target(), 1);

		#[cfg(feature = "signature")]
		assert_eq!(Demand::signature().service(), SecurityService::Integrity);
	}

	#[test]
	fn a_policy_gives_its_contexts_by_their_identifiers() -> Result<(), SecurityRefusal> {
		let policy = policy(RulePolicy::new().without_demand(), keys()?);
		let integrity = policy.integrity_context(ContextId::BIB_HMAC_SHA2).map(IntegrityContext::id);
		let confidentiality = policy
			.confidentiality_context(ContextId::BCB_AES_GCM)
			.map(ConfidentialityContext::id);
		assert_eq!(integrity, Some(ContextId::BIB_HMAC_SHA2));
		assert_eq!(confidentiality, Some(ContextId::BCB_AES_GCM));
		assert!(policy.integrity_context(ContextId::BCB_AES_GCM).is_none());
		assert!(policy.confidentiality_context(ContextId::BIB_HMAC_SHA2).is_none());
		Ok(())
	}

	/// The second pair of contexts has the keys, and the first has none.
	#[tokio::test]
	async fn a_context_replaces_one_with_the_same_identifier() -> Result<(), SecurityRefusal> {
		let keys: Arc<dyn ContextKeys> = Arc::new(keys()?);
		let policy = policy(RulePolicy::new().without_demand(), KeyRing::default())
			.with_integrity_context(BibHmacSha2::new(Arc::clone(&keys)))
			.with_confidentiality_context(BcbAesGcm::new(keys));

		let signed = decode(raw_bundle(RawPrimary::DATA, &[BIB_OF_PAYLOAD, PAYLOAD]))?;
		let sealed = decode(raw_bundle(RawPrimary::DATA, &[BCB_OF_PAYLOAD, CIPHERTEXT]))?;
		assert_eq!(signed.admit(&policy, Arrival::Link).await?.verified().len(), 1);
		assert_eq!(sealed.admit(&policy, Arrival::Link).await?.verified().len(), 1);
		Ok(())
	}

	/// The first policy has no key, and its clone takes the context that has
	/// them.
	#[tokio::test]
	async fn a_clone_takes_new_keys_and_keeps_the_demands() -> Result<(), SecurityRefusal> {
		let keyless = policy(with_a_source(), KeyRing::default());
		let with_keys = keyless.clone().with_integrity_context(BibHmacSha2::new(Arc::new(keys()?)));

		let octets = raw_bundle(RawPrimary::DATA, &[BIB_OF_PAYLOAD, PAYLOAD]);
		assert!(decode(octets.clone())?.admit(&with_keys, Arrival::Link).await.is_ok());
		assert!(decode(octets)?.admit(&keyless, Arrival::Link).await.is_err());

		let unsigned = decode(raw_bundle(RawPrimary::DATA, &[PAYLOAD]))?;
		assert!(unsigned.admit(&with_keys, Arrival::Link).await.is_err());
		Ok(())
	}

	#[test]
	fn the_debug_text_of_a_policy_has_its_demands_and_contexts() -> Result<(), SecurityRefusal> {
		let with_sources = with_a_source().with_source_demand(gateway(), Demand::integrity().with_target(9));
		let text = format!("{:?}", policy(with_sources, keys()?));
		assert!(text.contains("common: [Demand { proof: Confidentiality, target: 1"));
		assert!(text.contains("Demand { proof: Integrity, target: 9"));
		assert!(text.contains("integrity: [ContextId(1)], confidentiality: [ContextId(2)]"));
		Ok(())
	}
}
