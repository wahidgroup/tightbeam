//! The admission of a bundle, and the bundle that a node admitted.
//!
//! # Sources
//!
//! - RFC 9172 §5.1, the bundle that a node receives:
//!   <https://datatracker.ietf.org/doc/html/rfc9172#section-5.1>
//! - RFC 9758 §5.4, the LocalNode: <https://datatracker.ietf.org/doc/html/rfc9758#section-5.4>

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
#[cfg(feature = "std")]
use std::collections::BTreeMap;

use core::fmt;

use crate::bundle::block::{Plaintexts, PAYLOAD_NUMBER, PRIMARY_NUMBER};
use crate::bundle::cbor::Writer;
use crate::bundle::octets::HeldOctets;
use crate::bundle::security::{
	Arrival, Coverage, Demand, SecurityOperation, SecurityPolicy, SecurityRefusal, SecurityScope, SecurityService,
};
use crate::bundle::{Bundle, BundleRefusal, ExtensionBlock, NodeId, Preamble};

#[cfg(feature = "signature")]
use crate::bundle::security::source::{BlockProof, FrameProof};
#[cfg(feature = "signature")]
use crate::bundle::security::SourceCheck;

/// What a claim offers as the proof of its target, or what a demand asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum ProofKind {
	/// An operation of a Block Integrity Block.
	Integrity,
	/// An operation of a Block Confidentiality Block.
	Confidentiality,
	/// The signature of a frame, under the certificate of its signer.
	#[cfg(feature = "signature")]
	Signature,
}

impl ProofKind {
	const fn of(service: SecurityService) -> Self {
		match service {
			SecurityService::Integrity => Self::Integrity,
			SecurityService::Confidentiality => Self::Confidentiality,
		}
	}

	/// The service that the proof gives its target.
	pub(super) const fn service(self) -> SecurityService {
		match self {
			Self::Integrity => SecurityService::Integrity,
			Self::Confidentiality => SecurityService::Confidentiality,
			#[cfg(feature = "signature")]
			Self::Signature => SecurityService::Integrity,
		}
	}
}

/// What a security block says about one of its operations, or what a frame says
/// about its signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Claim {
	pub(super) kind: ProofKind,
	pub(super) target: u64,
	pub(super) source: NodeId,
}

impl Claim {
	/// The claim of `source` that the signature of a frame in the payload
	/// makes.
	#[cfg(feature = "signature")]
	const fn of_frame(source: NodeId) -> Self {
		Self { kind: ProofKind::Signature, target: PAYLOAD_NUMBER, source }
	}

	/// The refusal of a bundle that needs the operation, at a node with no
	/// context or no key for it.
	pub(super) const fn unchecked(&self) -> SecurityRefusal {
		SecurityRefusal::UncheckedOperation { service: self.kind.service(), target: self.target }
	}

	/// Whether the claim is about `operation`. A service applies once to each
	/// target of a bundle (RFC 9172 §3.2).
	fn names(&self, operation: &SecurityOperation<'_>) -> bool {
		(self.kind, self.target) == (ProofKind::of(operation.service()), operation.target())
	}
}

impl From<&SecurityOperation<'_>> for Claim {
	fn from(operation: &SecurityOperation<'_>) -> Self {
		Self {
			kind: ProofKind::of(operation.service()),
			target: operation.target(),
			source: operation.source().clone(),
		}
	}
}

/// A security operation that this node verified.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedOperation {
	claim: Claim,
	coverage: Coverage,
}

impl VerifiedOperation {
	/// The service that the operation applies.
	#[must_use]
	pub const fn service(&self) -> SecurityService {
		self.claim.kind.service()
	}

	/// The number of the block that the operation targets.
	#[must_use]
	pub const fn target(&self) -> u64 {
		self.claim.target
	}

	/// The node that added the operation, which its key or its tag proves.
	#[must_use]
	pub const fn source(&self) -> &NodeId {
		&self.claim.source
	}

	/// The claim that the check proved.
	pub(super) const fn claim(&self) -> &Claim {
		&self.claim
	}

	/// How far the operation binds its target.
	#[must_use]
	pub const fn coverage(&self) -> Coverage {
		self.coverage
	}
}

/// What this node does with a bundle that passes its checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Handling {
	/// The node stores the bundle or sends it on, from [`Bundle::admit`].
	Hold,
	/// An application gets the payload, from [`Bundle::open`].
	Deliver,
}

/// What one call found about the operations of a bundle.
#[derive(Debug, Default)]
struct Proofs {
	verified: Vec<VerifiedOperation>,
	/// The claims that this node cannot check.
	unchecked: Vec<Claim>,
	/// What proves the source. A frame stays apart from `verified`, so it
	/// never stands for the check of a block.
	#[cfg(feature = "signature")]
	source: SourceCheck,
}

impl Proofs {
	/// The proofs that hold in a later call, whose policy can have more keys.
	fn into_verified(self) -> Self {
		Self { unchecked: Vec::new(), ..self }
	}

	/// Whether one of the proofs meets `demand` in a bundle from the node
	/// `sender`.
	fn meet(&self, demand: &Demand, sender: Option<&NodeId>) -> bool {
		#[cfg(feature = "signature")]
		if matches!(self.source, SourceCheck::Frame(_)) {
			let claim = sender.cloned().map(Claim::of_frame);
			if claim.is_some_and(|claim| demand.is_for(sender, &claim)) {
				return true;
			}
		}

		demand.is_met(sender, &self.verified)
	}

	/// What the security operations say about the node `sender` of the bundle
	/// source.
	#[cfg(feature = "signature")]
	fn by_block(&self, sender: Option<&NodeId>) -> BlockProof {
		let of_source = Demand::integrity();
		if of_source.is_met(sender, &self.verified) {
			BlockProof::Verified
		} else if self.unchecked.iter().any(|claim| of_source.is_for(sender, claim)) {
			BlockProof::Unchecked
		} else {
			BlockProof::Absent
		}
	}

	/// These proofs with the check of the source of `bundle`.
	#[cfg(feature = "signature")]
	fn with_source(
		mut self,
		bundle: &Bundle,
		policy: &(impl SecurityPolicy + ?Sized),
		handling: Handling,
	) -> Result<Self, SecurityRefusal> {
		if matches!(self.source, SourceCheck::Frame(_)) {
			return Ok(self);
		}

		let sender = bundle.source().node();
		let by_block = self.by_block(sender.as_ref());
		let by_frame = bundle.check_frame(policy.frame_trust())?;
		if by_frame == FrameProof::Unchecked {
			self.unchecked.extend(sender.map(Claim::of_frame));
		}

		self.source = by_block.with_frame(by_frame, handling)?;
		Ok(self)
	}

	/// Whether this node verified `operation`.
	fn has(&self, operation: &SecurityOperation<'_>) -> bool {
		self.verified.iter().any(|proof| proof.claim.names(operation))
	}

	/// Whether this node looked for the key of `operation` before.
	fn knows(&self, operation: &SecurityOperation<'_>) -> bool {
		self.has(operation) || self.unchecked.iter().any(|claim| claim.names(operation))
	}

	/// Adds the answer of a context about `operation`, which is `None` when
	/// this node has no context or no key for it.
	fn add(&mut self, operation: &SecurityOperation<'_>, answer: Option<Coverage>) {
		let claim = Claim::from(operation);
		match answer {
			Some(coverage) if !self.has(operation) => self.verified.push(VerifiedOperation { claim, coverage }),
			Some(_) => {}
			None => self.unchecked.push(claim),
		}
	}

	/// The operation that keeps the payload encrypted at this node.
	fn sealed_payload(&self) -> Option<&Claim> {
		let mut unchecked = self.unchecked.iter();
		unchecked.find(|claim| claim.kind == ProofKind::Confidentiality && claim.target == PAYLOAD_NUMBER)
	}
}

/// A bundle that [`Bundle::admit`], [`Bundle::with_integrity`], or
/// [`Bundle::with_confidentiality`] refused, with the reason.
#[derive(Debug)]
pub struct RefusedBundle {
	refusal: SecurityRefusal,
	bundle: Box<Bundle>,
}

impl RefusedBundle {
	pub(super) fn new(refusal: SecurityRefusal, bundle: Bundle) -> Self {
		Self { refusal, bundle: Box::new(bundle) }
	}

	/// Why the node refuses the bundle.
	#[must_use]
	pub const fn refusal(&self) -> SecurityRefusal {
		self.refusal
	}

	/// The bundle as it was before the call, which a node can send, keep apart,
	/// or report on.
	#[must_use]
	pub fn into_bundle(self) -> Bundle {
		*self.bundle
	}
}

impl fmt::Display for RefusedBundle {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		self.refusal.fmt(f)
	}
}

impl core::error::Error for RefusedBundle {}

impl From<RefusedBundle> for SecurityRefusal {
	fn from(refused: RefusedBundle) -> Self {
		refused.refusal
	}
}

/// A bundle that met each demand of a [`SecurityPolicy`], from
/// [`Bundle::admit`], [`Bundle::open`], or [`Admitted::open`].
#[derive(Debug)]
#[must_use]
pub struct Admitted {
	bundle: Bundle,
	arrival: Arrival,
	proofs: Proofs,
}

impl Bundle {
	/// Decrypts the bundle at its destination (RFC 9172 §5.1.1), and holds it
	/// to the demands of `policy`.
	///
	/// The steps run in this order, and the policy can skip none of them:
	///
	/// 1. A bundle of another node names no LocalNode endpoint (RFC 9758 §5.4).
	/// 2. Each operation whose context and key this node has is checked, in the
	///    order of the blocks. One that encrypts the payload decrypts it in the
	///    buffer that holds it, and an extension block is decrypted apart.
	/// 3. Each signature that step 2 decrypted is checked.
	/// 4. With the feature `signature`, a frame in the payload that is signed
	///    for a bundle is checked against this one. The frame of another bundle
	///    passes under an operation of the source that this node verified.
	/// 5. The operations that match, and that frame, meet each demand.
	///
	/// - A bundle in the clear passes step 2 as it is, so one call receives each bundle.
	/// - An encrypted extension block that this node has no key for leaves the
	///   bundle, with each operation on it.
	/// - A signature stays in the bundle, and RFC 9172 §5.1.2 has a destination
	///   remove it. An application therefore gets the payload, and no block.
	///
	/// A relay or a store calls [`Self::admit`], which leaves the bundle as it
	/// arrived. So does a node that keeps a refused bundle, or reports on one.
	///
	/// # Errors
	///
	/// A refusal ends the bundle, because its payload can be plaintext by then.
	/// The outage of a key provider is one, so a node with such a key keeps the
	/// octets that arrived until the call returns.
	///
	/// - [`SecurityRefusal::UncheckedOperation`] -- this node cannot decrypt
	///   the payload, and no check of step 2 fails.
	/// - [`SecurityRefusal::FailedCheck`] -- a tag does not match, the tag of an extension block included.
	/// - [`SecurityRefusal::Fragment`] -- a bundle with an
	///   [`extent`](Self::extent) is encrypted, or has to meet a demand.
	/// - [`SecurityRefusal::Bundle`] -- a decrypted block breaks a rule of the format.
	/// - The refusals of [`Self::admit`].
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{
	///     Arrival, BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy, SecurityRefusal,
	/// };
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # let mut keys = KeyRing::default();
	/// # let key = ConfidentialityKey::wrapping([0x42; 32])?;
	/// # keys.add_confidentiality_key("ipn:10.0".parse()?, Destinations::Each, key)?;
	/// # let context = BcbAesGcm::new(Arc::new(keys));
	/// # tightbeam::runtime::rt::block_on(async {
	/// # let arrived = BundleBuilder::new("ipn:20.1".parse()?, birth)
	/// #     .with_source("ipn:10.1".parse()?)
	/// #     .with_confidentiality(&context)
	/// #     .build(Lifetime::from_millis(3_600_000), b"telemetry")
	/// #     .await?;
	///
	/// let policy = RulePolicy::new()
	///     .with_demand(Demand::confidentiality())
	///     .with_confidentiality_context(context);
	///
	/// let opened = arrived.open(&policy, Arrival::Link).await?;
	/// assert_eq!(opened.bundle().payload(), b"telemetry");
	/// # Ok::<(), SecurityRefusal>(())
	/// # })?;
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	pub async fn open(
		self,
		policy: &(impl SecurityPolicy + ?Sized),
		arrival: Arrival,
	) -> Result<Admitted, SecurityRefusal> {
		self.release(policy, arrival, Proofs::default()).await
	}

	/// Holds the bundle to the demands of `policy`, and leaves it as it
	/// arrived.
	///
	/// The steps are the ones of [`Self::open`] with no decryption:
	///
	/// - An operation that this node cannot check stays in the bundle, and meets no demand.
	/// - The frame of another bundle passes under such an operation of the
	///   source, and in a payload that a block calls encrypted.
	///   [`Admitted::open`] refuses it, unless it verifies an operation of the source.
	/// - No operation of a bundle with an [`extent`](Self::extent) is checked,
	///   so a signature there lets no frame of another bundle pass.
	///
	/// # Errors
	///
	/// [`RefusedBundle::into_bundle`] gives the bundle back as it was.
	///
	/// - [`SecurityRefusal::Bundle`] -- a bundle of another node names a LocalNode endpoint.
	/// - [`SecurityRefusal::MissingOperation`] -- the bundle has no operation
	///   that meets a demand. A signature that is still encrypted meets none.
	/// - [`SecurityRefusal::UncheckedOperation`] -- this node cannot check the demanded operation.
	/// - [`SecurityRefusal::Fragment`] -- the policy has a demand on a bundle with an extent.
	/// - [`SecurityRefusal::KeyProvider`] -- the provider of a key gave no
	///   answer, and a later call can admit the bundle.
	/// - Each other refusal says which check an operation or a signed frame fails.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{
	///     Arrival, BibHmacSha2, Demand, Destinations, IntegrityKey, KeyRing, RulePolicy, SecurityRefusal,
	/// };
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # let hour = Lifetime::from_millis(3_600_000);
	/// # let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?);
	///
	/// let mut keys = KeyRing::default();
	/// keys.add_integrity_key("ipn:10.0".parse()?, Destinations::Each, IntegrityKey::shared([0x42; 48])?)?;
	/// let context = BibHmacSha2::new(Arc::new(keys));
	///
	/// # tightbeam::runtime::rt::block_on(async {
	/// let plain = builder.clone().build(hour, b"telemetry")?;
	/// let signed = builder.with_integrity(&context).build(hour, b"telemetry").await?;
	///
	/// let policy = RulePolicy::new()
	///     .with_demand(Demand::integrity())
	///     .with_integrity_context(context);
	/// let admitted = signed.admit(&policy, Arrival::Link).await?;
	/// assert_eq!(admitted.bundle().payload(), b"telemetry");
	///
	/// let refused = plain.admit(&policy, Arrival::Link).await.err();
	/// assert!(matches!(
	///     refused.map(|refused| refused.refusal()),
	///     Some(SecurityRefusal::MissingOperation { target: 1, .. })
	/// ));
	/// # Ok::<(), SecurityRefusal>(())
	/// # })?;
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	pub async fn admit(
		self,
		policy: &(impl SecurityPolicy + ?Sized),
		arrival: Arrival,
	) -> Result<Admitted, RefusedBundle> {
		match self.inspect(policy, &arrival, Proofs::default(), Handling::Hold).await {
			Ok(proofs) => Ok(Admitted { bundle: self, arrival, proofs }),
			Err(refusal) => Err(RefusedBundle::new(refusal, self)),
		}
	}

	/// Runs the steps of [`Self::open`]. An admission before this call can have
	/// some `proofs`.
	async fn release(
		self,
		policy: &(impl SecurityPolicy + ?Sized),
		arrival: Arrival,
		proofs: Proofs,
	) -> Result<Admitted, SecurityRefusal> {
		self.check_endpoints(&arrival)?;

		let is_encrypted = self.security_operations().any(|operation| operation.encrypts());
		let (bundle, proofs) = if is_encrypted {
			self.decrypt(policy, proofs).await?
		} else {
			(self, proofs)
		};

		let proofs = bundle.inspect(policy, &arrival, proofs, Handling::Deliver).await?;
		Ok(Admitted { bundle, arrival, proofs })
	}

	/// Refuses a LocalNode endpoint in a bundle of another node (RFC 9758
	/// §5.4).
	fn check_endpoints(&self, arrival: &Arrival) -> Result<(), BundleRefusal> {
		let previous = self.preamble.extensions.previous_node();
		let names_local_node = self.names_local_node() || previous.is_some_and(NodeId::is_local_node);
		if names_local_node && *arrival != Arrival::Local {
			return Err(BundleRefusal::LocalNode);
		}

		Ok(())
	}

	/// Holds the bundle to the demands of `policy`, and returns `proofs` with
	/// each other operation.
	#[cfg_attr(not(feature = "signature"), allow(unused_variables))]
	async fn inspect(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		arrival: &Arrival,
		proofs: Proofs,
		handling: Handling,
	) -> Result<Proofs, SecurityRefusal> {
		// A block that was encrypted can name an endpoint too.
		self.check_endpoints(arrival)?;

		let demands = policy.demands(self, arrival);
		let has_extent = self.extent().is_some();
		if has_extent && !demands.is_empty() {
			return Err(SecurityRefusal::Fragment);
		}

		let proofs = if has_extent {
			proofs
		} else {
			let blocks = Blocks::new(&self.preamble, self.octets.head())?;
			blocks.verify(policy, self.payload(), proofs).await?
		};

		#[cfg(feature = "signature")]
		let proofs = proofs.with_source(self, policy, handling)?;

		let sender = self.source().node();
		let is_unmet = |demand: &&Demand| !proofs.meet(demand, sender.as_ref());
		match demands.iter().find(is_unmet) {
			Some(demand) => Err(demand.refusal(sender.as_ref(), &proofs.unchecked)),
			None => Ok(proofs),
		}
	}

	/// The bundle with the plaintext of each block that `policy` can decrypt,
	/// and `proofs` with each operation of the bundle that arrived.
	async fn decrypt(
		self,
		policy: &(impl SecurityPolicy + ?Sized),
		proofs: Proofs,
	) -> Result<(Self, Proofs), SecurityRefusal> {
		if self.extent().is_some() {
			return Err(SecurityRefusal::Fragment);
		}

		let Self { mut octets, preamble } = self;
		let (head, payload) = octets.split_mut();
		let blocks = Blocks::new(&preamble, head)?;
		let (opened, mut proofs) = blocks.open(policy, payload, proofs).await?;
		let opened = opened.write(&preamble, octets)?;
		proofs.verified.retain(|proof| opened.has_block(proof.target()));
		Ok((opened, proofs))
	}

	fn has_block(&self, number: u64) -> bool {
		let is_required = matches!(number, PRIMARY_NUMBER | PAYLOAD_NUMBER);
		is_required || self.extension_blocks().any(|block| block.number() == number)
	}
}

impl Admitted {
	/// The bundle, which is still encrypted when a security operation encrypts
	/// it.
	#[must_use]
	pub const fn bundle(&self) -> &Bundle {
		&self.bundle
	}

	/// The bundle, without the proof of its admission.
	#[must_use]
	pub fn into_bundle(self) -> Bundle {
		self.bundle
	}

	/// How the bundle came to this node.
	#[must_use]
	pub const fn arrival(&self) -> &Arrival {
		&self.arrival
	}

	/// The security operations that this node verified on the blocks that the
	/// bundle still has, the ones that [`Self::open`] ended included.
	#[must_use]
	pub fn verified(&self) -> &[VerifiedOperation] {
		&self.proofs.verified
	}

	/// How this node checked that the source of the bundle made its payload.
	///
	/// Under [`Demand::signature`], the result is [`SourceCheck::Frame`]. Under
	/// each other policy, an application reads it before it acts on a frame,
	/// because a policy with no demand also admits a bundle that nobody signed.
	#[cfg(feature = "signature")]
	#[must_use]
	pub const fn source_check(&self) -> &SourceCheck {
		&self.proofs.source
	}

	/// Whether a verified operation meets `demand`. A signature that is still
	/// encrypted meets none until [`Self::open`] decrypts it.
	#[must_use]
	pub fn meets(&self, demand: &Demand) -> bool {
		self.proofs.meet(demand, self.bundle.source().node().as_ref())
	}

	/// Decrypts the bundle at its destination, and holds it to the demands of
	/// `policy`, as [`Bundle::open`] does.
	///
	/// A signature that this node verified before is not checked again, also
	/// when its key is gone. A node that bars a key therefore admits its stored
	/// bundles again, from [`Self::into_bundle`].
	///
	/// # Errors
	///
	/// A refusal ends the bundle. A node that reports it makes the
	/// [`StatusReport`] of [`Self::bundle`] and copies its
	/// [`Bundle::report_to`] before this call.
	///
	/// - The refusals of [`Bundle::open`].
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{
	///     Arrival, BcbAesGcm, ConfidentialityKey, Demand, Destinations, KeyRing, RulePolicy, SecurityRefusal,
	/// };
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # let mut keys = KeyRing::default();
	/// # let key = ConfidentialityKey::wrapping([0x42; 32])?;
	/// # keys.add_confidentiality_key("ipn:10.0".parse()?, Destinations::Each, key)?;
	/// # let context = BcbAesGcm::new(Arc::new(keys));
	/// # tightbeam::runtime::rt::block_on(async {
	/// # let arrived = BundleBuilder::new("ipn:20.1".parse()?, birth)
	/// #     .with_source("ipn:10.1".parse()?)
	/// #     .with_confidentiality(&context)
	/// #     .build(Lifetime::from_millis(3_600_000), b"telemetry")
	/// #     .await?;
	///
	/// let policy = RulePolicy::new()
	///     .with_demand(Demand::confidentiality())
	///     .with_confidentiality_context(context);
	///
	/// let admitted = arrived.admit(&policy, Arrival::Link).await?;
	/// assert!(admitted.bundle().has_encrypted_payload());
	///
	/// let opened = admitted.open(&policy).await?;
	/// assert_eq!(opened.bundle().payload(), b"telemetry");
	/// # Ok::<(), SecurityRefusal>(())
	/// # })?;
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	///
	/// [`StatusReport`]: crate::bundle::StatusReport
	pub async fn open(self, policy: &(impl SecurityPolicy + ?Sized)) -> Result<Self, SecurityRefusal> {
		let Self { bundle, arrival, proofs } = self;
		bundle.release(policy, arrival, proofs.into_verified()).await
	}
}

/// What a node decrypted in a bundle.
struct Opened {
	/// The count of octets of the decrypted payload, or `None` for a payload
	/// that was in the clear.
	payload_len: Option<usize>,
	/// The plaintext of each encrypted extension block.
	blocks: Plaintexts,
}

impl Opened {
	/// The bundle of `preamble` and `octets` with the plaintext in place of
	/// each ciphertext, and with no Block Confidentiality Block.
	fn write(&self, preamble: &Preamble, octets: HeldOctets) -> Result<Bundle, BundleRefusal> {
		let arrived = octets.head();
		let checksum = preamble.primary.block_checksum();

		let mut head = Writer::default();
		head.encoded(preamble.primary_head.of(arrived));
		preamble.extensions.write_opened(&mut head, arrived, &self.blocks, checksum)?;

		let header = preamble.payload_header;
		let payload = octets.into_payload();
		match self.payload_len {
			Some(len) => Bundle::made(head, &header.with_checksum(checksum), payload.first(len)),
			None => Bundle::made(head, &header, payload),
		}
	}
}

/// The blocks of a bundle, as its security operations take them.
pub(super) struct Blocks<'a> {
	preamble: &'a Preamble,
	/// The octets before the payload.
	head: &'a [u8],
	/// The primary block in its canonical form.
	primary: Vec<u8>,
	extensions: BTreeMap<u64, ExtensionBlock<'a>>,
}

impl<'a> Blocks<'a> {
	pub(super) fn new(preamble: &'a Preamble, head: &'a [u8]) -> Result<Self, BundleRefusal> {
		let primary = preamble.canonical_primary(head)?;
		let views = preamble.extensions.views(head);
		let extensions = views.map(|block| (block.number(), block)).collect();
		Ok(Self { preamble, head, primary, extensions })
	}

	/// What `operation` covers beside the content of its target.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::UnknownTarget`] -- the bundle has no such block.
	pub(super) fn scope<'s>(&'s self, operation: &SecurityOperation<'s>) -> Result<SecurityScope<'s>, BundleRefusal> {
		let target = match operation.target() {
			PRIMARY_NUMBER => None,
			PAYLOAD_NUMBER => Some(self.preamble.payload_header.canonical()),
			number => {
				let block = self.extensions.get(&number).ok_or(BundleRefusal::UnknownTarget(number))?;
				Some(block.header.canonical())
			}
		};
		Ok(SecurityScope {
			source: operation.source(),
			destination: self.preamble.primary.destination(),
			primary: &self.primary,
			target,
			security: operation.canonical_header(),
		})
	}

	/// The content of the block `number`, or `payload` for the payload block.
	pub(super) fn content<'s>(&'s self, number: u64, payload: &'s [u8]) -> &'s [u8] {
		match number {
			PRIMARY_NUMBER => &self.primary,
			PAYLOAD_NUMBER => payload,
			number => self.extensions.get(&number).map_or(&[], ExtensionBlock::data),
		}
	}

	/// Checks each operation that `proofs` does not have, and returns `proofs`
	/// with it.
	async fn verify(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		payload: &[u8],
		mut proofs: Proofs,
	) -> Result<Proofs, SecurityRefusal> {
		for operation in self.preamble.extensions.operations(self.head) {
			self.check(policy, &operation, payload, &mut proofs).await?;
		}

		Ok(proofs)
	}

	/// Checks `operation`, unless `proofs` has it, and leaves its target as it
	/// is.
	async fn check(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		operation: &SecurityOperation<'_>,
		payload: &[u8],
		proofs: &mut Proofs,
	) -> Result<(), SecurityRefusal> {
		if proofs.knows(operation) {
			return Ok(());
		}

		let scope = self.scope(operation)?;
		let content = self.content(operation.target(), payload);
		let answer = operation.verify(policy, &scope, content).await?;
		proofs.add(operation, answer);
		Ok(())
	}

	/// Checks each operation as [`Self::verify`] does, and decrypts what it
	/// can: `payload` in place, and each extension block into a buffer of its
	/// own.
	///
	/// A payload that stays encrypted refuses the bundle after the last check,
	/// so no false tag of the bundle that arrived hides behind it. A signature
	/// that this node decrypted stays unchecked then.
	async fn open(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		payload: &mut [u8],
		mut proofs: Proofs,
	) -> Result<(Opened, Proofs), SecurityRefusal> {
		let mut opened = Opened { payload_len: None, blocks: Plaintexts::default() };
		for operation in self.preamble.extensions.operations(self.head) {
			if !operation.encrypts() {
				self.check(policy, &operation, payload, &mut proofs).await?;
				continue;
			}

			let scope = self.scope(&operation)?;
			let number = operation.target();
			if number == PAYLOAD_NUMBER {
				let plaintext = operation.open(policy, &scope, payload).await?;
				proofs.add(&operation, plaintext.map(|(_, coverage)| coverage));
				opened.payload_len = plaintext.map(|(len, _)| len);
				continue;
			}

			let mut content = self.content(number, &[]).to_vec();
			let plaintext = operation.open(policy, &scope, &mut content).await?;

			proofs.add(&operation, plaintext.map(|(_, coverage)| coverage));

			let plaintext = plaintext.map(|(len, _)| {
				content.truncate(len);
				content
			});

			opened.blocks.insert(number, plaintext);
		}

		match proofs.sealed_payload() {
			Some(claim) => Err(claim.unchecked()),
			None => Ok((opened, proofs)),
		}
	}
}

#[cfg(test)]
mod tests {
	use core::sync::atomic::{AtomicUsize, Ordering};
	use core::time::Duration;

	use super::*;
	use crate::bundle::fixtures::{decode, flag, node, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::{
		gateway, keys, policy, source, KeyModule, AES_KEY, AGE, BCB_OF_AGE, BCB_OF_PAYLOAD, BIB_OF_PAYLOAD,
		BIB_OF_PRIMARY, CIPHERTEXT, ENCRYPTED_AGE, ENCRYPTED_BIB_OF_PAYLOAD, GATEWAY_BCB_OF_BIB,
		GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT, GATEWAY_KEY, HMAC_KEY, PAYLOAD,
	};
	use crate::bundle::security::{
		BcbAesGcm, BibHmacSha2, ConfidentialityContext, ConfidentialityKey, ContextId, ContextKeys, Destinations,
		IntegrityContext, IntegrityKey, KeyRing, RulePolicy,
	};
	use crate::bundle::{Checksum, EndpointId};
	use crate::crypto::key::KeyError;
	use crate::tb_cases;
	use crate::testing::vectors::{rfc9173, unhex};

	#[cfg(not(feature = "std"))]
	use alloc::{borrow::Cow, sync::Arc};
	#[cfg(feature = "std")]
	use std::{borrow::Cow, sync::Arc};

	const DATA: RawPrimary = RawPrimary::DATA;
	const FRAGMENT: RawPrimary = RawPrimary { flags: flag::IS_FRAGMENT, fragment: Some((96, 200)), ..DATA };

	/// A bundle that a node on the way joined from its fragments.
	const JOINED: RawPrimary = RawPrimary { fragment: Some((0, 4)), ..FRAGMENT };

	/// A signature of the source on the payload, whose tag leaves out the
	/// primary block and each header.
	const BIB_OF_PAYLOAD_ALONE: RawBlock = RawBlock {
		data:
			"810101018202820a0082820106820300818182015830b446776b137efd53f221b51c1f42d9b65992d0ae0b28d3c07c7a5b9fca31\
			e511fcccdf03b40a3a791020b2280421c902",
		..BIB_OF_PAYLOAD
	};

	/// Encryption of the payload by the source, whose tag leaves out the
	/// primary block and each header.
	const BCB_OF_PAYLOAD_ALONE: RawBlock = RawBlock {
		data:
			"810102018202820a008382014c000102030405060708090a0b8202038204008181820150667546fd59fd1a6eecbb50c7131e3e75",
		..BCB_OF_PAYLOAD
	};

	/// The same for the age.
	const BCB_OF_AGE_ALONE: RawBlock = RawBlock {
		data:
			"810302018202820a008382014c18191a1b1c1d1e1f2021222382020382040081818201503259b1f9092a2b8df5cd2bfa850deb29",
		..BCB_OF_AGE
	};

	/// The age that [`BIB_OF_BOTH`] covers, encrypted by the gateway.
	const GATEWAY_BCB_OF_AGE: RawBlock = RawBlock {
		data:
			"810302018202820f008382014c18191a1b1c1d1e1f20212223820203820407818182015057f0789e689f9b81bd528df64c1ca88b",
		..BCB_OF_AGE
	};

	const GATEWAY_CIPHERTEXT_OF_AGE: RawBlock = RawBlock { data: "8bd0d9", ..ENCRYPTED_AGE };
	const ANOTHER_CIPHERTEXT_OF_AGE: RawBlock = RawBlock { data: "8bd0d8", ..ENCRYPTED_AGE };

	/// The operations of the source that sign the payload and the age, which
	/// the gateway encrypts.
	const GATEWAY_BCB_OF_BOTH: RawBlock = RawBlock {
		data:
			"810502018202820f008382014c000102030405060708090a0b8202038204078181820150f3390ed9a8332b37b6b0ed03bcc8331d",
		..GATEWAY_BCB_OF_BIB
	};
	const ENCRYPTED_BIB_OF_BOTH: RawBlock = RawBlock {
		data:
			"c13569170c51450bf13f066da4f42e122e66f35fc9f6102af3510e9e18301d0dabada5262e47c3fe278ef5a125aa66c3e2cbd08d\
			985b422448f5a33993507824d9c383b9694b54cb4ef17391201af61d233f026a20c539307b72df0daaa08969b8dae17fa4dd51af\
			afba82250028cc960629eedffc8e18806e3a1e66",
		..ENCRYPTED_BIB_OF_PAYLOAD
	};

	/// The same operations with the age ahead of the payload.
	const GATEWAY_BCB_OF_BOTH_FROM_THE_AGE: RawBlock = RawBlock {
		data:
			"810502018202820f008382014c000102030405060708090a0b820203820407818182015044ef06b6d426c54b89ecabfaff83db4b",
		..GATEWAY_BCB_OF_BIB
	};
	const ENCRYPTED_BIB_OF_BOTH_FROM_THE_AGE: RawBlock = RawBlock {
		data:
			"c1376b170c51450bf13f066da4f42e122e66f35fc9f610047266af3579d674a779cbb0efcc3e7764d7b5e76a2017a5edbeb92f4b\
			1fe15ab47d099f3b298ce3148eac9c16a6ee60cb4ef173910e9bc1bc885ee4038a175f25b290a6b93050b27b73df5cbc8a812350\
			693d383d901d30aa04933244ccd9779fc1f5bb52",
		..ENCRYPTED_BIB_OF_PAYLOAD
	};

	/// The operation of the source that signs the age alone, which the gateway
	/// encrypts.
	const GATEWAY_BCB_OF_BIB_OF_AGE: RawBlock = RawBlock {
		data:
			"810502018202820f008382014c000102030405060708090a0b8202038204078181820150a45c6ac9cd8a9a3221990e1e24103d22",
		..GATEWAY_BCB_OF_BIB
	};
	const ENCRYPTED_BIB_OF_AGE: RawBlock = RawBlock {
		data:
			"c2376b178fd1c583fbbd06eea370af16a865f0dc909e53e03c286c9bcec4f18fb263a979d755554ca01c6b67a74d75a034053ad4\
			7160669ef09600ce941307cdc5e1d8109265",
		..ENCRYPTED_BIB_OF_PAYLOAD
	};

	/// A payload that no signature of the fixtures covers.
	const ANOTHER_PAYLOAD: RawBlock = RawBlock { data: "01020305", ..PAYLOAD };

	/// [`ANOTHER_PAYLOAD`], encrypted by the gateway.
	const GATEWAY_BCB_OF_ANOTHER_PAYLOAD: RawBlock = RawBlock {
		data:
			"810102018202820f008382014c0c0d0e0f10111213141516178202038204078181820150883674b0b796e4b7f86d0944200e95a1",
		..GATEWAY_BCB_OF_PAYLOAD
	};
	const ANOTHER_GATEWAY_CIPHERTEXT: RawBlock = RawBlock { data: "465592ff", ..PAYLOAD };

	fn integrity() -> RulePolicy {
		RulePolicy::new().with_demand(Demand::integrity())
	}

	fn confidentiality() -> RulePolicy {
		RulePolicy::new().with_demand(Demand::confidentiality())
	}

	/// [`BCB_OF_PAYLOAD`] for a payload block with the replicate flag.
	const BCB_OF_REPLICATED_PAYLOAD: RawBlock = RawBlock {
		data:
			"810102018202820a008382014c000102030405060708090a0b82020382040781818201507270fb0ab70efebe6273d6575c8a7f33",
		..BCB_OF_PAYLOAD
	};

	const UNKNOWN: RawBlock = RawBlock::new(192, 9, "ff");

	const fn with_crc32(block: RawBlock) -> RawBlock {
		RawBlock { checksum: Some(Checksum::Crc32C), ..block }
	}

	/// Admits the bundle under `demands` and the keys of the fixtures.
	async fn admit(primary: RawPrimary, blocks: &[RawBlock], demands: RulePolicy) -> Result<Admitted, SecurityRefusal> {
		let bundle = decode(raw_bundle(primary, blocks))?;
		Ok(bundle.admit(&policy(demands, keys()?), Arrival::Link).await?)
	}

	/// The service, the target, and the source of a verified operation.
	type Operation = (SecurityService, u64, NodeId);

	fn verified(admitted: &Admitted) -> Vec<Operation> {
		let operations = admitted.verified().iter();
		operations
			.map(|operation| (operation.service(), operation.target(), operation.source().clone()))
			.collect()
	}

	tb_cases! {
		async fn a_bundle_that_meets_each_demand_is_admitted(
			(blocks, demands): (&[RawBlock], RulePolicy)
		) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(DATA, blocks);
			let admitted = admit(DATA, blocks, demands).await?;
			assert_eq!(admitted.bundle().encoding().to_vec(), octets);
			assert_eq!(admitted.arrival(), &Arrival::Link);
			assert_eq!(admitted.into_bundle().encoding().to_vec(), octets);
			Ok(())
		}
		cases {
			with_no_demand => (&[PAYLOAD], RulePolicy::new().without_demand()),
			with_a_signature => (&[BIB_OF_PAYLOAD, PAYLOAD], integrity()),
			with_encryption => (&[BCB_OF_PAYLOAD, CIPHERTEXT], confidentiality()),
			with_encryption_in_place_of_a_signature => (&[BCB_OF_PAYLOAD, CIPHERTEXT], integrity()),
			with_encryption_by_a_gateway => (
				&[GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT],
				RulePolicy::new().with_demand(Demand::confidentiality().with_source(gateway())),
			),
			with_a_signature_on_the_primary_block => (
				&[BIB_OF_PRIMARY, PAYLOAD],
				RulePolicy::new().with_demand(Demand::integrity().with_target(0)),
			),
			with_two_demands => (
				&[BCB_OF_PAYLOAD, BCB_OF_AGE, ENCRYPTED_AGE, CIPHERTEXT],
				confidentiality().with_demand(Demand::confidentiality().with_target(3)),
			),
		}
	}

	const fn missing(service: SecurityService, target: u64) -> SecurityRefusal {
		SecurityRefusal::MissingOperation { service, target }
	}

	const NO_SIGNATURE: SecurityRefusal = missing(SecurityService::Integrity, 1);
	const NO_ENCRYPTION: SecurityRefusal = missing(SecurityService::Confidentiality, 1);

	// Both calls give one reason.
	tb_cases! {
		async fn a_bundle_that_breaks_the_policy_is_refused(
			(primary, blocks, demands, refusal): (RawPrimary, &[RawBlock], RulePolicy, SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			assert_eq!(admit(primary, blocks, demands.clone()).await.err(), Some(refusal));

			let bundle = decode(raw_bundle(primary, blocks))?;
			assert_eq!(bundle.open(&policy(demands, keys()?), Arrival::Link).await.err(), Some(refusal));
			Ok(())
		}
		cases {
			by_a_false_tag_ahead_of_an_unmet_demand => (
				DATA,
				&[BIB_OF_PAYLOAD, ANOTHER_PAYLOAD],
				confidentiality(),
				SecurityRefusal::FailedCheck,
			),
			by_a_ciphertext_that_somebody_changed => (
				DATA,
				&[BCB_OF_PAYLOAD, RawBlock { data: "f655497e", ..CIPHERTEXT }],
				confidentiality(),
				SecurityRefusal::FailedCheck,
			),
			with_no_signature => (DATA, &[PAYLOAD], integrity(), NO_SIGNATURE),
			with_no_encryption => (DATA, &[PAYLOAD], confidentiality(), NO_ENCRYPTION),
			with_a_signature_in_place_of_encryption => (
				DATA,
				&[BIB_OF_PAYLOAD, PAYLOAD],
				confidentiality(),
				NO_ENCRYPTION,
			),
			with_a_signature_on_another_block => (DATA, &[BIB_OF_PRIMARY, PAYLOAD], integrity(), NO_SIGNATURE),
			with_the_second_demand_unmet => (
				DATA,
				&[BIB_OF_PAYLOAD, PAYLOAD],
				integrity().with_demand(Demand::integrity().with_target(0)),
				missing(SecurityService::Integrity, 0),
			),
			with_both_demands_unmet => (
				DATA,
				&[PAYLOAD],
				integrity().with_demand(Demand::confidentiality()),
				NO_SIGNATURE,
			),
			with_encryption_by_another_node => (
				DATA,
				&[GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT],
				confidentiality(),
				NO_ENCRYPTION,
			),
			with_a_signature_by_another_node => (
				DATA,
				&[BIB_OF_PAYLOAD, PAYLOAD],
				RulePolicy::new().with_demand(Demand::integrity().with_source(gateway())),
				NO_SIGNATURE,
			),
			with_a_signature_that_binds_no_bundle => (
				DATA,
				&[BIB_OF_PAYLOAD_ALONE, PAYLOAD],
				integrity(),
				NO_SIGNATURE,
			),
			with_an_encryption_that_binds_no_bundle => (
				DATA,
				&[BCB_OF_PAYLOAD_ALONE, CIPHERTEXT],
				confidentiality(),
				NO_ENCRYPTION,
			),
			with_an_encryption_of_the_age_that_binds_no_bundle => (
				DATA,
				&[BCB_OF_AGE_ALONE, ENCRYPTED_AGE, PAYLOAD],
				encrypted_age(),
				missing(SecurityService::Confidentiality, 3),
			),
			as_a_fragment => (FRAGMENT, &[BIB_OF_PAYLOAD, PAYLOAD], integrity(), SecurityRefusal::Fragment),
			as_a_joined_bundle => (JOINED, &[BIB_OF_PAYLOAD, PAYLOAD], integrity(), SecurityRefusal::Fragment),
		}
	}

	/// The gateway encrypts the signature of the source, which meets a demand
	/// once it is decrypted.
	#[tokio::test]
	async fn an_encrypted_signature_meets_no_demand_until_it_opens() -> Result<(), SecurityRefusal> {
		assert_eq!(admit(DATA, &SIGNED_AND_ENCRYPTED, integrity()).await.err(), Some(NO_SIGNATURE));
		assert!(open_under(integrity(), &SIGNED_AND_ENCRYPTED).await.is_ok());
		Ok(())
	}

	const fn unchecked(service: SecurityService, target: u64) -> SecurityRefusal {
		SecurityRefusal::UncheckedOperation { service, target }
	}

	fn encrypted_age() -> RulePolicy {
		RulePolicy::new().with_demand(Demand::confidentiality().with_target(3))
	}

	// The operation that a node cannot check is the one of the demand, or
	// another one of the same bundle. Both calls give one reason.
	tb_cases! {
		async fn a_demand_for_an_operation_that_a_node_cannot_check_is_refused(
			(blocks, policy, refusal): (&[RawBlock], RulePolicy, SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(DATA, blocks);
			let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(refusal));
			assert_eq!(decode(octets)?.open(&policy, Arrival::Link).await.err(), Some(refusal));
			Ok(())
		}
		cases {
			with_no_key => (
				&[BIB_OF_PAYLOAD, PAYLOAD],
				policy(integrity(), KeyRing::default()),
				unchecked(SecurityService::Integrity, 1),
			),
			with_no_context => (
				&[BIB_OF_PAYLOAD, PAYLOAD],
				integrity(),
				unchecked(SecurityService::Integrity, 1),
			),
			with_no_key_for_an_encryption => (
				&[BCB_OF_PAYLOAD, CIPHERTEXT],
				policy(confidentiality(), KeyRing::default()),
				unchecked(SecurityService::Confidentiality, 1),
			),
			with_no_key_for_the_encryption_of_a_gateway => (
				&[GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT],
				policy(RulePolicy::new().with_demand(Demand::confidentiality().with_source(gateway())), KeyRing::default()),
				unchecked(SecurityService::Confidentiality, 1),
			),
			with_no_key_for_an_encrypted_age => (
				&[BCB_OF_AGE, ENCRYPTED_AGE, PAYLOAD],
				policy(encrypted_age(), KeyRing::default()),
				unchecked(SecurityService::Confidentiality, 3),
			),
			with_no_context_for_an_encrypted_age => (
				&[BCB_OF_AGE, ENCRYPTED_AGE, PAYLOAD],
				encrypted_age(),
				unchecked(SecurityService::Confidentiality, 3),
			),
			with_an_encryption_in_place_of_the_signature => (
				&[BCB_OF_PAYLOAD, CIPHERTEXT],
				integrity(),
				unchecked(SecurityService::Confidentiality, 1),
			),
			with_a_signature_in_place_of_the_encryption => (
				&[BIB_OF_PAYLOAD, PAYLOAD],
				confidentiality(),
				NO_ENCRYPTION,
			),
			with_one_of_another_node => (
				&[GATEWAY_BCB_OF_AGE, GATEWAY_CIPHERTEXT_OF_AGE, PAYLOAD],
				encrypted_age(),
				missing(SecurityService::Confidentiality, 3),
			),
			with_one_on_another_block => (&[BIB_OF_PRIMARY, PAYLOAD], integrity(), NO_SIGNATURE),
		}
	}

	/// An age with an octet after its number, encrypted by the gateway.
	const CIPHERTEXT_OF_ANOTHER_FORMAT: RawBlock = RawBlock { data: "4634", ..ENCRYPTED_AGE };
	const GATEWAY_BCB_OF_ANOTHER_FORMAT: RawBlock = RawBlock {
		data:
			"810302018202820f008382014c000102030405060708090a0b8202038204078181820150a2f1150db44b33a717a5d91672255244",
		..GATEWAY_BCB_OF_BIB
	};

	/// Encryption of the age with the parameter 5, which RFC 9173 does not
	/// define.
	const UNREADABLE_BCB_OF_AGE: RawBlock = RawBlock {
		data: "810302018202820a008282014c18191a1b1c1d1e1f202122238205078181820150000000000000000000000000000000\
			00",
		..BCB_OF_AGE
	};

	/// The policy with the keys of the fixtures, in which a module that is down
	/// keeps the encryption key of the source.
	fn keys_beside_an_outage() -> Result<RulePolicy, SecurityRefusal> {
		let mut keys = keys()?;
		let module = KeyModule { outage: Some(KeyModule::no_answer), ..KeyModule::default() };
		let key = ConfidentialityKey::wrapping_with_provider(module)?;
		keys.add_confidentiality_key(source(), Destinations::Each, key)?;
		Ok(policy(RulePolicy::new().without_demand(), keys))
	}

	// Two operations of each bundle give a refusal of their own. Both calls
	// check the operations in one order, so both give the first refusal.
	tb_cases! {
		async fn both_calls_give_the_first_refusal(
			(policy, blocks, refusal): (Result<RulePolicy, SecurityRefusal>, &[RawBlock], SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			let policy = policy?;
			let octets = raw_bundle(DATA, blocks);
			let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(refusal));
			assert_eq!(decode(octets)?.open(&policy, Arrival::Link).await.err(), Some(refusal));
			Ok(())
		}
		cases {
			of_a_signature_ahead_of_an_age_outside_the_format => (
				keys().map(|keys| policy(RulePolicy::new().without_demand(), keys)),
				&[BIB_OF_PAYLOAD, GATEWAY_BCB_OF_ANOTHER_FORMAT, CIPHERTEXT_OF_ANOTHER_FORMAT, ANOTHER_PAYLOAD],
				SecurityRefusal::FailedCheck,
			),
			of_a_signature_ahead_of_an_unknown_parameter => (
				keys().map(|keys| policy(RulePolicy::new().without_demand(), keys)),
				&[BIB_OF_PAYLOAD, UNREADABLE_BCB_OF_AGE, ENCRYPTED_AGE, ANOTHER_PAYLOAD],
				SecurityRefusal::FailedCheck,
			),
			of_an_unknown_parameter_ahead_of_a_signature => (
				keys().map(|keys| policy(RulePolicy::new().without_demand(), keys)),
				&[UNREADABLE_BCB_OF_AGE, ENCRYPTED_AGE, BIB_OF_PAYLOAD, ANOTHER_PAYLOAD],
				SecurityRefusal::InvalidOperation,
			),
			of_a_signature_ahead_of_an_outage => (
				keys_beside_an_outage(),
				&[BIB_OF_PAYLOAD, BCB_OF_AGE_IN_A_MODULE, ENCRYPTED_AGE, ANOTHER_PAYLOAD],
				SecurityRefusal::FailedCheck,
			),
		}
	}

	/// Keys that are none, and that count the searches for them.
	#[derive(Default)]
	struct NoKeys(AtomicUsize);

	impl ContextKeys for NoKeys {
		fn integrity_key(&self, _source: &NodeId, _destination: &EndpointId) -> Option<Arc<IntegrityKey>> {
			self.0.fetch_add(1, Ordering::Relaxed);
			None
		}

		fn confidentiality_key(&self, _source: &NodeId, _destination: &EndpointId) -> Option<Arc<ConfidentialityKey>> {
			self.0.fetch_add(1, Ordering::Relaxed);
			None
		}
	}

	/// The bundle has a signature that stays, and an encrypted age that leaves.
	#[tokio::test]
	async fn one_call_searches_the_key_of_each_operation_once() -> Result<(), SecurityRefusal> {
		let keys = Arc::new(NoKeys::default());
		let policy = RulePolicy::new()
			.without_demand()
			.with_integrity_context(BibHmacSha2::new(Arc::clone(&keys) as Arc<dyn ContextKeys>))
			.with_confidentiality_context(BcbAesGcm::new(Arc::clone(&keys) as Arc<dyn ContextKeys>));

		let bundle = decode(raw_bundle(DATA, &[BIB_OF_PAYLOAD, BCB_OF_AGE, ENCRYPTED_AGE, PAYLOAD]))?;
		assert!(bundle.open(&policy, Arrival::Link).await.is_ok());
		assert_eq!(keys.0.load(Ordering::Relaxed), 2);
		Ok(())
	}

	// The node has no key for the encryption of the source, and it has the key
	// of the operation whose tag is false.
	tb_cases! {
		async fn an_unchecked_operation_hides_no_failed_check(
			(primary, blocks): (RawPrimary, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			keys.add_integrity_key(source(), Destinations::Each, IntegrityKey::shared(HMAC_KEY)?)?;
			keys.add_confidentiality_key(gateway(), Destinations::Each, ConfidentialityKey::shared(GATEWAY_KEY)?)?;
			let policy = policy(RulePolicy::new().without_demand(), keys);

			let octets = raw_bundle(primary, blocks);
			let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(SecurityRefusal::FailedCheck));
			assert_eq!(decode(octets)?.open(&policy, Arrival::Link).await.err(), Some(SecurityRefusal::FailedCheck));
			Ok(())
		}
		cases {
			of_the_age_ahead_of_a_signature => (
				DATA,
				&[BCB_OF_AGE, ENCRYPTED_AGE, BIB_OF_PAYLOAD, ANOTHER_PAYLOAD],
			),
			of_the_payload_beside_a_signature => (
				RawPrimary { timestamp: (820_540_800_000, 6), ..DATA },
				&[BIB_OF_PRIMARY, BCB_OF_PAYLOAD, CIPHERTEXT],
			),
			of_the_payload_ahead_of_an_encrypted_age => (
				DATA,
				&[BCB_OF_PAYLOAD, GATEWAY_BCB_OF_AGE, ANOTHER_CIPHERTEXT_OF_AGE, CIPHERTEXT],
			),
			of_the_payload_after_an_encrypted_age => (
				DATA,
				&[GATEWAY_BCB_OF_AGE, ANOTHER_CIPHERTEXT_OF_AGE, BCB_OF_PAYLOAD, CIPHERTEXT],
			),
		}
	}

	/// The gateway encrypted the payload, and the policy demands the encryption
	/// of the source. An admission tells the unmet demand, and an opening needs
	/// the plaintext ahead of each demand.
	#[tokio::test]
	async fn an_opening_names_the_payload_that_a_node_cannot_decrypt() -> Result<(), SecurityRefusal> {
		let policy = policy(confidentiality(), KeyRing::default());
		let octets = raw_bundle(DATA, &[GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT]);
		let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
		assert_eq!(refused.err().map(SecurityRefusal::from), Some(NO_ENCRYPTION));
		assert_eq!(
			decode(octets)?.open(&policy, Arrival::Link).await.err(),
			Some(unchecked(SecurityService::Confidentiality, 1))
		);
		Ok(())
	}

	// The source changed its key, and the bundle is under the old one.
	tb_cases! {
		async fn a_bundle_under_a_replaced_key_fails_its_check(
			key: Result<IntegrityKey, SecurityRefusal>
		) -> Result<(), SecurityRefusal> {
			let mut keys = keys()?;
			keys.add_integrity_key(source(), Destinations::Each, key?)?;

			let bundle = decode(raw_bundle(DATA, &[BIB_OF_PAYLOAD, PAYLOAD]))?;
			let refused = bundle.open(&policy(integrity(), keys), Arrival::Link).await;
			assert_eq!(refused.err(), Some(SecurityRefusal::FailedCheck));
			Ok(())
		}
		cases {
			by_one_of_the_same_length => IntegrityKey::shared([0x5a; 48]),
			by_one_of_another_length => IntegrityKey::shared([0x5a; 32]),
			by_one_that_wraps => IntegrityKey::wrapping([0x5a; 32]),
		}
	}

	/// The operator bars the source.
	#[tokio::test]
	async fn a_removed_source_proves_nothing() -> Result<(), SecurityRefusal> {
		let mut keys = keys()?;
		assert!(keys.remove_source(&source()));

		let bundle = decode(raw_bundle(DATA, &[BIB_OF_PAYLOAD, PAYLOAD]))?;
		let refused = bundle.open(&policy(integrity(), keys), Arrival::Link).await;
		assert_eq!(refused.err(), Some(unchecked(SecurityService::Integrity, 1)));
		Ok(())
	}

	/// The two contexts of the source, whose keys are in modules.
	fn modules(outage: Option<fn() -> KeyError>) -> Result<(BibHmacSha2, BcbAesGcm), SecurityRefusal> {
		let signing = KeyModule { identifier: b"signing", outage, ..KeyModule::default() };
		let encrypting = KeyModule { identifier: b"encrypting", outage, ..KeyModule::default() };

		let mut keys = KeyRing::default();
		let key = IntegrityKey::wrapping_with_provider(signing)?;
		keys.add_integrity_key(source(), Destinations::Each, key)?;
		let key = ConfidentialityKey::wrapping_with_provider(encrypting)?;
		keys.add_confidentiality_key(source(), Destinations::Each, key)?;

		let keys: Arc<dyn ContextKeys> = Arc::new(keys);
		Ok((BibHmacSha2::new(Arc::clone(&keys)), BcbAesGcm::new(keys)))
	}

	/// The octets of a bundle that the source protects with `service` while its
	/// modules answer.
	async fn protected_in_a_module(service: SecurityService) -> Result<Vec<u8>, SecurityRefusal> {
		let (hmac, gcm) = modules(None)?;
		let plain = decode(raw_bundle(DATA, &[PAYLOAD]))?;
		let protected = match service {
			SecurityService::Integrity => plain.with_integrity(&hmac, &source(), None).await?,
			SecurityService::Confidentiality => plain.with_confidentiality(&gcm, &source(), None).await?,
		};
		Ok(protected.encoding().to_vec())
	}

	// The policy has no demand, so the outage alone refuses the bundle.
	tb_cases! {
		async fn an_outage_of_a_key_provider_refuses_the_bundle(service: SecurityService) -> Result<(), SecurityRefusal> {
			let octets = protected_in_a_module(service).await?;
			let (hmac, gcm) = modules(Some(KeyModule::no_answer))?;
			let policy = RulePolicy::new().without_demand()
				.with_integrity_context(hmac)
				.with_confidentiality_context(gcm);

			let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(SecurityRefusal::KeyProvider));
			assert_eq!(decode(octets)?.open(&policy, Arrival::Link).await.err(), Some(SecurityRefusal::KeyProvider));
			Ok(())
		}
		cases {
			of_a_signature => SecurityService::Integrity,
			of_an_encryption => SecurityService::Confidentiality,
		}
	}

	/// [`BCB_OF_AGE`] with its key, which a [`KeyModule`] wrapped.
	const BCB_OF_AGE_IN_A_MODULE: RawBlock = RawBlock {
		data:
			"810302018202820a008482014c18191a1b1c1d1e1f202122238202038203582856ae3b91e3c2a5453ec8e7f79e97dcbf7b2504ce\
			ace8214d9710ed249c61562efd9d4bc312fccfb082040781818201503156161777e4cb6c3552f743bcb25ef3",
		..BCB_OF_AGE
	};

	/// [`BIB_OF_PRIMARY`] with its key, which a [`KeyModule`] wrapped.
	const BIB_OF_PRIMARY_IN_A_MODULE: RawBlock = RawBlock {
		data:
			"810001018202820a0083820106820258382d18a3f3338b6ccda859c7eea0990aa6306fa9232d0dc734f8a1b8e9b52b3b8939717c\
			7a08ad833d0c5b701d22009a2e3630198b67b843848203078181820158\
			3081e71cb172978a9d862c3f6d8bd5e9f88eecce506485100bfda69ae78fedbdb8dc35910d863e3fb9a04a60f117f76417",
		..BIB_OF_PRIMARY
	};

	/// An opening drops an extension block that this node has no key for. An
	/// outage says nothing about the key, so it refuses the bundle.
	#[tokio::test]
	async fn an_outage_drops_no_encrypted_block() -> Result<(), SecurityRefusal> {
		let (_, gcm) = modules(Some(KeyModule::no_answer))?;
		let policy = RulePolicy::new().without_demand().with_confidentiality_context(gcm);
		let bundle = decode(raw_bundle(DATA, &[BCB_OF_AGE_IN_A_MODULE, ENCRYPTED_AGE, PAYLOAD]))?;
		assert_eq!(
			bundle.open(&policy, Arrival::Link).await.err(),
			Some(SecurityRefusal::KeyProvider)
		);
		Ok(())
	}

	// This node has no key for the payload. The signature comes after it, so
	// the outage shows that each check ran.
	tb_cases! {
		async fn a_sealed_payload_hides_no_outage(
			(outage, refusal): (Option<fn() -> KeyError>, SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			let (hmac, _) = modules(outage)?;
			let policy = RulePolicy::new().without_demand().with_integrity_context(hmac);
			let bundle = decode(raw_bundle(DATA, &[BCB_OF_PAYLOAD, BIB_OF_PRIMARY_IN_A_MODULE, CIPHERTEXT]))?;
			assert_eq!(bundle.open(&policy, Arrival::Link).await.err(), Some(refusal));
			Ok(())
		}
		cases {
			of_the_key_of_a_signature => (Some(KeyModule::no_answer), SecurityRefusal::KeyProvider),
			and_is_the_refusal_with_no_outage => (None, unchecked(SecurityService::Confidentiality, 1)),
		}
	}

	/// This node has no key for the payload, and the module has the one of the
	/// age.
	#[tokio::test]
	async fn a_sealed_payload_costs_no_second_unwrap() -> Result<(), SecurityRefusal> {
		let module = Arc::new(KeyModule::default());
		let mut keys = KeyRing::default();
		let key = ConfidentialityKey::wrapping_with_provider(Arc::clone(&module))?;
		keys.add_confidentiality_key(source(), Destinations::Each, key)?;

		let policy = RulePolicy::new()
			.without_demand()
			.with_confidentiality_context(BcbAesGcm::new(Arc::new(keys)));
		let blocks = [
			BCB_OF_AGE_IN_A_MODULE,
			ENCRYPTED_AGE,
			GATEWAY_BCB_OF_PAYLOAD,
			GATEWAY_CIPHERTEXT,
		];

		let refused = decode(raw_bundle(DATA, &blocks))?.open(&policy, Arrival::Link).await;
		assert_eq!(refused.err(), Some(unchecked(SecurityService::Confidentiality, 1)));
		assert_eq!(module.uses.load(Ordering::Relaxed), 1);
		Ok(())
	}

	/// The context of the gateway, and the octets of an anonymous bundle that
	/// it signs.
	async fn signed_by_the_gateway() -> Result<(BibHmacSha2, Vec<u8>), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(gateway(), Destinations::Each, IntegrityKey::shared(HMAC_KEY)?)?;

		let context = BibHmacSha2::new(Arc::new(keys));
		let anonymous = RawPrimary { source: "dtn:none", flags: flag::MUST_NOT_FRAGMENT, ..DATA };
		let previous_node = RawBlock::new(6, 2, "8202820f00");
		let plain = decode(raw_bundle(anonymous, &[previous_node, PAYLOAD]))?;
		let signed = plain.with_integrity(&context, &gateway(), None).await?;
		let octets = signed.encoding().to_vec();
		Ok((context, octets))
	}

	#[tokio::test]
	async fn an_unchecked_operation_on_an_anonymous_bundle_has_its_name() -> Result<(), SecurityRefusal> {
		let (_, octets) = signed_by_the_gateway().await?;
		let of_gateway = RulePolicy::new().with_demand(Demand::integrity().with_source(gateway()));
		let refused = decode(octets)?.open(&of_gateway, Arrival::Link).await;
		assert_eq!(refused.err(), Some(unchecked(SecurityService::Integrity, 1)));
		Ok(())
	}

	/// A demand names the node of the bundle source by default, and an
	/// anonymous bundle has none.
	#[tokio::test]
	async fn an_anonymous_bundle_meets_a_demand_that_names_a_node() -> Result<(), SecurityRefusal> {
		let (context, octets) = signed_by_the_gateway().await?;
		let of_source = integrity().with_integrity_context(context.clone());
		let refused = decode(octets.clone())?.admit(&of_source, Arrival::Link).await;
		assert_eq!(refused.err().map(SecurityRefusal::from), Some(NO_SIGNATURE));

		let of_gateway = RulePolicy::new()
			.with_demand(Demand::integrity().with_source(gateway()))
			.with_integrity_context(context);
		assert!(decode(octets)?.admit(&of_gateway, Arrival::Link).await.is_ok());
		Ok(())
	}

	/// A signature with the parameter 4, which RFC 9173 does not define.
	const UNREADABLE_BIB: RawBlock = RawBlock { data: "810101018202820a00818204078181820141ff", ..BIB_OF_PAYLOAD };

	/// One block that encrypts the payload and an age under one vector.
	const BCB_OF_BOTH: RawBlock = RawBlock {
		data: "82010302018202820a008182014c000102030405060708090a0b82818201410081820141ff",
		..BCB_OF_PAYLOAD
	};

	// The node of the first check has the key, and the one of the second has
	// none.
	tb_cases! {
		async fn an_operation_outside_its_context_ends_the_bundle_at_a_node_with_its_key(
			(blocks, refusal): (&[RawBlock], SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			assert_eq!(admit(DATA, blocks, RulePolicy::new().without_demand()).await.err(), Some(refusal));

			let keyless = policy(RulePolicy::new().without_demand(), KeyRing::default());
			let admitted = decode(raw_bundle(DATA, blocks))?.admit(&keyless, Arrival::Link).await?;
			assert_eq!(admitted.verified(), []);
			assert_eq!(admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await.err(), Some(refusal));
			Ok(())
		}
		cases {
			with_an_unknown_parameter => (&[UNREADABLE_BIB, PAYLOAD], SecurityRefusal::InvalidOperation),
			with_one_vector_for_two_targets => (
				&[BCB_OF_BOTH, ENCRYPTED_AGE, CIPHERTEXT],
				SecurityRefusal::RepeatedIv,
			),
		}
	}

	/// Example 3 of RFC 9173 has an AES key of the length that the context
	/// takes. Its HMAC key has 16 octets, so no node can have it as an
	/// [`IntegrityKey`].
	#[tokio::test]
	async fn a_published_bundle_is_admitted_and_opens() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		let key = ConfidentialityKey::shared(unhex(rfc9173::AES_128_KEY))?;
		keys.add_confidentiality_key(node("ipn:2.0"), Destinations::Each, key)?;

		let policy = policy(RulePolicy::new().without_demand(), keys);

		let bundle = decode(unhex(rfc9173::BUNDLES[2]))?;
		let opened = bundle.admit(&policy, Arrival::Link).await?.open(&policy).await?;
		assert_eq!(opened.bundle().payload(), unhex(rfc9173::PAYLOAD));
		assert_eq!(verified(&opened), [(SecurityService::Confidentiality, 1, node("ipn:2.0"))]);
		Ok(())
	}

	/// [`BIB_OF_PAYLOAD`] with the age as its target.
	const BIB_OF_AGE_WITH_A_FALSE_TAG: RawBlock = RawBlock {
		data:
			"810301018202820a00828201068203078181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e0125182783b29e40\
			1330840b4f10b1fc27ffb00e7d40b4d28c96",
		..BIB_OF_PAYLOAD
	};

	// The tag covers the primary block, the target, and the header of both
	// blocks. Each row has a valid operation, and one part of another bundle.
	tb_cases! {
		async fn a_signature_on_another_bundle_is_refused((primary, blocks): (RawPrimary, &[RawBlock])) {
			assert_eq!(admit(primary, blocks, RulePolicy::new().without_demand()).await.err(), Some(SecurityRefusal::FailedCheck));
		}
		cases {
			with_another_payload => (DATA, &[BIB_OF_PAYLOAD, ANOTHER_PAYLOAD]),
			with_another_sequence_number => (
				RawPrimary { timestamp: (820_540_800_000, 6), ..DATA },
				&[BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_another_destination => (
				RawPrimary { destination: "ipn:21.1", ..DATA },
				&[BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_another_payload_flag => (DATA, &[BIB_OF_PAYLOAD, RawBlock { flags: 1, ..PAYLOAD }]),
			with_another_block_number => (DATA, &[RawBlock { number: 6, ..BIB_OF_PAYLOAD }, PAYLOAD]),
			with_another_flag_of_its_block => (DATA, &[RawBlock { flags: 1, ..BIB_OF_PAYLOAD }, PAYLOAD]),
			with_another_ciphertext => (DATA, &[BCB_OF_PAYLOAD, RawBlock { data: "f655497e", ..CIPHERTEXT }]),
			with_encryption_for_another_bundle => (
				RawPrimary { timestamp: (820_540_800_000, 6), ..DATA },
				&[BCB_OF_PAYLOAD, CIPHERTEXT],
			),
			on_the_primary_block_of_another_bundle => (
				RawPrimary { timestamp: (820_540_800_000, 6), ..DATA },
				&[BIB_OF_PRIMARY, PAYLOAD],
			),
			on_an_age_with_the_tag_of_the_payload => (DATA, &[BIB_OF_AGE_WITH_A_FALSE_TAG, AGE, PAYLOAD]),
			with_another_encrypted_age => (
				DATA,
				&[RawBlock { data: "794f99", ..ENCRYPTED_AGE }, BCB_OF_AGE, PAYLOAD],
			),
		}
	}

	/// The octets of the primary block of [`DATA`], up to its CRC.
	const PRIMARY_OF_DATA: &str = "8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52";

	/// Signatures with the scope flags 0 and one tag, on a payload and on a
	/// primary block that have the same octets.
	const TAG_OF_A_PAYLOAD: RawBlock = RawBlock {
		data:
			"810101018202820a00828201068203008181820158305eff65a073ff1ed27c32e5337cd703b04836730281f78a0c50ae7f1f68f7\
			99fe4bec44cb53e69c22e0c6af1fc1eac571",
		..BIB_OF_PAYLOAD
	};
	const TAG_ON_THE_PRIMARY: RawBlock = RawBlock {
		data:
			"810001018202820a00828201068203008181820158305eff65a073ff1ed27c32e5337cd703b04836730281f78a0c50ae7f1f68f7\
			99fe4bec44cb53e69c22e0c6af1fc1eac571",
		..BIB_OF_PAYLOAD
	};

	/// The source signs a payload that an attacker chose, and the attacker then
	/// shows the tag as one on a primary block.
	#[tokio::test]
	async fn a_signature_on_a_payload_is_none_on_a_primary_block() -> Result<(), SecurityRefusal> {
		let another = RawPrimary { timestamp: (820_540_800_000, 6), ..DATA };
		let chosen = RawBlock { data: PRIMARY_OF_DATA, ..PAYLOAD };
		let signed = admit(another, &[TAG_OF_A_PAYLOAD, chosen], RulePolicy::new().without_demand()).await?;
		assert_eq!(verified(&signed), [(SecurityService::Integrity, 1, source())]);

		let of_primary = RulePolicy::new().with_demand(Demand::integrity().with_target(0));
		let moved = admit(DATA, &[TAG_ON_THE_PRIMARY, PAYLOAD], of_primary).await;
		assert_eq!(moved.err(), Some(missing(SecurityService::Integrity, 0)));
		Ok(())
	}

	/// The CRC of a block is no part of what a tag covers.
	#[tokio::test]
	async fn a_signature_leaves_out_the_crc_of_its_target() -> Result<(), SecurityRefusal> {
		let with_checksum = admit(DATA, &[BIB_OF_PAYLOAD, RawBlock::PAYLOAD], integrity()).await?;
		assert_eq!(with_checksum.verified().len(), 1);
		Ok(())
	}

	/// The source signed and encrypted the payload, and this node has the
	/// encryption key alone.
	#[cfg(feature = "signature")]
	#[test]
	fn one_verified_operation_of_the_source_proves_it() {
		let signed = Claim::of_frame(source());
		let encrypted = Claim { kind: ProofKind::Confidentiality, ..signed.clone() };
		let proofs = Proofs {
			verified: vec![VerifiedOperation { claim: encrypted, coverage: Coverage::Bundle }],
			unchecked: vec![signed],
			source: SourceCheck::Unsigned,
		};
		assert_eq!(proofs.by_block(Some(&source())), BlockProof::Verified);
	}

	/// The primary block has an indefinite length, and the tag covers its
	/// definite form. The bundle comes from an encoder that shares no code with
	/// this crate.
	#[tokio::test]
	async fn a_signature_covers_the_canonical_form_of_the_primary_block() -> Result<(), SecurityRefusal> {
		let octets = unhex(
			"9f9f07000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee80446ae1ad71ff860b0500015846810101\
			018202820a00828201068203078181820158300455d675bccc2df0dd465c70979a8d6168d79578a1618d6282299706e56fa4c829\
			f9e5e794bbaad9698876d8c56cea1f42d31e85010100004401020304ff",
		);
		let admitted = decode(octets.clone())?
			.admit(&policy(integrity(), keys()?), Arrival::Link)
			.await?;
		assert_eq!(admitted.bundle().encoding().to_vec(), octets);
		Ok(())
	}

	/// The primary block has an indefinite length.
	#[tokio::test]
	async fn an_opened_bundle_keeps_the_octets_of_its_primary_block() -> Result<(), SecurityRefusal> {
		let primary = "9f07000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee80446ae1ad71ff";
		let plain = decode(unhex(&format!("9f{primary}85010100004401020304ff")))?;
		let context = wrapping_context()?;
		let sealed = plain.with_confidentiality(&context, &source(), None).await?;

		let policy = RulePolicy::new().without_demand().with_confidentiality_context(context);
		let opened = sealed.admit(&policy, Arrival::Link).await?.open(&policy).await?;
		assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
		assert!(opened.bundle().encoding().to_vec()[1..].starts_with(&unhex(primary)));
		Ok(())
	}

	// The destination of the bundle is `ipn:20.1`, and its report-to endpoint
	// is on another node.
	tb_cases! {
		async fn a_key_for_one_destination_checks_a_bundle_to_it(blocks: &[RawBlock]) -> Result<(), SecurityRefusal> {
			let one = Destinations::One(node("ipn:20.0"));
			let mut keys = KeyRing::default();
			keys.add_integrity_key(source(), one.clone(), IntegrityKey::shared(HMAC_KEY)?)?;
			keys.add_confidentiality_key(source(), one, ConfidentialityKey::shared(AES_KEY)?)?;

			let bundle = decode(raw_bundle(DATA, blocks))?;
			let opened = bundle.open(&policy(integrity(), keys), Arrival::Link).await?;
			assert_eq!(opened.verified().len(), 1);
			Ok(())
		}
		cases {
			with_a_signature => &[BIB_OF_PAYLOAD, PAYLOAD],
			with_encryption => &[BCB_OF_PAYLOAD, CIPHERTEXT],
		}
	}

	#[tokio::test]
	async fn a_verified_operation_gives_its_fields() -> Result<(), SecurityRefusal> {
		let admitted = admit(DATA, &[BIB_OF_PAYLOAD_ALONE, PAYLOAD], RulePolicy::new().without_demand()).await?;
		let [operation] = admitted.verified() else {
			return Err(NO_SIGNATURE);
		};
		assert_eq!(operation.service(), SecurityService::Integrity);
		assert_eq!(operation.target(), 1);
		assert_eq!(operation.source(), &source());
		assert_eq!(operation.coverage(), Coverage::Target);
		assert!(!admitted.meets(&Demand::integrity()));
		Ok(())
	}

	// A node with no key or no context passes the bundle on, and proves
	// nothing.
	tb_cases! {
		async fn an_operation_that_a_node_cannot_check_proves_nothing(
			(policy, blocks): (RulePolicy, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(DATA, blocks))?;
			let admitted = bundle.admit(&policy, Arrival::Link).await?;
			assert_eq!(admitted.verified(), []);
			Ok(())
		}
		cases {
			under_no_key => (policy(RulePolicy::new().without_demand(), KeyRing::default()), &[BIB_OF_PAYLOAD, PAYLOAD]),
			under_no_key_to_decrypt => (policy(RulePolicy::new().without_demand(), KeyRing::default()), &[BCB_OF_PAYLOAD, CIPHERTEXT]),
			under_no_context => (RulePolicy::new().without_demand(), &[BIB_OF_PAYLOAD, PAYLOAD]),
			under_no_context_to_decrypt => (RulePolicy::new().without_demand(), &[BCB_OF_PAYLOAD, CIPHERTEXT]),
		}
	}

	// A fragment takes no operation (RFC 9172 §5.2), so a node checks none,
	// also once the parts are joined.
	tb_cases! {
		async fn a_bundle_with_an_extent_takes_no_check(
			(primary, blocks): (RawPrimary, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let admitted = admit(primary, blocks, RulePolicy::new().without_demand()).await?;
			assert_eq!(admitted.verified(), []);

			let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await;
			assert_eq!(opened.err(), Some(SecurityRefusal::Fragment));
			Ok(())
		}
		cases {
			as_a_fragment => (FRAGMENT, &[BCB_OF_PAYLOAD, CIPHERTEXT]),
			as_a_joined_bundle => (JOINED, &[BCB_OF_PAYLOAD, CIPHERTEXT]),
			as_a_fragment_with_a_clear_payload => (FRAGMENT, &[BCB_OF_AGE, ENCRYPTED_AGE, PAYLOAD]),
		}
	}

	#[tokio::test]
	async fn a_fragment_in_the_clear_opens_as_it_is() -> Result<(), SecurityRefusal> {
		let admitted = admit(FRAGMENT, &[PAYLOAD], RulePolicy::new().without_demand()).await?;
		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await?;
		assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(FRAGMENT, &[PAYLOAD]));
		Ok(())
	}

	const LOCAL_NODE: SecurityRefusal = SecurityRefusal::Bundle(BundleRefusal::LocalNode);

	// Each LocalNode is the one of another node, unless an application of this
	// node made the bundle.
	tb_cases! {
		async fn a_local_node_endpoint_is_of_this_node_alone(
			(primary, blocks): (RawPrimary, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(primary, blocks);
			let policy = policy(RulePolicy::new().without_demand(), KeyRing::default());

			let refused = decode(octets.clone())?.admit(&policy, Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(LOCAL_NODE));
			assert!(decode(octets)?.admit(&policy, Arrival::Local).await.is_ok());
			Ok(())
		}
		cases {
			as_the_source => (RawPrimary { source: "ipn:!.1", ..DATA }, &[PAYLOAD]),
			as_the_source_of_a_fragment => (RawPrimary { source: "ipn:!.1", ..FRAGMENT }, &[PAYLOAD]),
			as_the_destination => (RawPrimary { destination: "ipn:!.1", ..DATA }, &[PAYLOAD]),
			as_the_report_to_endpoint => (RawPrimary { report_to: "ipn:!.1", ..DATA }, &[PAYLOAD]),
			as_the_previous_node => (DATA, &[RawBlock::new(6, 2, "8202821affffffff00"), PAYLOAD]),
			as_a_security_source => (
				DATA,
				&[RawBlock::new(11, 5, "810101008202821affffffff008181820141ff"), PAYLOAD],
			),
			as_the_source_of_a_bundle_in_a_report => (RECORD, &[LOCAL_RECORD]),
		}
	}

	const RECORD: RawPrimary = RawPrimary { flags: flag::IS_RECORD, ..DATA };

	/// The report on a bundle of the endpoint `ipn:!.1`.
	const LOCAL_RECORD: RawBlock = RawBlock { data: "8201848481f581f481f481f4008202821affffffff01820100", ..PAYLOAD };

	/// The gateway encrypted [`LOCAL_RECORD`].
	#[tokio::test]
	async fn an_encrypted_report_on_a_local_bundle_is_refused() -> Result<(), SecurityRefusal> {
		let bcb = RawBlock {
			data:
				"810102018202820f008382014c000102030405060708090a0b82020382040781818201503b1aff80709458334ed6b2743d58\
				a950",
			..GATEWAY_BCB_OF_PAYLOAD
		};

		let record = RawBlock { data: "c135ee928c26c67d7acb051ba570ae93331b8d2237afa276e5", ..PAYLOAD };
		let admitted = admit(RECORD, &[bcb, record], RulePolicy::new().without_demand()).await?;
		assert_eq!(
			admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await.err(),
			Some(LOCAL_NODE)
		);
		Ok(())
	}

	// The bundle meets no demand, and this node cannot decrypt the second one.
	tb_cases! {
		async fn a_local_node_endpoint_is_refused_ahead_of_each_other_step(blocks: &[RawBlock]) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(RawPrimary { source: "ipn:!.1", ..DATA }, blocks);
			let refused = decode(octets.clone())?.admit(&integrity(), Arrival::Link).await;
			assert_eq!(refused.err().map(SecurityRefusal::from), Some(LOCAL_NODE));
			assert_eq!(decode(octets)?.open(&integrity(), Arrival::Link).await.err(), Some(LOCAL_NODE));
			Ok(())
		}
		cases {
			in_the_clear => &[PAYLOAD],
			beside_an_encrypted_payload => &[BCB_OF_PAYLOAD, CIPHERTEXT],
		}
	}

	#[tokio::test]
	async fn a_bundle_of_a_local_application_opens() -> Result<(), SecurityRefusal> {
		let policy = policy(RulePolicy::new().without_demand(), KeyRing::default());
		let octets = raw_bundle(RawPrimary { source: "ipn:!.1", ..DATA }, &[PAYLOAD]);
		let admitted = decode(octets.clone())?.admit(&policy, Arrival::Local).await?;
		assert!(admitted.open(&policy).await.is_ok());

		let opened = decode(octets)?.open(&policy, Arrival::Local).await?;
		assert_eq!(opened.arrival(), &Arrival::Local);
		Ok(())
	}

	#[tokio::test]
	async fn a_bundle_of_a_local_application_meets_each_demand() -> Result<(), SecurityRefusal> {
		let bundle = decode(raw_bundle(DATA, &[PAYLOAD]))?;
		let refused = bundle.open(&policy(integrity(), keys()?), Arrival::Local).await;
		assert_eq!(refused.err(), Some(NO_SIGNATURE));
		Ok(())
	}

	#[tokio::test]
	async fn a_refused_bundle_comes_back_as_it_was() -> Result<(), SecurityRefusal> {
		let octets = raw_bundle(DATA, &[PAYLOAD]);
		let refused = decode(octets.clone())?
			.admit(&policy(integrity(), keys()?), Arrival::Link)
			.await;

		let refused = refused.err().ok_or(SecurityRefusal::UnknownKey)?;
		assert_eq!(format!("{refused}"), format!("{NO_SIGNATURE}"));
		assert_eq!(refused.into_bundle().encoding().to_vec(), octets);
		Ok(())
	}

	/// Opens the bundle of `blocks` under `demands` and the keys of the
	/// fixtures.
	async fn open_under(demands: RulePolicy, blocks: &[RawBlock]) -> Result<Admitted, SecurityRefusal> {
		let bundle = decode(raw_bundle(DATA, blocks))?;
		bundle.open(&policy(demands, keys()?), Arrival::Link).await
	}

	/// Opens the bundle of `blocks` under the keys of the fixtures.
	async fn open(blocks: &[RawBlock]) -> Result<Admitted, SecurityRefusal> {
		open_under(RulePolicy::new().without_demand(), blocks).await
	}

	const SIGNED_AND_ENCRYPTED: [RawBlock; 4] = [
		ENCRYPTED_BIB_OF_PAYLOAD,
		GATEWAY_BCB_OF_BIB,
		GATEWAY_BCB_OF_PAYLOAD,
		GATEWAY_CIPHERTEXT,
	];

	/// Encryption by the gateway, and a signature of the source that the
	/// gateway encrypted.
	fn both_nodes() -> RulePolicy {
		RulePolicy::new()
			.with_demand(Demand::confidentiality().with_source(gateway()))
			.with_demand(Demand::integrity())
	}

	tb_cases! {
		async fn one_call_opens_a_bundle_that_meets_each_demand(
			(demands, blocks): (RulePolicy, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let opened = open_under(demands, blocks).await?;
			assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
			assert!(!opened.bundle().has_encrypted_payload());
			Ok(())
		}
		cases {
			with_encryption => (confidentiality(), &[BCB_OF_PAYLOAD, CIPHERTEXT]),
			with_encryption_in_place_of_a_signature => (integrity(), &[BCB_OF_PAYLOAD, CIPHERTEXT]),
			with_a_signature => (integrity(), &[BIB_OF_PAYLOAD, PAYLOAD]),
			with_a_signature_that_a_gateway_encrypted => (both_nodes(), &SIGNED_AND_ENCRYPTED),
			with_a_weaker_demand_for_its_source => (
				confidentiality().with_source_demand(source(), Demand::integrity()),
				&[BIB_OF_PAYLOAD, PAYLOAD],
			),
		}
	}

	// The payload of the second row is `01020305` once it is decrypted, and the
	// signature covers `01020304`.
	tb_cases! {
		async fn one_call_refuses_a_bundle_with_an_unmet_demand(
			(demands, blocks, refusal): (RulePolicy, &[RawBlock], SecurityRefusal)
		) {
			assert_eq!(open_under(demands, blocks).await.err(), Some(refusal));
		}
		cases {
			with_encryption_and_no_signature => (
				both_nodes(),
				&[GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT],
				NO_SIGNATURE,
			),
			with_a_false_signature_that_a_gateway_encrypted => (
				both_nodes(),
				&[
					ENCRYPTED_BIB_OF_PAYLOAD,
					GATEWAY_BCB_OF_BIB,
					GATEWAY_BCB_OF_ANOTHER_PAYLOAD,
					ANOTHER_GATEWAY_CIPHERTEXT,
				],
				SecurityRefusal::FailedCheck,
			),
			with_a_weaker_demand_for_another_source => (
				confidentiality().with_source_demand(gateway(), Demand::integrity()),
				&[BIB_OF_PAYLOAD, PAYLOAD],
				NO_ENCRYPTION,
			),
		}
	}

	/// A policy that counts its answers.
	struct Counted(RulePolicy, AtomicUsize);

	impl SecurityPolicy for Counted {
		fn demands(&self, bundle: &Bundle, arrival: &Arrival) -> Cow<'_, [Demand]> {
			self.1.fetch_add(1, Ordering::Relaxed);
			self.0.demands(bundle, arrival)
		}

		fn integrity_context(&self, id: ContextId) -> Option<&dyn IntegrityContext> {
			self.0.integrity_context(id)
		}

		fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext> {
			self.0.confidentiality_context(id)
		}
	}

	/// The module wraps the key of the bundle, and then unwraps it once for the
	/// check and the decryption together.
	#[tokio::test]
	async fn one_call_asks_the_key_provider_once() -> Result<(), SecurityRefusal> {
		let module = Arc::new(KeyModule::default());
		let mut keys = KeyRing::default();
		let key = ConfidentialityKey::wrapping_with_provider(Arc::clone(&module))?;
		keys.add_confidentiality_key(source(), Destinations::Each, key)?;

		let context = BcbAesGcm::new(Arc::new(keys));

		let plain = decode(raw_bundle(DATA, &[PAYLOAD]))?;
		let sealed = plain.with_confidentiality(&context, &source(), None).await?;
		assert_eq!(module.uses.load(Ordering::Relaxed), 1);

		let policy = confidentiality().with_confidentiality_context(context);
		let opened = sealed.open(&policy, Arrival::Link).await?;
		assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
		assert_eq!(module.uses.load(Ordering::Relaxed), 2);
		Ok(())
	}

	/// The module wraps the key of the signature, and then unwraps it at the
	/// admission alone.
	#[tokio::test]
	async fn an_opening_asks_no_key_provider_for_a_verified_signature() -> Result<(), SecurityRefusal> {
		let module = Arc::new(KeyModule::default());
		let mut keys = KeyRing::default();
		let key = IntegrityKey::wrapping_with_provider(Arc::clone(&module))?;
		keys.add_integrity_key(source(), Destinations::Each, key)?;

		let context = BibHmacSha2::new(Arc::new(keys));

		let plain = decode(raw_bundle(DATA, &[PAYLOAD]))?;
		let signed = plain.with_integrity(&context, &source(), None).await?;
		let policy = RulePolicy::new()
			.with_demand(Demand::integrity())
			.with_integrity_context(context);
		let admitted = signed.admit(&policy, Arrival::Link).await?;
		assert_eq!(module.uses.load(Ordering::Relaxed), 2);

		let opened = admitted.open(&policy).await?;
		assert!(opened.meets(&Demand::integrity()));
		assert_eq!(module.uses.load(Ordering::Relaxed), 2);
		Ok(())
	}

	#[tokio::test]
	async fn one_call_asks_the_policy_once() -> Result<(), SecurityRefusal> {
		let counted = Counted(policy(both_nodes(), keys()?), AtomicUsize::new(0));
		let bundle = decode(raw_bundle(DATA, &SIGNED_AND_ENCRYPTED))?;
		assert!(bundle.open(&counted, Arrival::Link).await.is_ok());
		assert_eq!(counted.1.load(Ordering::Relaxed), 1);
		Ok(())
	}

	// The CRC of an opened block has the kind of the primary block.
	tb_cases! {
		async fn an_opened_bundle_has_its_plaintext(
			(encrypted, plain): (&[RawBlock], &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let opened = open(encrypted).await?;
			assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, plain));
			assert_eq!(opened.arrival(), &Arrival::Link);
			Ok(())
		}
		cases {
			of_the_payload => (&[BCB_OF_PAYLOAD, CIPHERTEXT], &[with_crc32(PAYLOAD)]),
			of_the_payload_with_its_flags => (
				&[BCB_OF_REPLICATED_PAYLOAD, RawBlock { flags: 1, ..CIPHERTEXT }],
				&[with_crc32(RawBlock { flags: 1, ..PAYLOAD })],
			),
			of_the_payload_and_an_age => (
				&[BCB_OF_AGE, UNKNOWN, ENCRYPTED_AGE, BCB_OF_PAYLOAD, CIPHERTEXT],
				&[UNKNOWN, with_crc32(AGE), with_crc32(PAYLOAD)],
			),
			of_the_payload_ahead_of_an_age => (
				&[BCB_OF_PAYLOAD, BCB_OF_AGE, ENCRYPTED_AGE, CIPHERTEXT],
				&[with_crc32(AGE), with_crc32(PAYLOAD)],
			),
			of_an_age_beside_a_clear_payload => (
				&[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD],
				&[with_crc32(AGE), PAYLOAD],
			),
			of_an_age_beside_a_clear_payload_with_a_crc => (
				&[ENCRYPTED_AGE, BCB_OF_AGE, RawBlock::PAYLOAD],
				&[with_crc32(AGE), RawBlock::PAYLOAD],
			),
			of_a_signed_payload => (
				&[ENCRYPTED_BIB_OF_PAYLOAD, GATEWAY_BCB_OF_BIB, GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT],
				&[with_crc32(BIB_OF_PAYLOAD), with_crc32(PAYLOAD)],
			),
		}
	}

	/// The source encrypted the age, whose block has the flag 0x01.
	#[tokio::test]
	async fn an_opened_block_keeps_its_flags() -> Result<(), SecurityRefusal> {
		let bcb = RawBlock {
			data:
				"810302018202820a008382014c18191a1b1c1d1e1f2021222382020382040781818201504420c78c164490a0f7998d7267d0\
				90a6",
			..BCB_OF_AGE
		};

		let opened = open(&[bcb, RawBlock { flags: 1, ..ENCRYPTED_AGE }, PAYLOAD]).await?;
		let age = with_crc32(RawBlock { flags: 1, ..AGE });
		assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, &[age, PAYLOAD]));
		Ok(())
	}

	/// The context of a node whose key wraps a new key for each operation.
	fn wrapping_context() -> Result<BcbAesGcm, SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(source(), Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;
		Ok(BcbAesGcm::new(Arc::new(keys)))
	}

	// A primary block with no CRC has a signature, and the CRC of the opened
	// block is CRC-32C.
	tb_cases! {
		async fn an_opened_block_has_the_crc_of_the_primary_block(
			(checksum, blocks, opened): (Option<Checksum>, &[RawBlock], &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let primary = RawPrimary { checksum, ..DATA };
			let context = wrapping_context()?;
			let sealed = decode(raw_bundle(primary, blocks))?.with_confidentiality(&context, &source(), None).await?;

			let policy = RulePolicy::new().without_demand().with_confidentiality_context(context);
			let admitted = sealed.admit(&policy, Arrival::Link).await?;
			assert_eq!(admitted.open(&policy).await?.bundle().encoding().to_vec(), raw_bundle(primary, opened));
			Ok(())
		}
		cases {
			of_16_bits => (
				Some(Checksum::Crc16X25),
				&[PAYLOAD],
				&[RawBlock { checksum: Some(Checksum::Crc16X25), ..PAYLOAD }],
			),
			or_the_default_in_place_of_none => (
				None,
				&[BIB_OF_PRIMARY, PAYLOAD],
				&[BIB_OF_PRIMARY, with_crc32(PAYLOAD)],
			),
		}
	}

	#[tokio::test]
	async fn an_opened_signature_is_checked() -> Result<(), SecurityRefusal> {
		let admitted = admit(DATA, &SIGNED_AND_ENCRYPTED, RulePolicy::new().without_demand()).await?;
		assert!(!admitted.meets(&Demand::integrity()));

		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await?;
		assert!(opened.meets(&Demand::integrity()));
		assert!(opened.meets(&Demand::confidentiality().with_source(gateway())));
		assert_eq!(
			verified(&opened),
			[
				(SecurityService::Confidentiality, 5, gateway()),
				(SecurityService::Confidentiality, 1, gateway()),
				(SecurityService::Integrity, 1, source()),
			]
		);
		Ok(())
	}

	/// A policy that demands a signature of a bundle with an age above 100 ms.
	struct SignedOnceOld(RulePolicy);

	impl SecurityPolicy for SignedOnceOld {
		fn demands(&self, bundle: &Bundle, _arrival: &Arrival) -> Cow<'_, [Demand]> {
			let is_old = bundle.birth().age().is_some_and(|age| age > Duration::from_millis(100));
			let demands = is_old.then(Demand::integrity);
			demands.into_iter().collect()
		}

		fn integrity_context(&self, id: ContextId) -> Option<&dyn IntegrityContext> {
			self.0.integrity_context(id)
		}

		fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext> {
			self.0.confidentiality_context(id)
		}
	}

	#[tokio::test]
	async fn a_policy_reads_a_field_that_was_encrypted() -> Result<(), SecurityRefusal> {
		let policy = SignedOnceOld(policy(RulePolicy::new().without_demand(), keys()?));
		let clear = decode(raw_bundle(DATA, &[AGE, PAYLOAD]))?;
		let refused = clear.admit(&policy, Arrival::Link).await;
		assert_eq!(refused.err().map(SecurityRefusal::from), Some(NO_SIGNATURE));

		let sealed = decode(raw_bundle(DATA, &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD]))?;
		let admitted = sealed.admit(&policy, Arrival::Link).await?;
		assert_eq!(admitted.open(&policy).await.err(), Some(NO_SIGNATURE));
		Ok(())
	}

	// The policy that admits each bundle has no key, and the one that opens it
	// has each key.
	tb_cases! {
		async fn an_opening_checks_what_the_admission_could_not(
			(blocks, opened): (&[RawBlock], Result<Vec<Operation>, SecurityRefusal>)
		) -> Result<(), SecurityRefusal> {
			let keyless = policy(RulePolicy::new().without_demand(), KeyRing::default());
			let admitted = decode(raw_bundle(DATA, blocks))?.admit(&keyless, Arrival::Link).await?;
			assert_eq!(admitted.verified(), []);

			let checked = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await;
			assert_eq!(checked.map(|admitted| verified(&admitted)), opened);
			Ok(())
		}
		cases {
			of_an_encrypted_payload => (
				&[BCB_OF_PAYLOAD, CIPHERTEXT],
				Ok(vec![(SecurityService::Confidentiality, 1, source())]),
			),
			of_a_clear_signature => (
				&[BIB_OF_PAYLOAD, PAYLOAD],
				Ok(vec![(SecurityService::Integrity, 1, source())]),
			),
			of_a_false_signature_beside_an_encrypted_age => (
				&[BIB_OF_PAYLOAD, ENCRYPTED_AGE, BCB_OF_AGE, ANOTHER_PAYLOAD],
				Err(SecurityRefusal::FailedCheck),
			),
			of_an_age_with_a_false_tag => (
				&[RawBlock { data: "794f99", ..ENCRYPTED_AGE }, BCB_OF_AGE, PAYLOAD],
				Err(SecurityRefusal::FailedCheck),
			),
		}
	}

	// The opening has the key of the age alone, and the admission proved the
	// signature.
	tb_cases! {
		async fn an_operation_of_the_admission_is_not_checked_again(
			(signature, demand): (RawBlock, Demand)
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			keys.add_confidentiality_key(source(), Destinations::Each, ConfidentialityKey::shared(AES_KEY)?)?;

			let demands = RulePolicy::new().with_demand(demand.clone());
			let admitted = admit(DATA, &[signature, ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD], demands.clone()).await?;
			let opened = admitted.open(&policy(demands, keys)).await?;
			assert!(opened.meets(&demand));
			assert_eq!(opened.bundle().birth().age(), Some(Duration::from_millis(300)));
			Ok(())
		}
		cases {
			on_the_payload => (BIB_OF_PAYLOAD, Demand::integrity()),
			on_the_primary_block => (BIB_OF_PRIMARY, Demand::integrity().with_target(0)),
		}
	}

	/// The admission has the key of the signature alone.
	#[tokio::test]
	async fn an_opening_checks_the_operations_after_a_verified_one() -> Result<(), SecurityRefusal> {
		let mut of_signature = KeyRing::default();
		of_signature.add_integrity_key(source(), Destinations::Each, IntegrityKey::shared(HMAC_KEY)?)?;

		let bundle = decode(raw_bundle(DATA, &[BIB_OF_PAYLOAD, ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD]))?;
		let admitted = bundle
			.admit(&policy(RulePolicy::new().without_demand(), of_signature), Arrival::Link)
			.await?;

		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await?;
		assert!(opened.meets(&Demand::confidentiality().with_target(3)));
		Ok(())
	}

	/// A signature that was readable from the start is checked at the admission
	/// alone.
	#[tokio::test]
	async fn an_operation_counts_once() -> Result<(), SecurityRefusal> {
		let blocks = [BIB_OF_PAYLOAD, ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD];
		let admitted = admit(DATA, &blocks, RulePolicy::new().without_demand()).await?;
		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await?;
		assert_eq!(
			verified(&opened),
			[
				(SecurityService::Integrity, 1, source()),
				(SecurityService::Confidentiality, 3, source())
			]
		);
		Ok(())
	}

	/// The admission has the key of the age, and the opening has none, so the
	/// age leaves the bundle.
	#[tokio::test]
	async fn an_operation_leaves_with_the_block_that_it_covers() -> Result<(), SecurityRefusal> {
		let admitted = admit(DATA, &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD], RulePolicy::new().without_demand()).await?;
		assert!(admitted.meets(&Demand::confidentiality().with_target(3)));

		let opened = admitted
			.open(&policy(RulePolicy::new().without_demand(), KeyRing::default()))
			.await?;
		assert_eq!(opened.bundle().extension_blocks().count(), 0);
		assert_eq!(opened.verified(), []);
		Ok(())
	}

	/// The admission verified the operation, and the opening has no key for it.
	#[tokio::test]
	async fn an_operation_that_left_meets_no_demand() -> Result<(), SecurityRefusal> {
		let admitted = admit(DATA, &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD], RulePolicy::new().without_demand()).await?;
		let demanding = policy(encrypted_age(), KeyRing::default());
		assert_eq!(
			admitted.open(&demanding).await.err(),
			Some(unchecked(SecurityService::Confidentiality, 3))
		);
		Ok(())
	}

	// The payload is in the clear, and the rest is no loss to its application.
	tb_cases! {
		async fn a_block_that_a_node_cannot_decrypt_leaves(
			(policy, blocks): (RulePolicy, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(DATA, blocks))?;
			let opened = bundle.admit(&policy, Arrival::Link).await?.open(&policy).await?;
			assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, &[PAYLOAD]));
			Ok(())
		}
		cases {
			under_no_key => (policy(RulePolicy::new().without_demand(), KeyRing::default()), &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD]),
			under_no_context => (RulePolicy::new().without_demand(), &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD]),
			and_is_a_signature => (
				policy(RulePolicy::new().without_demand(), KeyRing::default()),
				&[ENCRYPTED_BIB_OF_BOTH, GATEWAY_BCB_OF_BOTH, PAYLOAD],
			),
		}
	}

	/// The admission has the key of the source, and the opening has another
	/// one.
	#[tokio::test]
	async fn a_block_opens_under_the_key_that_encrypted_it_alone() -> Result<(), SecurityRefusal> {
		let mut others = KeyRing::default();
		others.add_confidentiality_key(source(), Destinations::Each, ConfidentialityKey::shared([0x5a; 32])?)?;

		let admitted = admit(DATA, &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD], RulePolicy::new().without_demand()).await?;
		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), others)).await;
		assert_eq!(opened.err(), Some(SecurityRefusal::FailedCheck));
		Ok(())
	}

	// The gateway encrypts the signature, and the source encrypts the age that
	// the signature covers. The node has no key for the age.
	tb_cases! {
		async fn a_block_that_stays_encrypted_leaves_with_its_operations(
			(signature, plain, operations): ([RawBlock; 2], &[RawBlock], &[(SecurityService, u64)])
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			keys.add_integrity_key(source(), Destinations::Each, IntegrityKey::shared(HMAC_KEY)?)?;
			keys.add_confidentiality_key(gateway(), Destinations::Each, ConfidentialityKey::shared(GATEWAY_KEY)?)?;

			let policy = policy(RulePolicy::new().without_demand(), keys);
			let [bib, bcb] = signature;
			let blocks = [bib, bcb, ENCRYPTED_AGE, BCB_OF_AGE, UNKNOWN, PAYLOAD];
			let admitted = decode(raw_bundle(DATA, &blocks))?.admit(&policy, Arrival::Link).await?;

			let opened = admitted.open(&policy).await?;
			assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, plain));

			let verified = opened.verified().iter().map(|operation| (operation.service(), operation.target()));
			assert_eq!(verified.collect::<Vec<_>>(), operations);
			Ok(())
		}
		cases {
			beside_a_signature_that_stays => (
				[ENCRYPTED_BIB_OF_BOTH, GATEWAY_BCB_OF_BOTH],
				&[with_crc32(BIB_OF_PAYLOAD), UNKNOWN, PAYLOAD],
				&[(SecurityService::Confidentiality, 5), (SecurityService::Integrity, 1)],
			),
			and_its_security_block => (
				[ENCRYPTED_BIB_OF_AGE, GATEWAY_BCB_OF_BIB_OF_AGE],
				&[UNKNOWN, PAYLOAD],
				&[],
			),
		}
	}

	/// The node has the key of the gateway alone.
	#[tokio::test]
	async fn a_payload_opens_after_a_block_that_stays_encrypted() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(gateway(), Destinations::Each, ConfidentialityKey::shared(GATEWAY_KEY)?)?;

		let policy = policy(RulePolicy::new().without_demand(), keys);
		let blocks = [BCB_OF_AGE, ENCRYPTED_AGE, GATEWAY_BCB_OF_PAYLOAD, GATEWAY_CIPHERTEXT];

		let admitted = decode(raw_bundle(DATA, &blocks))?.admit(&policy, Arrival::Link).await?;
		assert_eq!(admitted.open(&policy).await?.bundle().payload(), [1, 2, 3, 4]);
		Ok(())
	}

	// The payload is in the clear, and the signature on it stays with the one
	// on the encrypted age (RFC 9172 §3.8).
	tb_cases! {
		async fn an_opened_signature_covers_two_blocks((bib, bcb): (RawBlock, RawBlock)) -> Result<(), SecurityRefusal> {
			let opened = open(&[bib, bcb, GATEWAY_CIPHERTEXT_OF_AGE, GATEWAY_BCB_OF_AGE, PAYLOAD]).await?;
			assert!(opened.meets(&Demand::integrity()));
			assert!(opened.meets(&Demand::integrity().with_target(3)));
			assert_eq!(opened.bundle().birth().age(), Some(Duration::from_millis(300)));
			Ok(())
		}
		cases {
			from_the_payload => (ENCRYPTED_BIB_OF_BOTH, GATEWAY_BCB_OF_BOTH),
			from_the_age => (ENCRYPTED_BIB_OF_BOTH_FROM_THE_AGE, GATEWAY_BCB_OF_BOTH_FROM_THE_AGE),
		}
	}

	// The gateway encrypted the block 5, 3, or 2 of each row.
	tb_cases! {
		async fn a_bundle_with_a_bad_plaintext_is_refused((blocks, refusal): (&[RawBlock], SecurityRefusal)) {
			assert_eq!(open(blocks).await.err(), Some(refusal));
		}
		cases {
			of_a_signature_on_another_payload => (
				&[
					ENCRYPTED_BIB_OF_PAYLOAD,
					GATEWAY_BCB_OF_BIB,
					GATEWAY_BCB_OF_ANOTHER_PAYLOAD,
					ANOTHER_GATEWAY_CIPHERTEXT,
				],
				SecurityRefusal::FailedCheck,
			),
			of_a_signature_on_a_payload_in_the_clear => (
				&[ENCRYPTED_BIB_OF_PAYLOAD, GATEWAY_BCB_OF_BIB, PAYLOAD],
				SecurityRefusal::Bundle(BundleRefusal::ForbiddenTarget(5)),
			),
			of_a_signature_on_the_primary_block => (
				&[
					RawBlock {
						data:
							"c2346b178fd1c583fbbd06eea370af16a865f0dc909ea190f90e4af60906ad51b49faab23bc397c47df639d90ba0\
							be7d5fafedfe65f0ae95d2b735b650ce27deb74fd4fadfd0",
						..ENCRYPTED_BIB_OF_PAYLOAD
					},
					RawBlock {
						data:
							"810502018202820f008382014c000102030405060708090a0b820203820407818182015015cd5dadf9b6ead5b65a\
							ecd20b3e7c1c",
						..GATEWAY_BCB_OF_BIB
					},
					GATEWAY_BCB_OF_PAYLOAD,
					GATEWAY_CIPHERTEXT,
				],
				SecurityRefusal::Bundle(BundleRefusal::ForbiddenTarget(5)),
			),
			of_a_signature_on_a_block_that_is_not_there => (
				&[
					RawBlock { data: "c23d6b168fd1c583fbbe056da4b353", ..ENCRYPTED_BIB_OF_PAYLOAD },
					RawBlock {
						data: "810502018202820f008382014c000102030405060708090a0b82020382040781818201508eba8d7c9d7a1a2e37\
							43694a322b994e",
						..GATEWAY_BCB_OF_BIB
					},
					PAYLOAD,
				],
				SecurityRefusal::Bundle(BundleRefusal::UnknownTarget(9)),
			),
			of_an_age_outside_the_format => (
				&[CIPHERTEXT_OF_ANOTHER_FORMAT, GATEWAY_BCB_OF_ANOTHER_FORMAT, PAYLOAD],
				SecurityRefusal::Bundle(BundleRefusal::TrailingOctets),
			),
			of_the_local_node_as_the_previous_node => (
				&[
					RawBlock::new(6, 2, "c136e80cf22cb876fb"),
					RawBlock {
						data: "810202018202820f008382014c000102030405060708090a0b82020382040781818201509a9c80315cdb81d30a\
							d1587d44e80777",
						..GATEWAY_BCB_OF_BIB
					},
					PAYLOAD,
				],
				LOCAL_NODE,
			),
		}
	}

	tb_cases! {
		async fn a_payload_that_stays_encrypted_is_refused(policy: RulePolicy) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(DATA, &[BCB_OF_PAYLOAD, CIPHERTEXT]))?;
			let admitted = bundle.admit(&policy, Arrival::Link).await?;
			assert_eq!(
				admitted.open(&policy).await.err(),
				Some(unchecked(SecurityService::Confidentiality, 1))
			);
			Ok(())
		}
		cases {
			under_no_key => policy(RulePolicy::new().without_demand(), KeyRing::default()),
			under_no_context => RulePolicy::new().without_demand(),
		}
	}

	#[tokio::test]
	async fn a_bundle_with_nothing_encrypted_stays_as_it_is() -> Result<(), SecurityRefusal> {
		let blocks = [BIB_OF_PAYLOAD, RawBlock::PAYLOAD];
		let opened = open(&blocks).await?;
		assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, &blocks));
		assert_eq!(opened.verified().len(), 1);
		Ok(())
	}

	#[tokio::test]
	async fn a_payload_opens_in_the_buffer_that_arrived() -> Result<(), SecurityRefusal> {
		let admitted = admit(DATA, &[BCB_OF_PAYLOAD, CIPHERTEXT], RulePolicy::new().without_demand()).await?;
		let address = admitted.bundle().payload().as_ptr();
		let opened = admitted.open(&policy(RulePolicy::new().without_demand(), keys()?)).await?;
		assert_eq!(opened.bundle().payload().as_ptr(), address);
		Ok(())
	}

	/// The tag can end the ciphertext, and leaves the block with it.
	#[tokio::test]
	async fn an_opened_age_ends_ahead_of_its_tag() -> Result<(), SecurityRefusal> {
		let bcb = RawBlock {
			data: "810302018202820a008382014c18191a1b1c1d1e1f202122238202038204078180",
			..BCB_OF_AGE
		};

		let ciphertext = RawBlock { data: "794f983156161777e4cb6c3552f743bcb25ef3", ..ENCRYPTED_AGE };
		let opened = open(&[bcb, ciphertext, PAYLOAD]).await?;
		assert_eq!(
			opened.bundle().encoding().to_vec(),
			raw_bundle(DATA, &[with_crc32(AGE), PAYLOAD])
		);
		Ok(())
	}

	// The tag can end the ciphertext, and leaves the payload with it.
	tb_cases! {
		async fn an_opened_payload_ends_ahead_of_its_tag(
			(ciphertext, plaintext): (&'static str, &'static str)
		) -> Result<(), SecurityRefusal> {
			let bcb = RawBlock {
				data: "810102018202820a008382014c000102030405060708090a0b8202038204078180",
				..BCB_OF_PAYLOAD
			};

			let opened = open(&[bcb, RawBlock { data: ciphertext, ..PAYLOAD }]).await?;
			let payload = with_crc32(RawBlock { data: plaintext, ..PAYLOAD });
			assert_eq!(opened.bundle().encoding().to_vec(), raw_bundle(DATA, &[payload]));
			Ok(())
		}
		cases {
			of_four_octets => ("f655497d07062a91d6aea572a0b8ac6687e8b166", "01020304"),
			of_no_octets => ("447f8f3bd354ecd6f922a19c61f59a3c", ""),
		}
	}

	/// An opened bundle goes on through a gateway, which is not its
	/// destination.
	#[tokio::test]
	async fn an_opened_bundle_departs_in_the_clear() -> Result<(), SecurityRefusal> {
		let opened = open(&[BCB_OF_PAYLOAD, CIPHERTEXT]).await?;
		let departure = opened.bundle().departure(&gateway(), Duration::ZERO)?;
		let next = decode(departure.to_vec())?;
		assert_eq!(next.payload(), [1, 2, 3, 4]);
		assert_eq!(next.security_operations().count(), 0);
		Ok(())
	}
}
