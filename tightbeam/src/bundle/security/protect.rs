//! The security operations that this node adds to a bundle.
//!
//! # Sources
//!
//! - RFC 9172 §3.7 to §3.9: <https://datatracker.ietf.org/doc/html/rfc9172#section-3.7>
//! - RFC 9173 §3.8.1 and §4.8.1: <https://datatracker.ietf.org/doc/html/rfc9173#section-3.8.1>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

#[cfg(all(feature = "builder", feature = "signature"))]
use core::future::Future;

use crate::bundle::block::BlockHeader;
use crate::bundle::cbor::Writer;
use crate::bundle::security::{
	ConfidentialityContext, ContextId, IntegrityContext, Protection, RefusedBundle, SecurityRefusal, SecurityScope,
	SecurityService,
};
use crate::bundle::{
	BlockFlags, BlockType, Bundle, BundleBuilder, BundleRefusal, Lifetime, NewHead, NodeId, Payload, Preamble,
};
use crate::random::CryptoRngCore;

#[cfg(all(feature = "builder", feature = "signature"))]
use crate::builder::frame::{FrameBuilder, UnsignedFrame};
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::bundle::Birth;
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::core::Message;
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::crypto::sign::SigningIdentity;
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::crypto::x509::utils::CertificateExt;
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::marker::MaybeSend;
#[cfg(all(feature = "builder", feature = "signature"))]
use crate::x509::Certificate;

/// A security block that this node adds to a bundle for the payload.
struct Addition<'a> {
	source: &'a NodeId,
	/// The primary block in its canonical form.
	primary: Vec<u8>,
	/// The fields of the security block.
	header: BlockHeader,
}

impl<'a> Addition<'a> {
	/// The block of `source` that applies `service` to `bundle`.
	///
	/// Each rule that `bundle` can break is checked here, before a context
	/// changes the payload.
	fn new(bundle: &Bundle, service: SecurityService, source: &'a NodeId) -> Result<Self, SecurityRefusal> {
		if bundle.extent().is_some() {
			return Err(SecurityRefusal::Fragment);
		}

		let Preamble { primary, extensions, .. } = &bundle.preamble;
		extensions.check_payload_operation(service)?;

		// Each fragment needs the block that encrypts its payload (RFC 9172
		// §3.8).
		let (block_type, flags) = match service {
			SecurityService::Integrity => (BlockType::Integrity, BlockFlags::default()),
			SecurityService::Confidentiality => (BlockType::Confidentiality, BlockFlags::REPLICATED),
		};

		let checksum = Some(primary.block_checksum());
		let header = BlockHeader { block_type, number: extensions.free_number(), flags, checksum };
		let primary = bundle.preamble.canonical_primary(bundle.octets.head())?;
		Ok(Self { source, primary, header })
	}

	fn scope<'s>(&'s self, preamble: &'s Preamble) -> SecurityScope<'s> {
		SecurityScope {
			source: self.source,
			destination: preamble.primary.destination(),
			primary: &self.primary,
			target: Some(preamble.payload_header.canonical()),
			security: self.header.canonical(),
		}
	}

	/// The head of `bundle` with the block after its other extension blocks,
	/// and with no CRC on its payload, which `protection` replaces.
	fn write(&self, bundle: &Bundle, context: ContextId, protection: &Protection) -> Result<NewHead, BundleRefusal> {
		let Bundle { octets, preamble } = bundle;
		let [before_payload, ..] = preamble.payload_head.split(octets.head());

		let mut blocks = Writer::default();
		blocks.encoded(before_payload);

		self.header
			.write_block(&mut blocks, |data| protection.write(data, context, self.source));

		let payload_header = BlockHeader { checksum: None, ..preamble.payload_header };
		NewHead::new(blocks, &payload_header, octets.payload().len())
	}
}

impl Bundle {
	/// Adds a Block Integrity Block of the node `source`, which protects the
	/// payload under `context`.
	///
	/// - A node on the path signs the bundle of another node with this method.
	/// - A source that needs its bundle back after a refusal takes it too, on a
	///   bundle of [`BundleBuilder::without_fragments`]. A node checks no
	///   operation of a fragment.
	/// - Each other source takes [`BundleBuilder::with_integrity`].
	///
	/// The new block replaces the CRC of the payload. `None` for `rng` takes
	/// the random source of the operating system.
	///
	/// # Errors
	///
	/// [`RefusedBundle::into_bundle`] gives the bundle back as it was.
	///
	/// - [`SecurityRefusal::Fragment`] -- the bundle is a fragment.
	/// - [`BundleRefusal::ConflictingOperations`] -- the payload has a security operation.
	/// - The refusals of `context`.
	pub async fn with_integrity(
		self,
		context: &(impl IntegrityContext + ?Sized),
		source: &NodeId,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
	) -> Result<Self, RefusedBundle> {
		match self.sign(context, source, rng).await {
			Ok(head) => Ok(head.close(self.octets.into_payload())),
			Err(refusal) => Err(RefusedBundle::new(refusal, self)),
		}
	}

	/// The head of the bundle with a signature of `source`.
	async fn sign(
		&self,
		context: &(impl IntegrityContext + ?Sized),
		source: &NodeId,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
	) -> Result<NewHead, SecurityRefusal> {
		let addition = Addition::new(self, SecurityService::Integrity, source)?;
		let scope = addition.scope(&self.preamble);
		let rng = rng.map(|rng| rng as &mut (dyn CryptoRngCore + Send));
		let protection = context.protect(&scope, self.payload(), rng).await?;
		Ok(addition.write(self, context.id(), &protection)?)
	}

	/// Adds a Block Confidentiality Block of the node `source`, which encrypts
	/// the payload under `context` in the buffer that holds it.
	///
	/// - A gateway encrypts the bundle of another node with this method.
	/// - A source that needs its bundle back after a refusal takes it too, on a
	///   bundle of [`BundleBuilder::without_fragments`]. A node decrypts no
	///   fragment.
	/// - Each other source takes [`BundleBuilder::with_confidentiality`], or
	///   [`FrameBundleBuilder::with_confidentiality`] for a frame.
	///
	/// The new block replaces the CRC of the payload. `None` for `rng` takes
	/// the random source of the operating system.
	///
	/// # Errors
	///
	/// [`RefusedBundle::into_bundle`] gives the bundle back as it was.
	///
	/// - [`SecurityRefusal::Fragment`] -- the bundle is a fragment.
	/// - [`BundleRefusal::ConflictingOperations`] -- the payload has a security operation.
	/// - [`BundleRefusal::LocalNode`] -- the bundle names a LocalNode endpoint, which encryption can hide.
	/// - The refusals of `context`.
	pub async fn with_confidentiality(
		mut self,
		context: &(impl ConfidentialityContext + ?Sized),
		source: &NodeId,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
	) -> Result<Self, RefusedBundle> {
		match self.encrypt(context, source, rng).await {
			Ok(head) => Ok(head.close(self.octets.into_payload())),
			Err(refusal) => Err(RefusedBundle::new(refusal, self)),
		}
	}

	/// Encrypts the payload in place, and returns the head of the bundle with
	/// the operation of `source`.
	async fn encrypt(
		&mut self,
		context: &(impl ConfidentialityContext + ?Sized),
		source: &NodeId,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
	) -> Result<NewHead, SecurityRefusal> {
		if self.names_local_node() {
			return Err(BundleRefusal::LocalNode.into());
		}

		let addition = Addition::new(self, SecurityService::Confidentiality, source)?;
		let scope = addition.scope(&self.preamble);
		let (_, payload) = self.octets.split_mut();
		let rng = rng.map(|rng| rng as &mut (dyn CryptoRngCore + Send));
		let protection = context.protect(&scope, payload, rng).await?;
		Ok(addition.write(self, context.id(), &protection)?)
	}
}

/// The operation of a source on its own payload.
enum SourceOperation<'c> {
	Integrity(&'c dyn IntegrityContext),
	Confidentiality(&'c dyn ConfidentialityContext),
}

impl SourceOperation<'_> {
	/// `bundle` with this operation of the node `source`.
	async fn protect(self, bundle: Bundle, source: &NodeId) -> Result<Bundle, RefusedBundle> {
		match self {
			Self::Integrity(context) => bundle.with_integrity(context, source, None).await,
			Self::Confidentiality(context) => bundle.with_confidentiality(context, source, None).await,
		}
	}
}

/// A [`BundleBuilder`] that protects the payload as the source of its bundle.
///
/// [`BundleBuilder::with_integrity`] and
/// [`BundleBuilder::with_confidentiality`] give it, after the calls that set
/// the fields of the bundle.
///
/// - The bundle forbids fragments, because a node checks no operation of a fragment.
/// - The payload has no CRC, because the operation covers it.
#[must_use]
pub struct ProtectedBundleBuilder<'c> {
	builder: BundleBuilder,
	operation: SourceOperation<'c>,
}

impl<'c> ProtectedBundleBuilder<'c> {
	fn new(builder: BundleBuilder, operation: SourceOperation<'c>) -> Self {
		let builder = builder.without_fragments().with_payload_checksum(None);
		Self { builder, operation }
	}

	/// Makes the bundle with its protected payload. A `Vec` payload moves into
	/// it with no copy, and an encryption runs in that buffer.
	///
	/// The operating system gives each random octet. [`Bundle::with_integrity`]
	/// and [`Bundle::with_confidentiality`] take another random source.
	///
	/// # Errors
	///
	/// A refusal ends the bundle and its payload.
	///
	/// - [`BundleRefusal::NotANode`] -- the source is not one node, or the bundle is anonymous.
	/// - [`BundleRefusal::LocalNode`] -- the payload is encrypted, and the bundle names a LocalNode endpoint.
	/// - The refusals of [`BundleBuilder::build`] and of the context.
	pub async fn build(self, lifetime: Lifetime, payload: impl Into<Payload>) -> Result<Bundle, SecurityRefusal> {
		let bundle = self.builder.build(lifetime, payload)?;
		let source = bundle.source().node().ok_or(BundleRefusal::NotANode)?;
		Ok(self.operation.protect(bundle, &source).await?)
	}
}

impl BundleBuilder {
	/// Signs the payload under `context`, as the source of the bundle.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{BibHmacSha2, Destinations, IntegrityKey, KeyRing, SecurityRefusal};
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # tightbeam::runtime::rt::block_on(async {
	///
	/// let mut keys = KeyRing::default();
	/// keys.add_integrity_key("ipn:10.0".parse()?, Destinations::Each, IntegrityKey::shared([0x42; 48])?)?;
	/// let context = BibHmacSha2::new(Arc::new(keys));
	///
	/// let signed = BundleBuilder::new("ipn:20.1".parse()?, birth)
	///     .with_source("ipn:10.1".parse()?)
	///     .with_integrity(&context)
	///     .build(Lifetime::from_millis(3_600_000), b"telemetry")
	///     .await?;
	/// assert_eq!(signed.payload(), b"telemetry");
	/// # Ok::<(), SecurityRefusal>(())
	/// # })?;
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	pub fn with_integrity(self, context: &dyn IntegrityContext) -> ProtectedBundleBuilder<'_> {
		ProtectedBundleBuilder::new(self, SourceOperation::Integrity(context))
	}

	/// Encrypts the payload under `context`, as the source of the bundle.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{BcbAesGcm, ConfidentialityKey, Destinations, KeyRing, SecurityRefusal};
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # tightbeam::runtime::rt::block_on(async {
	///
	/// let mut keys = KeyRing::default();
	/// let key = ConfidentialityKey::wrapping([0x42; 32])?;
	/// keys.add_confidentiality_key("ipn:10.0".parse()?, Destinations::Each, key)?;
	/// let context = BcbAesGcm::new(Arc::new(keys));
	///
	/// let sealed = BundleBuilder::new("ipn:20.1".parse()?, birth)
	///     .with_source("ipn:10.1".parse()?)
	///     .with_confidentiality(&context)
	///     .build(Lifetime::from_millis(3_600_000), b"telemetry")
	///     .await?;
	/// assert!(sealed.has_encrypted_payload());
	/// # Ok::<(), SecurityRefusal>(())
	/// # })?;
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	pub fn with_confidentiality(self, context: &dyn ConfidentialityContext) -> ProtectedBundleBuilder<'_> {
		ProtectedBundleBuilder::new(self, SourceOperation::Confidentiality(context))
	}

	/// Puts `frame` in the bundle, under one signature that covers the frame,
	/// its message, and the header of the bundle.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::Version;
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
	/// # use tightbeam::testing::{TestCertificate, TestIdentity, TestKey, TestMessage};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # let key = TestKey::insecure_fixed_signing();
	/// # let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
	/// # let identity = TestIdentity::presenting(certificate, &key);
	/// # let reading = TestMessage::sample(None);
	/// # tightbeam::runtime::rt::block_on(async {
	///
	/// let frame = Version::V2
	///     .compose()
	///     .with_id("reading-7")
	///     .with_order(7)
	///     .with_lifetime(3_600)
	///     .with_message(reading);
	///
	/// let signed = BundleBuilder::new("ipn:20.1".parse()?, birth)
	///     .with_source("ipn:10.1".parse()?)
	///     .with_frame(frame)
	///     .build(&identity)
	///     .await?;
	/// assert_eq!(signed.lifetime(), Lifetime::from_millis(3_600_000));
	/// # Ok::<(), Box<dyn std::error::Error>>(())
	/// # })?;
	/// # Ok::<(), Box<dyn std::error::Error>>(())
	/// ```
	#[cfg(all(feature = "builder", feature = "signature"))]
	pub fn with_frame<T: Message>(self, frame: FrameBuilder<T>) -> FrameBundleBuilder<'static, T> {
		FrameBundleBuilder { builder: self.without_fragments(), frame, confidentiality: None }
	}
}

/// A bundle and its frame, up to the signature that covers both.
#[cfg(all(feature = "builder", feature = "signature"))]
struct UnsignedBundle<'i, T> {
	builder: BundleBuilder,
	lifetime: Lifetime,
	frame: UnsignedFrame<'i, T>,
	/// The octets of the bundle that the signature covers.
	header: Vec<u8>,
}

#[cfg(all(feature = "builder", feature = "signature"))]
impl<T: Message> UnsignedBundle<'_, T> {
	/// Signs the frame, and makes the bundle around it. `confidentiality`
	/// encrypts the signed frame.
	async fn sign(self, confidentiality: Option<&dyn ConfidentialityContext>) -> crate::error::Result<Bundle> {
		let Self { builder, lifetime, frame, header } = self;
		let frame = frame.sign(Some(&header)).await?;
		let payload = crate::encode(&frame)?;

		let bundle = match confidentiality {
			Some(context) => builder.with_confidentiality(context).build(lifetime, payload).await?,
			None => builder.build(lifetime, payload)?,
		};
		Ok(bundle)
	}
}

/// A [`BundleBuilder`] and the frame that its bundle carries.
///
/// [`BundleBuilder::with_frame`] gives it, after the calls that set the fields
/// of the bundle.
///
/// - The bundle has the lifetime of the frame.
/// - The bundle forbids fragments, because a part of a frame proves nothing.
/// - The payload keeps its CRC, because a relay with no certificate finds
///   accidental damage with it. An encrypted payload has none, because the
///   encryption covers it.
#[cfg(all(feature = "builder", feature = "signature"))]
#[must_use]
pub struct FrameBundleBuilder<'c, T: Message> {
	builder: BundleBuilder,
	frame: FrameBuilder<T>,
	/// The encryption of the signed frame.
	confidentiality: Option<&'c dyn ConfidentialityContext>,
}

#[cfg(all(feature = "builder", feature = "signature"))]
impl<'c, T: Message> FrameBundleBuilder<'c, T> {
	/// Encrypts the signed frame under `context`, as the source of the bundle.
	///
	/// The encryption hides the whole frame, its metadata and its signature
	/// included. The destination checks the signature at [`Bundle::open`], and
	/// demands it with [`Demand::signature`].
	///
	/// [`Demand::signature`]: crate::bundle::security::Demand::signature
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{BcbAesGcm, ConfidentialityKey, Destinations, KeyRing};
	/// use tightbeam::Version;
	/// # use core::time::Duration;
	/// # use tightbeam::bundle::{Birth, BundleBuilder};
	/// # use tightbeam::testing::{TestCertificate, TestIdentity, TestKey, TestMessage};
	/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	/// # let key = TestKey::insecure_fixed_signing();
	/// # let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
	/// # let identity = TestIdentity::presenting(certificate, &key);
	/// # let reading = TestMessage::sample(None);
	/// # tightbeam::runtime::rt::block_on(async {
	///
	/// let mut keys = KeyRing::default();
	/// let key = ConfidentialityKey::wrapping([0x42; 32])?;
	/// keys.add_confidentiality_key("ipn:10.0".parse()?, Destinations::Each, key)?;
	/// let context = BcbAesGcm::new(Arc::new(keys));
	///
	/// let frame = Version::V2
	///     .compose()
	///     .with_id("reading-7")
	///     .with_order(7)
	///     .with_lifetime(3_600)
	///     .with_message(reading);
	///
	/// let sealed = BundleBuilder::new("ipn:20.1".parse()?, birth)
	///     .with_source("ipn:10.1".parse()?)
	///     .with_frame(frame)
	///     .with_confidentiality(&context)
	///     .build(&identity)
	///     .await?;
	/// assert!(sealed.has_encrypted_payload());
	/// # Ok::<(), Box<dyn std::error::Error>>(())
	/// # })?;
	/// # Ok::<(), Box<dyn std::error::Error>>(())
	/// ```
	pub fn with_confidentiality(mut self, context: &'c dyn ConfidentialityContext) -> Self {
		self.confidentiality = Some(context);
		self
	}

	/// Makes the bundle, and signs it and its frame as `identity`.
	///
	/// - The certificate of `identity` names the node of the source, in an
	///   other name of the form [`BUNDLE_EID`](crate::oids::BUNDLE_EID).
	/// - `identity` signs in place of a signer that the frame has.
	///
	/// A node checks the signature under [`SecurityPolicy::frame_trust`]. The
	/// frame also passes [`Frame::verify`] on its own, after it left the
	/// bundle.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::ForeignSigner`] -- the certificate does not name the node of the source.
	/// - [`CertificateValidationError`] -- the bundle is made or expires
	///   outside the validity of the certificate, so a node can refuse it on its way.
	/// - [`BundleRefusal::NoLifetime`] -- the frame has no lifetime, or a lifetime of zero.
	/// - [`BundleRefusal::LifetimeRange`] -- the lifetime has more milliseconds than a `u64` holds.
	/// - [`BundleRefusal::NotANode`] -- the source is not one node, or the bundle is anonymous.
	/// - The refusals of [`BundleBuilder::build`], and the errors of
	///   [`FrameBuilder::build_and_sign_with_provider`].
	/// - The refusals of [`ProtectedBundleBuilder::build`], for a frame that is encrypted.
	///
	/// [`CertificateValidationError`]: crate::crypto::x509::error::CertificateValidationError
	/// [`Frame::verify`]: crate::Frame::verify
	/// [`SecurityPolicy::frame_trust`]: crate::bundle::security::SecurityPolicy::frame_trust
	pub fn build(
		self,
		identity: &SigningIdentity,
	) -> impl Future<Output = crate::error::Result<Bundle>> + MaybeSend + use<'_, 'c, T> {
		// The frame builder is not `Send`, so it ends before the future starts.
		let confidentiality = self.confidentiality;
		let unsigned = self.unsigned(identity);
		async move { unsigned?.sign(confidentiality).await }
	}

	/// The bundle up to the signature of `identity`.
	fn unsigned(self, identity: &SigningIdentity) -> crate::error::Result<UnsignedBundle<'_, T>> {
		let Self { builder, frame, .. } = self;
		let frame = frame.build_unsigned(identity)?;
		let lifetime = Lifetime::try_from(frame.metadata())?;

		// The header is complete before the payload is, and the bundle around
		// no payload has the same one.
		let around_no_payload = builder.clone().build(lifetime, Vec::new())?;
		around_no_payload.check_signer(identity.certificate())?;

		let header = around_no_payload.frame_header()?;
		Ok(UnsignedBundle { builder, lifetime, frame, header })
	}
}

#[cfg(all(feature = "builder", feature = "signature"))]
impl Bundle {
	/// Refuses `certificate` for the signature of the source, unless it names
	/// the node of the source and is valid until the bundle expires.
	fn check_signer(&self, certificate: &Certificate) -> crate::error::Result<()> {
		let source = self.source().node().ok_or(BundleRefusal::NotANode)?;
		if !source.is_named_by(certificate) {
			return Err(SecurityRefusal::ForeignSigner.into());
		}

		// A bundle with no creation time states no instant to compare.
		if let Birth::Clocked { at, .. } = self.birth() {
			let created = at.unix().get();
			let expiry = created.saturating_add(self.lifetime().as_millis());
			certificate.validate_expiry_at(created / 1_000)?;
			certificate.validate_expiry_at(expiry.div_ceil(1_000))?;
		}

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use core::num::NonZeroU32;
	use core::time::Duration;

	use rand_core::CryptoRng;

	use super::*;
	use crate::bundle::fixtures::{decode, endpoint, flag, node, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::{
		gateway, keys, source, KeyModule, AGE, BCB_OF_PAYLOAD, BIB_OF_PAYLOAD, BIB_OF_PRIMARY, CIPHERTEXT, HMAC_KEY,
	};
	use crate::bundle::security::{
		Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextKeys, Demand, Destinations, IntegrityKey, KeyRing,
		RulePolicy, SecurityService, SecurityValue,
	};
	use crate::bundle::{Birth, BundleStatus, Checksum, ReasonCode, StatusReport};
	use crate::marker::MaybeSendFuture;
	use crate::random::RngCore;
	use crate::tb_cases;
	use crate::testing::vectors::{patterned, unhex};
	use crate::testing::PublishedDraw;

	#[cfg(not(feature = "std"))]
	use alloc::sync::Arc;
	#[cfg(feature = "std")]
	use std::sync::Arc;

	fn plain() -> Result<Bundle, BundleRefusal> {
		decode(raw_bundle(RawPrimary::DATA, &[RawBlock::PAYLOAD]))
	}

	fn hmac(key: IntegrityKey) -> Result<BibHmacSha2, SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(source(), Destinations::Each, key)?;
		Ok(BibHmacSha2::new(Arc::new(keys)))
	}

	fn gcm(key: ConfidentialityKey) -> Result<BcbAesGcm, SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(source(), Destinations::Each, key)?;
		Ok(BcbAesGcm::new(Arc::new(keys)))
	}

	// Each bundle comes from an encoder that shares no code with this crate.
	// The random source draws the octets 0, 1, 2, and so on. AES-GCM draws its
	// initialization vector ahead of its key.
	tb_cases! {
		async fn a_signed_bundle_has_the_octets_of_another_encoder(
			(key, octets): (Result<IntegrityKey, SecurityRefusal>, &str)
		) -> Result<(), SecurityRefusal> {
			let context = hmac(key?)?;
			let signed = plain()?.with_integrity(&context, &source(), Some(&mut PublishedDraw(patterned(48)))).await?;
			assert_eq!(signed.encoding().to_vec(), unhex(octets));

			let policy = RulePolicy::new().without_demand().with_integrity_context(context);
			let admitted = decode(unhex(octets))?.admit(&policy, Arrival::Link).await?;
			assert_eq!(admitted.verified().len(), 1);
			Ok(())
		}
		cases {
			under_a_key_of_32_octets => (
				IntegrityKey::shared([0x42; 32]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258368101\
				01018202820a0082820105820307818182015820c9a8613becee883bd4d92fb17df21efe1cedc7b40189ad09b5ba8972e686\
				5f04440ce414db85010100004401020304ff",
			),
			under_a_key_of_48_octets => (
				IntegrityKey::shared([0x42; 48]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258468101\
				01018202820a00828201068203078181820158307055361fdd337d4b7150ec708eb6619bcf12bea9b90cb06420e6772bf3a0\
				1e687c45b821adb8700ba62523946d803e0444089a9cb785010100004401020304ff",
			),
			under_a_key_of_64_octets => (
				IntegrityKey::shared([0x42; 64]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258568101\
				01018202820a0082820107820307818182015840c59d579501255251937440714d37af566b82c90f5b080091d903f5cfe5ba\
				1c85e5451ad388a7dc265190aea8926daac4075b048ec37f844c7657ee1632eff55344725c21e085010100004401020304ff",
			),
			under_a_wrapping_key_of_16_octets => (
				IntegrityKey::wrapping([0x42; 16]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258828101\
				01018202820a008382010682025838363e441a2a9fbc53a7b4be2d5478b852c4c131750932b4c4d3d9c0c35728452944fca3\
				b55836c2eea6abcf8030d2bc597cec06ede328ac06820307818182015830e4d526b0b3e9e8012991f6db9c66a4be3b076d56\
				1594140413aedbb137330d2d980a8e189df001a5a4b34aa6e9c9a51c444475664485010100004401020304ff",
			),
			under_a_wrapping_key_of_24_octets => (
				IntegrityKey::wrapping([0x42; 24]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258828101\
				01018202820a008382010682025838c45ae4d9a33fb805ebc02eacd3e36dfeee9d3449b1ab7d971547c717fa7b19a7e6b527\
				46b9d374b874bc2f47dbf4b1a65a4516d0892ef71e820307818182015830e4d526b0b3e9e8012991f6db9c66a4be3b076d56\
				1594140413aedbb137330d2d980a8e189df001a5a4b34aa6e9c9a51c448d606a3985010100004401020304ff",
			),
			under_a_wrapping_key_of_32_octets => (
				IntegrityKey::wrapping([0x42; 32]),
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860b02000258828101\
				01018202820a008382010682025838d7c45de634ab26c3c06d30f7d47252f40cb56e52d6773768156db65f503747292a072b\
				97a265610c3aa57dfe2205a25c4e53fea8958b3203820307818182015830e4d526b0b3e9e8012991f6db9c66a4be3b076d56\
				1594140413aedbb137330d2d980a8e189df001a5a4b34aa6e9c9a51c44ea1f574485010100004401020304ff",
			),
		}
	}

	tb_cases! {
		async fn an_encrypted_bundle_has_the_octets_of_another_encoder(
			(kek, octets): (&[u8], &str)
		) -> Result<(), SecurityRefusal> {
			let context = gcm(ConfidentialityKey::wrapping(kek)?)?;
			let sealed = plain()?.with_confidentiality(&context, &source(), Some(&mut PublishedDraw(patterned(44)))).await?;
			assert_eq!(sealed.encoding().to_vec(), unhex(octets));

			let policy = RulePolicy::new().without_demand().with_confidentiality_context(context);
			let admitted = decode(unhex(octets))?.admit(&policy, Arrival::Link).await?;
			assert_eq!(admitted.open(&policy).await?.bundle().payload(), [1, 2, 3, 4]);
			Ok(())
		}
		cases {
			under_a_key_of_16_octets => (
				&[0x42; 16],
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860c02010258508101\
				02018202820a008482014c000102030405060708090a0b82020182035818dcd03545e0a2cd3880641e19be9404c5702b12ce\
				006822818204078181820150940a5d95eb1e7aeb5ada9a68bc82fc3444576726178501010000447c9055bcff",
			),
			under_a_key_of_24_octets => (
				&[0x42; 24],
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860c02010258508101\
				02018202820a008482014c000102030405060708090a0b82020182035818a9ac00908465fe2603ae89bd8a965a1d218cef08\
				3a8219338204078181820150940a5d95eb1e7aeb5ada9a68bc82fc34443b09e6858501010000447c9055bcff",
			),
			under_a_key_of_32_octets => (
				&[0x42; 32],
				"9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52860c02010258608101\
				02018202820a008482014c000102030405060708090a0b82020382035828dea66e743f6ce10083cc5a2e47d793e04ec6e756\
				f8c2014ef65053fd1a41edd9d993d250864cc34982040781818201500b9e8bc74ff906b459138f6c826386d044b3e8d6a185\
				0101000044a0879b56ff",
			),
		}
	}

	/// The octets of the parameter `id` of the one operation of `bundle`.
	fn parameter(bundle: &Bundle, id: u64) -> Option<Vec<u8>> {
		let operation = bundle.security_operations().next()?;
		let (_, value) = operation.parameters().find(|(found, _)| *found == id)?;
		match value {
			SecurityValue::Bytes(octets) => Some(octets.to_vec()),
			_ => None,
		}
	}

	/// The operating system draws the vectors and the keys, so two operations
	/// on one bundle never have the same ones. RFC 9173 §4.3 gives the vector
	/// the identifier 1 and the wrapped key the identifier 3.
	#[tokio::test]
	async fn two_encryptions_have_two_vectors_and_two_keys() -> Result<(), SecurityRefusal> {
		let context = gcm(ConfidentialityKey::wrapping([0x42; 32])?)?;
		let first = plain()?.with_confidentiality(&context, &source(), None).await?;
		let second = plain()?.with_confidentiality(&context, &source(), None).await?;
		assert_ne!(parameter(&first, 1), parameter(&second, 1));
		assert_ne!(parameter(&first, 3), parameter(&second, 3));
		assert_ne!(first.payload(), [1, 2, 3, 4]);
		Ok(())
	}

	/// RFC 9173 §3.3 gives the wrapped key the identifier 2.
	#[tokio::test]
	async fn two_signatures_have_two_keys() -> Result<(), SecurityRefusal> {
		let context = hmac(IntegrityKey::wrapping([0x42; 32])?)?;
		let first = plain()?.with_integrity(&context, &source(), None).await?;
		let second = plain()?.with_integrity(&context, &source(), None).await?;
		assert_ne!(parameter(&first, 2), parameter(&second, 2));
		Ok(())
	}

	#[tokio::test]
	async fn a_new_block_comes_last_with_the_lowest_free_number() -> Result<(), SecurityRefusal> {
		let hop_count = RawBlock { number: 2, ..RawBlock::new(10, 2, "820602") };
		let bundle = decode(raw_bundle(
			RawPrimary::DATA,
			&[hop_count, AGE, BIB_OF_PRIMARY, RawBlock::PAYLOAD],
		))?;
		let context = hmac(IntegrityKey::shared(HMAC_KEY)?)?;

		let signed = bundle.with_integrity(&context, &source(), None).await?;
		let blocks = signed.extension_blocks().map(|block| (block.block_type(), block.number()));
		assert_eq!(
			blocks.collect::<Vec<_>>(),
			[
				(BlockType::HopCount, 2),
				(BlockType::BundleAge, 3),
				(BlockType::Integrity, 5),
				(BlockType::Integrity, 4),
			]
		);
		Ok(())
	}

	#[tokio::test]
	async fn an_operation_names_the_node_that_adds_it() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(gateway(), Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;

		let context = BcbAesGcm::new(Arc::new(keys));

		let sealed = plain()?.with_confidentiality(&context, &gateway(), None).await?;
		let operations = sealed
			.security_operations()
			.map(|operation| (operation.service(), operation.source().clone(), operation.target()));
		assert_eq!(
			operations.collect::<Vec<_>>(),
			[(SecurityService::Confidentiality, gateway(), 1)]
		);
		Ok(())
	}

	/// Each fragment of a bundle with an encrypted payload needs the block
	/// (RFC 9172 §3.8).
	#[tokio::test]
	async fn an_encryption_goes_in_each_fragment() -> Result<(), SecurityRefusal> {
		let sealed = plain()?.with_confidentiality(&contexts()?.1, &source(), None).await?;
		let flags = sealed.extension_blocks().map(|block| block.flags().is_replicated());
		assert_eq!(flags.collect::<Vec<_>>(), [true]);
		Ok(())
	}

	#[tokio::test]
	async fn the_payload_stays_in_the_buffer_that_holds_it() -> Result<(), SecurityRefusal> {
		let made = plain()?;
		let address = made.payload().as_ptr();
		let signed = made
			.with_integrity(&hmac(IntegrityKey::shared(HMAC_KEY)?)?, &source(), None)
			.await?;
		assert_eq!(signed.payload().as_ptr(), address);

		let made = plain()?;
		let address = made.payload().as_ptr();
		let context = gcm(ConfidentialityKey::wrapping([0x42; 32])?)?;
		let sealed = made.with_confidentiality(&context, &source(), None).await?;
		assert_eq!(sealed.payload().as_ptr(), address);
		Ok(())
	}

	/// The refusal, and the octets of the bundle that it gives back.
	fn refused(protected: Result<Bundle, RefusedBundle>) -> Option<(SecurityRefusal, Vec<u8>)> {
		let refused = protected.err()?;
		Some((refused.refusal(), refused.into_bundle().encoding().to_vec()))
	}

	/// The octets of [`plain`].
	fn plain_octets() -> Vec<u8> {
		raw_bundle(RawPrimary::DATA, &[RawBlock::PAYLOAD])
	}

	const FRAGMENT: RawPrimary = RawPrimary { flags: flag::IS_FRAGMENT, fragment: Some((96, 200)), ..RawPrimary::DATA };

	/// A bundle that a node on the way joined from its fragments.
	const JOINED: RawPrimary = RawPrimary { fragment: Some((0, 4)), ..FRAGMENT };

	tb_cases! {
		async fn a_bundle_that_takes_no_operation_comes_back_as_it_was(
			(primary, blocks, refusal): (RawPrimary, &[RawBlock], SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(primary, blocks);
			let signed = decode(octets.clone())?.with_integrity(&hmac(IntegrityKey::shared(HMAC_KEY)?)?, &source(), None).await;
			assert_eq!(refused(signed), Some((refusal, octets.clone())));

			let context = gcm(ConfidentialityKey::wrapping([0x42; 32])?)?;
			let sealed = decode(octets.clone())?.with_confidentiality(&context, &source(), None).await;
			assert_eq!(refused(sealed), Some((refusal, octets)));
			Ok(())
		}
		cases {
			that_is_a_fragment => (FRAGMENT, &[RawBlock::PAYLOAD], SecurityRefusal::Fragment),
			that_was_joined => (JOINED, &[RawBlock::PAYLOAD], SecurityRefusal::Fragment),
			with_an_encrypted_payload => (
				RawPrimary::DATA,
				&[BCB_OF_PAYLOAD, CIPHERTEXT],
				SecurityRefusal::Bundle(BundleRefusal::ConflictingOperations(1)),
			),
			with_a_signed_payload => (
				RawPrimary::DATA,
				&[BIB_OF_PAYLOAD, RawBlock::PAYLOAD],
				SecurityRefusal::Bundle(BundleRefusal::ConflictingOperations(1)),
			),
		}
	}

	#[tokio::test]
	async fn a_node_with_no_key_adds_no_operation() -> Result<(), SecurityRefusal> {
		let keys: Arc<dyn ContextKeys> = Arc::new(KeyRing::default());
		let signed = plain()?
			.with_integrity(&BibHmacSha2::new(Arc::clone(&keys)), &source(), None)
			.await;
		assert_eq!(refused(signed), Some((SecurityRefusal::UnknownKey, plain_octets())));

		let sealed = plain()?.with_confidentiality(&BcbAesGcm::new(keys), &source(), None).await;
		assert_eq!(refused(sealed), Some((SecurityRefusal::UnknownKey, plain_octets())));
		Ok(())
	}

	#[tokio::test]
	async fn a_source_with_no_key_makes_no_bundle() -> Result<(), SecurityRefusal> {
		let keys: Arc<dyn ContextKeys> = Arc::new(KeyRing::default());
		let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
		let builder = BundleBuilder::new(endpoint("ipn:20.1"), birth).with_source(endpoint("ipn:10.1"));
		let hour = Lifetime::from_millis(3_600_000);

		let context = BibHmacSha2::new(Arc::clone(&keys));
		let signed = builder.clone().with_integrity(&context).build(hour, b"telemetry").await;
		assert_eq!(signed.err(), Some(SecurityRefusal::UnknownKey));

		let context = BcbAesGcm::new(keys);
		let sealed = builder.with_confidentiality(&context).build(hour, b"telemetry").await;
		assert_eq!(sealed.err(), Some(SecurityRefusal::UnknownKey));
		Ok(())
	}

	/// A random source that gives no octets. Each source of the test harness
	/// gives some.
	struct NoSource;

	impl RngCore for NoSource {
		fn next_u32(&mut self) -> u32 {
			0
		}

		fn next_u64(&mut self) -> u64 {
			0
		}

		fn fill_bytes(&mut self, _dest: &mut [u8]) {}

		fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand_core::Error> {
			Err(NonZeroU32::MIN.into())
		}
	}

	impl CryptoRng for NoSource {}

	#[tokio::test]
	async fn a_random_source_that_fails_protects_nothing() -> Result<(), SecurityRefusal> {
		let signed = plain()?
			.with_integrity(&hmac(IntegrityKey::wrapping([0x42; 32])?)?, &source(), Some(&mut NoSource))
			.await;
		assert_eq!(refused(signed), Some((SecurityRefusal::RandomSource, plain_octets())));

		let context = gcm(ConfidentialityKey::wrapping([0x42; 32])?)?;
		let sealed = plain()?.with_confidentiality(&context, &source(), Some(&mut NoSource)).await;
		assert_eq!(refused(sealed), Some((SecurityRefusal::RandomSource, plain_octets())));
		Ok(())
	}

	/// A shared AES key gives no fresh key for each operation.
	#[tokio::test]
	async fn a_shared_aes_key_encrypts_nothing() -> Result<(), SecurityRefusal> {
		let context = BcbAesGcm::new(Arc::new(keys()?));
		let sealed = plain()?.with_confidentiality(&context, &source(), None).await;
		assert_eq!(refused(sealed), Some((SecurityRefusal::UnknownKey, plain_octets())));
		Ok(())
	}

	/// The destination of the bundle is `ipn:20.1`, and its report-to endpoint
	/// is on another node.
	#[tokio::test]
	async fn a_key_for_one_destination_protects_a_bundle_to_it() -> Result<(), SecurityRefusal> {
		let one = Destinations::One(node("ipn:20.0"));
		let mut keys = KeyRing::default();
		keys.add_integrity_key(source(), one.clone(), IntegrityKey::shared(HMAC_KEY)?)?;
		keys.add_confidentiality_key(source(), one, ConfidentialityKey::wrapping([0x42; 32])?)?;
		let keys: Arc<dyn ContextKeys> = Arc::new(keys);

		let hmac = BibHmacSha2::new(Arc::clone(&keys));
		let signed = plain()?.with_integrity(&hmac, &source(), None).await?;
		assert_eq!(signed.security_operations().count(), 1);

		let sealed = plain()?.with_confidentiality(&BcbAesGcm::new(keys), &source(), None).await?;
		assert_eq!(sealed.security_operations().count(), 1);
		Ok(())
	}

	/// The module that wraps the fresh key of each operation is down.
	#[tokio::test]
	async fn an_outage_of_a_key_provider_gives_the_bundle_back() -> Result<(), SecurityRefusal> {
		let module = || KeyModule { outage: Some(KeyModule::no_answer), ..KeyModule::default() };
		let context = hmac(IntegrityKey::wrapping_with_provider(module())?)?;
		let signed = plain()?.with_integrity(&context, &source(), None).await;
		assert_eq!(refused(signed), Some((SecurityRefusal::KeyProvider, plain_octets())));

		let context = gcm(ConfidentialityKey::wrapping_with_provider(module())?)?;
		let sealed = plain()?.with_confidentiality(&context, &source(), None).await;
		assert_eq!(refused(sealed), Some((SecurityRefusal::KeyProvider, plain_octets())));
		Ok(())
	}

	/// The two contexts under keys of [`source`].
	fn contexts() -> Result<(BibHmacSha2, BcbAesGcm), SecurityRefusal> {
		Ok((
			hmac(IntegrityKey::shared(HMAC_KEY)?)?,
			gcm(ConfidentialityKey::wrapping([0x42; 32])?)?,
		))
	}

	/// The tag covers the flags of the payload block, so they stay as they are.
	#[tokio::test]
	async fn a_protected_payload_keeps_its_flags() -> Result<(), SecurityRefusal> {
		let (hmac, gcm) = contexts()?;
		let octets = raw_bundle(RawPrimary::DATA, &[RawBlock { flags: 1, ..RawBlock::PAYLOAD }]);
		let signed = decode(octets.clone())?.with_integrity(&hmac, &source(), None).await?;
		let sealed = decode(octets)?.with_confidentiality(&gcm, &source(), None).await?;

		let policy = RulePolicy::new()
			.with_demand(Demand::integrity())
			.with_integrity_context(hmac)
			.with_confidentiality_context(gcm);
		assert!(signed.admit(&policy, Arrival::Link).await.is_ok());
		assert!(sealed.admit(&policy, Arrival::Link).await.is_ok());
		Ok(())
	}

	// A primary block with no CRC has a signature.
	tb_cases! {
		async fn a_new_block_has_the_crc_of_the_primary_block(
			(checksum, blocks, added): (Option<Checksum>, &[RawBlock], Checksum)
		) -> Result<(), SecurityRefusal> {
			let bundle = decode(raw_bundle(RawPrimary { checksum, ..RawPrimary::DATA }, blocks))?;
			let signed = bundle.with_integrity(&contexts()?.0, &source(), None).await?;
			let last = signed.extension_blocks().last().map(|block| block.header.checksum);
			assert_eq!(last, Some(Some(added)));
			Ok(())
		}
		cases {
			of_16_bits => (Some(Checksum::Crc16X25), &[RawBlock::PAYLOAD], Checksum::Crc16X25),
			or_the_default_in_place_of_none => (None, &[BIB_OF_PRIMARY, RawBlock::PAYLOAD], Checksum::Crc32C),
		}
	}

	/// The limit of a node on the bundles that arrive says nothing of a bundle
	/// that this node writes.
	#[tokio::test]
	async fn a_bundle_with_the_most_blocks_takes_one_more() -> Result<(), SecurityRefusal> {
		let unknown = |number| RawBlock::new(192, number, "ff");
		let blocks: Vec<RawBlock> = (2..34).map(unknown).chain([RawBlock::PAYLOAD]).collect();
		let bundle = decode(raw_bundle(RawPrimary::DATA, &blocks))?;
		let signed = bundle.with_integrity(&contexts()?.0, &source(), None).await?;
		assert_eq!(signed.extension_blocks().count(), 33);
		Ok(())
	}

	// The rule is the one of a departure, and the ciphertext would hide the
	// endpoint in a report from it.
	tb_cases! {
		async fn a_bundle_that_names_the_local_node_is_not_encrypted(
			(primary, blocks): (RawPrimary, &[RawBlock])
		) -> Result<(), SecurityRefusal> {
			let octets = raw_bundle(primary, blocks);
			let sealed = decode(octets.clone())?.with_confidentiality(&contexts()?.1, &source(), None).await;
			assert_eq!(refused(sealed), Some((SecurityRefusal::Bundle(BundleRefusal::LocalNode), octets)));
			Ok(())
		}
		cases {
			as_the_source => (RawPrimary { source: "ipn:!.1", ..RawPrimary::DATA }, &[RawBlock::PAYLOAD]),
			as_the_destination => (RawPrimary { destination: "ipn:!.1", ..RawPrimary::DATA }, &[RawBlock::PAYLOAD]),
			as_the_report_to_endpoint => (
				RawPrimary { report_to: "ipn:!.1", ..RawPrimary::DATA },
				&[RawBlock::PAYLOAD],
			),
			as_a_security_source => (
				RawPrimary::DATA,
				&[RawBlock::new(11, 5, "810001008202821affffffff008181820141ff"), RawBlock::PAYLOAD],
			),
			as_the_source_of_a_bundle_in_a_report => (
				RawPrimary { flags: flag::IS_RECORD, ..RawPrimary::DATA },
				&[RawBlock { data: "8201848481f581f481f481f4008202821affffffff01820100", ..RawBlock::PAYLOAD }],
			),
		}
	}

	const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

	/// The builder of a bundle from the endpoint `source`.
	fn builder(source: &str) -> Result<BundleBuilder, BundleRefusal> {
		let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
		Ok(BundleBuilder::new("ipn:20.1".parse()?, birth).with_source(source.parse()?))
	}

	type Built = MaybeSendFuture<'static, Result<Bundle, SecurityRefusal>>;

	/// The bundle of the builder with a signature on `payload`.
	fn build_signed(builder: BundleBuilder, payload: Payload) -> Built {
		Box::pin(async move { builder.with_integrity(&contexts()?.0).build(HOUR, payload).await })
	}

	/// The bundle of the builder with `payload` encrypted.
	fn build_sealed(builder: BundleBuilder, payload: Payload) -> Built {
		Box::pin(async move { builder.with_confidentiality(&contexts()?.1).build(HOUR, payload).await })
	}

	type Build = fn(BundleBuilder, Payload) -> Built;

	// The builder asks for a CRC on the payload and allows fragments by
	// default.
	tb_cases! {
		async fn a_source_builds_a_bundle_with_its_own_operation(
			(build, demand): (Build, Demand)
		) -> Result<(), SecurityRefusal> {
			let payload = vec![1, 2, 3, 4];
			let address = payload.as_ptr();
			let bundle = build(builder("ipn:10.1")?, payload.into()).await?;
			assert_eq!(bundle.payload().as_ptr(), address);
			assert_eq!(bundle.preamble.payload_header.checksum, None);
			assert!(!bundle.may_fragment());

			let (hmac, gcm) = contexts()?;
			let policy = RulePolicy::new().with_demand(demand)
				.with_integrity_context(hmac)
				.with_confidentiality_context(gcm);

			let opened = bundle.open(&policy, Arrival::Link).await?;
			assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
			Ok(())
		}
		cases {
			that_signs => (build_signed, Demand::integrity()),
			that_encrypts => (build_sealed, Demand::confidentiality()),
		}
	}

	tb_cases! {
		async fn a_node_protects_a_report_as_its_source(
			(build, demand): (Build, Demand)
		) -> Result<(), SecurityRefusal> {
			let subject = builder("ipn:30.1")?.build(HOUR, b"telemetry")?;
			let report = StatusReport::new(&subject, BundleStatus::Received, None, ReasonCode::NoInformation)?;
			let bundle = build(builder("ipn:10.0")?, Payload::from(&report)).await?;

			let (hmac, gcm) = contexts()?;
			let policy = RulePolicy::new().with_demand(demand)
				.with_integrity_context(hmac)
				.with_confidentiality_context(gcm);

			let opened = bundle.open(&policy, Arrival::Link).await?;
			assert_eq!(StatusReport::try_from(opened.bundle())?, report);
			Ok(())
		}
		cases {
			with_a_signature => (build_signed, Demand::integrity()),
			with_an_encryption => (build_sealed, Demand::confidentiality()),
		}
	}

	tb_cases! {
		async fn a_source_that_is_no_node_protects_nothing(build: Build) -> Result<(), SecurityRefusal> {
			let not_a_node = Some(SecurityRefusal::Bundle(BundleRefusal::NotANode));
			assert_eq!(build(builder("dtn:none")?, vec![1].into()).await.err(), not_a_node);
			assert_eq!(build(builder("dtn://n1/~all")?, vec![1].into()).await.err(), not_a_node);
			Ok(())
		}
		cases {
			with_a_signature => build_signed,
			with_an_encryption => build_sealed,
		}
	}
}
