//! An outside crate writes both kinds of security context, the store of their
//! keys, and the policy of a node:
//!
//! - [`Sha3Mac`] signs with a SHA3-256 of a key and the scope, under a private context identifier.
//! - [`Aes128GcmWithRandomNonce`] encrypts with AES-128-GCM under another private identifier.
//! - [`StationKeys`] gives both contexts of RFC 9173 the keys of one node.
//! - [`OutsideKekHolder`] keeps the wrapping key of those contexts to itself.
//! - [`SignedOrSealed`] demands a proof of the bundle source, apart from a local application.
//! - [`SignedFrames`] takes the frames that a station signs, under [`OutsideAlgorithms`].

use core::time::Duration;
use std::borrow::Cow;
use std::sync::Arc;

use tightbeam::builder::FrameBuilder;
use tightbeam::bundle::security::{
	Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityContext, ConfidentialityKey, ContextId, ContextKeys, Coverage,
	Demand, IntegrityContext, IntegrityKey, Protection, RulePolicy, SecurityOperation, SecurityPolicy, SecurityRefusal,
	SecurityScope, SecurityValue, SourceCheck,
};
use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, EndpointId, Lifetime, NodeId};
use tightbeam::crypto::aead::{AeadInPlace, Aes128Gcm, KeyInit, Nonce, Tag};
use tightbeam::crypto::hash::{Digest, Sha3_256};
use tightbeam::crypto::policy::{ProviderPolicy, Secp256k1Policy, VerificationPolicy, VerifiedSignature};
use tightbeam::crypto::sign::SigningIdentity;
use tightbeam::crypto::subtle::ConstantTimeEq;
use tightbeam::crypto::x509::error::CertificateValidationError;
use tightbeam::crypto::x509::store::{
	CertificateTrust, CertificateTrustBuilder, NoRevocation, TrustBuilder, TrustVerification,
};
use tightbeam::crypto::x509::KeyCurves;
use tightbeam::der::asn1::ObjectIdentifier;
use tightbeam::der::Decode;
use tightbeam::marker::MaybeSendFuture;
use tightbeam::random::{generate_nonce, CryptoRngCore};
use tightbeam::spki::SubjectPublicKeyInfoRef;
use tightbeam::testing::fixtures::{TestCertificate, TestIdentity, TestKey};
use tightbeam::testing::{TestMessage, TestResult};
use tightbeam::x509::Certificate;
use tightbeam::{tb_cases, Frame, TightBeamError, Version};

use super::frames::OutsideKekHolder;
use super::trust::PinningTrust;
use super::{outside_identity_of, OutsideProvider};

const MAC_KEY: [u8; 32] = [0x51; 32];
const AES_KEY: [u8; 16] = [0x52; 16];

/// The parameter of [`Aes128GcmWithRandomNonce`] that holds the nonce.
const NONCE: u64 = 7;

/// The result of each outside context, which holds its tag.
const TAG: u64 = 9;

/// The tag that is the one result of `operation`.
fn tag_of<'a>(operation: &SecurityOperation<'a>) -> Result<&'a [u8], SecurityRefusal> {
	match operation.results().next() {
		Some((TAG, SecurityValue::Bytes(tag))) => Ok(tag),
		_ => Err(SecurityRefusal::InvalidOperation),
	}
}

/// The octets of `scope` that each outside context covers. Each node has the
/// same key, so the tag covers the name of the source too.
fn covered(scope: &SecurityScope<'_>) -> Vec<u8> {
	let source = scope.source().to_string();
	let target = scope.target_header().unwrap_or_default();
	[source.as_bytes(), scope.primary_block(), target, scope.security_header()].concat()
}

struct Sha3Mac;

impl Sha3Mac {
	fn tag(scope: &SecurityScope<'_>, data: &[u8]) -> Vec<u8> {
		let hash = Sha3_256::new().chain_update(MAC_KEY).chain_update(covered(scope));
		hash.chain_update(data).finalize().to_vec()
	}
}

impl IntegrityContext for Sha3Mac {
	fn id(&self) -> ContextId {
		ContextId::new(-7)
	}

	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a [u8],
		_rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>> {
		let tag = Self::tag(scope, data);
		let protection = Protection::default().with_result(TAG, SecurityValue::Bytes(&tag));
		Box::pin(async move { Ok(protection) })
	}

	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>> {
		Box::pin(async move {
			let matches = Self::tag(scope, data).ct_eq(tag_of(operation)?);
			if !bool::from(matches) {
				return Err(SecurityRefusal::FailedCheck);
			}

			Ok(Some(Coverage::Bundle))
		})
	}
}

struct Aes128GcmWithRandomNonce(Aes128Gcm);

impl Aes128GcmWithRandomNonce {
	fn new() -> Self {
		Self(Aes128Gcm::new(&AES_KEY.into()))
	}

	fn encrypt(
		&self,
		scope: &SecurityScope<'_>,
		data: &mut [u8],
		rng: Option<&mut dyn CryptoRngCore>,
	) -> Result<Protection, SecurityRefusal> {
		let nonce: [u8; 12] = generate_nonce(rng).map_err(|_| SecurityRefusal::RandomSource)?;
		let tag = self.0.encrypt_in_place_detached(&nonce.into(), &covered(scope), data);
		let tag = tag.map_err(|_| SecurityRefusal::TooLong)?;
		Ok(Protection::default()
			.with_parameter(NONCE, SecurityValue::Bytes(&nonce))
			.with_result(TAG, SecurityValue::Bytes(&tag)))
	}

	fn decrypt(
		&self,
		scope: &SecurityScope<'_>,
		operation: &SecurityOperation<'_>,
		data: &mut [u8],
	) -> Result<Coverage, SecurityRefusal> {
		let Some((NONCE, SecurityValue::Bytes(nonce))) = operation.parameters().next() else {
			return Err(SecurityRefusal::InvalidOperation);
		};

		let nonce = Nonce::<Aes128Gcm>::from_exact_iter(nonce.iter().copied());
		let nonce = nonce.ok_or(SecurityRefusal::InvalidOperation)?;
		let tag = Tag::<Aes128Gcm>::from_exact_iter(tag_of(operation)?.iter().copied());
		let tag = tag.ok_or(SecurityRefusal::InvalidOperation)?;
		let opened = self.0.decrypt_in_place_detached(&nonce, &covered(scope), data, &tag);
		opened.map_err(|_| SecurityRefusal::FailedCheck)?;

		Ok(Coverage::Bundle)
	}
}

impl ConfidentialityContext for Aes128GcmWithRandomNonce {
	fn id(&self) -> ContextId {
		ContextId::new(-8)
	}

	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a mut [u8],
		rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>> {
		let rng = rng.map(|rng| rng as &mut dyn CryptoRngCore);
		let protection = self.encrypt(scope, data, rng);
		Box::pin(async move { protection })
	}

	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>> {
		let coverage = self.decrypt(scope, operation, &mut data.to_vec());
		Box::pin(async move { coverage.map(Some) })
	}

	fn open<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a mut [u8],
	) -> MaybeSendFuture<'a, Result<Option<(usize, Coverage)>, SecurityRefusal>> {
		let coverage = self.decrypt(scope, operation, data);
		Box::pin(async move { coverage.map(|coverage| Some((data.len(), coverage))) })
	}
}

struct SignedOrSealed {
	mac: Sha3Mac,
	cipher: Aes128GcmWithRandomNonce,
	from_a_link: [Demand; 1],
}

impl SignedOrSealed {
	fn new() -> Self {
		Self {
			mac: Sha3Mac,
			cipher: Aes128GcmWithRandomNonce::new(),
			from_a_link: [Demand::integrity()],
		}
	}
}

impl SecurityPolicy for SignedOrSealed {
	fn demands(&self, _bundle: &Bundle, arrival: &Arrival) -> Cow<'_, [Demand]> {
		match arrival {
			Arrival::Local => Cow::Borrowed(&[]),
			Arrival::Link => Cow::Borrowed(&self.from_a_link),
		}
	}

	fn integrity_context(&self, id: ContextId) -> Option<&dyn IntegrityContext> {
		(id == self.mac.id()).then_some(&self.mac)
	}

	fn confidentiality_context(&self, id: ContextId) -> Option<&dyn ConfidentialityContext> {
		(id == self.cipher.id()).then_some(&self.cipher)
	}
}

/// The keys of the one node `station`.
struct StationKeys {
	station: NodeId,
	integrity: Arc<IntegrityKey>,
	confidentiality: Arc<ConfidentialityKey>,
}

impl ContextKeys for StationKeys {
	fn integrity_key(&self, source: &NodeId, _destination: &EndpointId) -> Option<Arc<IntegrityKey>> {
		(*source == self.station).then(|| Arc::clone(&self.integrity))
	}

	fn confidentiality_key(&self, source: &NodeId, _destination: &EndpointId) -> Option<Arc<ConfidentialityKey>> {
		(*source == self.station).then(|| Arc::clone(&self.confidentiality))
	}
}

fn builder() -> Result<BundleBuilder, BundleRefusal> {
	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	Ok(BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?))
}

fn plain() -> Result<Bundle, BundleRefusal> {
	builder()?.build(Lifetime::from_millis(3_600_000), b"telemetry")
}

fn station() -> Result<NodeId, BundleRefusal> {
	"ipn:10.0".parse()
}

/// The octets of `bundle` at the next node.
fn sent(bundle: &Bundle) -> Vec<u8> {
	bundle.encoding().to_vec()
}

/// The bundle that `octets` hold, once it is opened at the next node.
async fn open(octets: Vec<u8>, policy: &dyn SecurityPolicy) -> Result<Bundle, SecurityRefusal> {
	let bundle = Bundle::decode(octets, &BundleLimits::default())?;
	Ok(bundle.open(policy, Arrival::Link).await?.into_bundle())
}

/// `octets` with one bit changed in `part`, which they hold once.
fn with_a_changed_bit(mut octets: Vec<u8>, part: &[u8]) -> Vec<u8> {
	let start = octets.windows(part.len()).position(|window| window == part);
	let changed = start.and_then(|start| octets.get_mut(start));
	*changed.expect("the octets hold the part") ^= 1;
	octets
}

/// The octets of `bundle` once a relay names `ipn:10.0` in place of `ipn:11.0`
/// as the node of the security block. The CRC of that block leaves with the
/// name that it covers.
fn renamed(bundle: &Bundle) -> Result<Vec<u8>, SecurityRefusal> {
	let octets = sent(bundle);
	let block = octets.windows(2).position(|start| matches!(start, [0x86, 0x0b | 0x0c]));
	let payload = octets.windows(3).rposition(|start| start == [0x85, 0x01, 0x01]);
	let range = block.zip(payload).map(|(block, payload)| block..payload);
	let range = range.ok_or(SecurityRefusal::InvalidOperation)?;

	let (before, after) = (&octets[..range.start], &octets[range.end..]);
	let [_, block_type, number, flags, _, data @ .., _, _, _, _, _] = &octets[range] else {
		return Err(SecurityRefusal::InvalidOperation);
	};
	let data = with_a_changed_bit(data.to_vec(), &[0x0b, 0x00]);
	Ok([before, &[0x85, *block_type, *number, *flags, 0x00], &data, after].concat())
}

async fn signed(source: NodeId) -> Result<Bundle, SecurityRefusal> {
	Ok(plain()?.with_integrity(&Sha3Mac, &source, None).await?)
}

async fn sealed(source: NodeId) -> Result<Bundle, SecurityRefusal> {
	let context = Aes128GcmWithRandomNonce::new();
	Ok(plain()?.with_confidentiality(&context, &source, None).await?)
}

type Protected = MaybeSendFuture<'static, Result<Bundle, SecurityRefusal>>;

tb_cases! {
	async fn an_outside_policy_opens_what_an_outside_context_protects(
		protected: Protected
	) -> Result<(), SecurityRefusal> {
		let bundle = protected.await?;
		let changed = with_a_changed_bit(sent(&bundle), bundle.payload());
		let refused = open(changed, &SignedOrSealed::new()).await;
		assert_eq!(refused.err(), Some(SecurityRefusal::FailedCheck));

		let opened = open(sent(&bundle), &SignedOrSealed::new()).await?;
		assert_eq!(opened.payload(), b"telemetry");
		Ok(())
	}
	cases {
		with_a_signature => Box::pin(signed(station()?)),
		with_encryption => Box::pin(sealed(station()?)),
	}
}

// The node `ipn:11.0` protects the bundle, and a relay names the station in its
// place.
tb_cases! {
	async fn an_operation_of_another_node_takes_no_new_name(protected: Protected) -> Result<(), SecurityRefusal> {
		let octets = renamed(&protected.await?)?;

		let bundle = Bundle::decode(octets.clone(), &BundleLimits::default())?;
		let sources = bundle.security_operations().map(|operation| operation.source().clone());
		assert_eq!(sources.collect::<Vec<_>>(), [station()?]);

		let refused = open(octets, &SignedOrSealed::new()).await;
		assert_eq!(refused.err(), Some(SecurityRefusal::FailedCheck));
		Ok(())
	}
	cases {
		with_a_signature => Box::pin(signed("ipn:11.0".parse()?)),
		with_encryption => Box::pin(sealed("ipn:11.0".parse()?)),
	}
}

#[tokio::test]
async fn an_outside_policy_demands_a_proof_from_a_link_alone() -> Result<(), SecurityRefusal> {
	let refused = open(sent(&plain()?), &SignedOrSealed::new()).await;
	assert!(matches!(
		refused.err(),
		Some(SecurityRefusal::MissingOperation { target: 1, .. })
	));

	let local = plain()?.admit(&SignedOrSealed::new(), Arrival::Local).await?;
	assert_eq!(local.bundle().payload(), b"telemetry");
	Ok(())
}

#[tokio::test]
async fn an_outside_context_encrypts_the_payload() -> Result<(), SecurityRefusal> {
	assert_ne!(sealed(station()?).await?.payload(), b"telemetry");
	Ok(())
}

/// The policy that demands a signature or encryption of the station, and that
/// has both house contexts under `keys`.
fn house_policy(keys: &Arc<dyn ContextKeys>) -> RulePolicy {
	RulePolicy::new()
		.with_demand(Demand::integrity())
		.with_integrity_context(BibHmacSha2::new(Arc::clone(keys)))
		.with_confidentiality_context(BcbAesGcm::new(Arc::clone(keys)))
}

const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

// Each row has the keys of both contexts, in memory or in a hardware module.
tb_cases! {
	async fn an_outside_key_store_serves_the_house_contexts(
		(integrity, confidentiality): (IntegrityKey, ConfidentialityKey)
	) -> Result<(), SecurityRefusal> {
		let keys: Arc<dyn ContextKeys> = Arc::new(StationKeys {
			station: station()?,
			integrity: Arc::new(integrity),
			confidentiality: Arc::new(confidentiality),
		});

		let signing = BibHmacSha2::new(Arc::clone(&keys));
		let signed = builder()?.with_integrity(&signing).build(HOUR, b"telemetry").await?;
		assert_eq!(open(sent(&signed), &house_policy(&keys)).await?.payload(), b"telemetry");

		let encrypting = BcbAesGcm::new(Arc::clone(&keys));
		let sealed = builder()?.with_confidentiality(&encrypting).build(HOUR, b"telemetry").await?;
		assert_eq!(open(sent(&sealed), &house_policy(&keys)).await?.payload(), b"telemetry");
		Ok(())
	}
	cases {
		with_keys_in_memory => (IntegrityKey::shared([0x53; 48])?, ConfidentialityKey::wrapping([0x54; 32])?),
		with_keys_in_an_outside_module => (
			IntegrityKey::wrapping_with_provider(OutsideKekHolder { kek: [0x55; 32] })?,
			ConfidentialityKey::wrapping_with_provider(OutsideKekHolder { kek: [0x56; 32] })?,
		),
	}
}

/// The house algorithms behind a policy of an outside crate, which leaves the
/// digest of parts at its default.
#[derive(Debug, Default)]
struct OutsideAlgorithms(Secp256k1Policy);

impl VerificationPolicy for OutsideAlgorithms {
	fn verify_signature(
		&self,
		algorithm: &ObjectIdentifier,
		key: SubjectPublicKeyInfoRef<'_>,
		message: &[u8],
		signature: &[u8],
	) -> Result<VerifiedSignature, CertificateValidationError> {
		self.0.verify_signature(algorithm, key, message, signature)
	}

	fn digest(
		&self,
		signature_oid: &ObjectIdentifier,
		digest_oid: &ObjectIdentifier,
		content: &[u8],
	) -> Result<Vec<u8>, CertificateValidationError> {
		self.0.digest(signature_oid, digest_oid, content)
	}
}

/// A policy with no context and no key, for the frames that a certificate of
/// its trust signs.
struct SignedFrames {
	trust: Arc<dyn CertificateTrust>,
	from_each_source: [Demand; 1],
}

impl SecurityPolicy for SignedFrames {
	fn demands(&self, _bundle: &Bundle, _arrival: &Arrival) -> Cow<'_, [Demand]> {
		Cow::Borrowed(&self.from_each_source)
	}

	fn integrity_context(&self, _id: ContextId) -> Option<&dyn IntegrityContext> {
		None
	}

	fn confidentiality_context(&self, _id: ContextId) -> Option<&dyn ConfidentialityContext> {
		None
	}

	fn frame_trust(&self) -> Option<&dyn CertificateTrust> {
		Some(self.trust.as_ref())
	}
}

/// The certificate of the node `ipn:10.0`, for the fixed key.
fn station_certificate() -> Certificate {
	TestCertificate::with_bundle_endpoints(&TestKey::insecure_fixed_signing(), &["ipn:10.0"])
}

/// The identity of that node under the signature scheme of the crate.
fn station_identity() -> SigningIdentity {
	TestIdentity::presenting(station_certificate(), &TestKey::insecure_fixed_signing())
}

/// The store of the crate that trusts that node, over the algorithms of
/// `policy`.
fn store_under(
	policy: impl VerificationPolicy + 'static,
) -> Result<Arc<dyn CertificateTrust>, CertificateValidationError> {
	let trust = CertificateTrustBuilder::new(policy, KeyCurves::HOUSE, NoRevocation);
	Ok(Arc::new(trust.with_certificate(station_certificate())?.build()))
}

tb_cases! {
	async fn an_outside_policy_trusts_the_frames_of_a_station(
		(trust, identity): (Arc<dyn CertificateTrust>, SigningIdentity)
	) -> TestResult {
		let policy = SignedFrames { trust, from_each_source: [Demand::signature()] };

		let frame = FrameBuilder::from(Version::V2).with_id("reading").with_order(1);
		let frame = frame.with_message(TestMessage::sample(None)).with_lifetime(3_600);
		let signed = builder()?.with_frame(frame).build(&identity).await?;

		let arrived = Bundle::decode(sent(&signed), &BundleLimits::default())?;
		let admitted = arrived.admit(&policy, Arrival::Link).await?;
		let SourceCheck::Frame(proof) = admitted.source_check() else {
			return Err(TightBeamError::MissingSignature.into());
		};

		// The frame passes the same trust once it left the bundle.
		let frame = Frame::from_der(admitted.bundle().payload())?;
		let alone = policy.trust.verify_frame(&frame);
		assert!(matches!(&alone, TrustVerification::Verified(_, signature) if signature == proof));

		let refused = open(sent(&plain()?), &policy).await;
		assert!(matches!(
			refused.err(),
			Some(SecurityRefusal::MissingOperation { target: 1, .. })
		));
		Ok(())
	}
	cases {
		under_outside_algorithms => (store_under(OutsideAlgorithms::default())?, station_identity()),
		under_an_outside_scheme => (
			store_under(ProviderPolicy::<OutsideProvider>::default())?,
			outside_identity_of(station_certificate(), TestKey::insecure_fixed_signing()),
		),
		under_an_outside_trust => (
			Arc::new(PinningTrust::of(vec![station_certificate()])),
			station_identity(),
		),
	}
}
