use core::num::NonZeroU8;
use core::time::Duration;
use std::sync::Arc;

use super::*;
use crate::builder::{FrameBuilder, TypeBuilder};
use crate::bundle::fixtures::{decode, flag, node, raw_bundle, RawBlock, RawPrimary};
use crate::bundle::security::fixtures::{
	gateway, keys, policy, source, BCB_OF_AGE, BCB_OF_PAYLOAD, BIB_OF_PRIMARY, ENCRYPTED_AGE,
};
use crate::bundle::security::{
	Admitted, Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextId, ContextKeys, Coverage, Demand,
	Destinations, IntegrityContext, IntegrityKey, KeyRing, Protection, RulePolicy, SecurityOperation, SecurityScope,
	SecurityService,
};
use crate::bundle::{Birth, BundleBuilder, BundleStatus, Checksum, HopCount};
use crate::clock::UnixMillis;
use crate::cms::cert::IssuerAndSerialNumber;
use crate::cms::content_info::CmsVersion;
use crate::cms::signed_data::SignerIdentifier;
use crate::crypto::hash::{Digest, Sha3_256};
use crate::crypto::policy::VerificationPolicy;
use crate::crypto::sign::{elliptic_curve, SigningIdentity};
use crate::crypto::x509::error::CertificateValidationError;
use crate::crypto::x509::store::{CertificateTrustBuilder, NoRevocation, TrustBuilder, TrustVerification};
use crate::crypto::x509::KeyCurves;
use crate::der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec, UtcTime};
use crate::der::oid::AssociatedOid;
use crate::der::{Encode, Tag};
use crate::error::Result;
use crate::marker::MaybeSendFuture;
use crate::oids::{CURVE_NIST_P256, FRAME_BUNDLE, HASH_SHA3_512, RECEIPT_ROLE, SIGNER_ECDSA_WITH_SHA256};
use crate::random::CryptoRngCore;
use crate::spki::SubjectPublicKeyInfoRef;
use crate::tb_cases;
use crate::testing::fixtures::TestStore;
use crate::testing::vectors::unhex;
use crate::testing::{TestCertificate, TestFrame, TestIdentity, TestKey, TestMessage};
use crate::x509::attr::Attribute;
use crate::x509::ext::pkix::name::OtherName;
use crate::x509::ext::pkix::SubjectKeyIdentifier;
use crate::x509::time::Time;
use crate::{Frame, SignerInfo, TightBeamError, Version};

/// The source, the report-to endpoint, and the destination are on three nodes.
const DATA: RawPrimary = RawPrimary { report_to: "ipn:15.2", ..RawPrimary::DATA };

/// The bundle that the source makes after [`DATA`].
const NEXT: RawPrimary = RawPrimary { timestamp: (820_540_800_000, 6), ..DATA };

const FRAGMENT: RawPrimary = RawPrimary { flags: flag::IS_FRAGMENT, fragment: Some((0, 9_000)), ..DATA };

/// The lifetime of a [`reading`].
const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

/// The primary block of a bundle with no source.
const ANONYMOUS: RawPrimary = RawPrimary {
	flags: flag::MUST_NOT_FRAGMENT,
	source: "dtn:none",
	report_to: "dtn:none",
	..DATA
};

/// A frame with the lifetime of [`DATA`], up to its signature.
fn reading() -> FrameBuilder<TestMessage> {
	timeless().with_lifetime(3_600)
}

/// A frame with no lifetime, up to its signature.
fn timeless() -> FrameBuilder<TestMessage> {
	let builder = FrameBuilder::from(Version::V2).with_id("reading").with_order(TestFrame::ORDER);
	builder.with_message(TestMessage::sample(None))
}

/// The identity of the fixed key, whose certificate names `endpoints`.
fn naming(endpoints: &[&str]) -> SigningIdentity {
	let key = TestKey::insecure_fixed_signing();
	TestIdentity::presenting(TestCertificate::with_bundle_endpoints(&key, endpoints), &key)
}

/// The identity of the node of the source of [`DATA`].
fn station() -> SigningIdentity {
	naming(&["ipn:10.0"])
}

/// The trust in the certificate of `identity` alone.
fn trust_in(identity: &SigningIdentity) -> Arc<dyn CertificateTrust> {
	Arc::new(TestStore::holding([identity.certificate().clone()]))
}

/// A policy with no demand that trusts `identity`.
fn trusting_in(identity: &SigningIdentity) -> RulePolicy {
	RulePolicy::new().without_demand().with_frame_trust(trust_in(identity))
}

/// A policy with no demand that trusts [`station`].
fn trusting() -> RulePolicy {
	trusting_in(&station())
}

/// A policy with no demand that trusts the certificate of [`station`] with
/// its key on another curve, which the house algorithms do not read.
fn trusting_a_key_on_another_curve() -> RulePolicy {
	let certificate = TestCertificate::with_named_curve(station().certificate().clone(), CURVE_NIST_P256);
	RulePolicy::new()
		.without_demand()
		.with_frame_trust(Arc::new(TestStore::holding([certificate])))
}

/// `frame` under the signature of `identity` for the bundle of `primary`.
async fn signed_for(
	primary: RawPrimary,
	frame: FrameBuilder<TestMessage>,
	identity: &SigningIdentity,
) -> Result<Frame> {
	let header = decode(raw_bundle(primary, &[RawBlock::PAYLOAD]))?.frame_header()?;
	frame.build_unsigned(identity)?.sign(Some(&header)).await
}

/// The frame that the source signed for `primary`.
async fn frame_of(primary: RawPrimary) -> Result<Vec<u8>> {
	Ok(signed_for(primary, reading(), &station()).await?.to_der()?)
}

/// The bundle of `primary` that carries `payload`.
fn carrying(primary: RawPrimary, payload: impl AsRef<[u8]>) -> core::result::Result<Bundle, BundleRefusal> {
	decode(raw_bundle(primary, &[RawBlock::payload_of(payload)]))
}

type Checked = core::result::Result<SourceCheck, SecurityRefusal>;

/// What each call says about the source of `bundle`: an admission, an opening
/// after it, and an opening alone. A refused admission ends the second call.
async fn check(bundle: Bundle, policy: &RulePolicy) -> Result<[Checked; 3]> {
	let same = decode(bundle.encoding().to_vec())?;
	let source_of = |passed: Admitted| passed.source_check().clone();

	let alone = same.open(policy, Arrival::Link).await.map(source_of);
	let [admitted, opened] = match bundle.admit(policy, Arrival::Link).await {
		Ok(admitted) => {
			let found = admitted.source_check().clone();
			[Ok(found), admitted.open(policy).await.map(source_of)]
		}
		Err(refused) => [Err(refused.refusal()), Err(refused.refusal())],
	};
	Ok([admitted, opened, alone])
}

/// The answer `checked` of each call of [`check`].
fn each(checked: Checked) -> [Checked; 3] {
	[checked.clone(), checked.clone(), checked]
}

/// The proof of the frame `der` that `identity` signed, from the check of a
/// frame that arrives in no bundle.
fn proof_of(identity: &SigningIdentity, der: &[u8]) -> Result<SourceCheck> {
	let frame = Frame::from_der(der)?;
	match trust_in(identity).verify_frame(&frame) {
		TrustVerification::Verified(_, signature) => Ok(SourceCheck::Frame(signature)),
		_ => Err(TightBeamError::MissingSignature),
	}
}

/// The proof of the frame `der` that [`station`] signed.
fn proof(der: &[u8]) -> Result<SourceCheck> {
	proof_of(&station(), der)
}

const fn missing(service: SecurityService, target: u64) -> SecurityRefusal {
	SecurityRefusal::MissingOperation { service, target }
}

/// The refusal of a signature on the payload that this node cannot check.
const UNCHECKED: SecurityRefusal =
	SecurityRefusal::UncheckedOperation { service: SecurityService::Integrity, target: 1 };

/// The refusal of an encryption of the payload that this node cannot check.
const UNCHECKED_ENCRYPTION: SecurityRefusal =
	SecurityRefusal::UncheckedOperation { service: SecurityService::Confidentiality, target: 1 };

/// The frame of [`station`] for [`DATA`].
async fn genuine() -> Result<Frame> {
	signed_for(DATA, reading(), &station()).await
}

/// The attribute `oid` with `values`.
fn attribute(oid: ObjectIdentifier, values: impl IntoIterator<Item = Any>) -> Result<Attribute> {
	let values: Vec<Any> = values.into_iter().collect();
	Ok(Attribute { oid, values: SetOfVec::try_from(values)? })
}

/// 32 octets of `octet` under `tag`.
fn value(tag: Tag, octet: u8) -> Result<Any> {
	Ok(Any::new(tag, vec![octet; 32])?)
}

/// `frame` with `attributes` in place of the one that names its bundle.
fn renamed(frame: &Frame, attributes: Vec<Attribute>) -> Result<Frame> {
	let signer_info = frame.nonrepudiation().ok_or(TightBeamError::MissingSignature)?;
	let signed = signer_info.signed_attrs.iter().flat_map(|signed| signed.iter());
	let others = signed.filter(|attribute| attribute.oid != FRAME_BUNDLE).cloned();
	let renamed = SetOfVec::try_from(others.chain(attributes).collect::<Vec<_>>())?;
	Ok(TestFrame::with_signer_info(frame, |signer_info| {
		signer_info.signed_attrs = Some(renamed)
	}))
}

/// The digest that names the bundle of [`DATA`]. It sorts ahead of 32 octets
/// of 0xFF.
fn digest_of_data() -> Result<Vec<u8>> {
	let header = decode(raw_bundle(DATA, &[RawBlock::PAYLOAD]))?.frame_header()?;
	Ok(Sha3_256::digest(header).to_vec())
}

/// The frame `genuine` with `named` as the value that names its bundle.
fn naming_its_bundle_by(genuine: &Frame, named: &[u8]) -> Result<Frame> {
	let named = Any::new(Tag::OctetString, named)?;
	renamed(genuine, vec![attribute(FRAME_BUNDLE, [named])?])
}

/// The frame `genuine` with the signature that the source made for [`NEXT`].
async fn with_the_signature_for_the_next_bundle(genuine: &Frame) -> Result<Frame> {
	let next = signed_for(NEXT, reading(), &station()).await?;
	let next = next.nonrepudiation().ok_or(TightBeamError::MissingSignature)?;
	let signature = next.signature.clone();
	Ok(TestFrame::with_signer_info(genuine, |signer_info| {
		signer_info.signature = signature
	}))
}

/// `frame` with `digest` as the algorithm of its digests.
fn digested_under(frame: &Frame, digest: ObjectIdentifier) -> Frame {
	TestFrame::with_signer_info(frame, |signer_info| signer_info.digest_alg.oid = digest)
}

/// `frame` with `algorithm` as the algorithm of its signature.
fn signed_under(frame: &Frame, algorithm: ObjectIdentifier) -> Frame {
	TestFrame::with_signer_info(frame, |signer_info| signer_info.signature_algorithm.oid = algorithm)
}

/// `frame` with the set `attributes`, which no signature covers.
fn with_unsigned(frame: &Frame, attributes: Vec<Attribute>) -> Result<Frame> {
	let attributes = SetOfVec::try_from(attributes)?;
	Ok(TestFrame::with_signer_info(frame, |signer_info| {
		signer_info.unsigned_attrs = Some(attributes)
	}))
}

/// `frame` with its signer under the issuer and the serial number, where the
/// certificate has a key identifier. No signature covers that field.
fn named_by_serial_number(frame: &Frame) -> Frame {
	let named = station().certificate().tbs_certificate.clone();
	let named = IssuerAndSerialNumber { issuer: named.issuer, serial_number: named.serial_number };
	TestFrame::with_signer_info(frame, |signer_info| {
		signer_info.sid = SignerIdentifier::IssuerAndSerialNumber(named);
		signer_info.version = CmsVersion::V1;
	})
}

/// `genuine` with another message under the same signature.
fn with_another_message(genuine: &Frame) -> Frame {
	TestFrame::tamper(genuine, "Hello TightBeam!", "Hello TightBeam?")
}

/// The contexts under keys of the source and of the gateway.
fn contexts() -> core::result::Result<(BibHmacSha2, BcbAesGcm), SecurityRefusal> {
	let mut keys = KeyRing::default();
	for (node, octet) in [(source(), 0x42), (gateway(), 0x44)] {
		keys.add_integrity_key(node.clone(), Destinations::Each, IntegrityKey::shared([octet; 48])?)?;
		let wrapping = ConfidentialityKey::wrapping([octet + 1; 32])?;
		keys.add_confidentiality_key(node, Destinations::Each, wrapping)?;
	}

	let keys: Arc<dyn ContextKeys> = Arc::new(keys);
	Ok((BibHmacSha2::new(Arc::clone(&keys)), BcbAesGcm::new(keys)))
}

/// `policy` with both contexts.
fn with_contexts(policy: RulePolicy) -> core::result::Result<RulePolicy, SecurityRefusal> {
	let (hmac, gcm) = contexts()?;
	Ok(policy.with_integrity_context(hmac).with_confidentiality_context(gcm))
}

/// The context of [`contexts`], with tags that cover the payload alone.
///
/// The house context makes no such tag, so this one stands for the context of
/// another implementation.
struct TargetAlone(BibHmacSha2);

impl IntegrityContext for TargetAlone {
	fn id(&self) -> ContextId {
		self.0.id()
	}

	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a [u8],
		rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, core::result::Result<Protection, SecurityRefusal>> {
		self.0.protect(scope, data, rng)
	}

	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, core::result::Result<Option<Coverage>, SecurityRefusal>> {
		let verified = self.0.verify(scope, operation, data);
		Box::pin(async move { Ok(verified.await?.map(|_| Coverage::Target)) })
	}
}

/// The bundle of [`DATA`] that carries `payload` under a signature of `node`.
async fn under_a_block_of(node: NodeId, payload: impl AsRef<[u8]>) -> Result<Bundle> {
	let signed = carrying(DATA, payload)?.with_integrity(&contexts()?.0, &node, None).await;
	Ok(signed.map_err(SecurityRefusal::from)?)
}

/// An operation of [`source`] on the payload, whose tag is false.
const FALSE_BIB_OF_PAYLOAD: RawBlock = RawBlock::new(11, 5, "810101008202820a008181820141ff");

/// The frame of [`genuine`] without its last octet.
async fn part_of_a_frame() -> Result<Vec<u8>> {
	let mut part = frame_of(DATA).await?;
	part.pop();
	Ok(part)
}

/// A foreign frame that this node sends on and delivers to no application.
const HELD: [Checked; 3] = [
	Ok(SourceCheck::UnknownSigner),
	Err(SecurityRefusal::ForeignFrame),
	Err(SecurityRefusal::ForeignFrame),
];

/// The bundle of [`DATA`] that carries `payload`, and an age that this node
/// cannot decrypt.
fn beside_an_encrypted_age(payload: impl AsRef<[u8]>) -> core::result::Result<Bundle, BundleRefusal> {
	decode(raw_bundle(DATA, &[BCB_OF_AGE, ENCRYPTED_AGE, RawBlock::payload_of(payload)]))
}

/// The octets of the primary block come from an encoder that shares no code
/// with this crate.
#[test]
fn a_signature_covers_the_primary_block_and_the_payload_header() -> Result<()> {
	let payload = RawBlock { flags: 1, ..RawBlock::PAYLOAD };
	let header = decode(raw_bundle(RawPrimary::DATA, &[payload]))?.frame_header()?;
	let primary = "8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52";
	assert_eq!(header, [unhex(primary), vec![1, 1, 1]].concat());
	Ok(())
}

/// The primary block has an indefinite length, and the signature covers its
/// definite form.
#[tokio::test]
async fn a_signature_covers_the_canonical_form_of_the_primary_block() -> Result<()> {
	let items = "07000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee80446ae1ad71";
	let header = unhex(&format!("89{items}010100"));
	let frame = reading().build_unsigned(&station())?.sign(Some(&header)).await?.to_der()?;

	let length = format!("{:04x}", frame.len());
	let around = unhex(&format!("9f9f{items}ff850101000059{length}"));
	let bundle = decode([&around[..], &frame, &[0xFF]].concat())?;
	assert_eq!(check(bundle, &trusting()).await?, each(Ok(proof(&frame)?)));
	Ok(())
}

#[tokio::test]
async fn a_frame_proves_the_source_of_its_bundle() -> Result<()> {
	let frame = frame_of(DATA).await?;
	let policy = RulePolicy::new()
		.with_demand(Demand::integrity())
		.with_frame_trust(trust_in(&station()));

	let admitted = carrying(DATA, &frame)?.admit(&policy, Arrival::Link).await;
	let admitted = admitted.map_err(SecurityRefusal::from)?;
	assert_eq!(admitted.source_check(), &proof(&frame)?);
	assert!(admitted.verified().is_empty());

	// The proof of the first call holds in the second one.
	let opened = admitted.open(&RulePolicy::new().with_demand(Demand::integrity())).await?;
	assert_eq!(opened.source_check(), &proof(&frame)?);
	Ok(())
}

// Each node on the way can change the CRC of a payload.
tb_cases! {
	async fn a_frame_proves_its_bundle_under_each_crc_of_the_payload(checksum: Option<Checksum>) -> Result<()> {
		let frame = frame_of(DATA).await?;
		let payload = RawBlock { checksum, ..RawBlock::payload_of(&frame) };
		let found = check(decode(raw_bundle(DATA, &[payload]))?, &trusting()).await?;
		assert_eq!(found, each(Ok(proof(&frame)?)));
		Ok(())
	}
	cases {
		with_none => None,
		of_16_bits => Some(Checksum::Crc16X25),
		of_32_bits => Some(Checksum::Crc32C),
	}
}

/// The signature covers the integrity value of a frame too.
#[tokio::test]
async fn a_frame_with_an_integrity_value_proves_its_bundle() -> Result<()> {
	let reading = reading().with_witness_hasher::<Sha3_256>();
	let frame = signed_for(DATA, reading, &station()).await?.to_der()?;
	let found = check(carrying(DATA, &frame)?, &trusting()).await?;
	assert_eq!(found, each(Ok(proof(&frame)?)));
	Ok(())
}

/// Such a certificate names its signer by the issuer and the serial number.
#[tokio::test]
async fn a_frame_proves_its_bundle_under_a_certificate_with_no_key_identifier() -> Result<()> {
	let key = TestKey::insecure_fixed_signing();
	let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
	let bare = TestCertificate::without_extension(certificate, SubjectKeyIdentifier::OID);
	let identity = TestIdentity::presenting(TestCertificate::signed_by(bare, &key), &key);

	let frame = signed_for(DATA, reading(), &identity).await?.to_der()?;
	let found = check(carrying(DATA, &frame)?, &trusting_in(&identity)).await?;
	assert_eq!(found, each(Ok(proof_of(&identity, &frame)?)));
	Ok(())
}

// Each row changes one field of the header that the signature covers.
tb_cases! {
	async fn a_frame_proves_no_bundle_with_another_header(
		(primary, payload_flags): (RawPrimary, u64)
	) -> Result<()> {
		let frame = frame_of(DATA).await?;
		let payload = RawBlock { flags: payload_flags, ..RawBlock::payload_of(&frame) };
		let found = check(decode(raw_bundle(primary, &[payload]))?, &trusting()).await?;
		assert_eq!(found, each(Err(SecurityRefusal::ForeignFrame)));
		Ok(())
	}
	cases {
		of_other_flags => (RawPrimary { flags: flag::MUST_NOT_FRAGMENT, ..DATA }, 0),
		of_another_crc => (RawPrimary { checksum: Some(Checksum::Crc16X25), ..DATA }, 0),
		of_another_destination => (RawPrimary { destination: "ipn:20.2", ..DATA }, 0),
		of_another_endpoint_of_the_source => (RawPrimary { source: "ipn:10.3", ..DATA }, 0),
		of_another_report_to_endpoint => (RawPrimary { report_to: "ipn:10.3", ..DATA }, 0),
		of_another_creation_time => (RawPrimary { timestamp: (820_540_800_001, 5), ..DATA }, 0),
		of_another_sequence_number => (NEXT, 0),
		of_another_lifetime => (RawPrimary { lifetime: 3_600_001, ..DATA }, 0),
		of_other_flags_of_the_payload => (DATA, 1),
	}
}

// A frame states its lifetime in seconds, and a bundle in milliseconds.
tb_cases! {
	async fn a_frame_proves_no_bundle_of_another_lifetime(
		(lifetime, frame): (u64, FrameBuilder<TestMessage>)
	) -> Result<()> {
		let primary = RawPrimary { lifetime, ..DATA };
		let frame = signed_for(primary, frame, &station()).await?.to_der()?;
		let found = check(carrying(primary, frame)?, &trusting()).await?;
		assert_eq!(found, each(Err(SecurityRefusal::FrameLifetime)));
		Ok(())
	}
	cases {
		a_millisecond_longer => (3_600_001, reading()),
		twice_as_long => (3_600_000, reading().with_lifetime(1_800)),
		half_as_long => (3_600_000, reading().with_lifetime(7_200)),
		where_the_frame_states_none => (3_600_000, timeless()),
		of_zero_where_the_frame_states_none => (0, timeless()),
		where_the_frame_is_past_the_range => (3_600_000, reading().with_lifetime(u64::MAX)),
	}
}

// The source signs no second time, so no policy takes the frame.
tb_cases! {
	async fn a_foreign_frame_is_refused_under_each_policy(policy: RulePolicy) -> Result<()> {
		let found = check(carrying(DATA, frame_of(NEXT).await?)?, &policy).await?;
		assert_eq!(found, each(Err(SecurityRefusal::ForeignFrame)));
		Ok(())
	}
	cases {
		with_no_trust => RulePolicy::new().without_demand(),
		with_the_trust => trusting(),
		with_a_trust_in_another_signer => trusting_in(&TestIdentity::of(&TestKey::fixed(7))),
		with_a_demand_and_the_keys => with_contexts(RulePolicy::new().with_demand(Demand::integrity()))?,
	}
}

// The policy has the certificate of the signer in each row but one.
tb_cases! {
	async fn a_frame_that_breaks_a_rule_is_refused(
		(frame, policy, refusal): (Frame, RulePolicy, SecurityRefusal)
	) -> Result<()> {
		let found = check(carrying(DATA, frame.to_der()?)?, &policy).await?;
		assert_eq!(found, each(Err(refusal)));
		Ok(())
	}
	cases {
		with_another_lifetime_at_a_node_with_no_trust => (
			signed_for(DATA, reading().with_lifetime(1_800), &station()).await?,
			RulePolicy::new().without_demand(),
			SecurityRefusal::FrameLifetime,
		),
		of_another_node => (
			signed_for(DATA, reading(), &naming(&["ipn:11.0"])).await?,
			trusting_in(&naming(&["ipn:11.0"])),
			SecurityRefusal::ForeignSigner,
		),
		of_a_signer_that_names_no_node => (
			signed_for(DATA, reading(), &TestIdentity::insecure_fixed()).await?,
			trusting_in(&TestIdentity::insecure_fixed()),
			SecurityRefusal::ForeignSigner,
		),
		with_another_message => (
			with_another_message(&genuine().await?),
			trusting(),
			SecurityRefusal::FailedCheck,
		),
		with_a_signature_that_does_not_parse => {
			let signature = OctetString::new(b"signature")?;
			let change = |signer_info: &mut SignerInfo| signer_info.signature = signature;
			(TestFrame::with_signer_info(&genuine().await?, change), trusting(), SecurityRefusal::FailedCheck)
		},
		with_a_parameter_of_its_digest_algorithm => {
			let change = |signer_info: &mut SignerInfo| signer_info.digest_alg.parameters = Some(Any::null());
			(TestFrame::with_signer_info(&genuine().await?, change), trusting(), SecurityRefusal::FailedCheck)
		},
		with_a_parameter_of_its_signature_algorithm => {
			let change = |signer_info: &mut SignerInfo| signer_info.signature_algorithm.parameters = Some(Any::null());
			(TestFrame::with_signer_info(&genuine().await?, change), trusting(), SecurityRefusal::FailedCheck)
		},
		with_the_signature_for_another_bundle => (
			with_the_signature_for_the_next_bundle(&genuine().await?).await?,
			trusting(),
			SecurityRefusal::FailedCheck,
		),
		with_the_twin_of_its_signature => (
			TestFrame::with_flipped_s(&genuine().await?),
			trusting(),
			SecurityRefusal::FailedCheck,
		),
		with_an_unsigned_attribute => (
			with_unsigned(&genuine().await?, vec![attribute(RECEIPT_ROLE, [value(Tag::OctetString, 7)?])?])?,
			trusting(),
			SecurityRefusal::FailedCheck,
		),
		with_an_empty_set_of_unsigned_attributes => (
			with_unsigned(&genuine().await?, Vec::new())?,
			trusting(),
			SecurityRefusal::FailedCheck,
		),
		of_another_bundle_under_a_signature_algorithm_that_this_node_lacks => (
			signed_under(&signed_for(NEXT, reading(), &station()).await?, SIGNER_ECDSA_WITH_SHA256),
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_two_bundles => (
			renamed(&genuine().await?, vec![
				attribute(FRAME_BUNDLE, [Any::new(Tag::OctetString, digest_of_data()?)?])?,
				attribute(FRAME_BUNDLE, [value(Tag::OctetString, 0xFF)?])?,
			])?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_two_bundles_in_one_attribute => (
			renamed(&genuine().await?, vec![attribute(FRAME_BUNDLE, [
				Any::new(Tag::OctetString, digest_of_data()?)?,
				value(Tag::OctetString, 0xFF)?,
			])?])?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_none_in_its_attribute => (
			renamed(&genuine().await?, vec![attribute(FRAME_BUNDLE, [])?])?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_its_bundle_in_another_type => (
			renamed(&genuine().await?, vec![attribute(FRAME_BUNDLE, [value(Tag::Ia5String, 7)?])?])?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_its_bundle_by_a_part_of_the_digest => (
			naming_its_bundle_by(&genuine().await?, &digest_of_data()?[..31])?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
		that_names_its_bundle_by_more_than_the_digest => (
			naming_its_bundle_by(&genuine().await?, &[&digest_of_data()?[..], &[0]].concat())?,
			trusting(),
			SecurityRefusal::ForeignFrame,
		),
	}
}

/// An application of this node can hand over such a frame too.
#[tokio::test]
async fn a_foreign_frame_of_a_local_application_is_refused() -> Result<()> {
	let foreign = carrying(DATA, frame_of(NEXT).await?)?;
	let refused = foreign.admit(&trusting(), Arrival::Local).await.map_err(SecurityRefusal::from);
	assert_eq!(refused.err(), Some(SecurityRefusal::ForeignFrame));

	let foreign = carrying(DATA, frame_of(NEXT).await?)?;
	let refused = foreign.open(&trusting(), Arrival::Local).await;
	assert_eq!(refused.err(), Some(SecurityRefusal::ForeignFrame));
	Ok(())
}

/// A certificate can name no null endpoint.
#[tokio::test]
async fn a_frame_proves_no_anonymous_bundle() -> Result<()> {
	let frame = frame_of(ANONYMOUS).await?;
	let found = check(carrying(ANONYMOUS, &frame)?, &trusting()).await?;
	assert_eq!(found, each(Err(SecurityRefusal::ForeignSigner)));

	let found = check(carrying(ANONYMOUS, &frame)?, &RulePolicy::new().without_demand()).await?;
	assert_eq!(found, each(Ok(SourceCheck::UnknownSigner)));
	Ok(())
}

#[test]
fn the_debug_text_says_whether_a_policy_trusts_frames() {
	assert!(format!("{:?}", trusting()).contains("has_frame_trust: true"));
	assert!(format!("{:?}", RulePolicy::new().without_demand()).contains("has_frame_trust: false"));
}

/// A policy of an outside crate that cannot read the key of a certificate.
///
/// The house policy reports such a key with another error.
#[derive(Debug)]
struct UnreadableKey;

impl VerificationPolicy for UnreadableKey {
	fn verify_signature(
		&self,
		_algorithm: &ObjectIdentifier,
		_key: SubjectPublicKeyInfoRef<'_>,
		_message: &[u8],
		_signature: &[u8],
	) -> core::result::Result<VerifiedSignature, CertificateValidationError> {
		Err(elliptic_curve::Error.into())
	}

	fn digest(
		&self,
		_signature_oid: &ObjectIdentifier,
		_digest_oid: &ObjectIdentifier,
		content: &[u8],
	) -> core::result::Result<Vec<u8>, CertificateValidationError> {
		Ok(Sha3_256::digest(content).to_vec())
	}
}

// A relay sends the bundle on, and a node that demands a proof refuses it.
tb_cases! {
	async fn a_frame_that_this_node_cannot_check_proves_nothing(
		(frame, policy): (Frame, RulePolicy)
	) -> Result<()> {
		let frame = frame.to_der()?;
		let found = check(carrying(DATA, &frame)?, &policy).await?;
		assert_eq!(found, each(Ok(SourceCheck::UnknownSigner)));

		for demand in [Demand::integrity(), Demand::signature()] {
			let refused = check(carrying(DATA, &frame)?, &policy.clone().with_demand(demand)).await?;
			assert_eq!(refused, each(Err(UNCHECKED)));
		}

		Ok(())
	}
	cases {
		with_no_trust => (genuine().await?, RulePolicy::new().without_demand()),
		with_no_certificate => (genuine().await?, trusting_in(&TestIdentity::of(&TestKey::fixed(7)))),
		with_a_later_trust_that_has_no_certificate => (
			genuine().await?,
			trusting().with_frame_trust(trust_in(&TestIdentity::of(&TestKey::fixed(7)))),
		),
		with_the_signer_under_its_serial_number => (named_by_serial_number(&genuine().await?), trusting()),
		with_another_digest => (digested_under(&genuine().await?, HASH_SHA3_512), trusting()),
		with_another_signature_algorithm => (
			signed_under(&genuine().await?, SIGNER_ECDSA_WITH_SHA256),
			trusting(),
		),
		with_no_reader_for_the_key => (genuine().await?, trusting_a_key_on_another_curve()),
		with_no_reader_for_the_key_in_an_outside_policy => {
			let trust = CertificateTrustBuilder::new(UnreadableKey, KeyCurves::HOUSE, NoRevocation);
			let trust = Arc::new(trust.with_certificate(station().certificate().clone())?.build());
			(genuine().await?, RulePolicy::new().without_demand().with_frame_trust(trust))
		},
	}
}

tb_cases! {
	async fn a_payload_that_names_no_bundle_proves_nothing(payload: Vec<u8>) -> Result<()> {
		let found = check(carrying(DATA, &payload)?, &trusting()).await?;
		assert_eq!(found, each(Ok(SourceCheck::Unsigned)));

		for demand in [Demand::integrity(), Demand::signature()] {
			let refused = check(carrying(DATA, &payload)?, &trusting().with_demand(demand)).await?;
			assert_eq!(refused, each(Err(missing(SecurityService::Integrity, 1))));
		}

		Ok(())
	}
	cases {
		as_data_of_another_application => b"telemetry".to_vec(),
		as_a_frame_with_an_octet_after_it => [frame_of(DATA).await?, vec![0]].concat(),
		as_a_frame_with_a_field_after_the_signature => {
			let frame = Any::from_der(&frame_of(DATA).await?)?;
			Any::new(Tag::Sequence, [frame.value(), &[5, 0]].concat())?.to_der()?
		},
		as_a_frame_with_no_signature => reading().build()?.to_der()?,
		as_a_frame_that_was_signed_for_no_bundle => {
			let frame = reading().build_and_sign_with_provider(&station()).await?;
			frame.to_der()?
		},
	}
}

// A part of a frame proves nothing, and a whole frame proves the header that
// its source signed, the extent in it included. No node checks an operation of
// a bundle with an extent, so one changes neither result.
tb_cases! {
	async fn a_bundle_with_an_extent_carries_no_foreign_frame(
		(primary, beside, payload, expected): (RawPrimary, &[RawBlock], Vec<u8>, Checked)
	) -> Result<()> {
		let blocks = [beside, &[RawBlock::payload_of(payload)]].concat();
		let found = check(decode(raw_bundle(primary, &blocks))?, &trusting()).await?;
		assert_eq!(found, each(expected));
		Ok(())
	}
	cases {
		as_a_part_of_it => (FRAGMENT, &[], part_of_a_frame().await?, Ok(SourceCheck::Unsigned)),
		as_a_part_of_it_beside_a_signature => (
			FRAGMENT,
			&[FALSE_BIB_OF_PAYLOAD],
			part_of_a_frame().await?,
			Ok(SourceCheck::Unsigned),
		),
		as_a_whole => (FRAGMENT, &[], frame_of(DATA).await?, Err(SecurityRefusal::ForeignFrame)),
		as_a_whole_beside_a_signature => (
			FRAGMENT,
			&[FALSE_BIB_OF_PAYLOAD],
			frame_of(DATA).await?,
			Err(SecurityRefusal::ForeignFrame),
		),
		as_a_whole_that_names_the_extent => {
			let whole = frame_of(FRAGMENT).await?;
			let expected = proof(&whole)?;
			(FRAGMENT, &[], whole, Ok(expected))
		},
		as_a_whole_that_a_node_joined => {
			let whole = frame_of(DATA).await?;
			let extent = (0, whole.len() as u64);
			let joined = RawPrimary { fragment: Some(extent), ..FRAGMENT };
			(joined, &[], whole, Err(SecurityRefusal::ForeignFrame))
		},
	}
}

tb_cases! {
	async fn a_block_of_the_source_on_data_gives_the_result(
		(policy, expected): (RulePolicy, SourceCheck)
	) -> Result<()> {
		let bundle = under_a_block_of(source(), b"telemetry").await?;
		assert_eq!(check(bundle, &policy).await?, each(Ok(expected)));
		Ok(())
	}
	cases {
		with_its_key => (with_contexts(trusting())?, SourceCheck::Block),
		without_its_key => (trusting(), SourceCheck::UnknownSigner),
		with_a_tag_on_the_data_alone => (
			trusting().with_integrity_context(TargetAlone(contexts()?.0)),
			SourceCheck::Unsigned,
		),
	}
}

// A block of the source sends the frame of another bundle on, and one of a
// node on the way does not. Any node can write the name of the source into a
// block, so a node that cannot check the block sends the frame on, and
// delivers it to no application.
tb_cases! {
	async fn a_block_beside_a_foreign_frame_gives_the_result(
		(signing, policy, expected): (NodeId, RulePolicy, [Checked; 3])
	) -> Result<()> {
		let bundle = under_a_block_of(signing, frame_of(NEXT).await?).await?;
		assert_eq!(check(bundle, &policy).await?, expected);
		Ok(())
	}
	cases {
		with_its_key => (source(), with_contexts(trusting())?, each(Ok(SourceCheck::Block))),
		without_its_key => (source(), trusting(), HELD),
		without_its_key_and_with_no_trust => (source(), RulePolicy::new().without_demand(), HELD),
		with_a_tag_on_the_frame_alone => (
			source(),
			trusting().with_integrity_context(TargetAlone(contexts()?.0)),
			each(Err(SecurityRefusal::ForeignFrame)),
		),
		of_a_gateway => (gateway(), with_contexts(trusting())?, each(Err(SecurityRefusal::ForeignFrame))),
		of_a_gateway_without_its_key => (gateway(), trusting(), each(Err(SecurityRefusal::ForeignFrame))),
	}
}

// Any node can encrypt another block of the bundle, which says nothing about
// the payload.
tb_cases! {
	async fn an_encrypted_age_hides_no_foreign_frame((bundle, expected): (Bundle, [Checked; 3])) -> Result<()> {
		assert_eq!(check(bundle, &trusting()).await?, expected);
		Ok(())
	}
	cases {
		alone => (beside_an_encrypted_age(frame_of(NEXT).await?)?, each(Err(SecurityRefusal::ForeignFrame))),
		under_a_block_of_the_source => {
			let bundle = beside_an_encrypted_age(frame_of(NEXT).await?)?;
			let signed = bundle.with_integrity(&contexts()?.0, &source(), None).await;
			(signed.map_err(SecurityRefusal::from)?, HELD)
		},
	}
}

tb_cases! {
	async fn a_frame_and_a_block_beside_it_give_one_result(
		(signing, policy, expected): (NodeId, RulePolicy, Checked)
	) -> Result<()> {
		let bundle = under_a_block_of(signing, frame_of(DATA).await?).await?;
		assert_eq!(check(bundle, &policy).await?, each(expected));
		Ok(())
	}
	cases {
		of_the_source => (source(), with_contexts(trusting())?, Ok(proof(&frame_of(DATA).await?)?)),
		of_the_source_without_its_key => (source(), trusting(), Ok(proof(&frame_of(DATA).await?)?)),
		of_the_source_with_no_certificate_and_no_key => (
			source(),
			RulePolicy::new().without_demand(),
			Ok(SourceCheck::UnknownSigner),
		),
		of_the_source_under_a_demand_for_a_signature => (
			source(),
			with_contexts(trusting().with_demand(Demand::signature()))?,
			Ok(proof(&frame_of(DATA).await?)?),
		),
		of_the_source_under_a_demand_for_a_signature_with_no_certificate_and_no_key => (
			source(),
			RulePolicy::new().with_demand(Demand::signature()),
			Err(UNCHECKED),
		),
		of_a_gateway => (gateway(), with_contexts(trusting())?, Ok(proof(&frame_of(DATA).await?)?)),
		of_a_gateway_with_no_certificate => (
			gateway(),
			with_contexts(RulePolicy::new().without_demand())?,
			Ok(SourceCheck::UnknownSigner),
		),
		of_a_gateway_under_a_demand_for_both => (
			gateway(),
			with_contexts(trusting().with_demand(Demand::integrity()).with_demand(Demand::integrity().with_source(gateway())))?,
			Ok(proof(&frame_of(DATA).await?)?),
		),
		of_a_gateway_under_a_demand_without_its_key => (
			gateway(),
			trusting().with_demand(Demand::integrity().with_source(gateway())),
			Err(UNCHECKED),
		),
		of_a_gateway_under_a_demand_with_no_certificate => (
			gateway(),
			RulePolicy::new().with_demand(Demand::integrity()),
			Err(UNCHECKED),
		),
	}
}

// The block is no signature. A node that demands one gets the refusal that
// says that its trust lacks the certificate or the algorithm.
tb_cases! {
	async fn a_block_of_the_source_proves_a_frame_that_this_node_cannot_check(
		(frame, policy): (Frame, RulePolicy)
	) -> Result<()> {
		let frame = frame.to_der()?;
		let policy = with_contexts(policy)?;
		let bundle = under_a_block_of(source(), &frame).await?;
		assert_eq!(check(bundle, &policy).await?, each(Ok(SourceCheck::Block)));

		let bundle = under_a_block_of(source(), &frame).await?;
		let refused = check(bundle, &policy.with_demand(Demand::signature())).await?;
		assert_eq!(refused, each(Err(UNCHECKED)));
		Ok(())
	}
	cases {
		with_no_certificate => (genuine().await?, RulePolicy::new().without_demand()),
		with_another_signature_algorithm => (
			signed_under(&genuine().await?, SIGNER_ECDSA_WITH_SHA256),
			trusting(),
		),
		with_another_digest => (digested_under(&genuine().await?, HASH_SHA3_512), trusting()),
		with_no_reader_for_the_key => (genuine().await?, trusting_a_key_on_another_curve()),
	}
}

// Any node can write the name of the source into a block, so a block that this
// node cannot check hides no such frame either.
tb_cases! {
	async fn a_block_of_the_source_hides_no_broken_frame(
		(frame, policy, refusal): (Frame, RulePolicy, SecurityRefusal)
	) -> Result<()> {
		let bundle = under_a_block_of(source(), frame.to_der()?).await?;
		assert_eq!(check(bundle, &policy).await?, each(Err(refusal)));
		Ok(())
	}
	cases {
		with_another_lifetime => (
			signed_for(DATA, reading().with_lifetime(1_800), &station()).await?,
			with_contexts(trusting())?,
			SecurityRefusal::FrameLifetime,
		),
		with_another_lifetime_and_no_trust => (
			signed_for(DATA, reading().with_lifetime(1_800), &station()).await?,
			with_contexts(RulePolicy::new().without_demand())?,
			SecurityRefusal::FrameLifetime,
		),
		with_another_lifetime_and_no_key_of_the_block => (
			signed_for(DATA, reading().with_lifetime(1_800), &station()).await?,
			trusting(),
			SecurityRefusal::FrameLifetime,
		),
		of_another_node => (
			signed_for(DATA, reading(), &naming(&["ipn:11.0"])).await?,
			with_contexts(trusting_in(&naming(&["ipn:11.0"])))?,
			SecurityRefusal::ForeignSigner,
		),
		of_another_node_and_no_key_of_the_block => (
			signed_for(DATA, reading(), &naming(&["ipn:11.0"])).await?,
			trusting_in(&naming(&["ipn:11.0"])),
			SecurityRefusal::ForeignSigner,
		),
		with_another_message => (
			with_another_message(&genuine().await?),
			with_contexts(trusting())?,
			SecurityRefusal::FailedCheck,
		),
		with_another_message_and_no_key_of_the_block => (
			with_another_message(&genuine().await?),
			trusting(),
			SecurityRefusal::FailedCheck,
		),
	}
}

/// A verified signature on the primary block says nothing about the payload.
#[tokio::test]
async fn a_signature_on_another_block_carries_no_foreign_frame() -> Result<()> {
	let blocks = |payload: Vec<u8>| raw_bundle(RawPrimary::DATA, &[BIB_OF_PRIMARY, RawBlock::payload_of(payload)]);
	let policy = policy(trusting(), keys()?);

	let signed = decode(blocks(frame_of(RawPrimary::DATA).await?))?
		.admit(&policy, Arrival::Link)
		.await;
	assert_eq!(signed.map_err(SecurityRefusal::from)?.verified().len(), 1);

	let found = check(decode(blocks(frame_of(NEXT).await?))?, &policy).await?;
	assert_eq!(found, each(Err(SecurityRefusal::ForeignFrame)));
	Ok(())
}

/// What an admission under `policy` says about `payload` that `node`
/// encrypted, and then the destination, which decrypts it.
async fn check_encrypted(payload: Vec<u8>, node: NodeId, policy: &RulePolicy) -> Result<[Checked; 2]> {
	let sealed = encrypted_by(node, payload).await?;
	let admitted = sealed.admit(policy, Arrival::Link).await.map_err(SecurityRefusal::from)?;
	let at_admission = admitted.source_check().clone();
	let opened = admitted.open(&with_contexts(trusting())?).await;
	Ok([Ok(at_admission), opened.map(|opened| opened.source_check().clone())])
}

tb_cases! {
	async fn an_encrypted_frame_proves_its_source_once_it_opens(
		(encrypting, policy, at_admission): (NodeId, RulePolicy, SourceCheck)
	) -> Result<()> {
		let frame = frame_of(DATA).await?;
		let expected = [Ok(at_admission), Ok(proof(&frame)?)];
		assert_eq!(check_encrypted(frame, encrypting, &policy).await?, expected);
		Ok(())
	}
	cases {
		by_the_source => (source(), with_contexts(trusting())?, SourceCheck::Block),
		by_the_source_past_a_relay_with_no_key => (
			source(),
			RulePolicy::new().without_demand(),
			SourceCheck::UnknownSigner,
		),
		by_a_gateway => (gateway(), with_contexts(trusting())?, SourceCheck::Unsigned),
	}
}

// The encryption of the source sends the frame of another bundle on, as its
// signature does.
tb_cases! {
	async fn an_encrypted_foreign_frame_gives_the_result_of_its_block(
		(encrypting, expected): (NodeId, [Checked; 2])
	) -> Result<()> {
		let foreign = frame_of(NEXT).await?;
		assert_eq!(check_encrypted(foreign, encrypting, &with_contexts(trusting())?).await?, expected);
		Ok(())
	}
	cases {
		by_the_source => (source(), [Ok(SourceCheck::Block), Ok(SourceCheck::Block)]),
		by_a_gateway => (gateway(), [Ok(SourceCheck::Unsigned), Err(SecurityRefusal::ForeignFrame)]),
	}
}

// Any node can put a false block of encryption beside a frame in the clear. A
// relay sends the bundle on, and no application gets the frame.
tb_cases! {
	async fn a_payload_that_a_block_calls_encrypted_is_no_frame(
		(primary, payload, at_admission, refusal): (RawPrimary, Vec<u8>, SourceCheck, SecurityRefusal)
	) -> Result<()> {
		let blocks = [BCB_OF_PAYLOAD, RawBlock::payload_of(payload)];
		let found = check(decode(raw_bundle(primary, &blocks))?, &trusting()).await?;
		assert_eq!(found, [Ok(at_admission), Err(refusal), Err(refusal)]);
		Ok(())
	}
	cases {
		of_its_bundle => (DATA, frame_of(DATA).await?, SourceCheck::UnknownSigner, UNCHECKED_ENCRYPTION),
		of_another_bundle => (DATA, frame_of(NEXT).await?, SourceCheck::UnknownSigner, UNCHECKED_ENCRYPTION),
		of_another_bundle_in_a_fragment => (
			FRAGMENT,
			frame_of(NEXT).await?,
			SourceCheck::Unsigned,
			SecurityRefusal::Fragment,
		),
	}
}

// The frame is a signature of the source on the payload, and nothing else.
tb_cases! {
	async fn a_frame_meets_a_demand_for_a_signature_of_the_source(
		(demand, refusal): (Demand, Option<SecurityRefusal>)
	) -> Result<()> {
		let frame = frame_of(DATA).await?;
		let refused = check(carrying(DATA, &frame)?, &trusting().with_demand(demand.clone())).await?;
		assert_eq!(refused.map(Checked::err), [refusal; 3]);

		let admitted = carrying(DATA, &frame)?.admit(&trusting(), Arrival::Link).await;
		let admitted = admitted.map_err(SecurityRefusal::from)?;
		assert_eq!(admitted.meets(&demand), refusal.is_none());
		Ok(())
	}
	cases {
		on_the_payload => (Demand::integrity(), None),
		that_names_the_source => (Demand::integrity().with_source(source()), None),
		under_a_certificate => (Demand::signature(), None),
		under_the_certificate_of_the_source => (Demand::signature().with_source(source()), None),
		and_none_of_a_gateway => (
			Demand::integrity().with_source(gateway()),
			Some(missing(SecurityService::Integrity, 1)),
		),
		and_none_under_the_certificate_of_a_gateway => (
			Demand::signature().with_source(gateway()),
			Some(missing(SecurityService::Integrity, 1)),
		),
		and_none_for_encryption => (
			Demand::confidentiality(),
			Some(missing(SecurityService::Confidentiality, 1)),
		),
		and_none_on_another_block => (
			Demand::integrity().with_target(0),
			Some(missing(SecurityService::Integrity, 0)),
		),
		and_none_under_a_certificate_on_another_block => (
			Demand::signature().with_target(0),
			Some(missing(SecurityService::Integrity, 0)),
		),
	}
}

/// The bundle of [`DATA`] that carries `payload` as `node` encrypts it.
async fn encrypted_by(node: NodeId, payload: impl AsRef<[u8]>) -> Result<Bundle> {
	let sealed = carrying(DATA, payload)?.with_confidentiality(&contexts()?.1, &node, None).await;
	Ok(sealed.map_err(SecurityRefusal::from)?)
}

/// The birth of the bundles of [`configured`].
const YOUNG: Birth = Birth::Unclocked { sequence: 3, age: Duration::from_millis(5) };

/// A builder of the source with no setting at its default.
fn configured() -> Result<BundleBuilder> {
	let builder = BundleBuilder::new("ipn:20.1".parse()?, YOUNG).with_source("ipn:10.1".parse()?);
	Ok(builder
		.with_report_to("ipn:15.2".parse()?)
		.with_report_of(BundleStatus::Delivered)
		.with_status_time()
		.with_acknowledgment()
		.with_hop_limit(NonZeroU8::MIN)
		.with_checksum(Checksum::Crc16X25)
		.with_payload_checksum(Some(Checksum::Crc16X25)))
}

// An operation covers the payload in place of a CRC.
tb_cases! {
	async fn a_protected_build_keeps_the_settings_of_its_builder(
		(bundle, payload_checksum): (Bundle, Option<Checksum>)
	) -> Result<()> {
		assert_eq!(bundle.birth(), &YOUNG);
		assert_eq!(bundle.report_to(), &"ipn:15.2".parse()?);
		assert!(bundle.requests_report_of(BundleStatus::Delivered));
		assert!(bundle.requests_status_time());
		assert!(bundle.requests_acknowledgment());
		assert_eq!(bundle.hop_count().map(HopCount::limit), Some(NonZeroU8::MIN));
		assert_eq!(bundle.preamble.primary.checksum(), Some(Checksum::Crc16X25));
		assert_eq!(bundle.preamble.payload_header.checksum, payload_checksum);
		Ok(())
	}
	cases {
		that_signs => (
			configured()?.with_integrity(&contexts()?.0).build(HOUR, b"20 C").await?,
			None,
		),
		that_encrypts => (
			configured()?.with_confidentiality(&contexts()?.1).build(HOUR, b"20 C").await?,
			None,
		),
		that_signs_a_frame => (
			configured()?.with_frame(reading()).build(&station()).await?,
			Some(Checksum::Crc16X25),
		),
		that_signs_and_encrypts_a_frame => (
			configured()?.with_frame(reading()).with_confidentiality(&contexts()?.1).build(&station()).await?,
			None,
		),
	}
}

// Each node that shares a key with the source can make these bundles.
tb_cases! {
	async fn an_operation_under_a_shared_key_meets_no_demand_for_a_signature(
		(bundle, policy): (Bundle, RulePolicy)
	) -> Result<()> {
		let refused = check(bundle, &policy.with_demand(Demand::signature())).await?;
		assert_eq!(refused, each(Err(missing(SecurityService::Integrity, 1))));
		Ok(())
	}
	cases {
		on_data => (under_a_block_of(source(), b"telemetry").await?, with_contexts(trusting())?),
		on_data_with_no_key => (under_a_block_of(source(), b"telemetry").await?, trusting()),
		on_a_frame_with_no_signature => (
			under_a_block_of(source(), reading().build()?.to_der()?).await?,
			with_contexts(trusting())?,
		),
		on_the_frame_of_another_bundle => (
			under_a_block_of(source(), frame_of(NEXT).await?).await?,
			with_contexts(trusting())?,
		),
		that_encrypts_a_frame_with_no_signature => (
			encrypted_by(source(), reading().build()?.to_der()?).await?,
			with_contexts(trusting())?,
		),
		that_encrypts_the_frame_of_another_bundle => (
			encrypted_by(source(), frame_of(NEXT).await?).await?,
			with_contexts(trusting())?,
		),
	}
}

/// The instant at which the source makes each bundle: 2026-01-01T00:00:00Z.
const CREATED: UnixMillis = UnixMillis::new(1_767_225_600_000);

/// The last instant at which the certificate of [`station`] is valid.
const LAST: u64 = TestCertificate::END_OF_VALIDITY * 1_000;

/// The builder of a bundle that `source` makes at the instant `created`.
fn made_at(created: UnixMillis, source: &str) -> Result<BundleBuilder> {
	let birth = Birth::Clocked { at: created.try_into()?, sequence: 5, age: None };
	let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source(source.parse()?);
	Ok(builder.with_report_to("ipn:15.2".parse()?))
}

/// The builder of a bundle whose source has no clock.
fn unclocked() -> Result<BundleBuilder> {
	let birth = Birth::Unclocked { sequence: 0, age: Default::default() };
	Ok(BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?))
}

/// The first instant at which the certificate of [`station_of_tomorrow`] is
/// valid, one second after [`CREATED`].
const TOMORROW: u64 = CREATED.get() + 1_000;

/// An identity like [`station`], whose certificate starts at [`TOMORROW`].
fn station_of_tomorrow() -> Result<SigningIdentity> {
	let key = TestKey::insecure_fixed_signing();
	let mut certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
	let start = Duration::from_millis(TOMORROW);
	certificate.tbs_certificate.validity.not_before = Time::UtcTime(UtcTime::from_unix_duration(start)?);
	Ok(TestIdentity::presenting(TestCertificate::signed_by(certificate, &key), &key))
}

/// Whether an error is the one that a row expects.
type Expected = fn(&TightBeamError) -> bool;

/// Whether `error` says that a certificate is past its validity.
fn is_expired(error: &TightBeamError) -> bool {
	matches!(
		error,
		TightBeamError::CertificateValidationError(CertificateValidationError::Expired)
	)
}

tb_cases! {
	async fn a_source_builds_a_bundle_around_its_frame(
		(builder, lifetime): (BundleBuilder, u64)
	) -> Result<()> {
		let built = builder.with_frame(timeless().with_lifetime(lifetime)).build(&station()).await?;
		assert_eq!(built.lifetime(), Lifetime::from_millis(lifetime * 1_000));
		assert!(!built.may_fragment());
		assert!(built.preamble.payload_header.checksum.is_some());

		let expected = proof(built.payload())?;
		assert_eq!(check(built, &trusting()).await?, each(Ok(expected)));
		Ok(())
	}
	cases {
		with_a_clock => (made_at(CREATED, "ipn:10.1")?, 3_600),
		that_expires_with_the_certificate => (made_at(UnixMillis::new(LAST - 3_600_000), "ipn:10.1")?, 3_600),
		with_no_clock => (unclocked()?, 3_600),
		with_no_clock_and_a_lifetime_past_the_certificate => (unclocked()?, TestCertificate::END_OF_VALIDITY),
	}
}

/// A relay reads neither the frame nor its signature, and the destination
/// demands both the encryption and the signature. It needs the certificate of
/// the source for that.
#[tokio::test]
async fn a_source_signs_and_encrypts_its_frame_in_one_build() -> Result<()> {
	let (_, gcm) = contexts()?;
	let builder = made_at(CREATED, "ipn:10.1")?.with_frame(reading());
	let sealed = builder.with_confidentiality(&gcm).build(&station()).await?;
	assert!(sealed.has_encrypted_payload() && !sealed.may_fragment());
	assert!(sealed.preamble.payload_header.checksum.is_none());

	let admitted = sealed.admit(&RulePolicy::new().without_demand(), Arrival::Link).await;
	let admitted = admitted.map_err(SecurityRefusal::from)?;
	assert_eq!(admitted.source_check(), &SourceCheck::UnknownSigner);

	let demands = RulePolicy::new()
		.with_demand(Demand::confidentiality())
		.with_demand(Demand::signature());
	let policy = with_contexts(demands)?;
	let arrived = decode(admitted.bundle().encoding().to_vec())?;
	assert_eq!(arrived.open(&policy, Arrival::Link).await.err(), Some(UNCHECKED));

	let opened = admitted.open(&policy.with_frame_trust(trust_in(&station()))).await?;
	assert_eq!(opened.source_check(), &proof(opened.bundle().payload())?);
	Ok(())
}

tb_cases! {
	async fn a_source_builds_no_frame_that_it_cannot_encrypt(
		(destination, refusal): (&str, SecurityRefusal)
	) -> Result<()> {
		let birth = Birth::Unclocked { sequence: 0, age: Default::default() };
		let builder = BundleBuilder::new(destination.parse()?, birth).with_source("ipn:10.1".parse()?);
		let gcm = BcbAesGcm::new(Arc::new(KeyRing::default()));

		let refused = builder.with_frame(reading()).with_confidentiality(&gcm).build(&station()).await;
		assert!(matches!(refused, Err(TightBeamError::BundleSecurityError(found)) if found == refusal));
		Ok(())
	}
	cases {
		with_no_key => ("ipn:20.1", SecurityRefusal::UnknownKey),
		to_the_local_node => ("ipn:!.1", SecurityRefusal::Bundle(BundleRefusal::LocalNode)),
	}
}

tb_cases! {
	async fn a_source_builds_no_bundle_that_the_next_node_refuses(
		(builder, frame, identity, is_expected): (BundleBuilder, FrameBuilder<TestMessage>, SigningIdentity, Expected)
	) -> Result<()> {
		let refused = builder.with_frame(frame).build(&identity).await.err();
		assert!(refused.as_ref().is_some_and(is_expected));
		Ok(())
	}
	cases {
		with_no_lifetime => (made_at(CREATED, "ipn:10.1")?, timeless(), station(), |error| {
			matches!(error, TightBeamError::BundleError(BundleRefusal::NoLifetime))
		}),
		with_a_lifetime_past_the_range => (
			made_at(CREATED, "ipn:10.1")?,
			reading().with_lifetime(u64::MAX),
			station(),
			|error| matches!(error, TightBeamError::BundleError(BundleRefusal::LifetimeRange)),
		),
		of_another_node => (made_at(CREATED, "ipn:11.1")?, reading(), station(), |error| {
			matches!(error, TightBeamError::BundleSecurityError(SecurityRefusal::ForeignSigner))
		}),
		of_no_node => (made_at(CREATED, "dtn:none")?, reading(), station(), |error| {
			matches!(error, TightBeamError::BundleError(BundleRefusal::NotANode))
		}),
		with_a_lifetime_of_zero => (
			made_at(CREATED, "ipn:10.1")?,
			timeless().with_lifetime(0),
			station(),
			|error| matches!(error, TightBeamError::BundleError(BundleRefusal::NoLifetime)),
		),
		a_millisecond_ahead_of_the_certificate => (
			made_at(UnixMillis::new(TOMORROW - 1), "ipn:10.1")?,
			reading(),
			station_of_tomorrow()?,
			|error| matches!(
				error,
				TightBeamError::CertificateValidationError(CertificateValidationError::NotYetValid)
			),
		),
		that_expires_past_the_clock => (
			made_at(CREATED, "ipn:10.1")?,
			reading().with_lifetime(u64::MAX / 1_000),
			station(),
			|error| matches!(
				error,
				TightBeamError::CertificateValidationError(CertificateValidationError::InvalidTimestamp)
			),
		),
		that_expires_after_the_certificate => (
			made_at(UnixMillis::new(LAST - 3_599_999), "ipn:10.1")?,
			reading(),
			station(),
			is_expired,
		),
		that_expires_after_the_certificate_and_states_its_age => (
			BundleBuilder::new("ipn:20.1".parse()?, Birth::Clocked {
				at: UnixMillis::new(LAST - 3_599_999).try_into()?,
				sequence: 5,
				age: Some(Default::default()),
			})
			.with_source("ipn:10.1".parse()?),
			reading(),
			station(),
			is_expired,
		),
	}
}

/// The certificate of the fixed key, whose extension that names `ipn:10.0`
/// occurs `count` times.
fn with_name_extensions(count: usize) -> Certificate {
	let key = TestKey::insecure_fixed_signing();
	let certificate = TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]);
	let extensions = certificate.tbs_certificate.extensions.iter().flatten();
	let names = extensions.filter(|extension| extension.extn_id == SubjectAltName::OID).cloned();
	let names: Vec<_> = names.collect();

	let bare = TestCertificate::without_extension(certificate, SubjectAltName::OID);
	let repeated = names.iter().cycle().take(names.len() * count).cloned();
	repeated.fold(bare, TestCertificate::with_extension)
}

tb_cases! {
	fn a_certificate_names_a_node_by_its_administrative_endpoint((certificate, is_named): (Certificate, bool)) {
		assert_eq!(source().is_named_by(&certificate), is_named);
	}
	cases {
		alone => (station().certificate().clone(), true),
		after_another => (naming(&["ipn:11.0", "ipn:10.0"]).certificate().clone(), true),
		ahead_of_another => (naming(&["ipn:10.0", "ipn:11.0"]).certificate().clone(), true),
		and_not_by_another_endpoint => (naming(&["ipn:10.1"]).certificate().clone(), false),
		and_not_by_another_node => (naming(&["ipn:11.0", "dtn://station/"]).certificate().clone(), false),
		and_not_by_text_that_is_no_endpoint => (naming(&["", "ipn:"]).certificate().clone(), false),
		and_not_by_a_uniform_resource_identifier => (
			TestCertificate::with_uri_sans(&TestKey::insecure_fixed_signing(), &["ipn:10.0"]),
			false,
		),
		and_not_with_no_name => (with_name_extensions(0), false),
		and_not_with_two_extensions_of_names => (with_name_extensions(2), false),
	}
}

/// The example of RFC 9174 Appendix C, which names `dtn://example/`.
#[test]
fn the_name_of_rfc_9174_names_its_node() -> Result<()> {
	let name = GeneralName::from_der(&unhex("a01c06082b0601050507080ba010160e64746e3a2f2f6578616d706c652f"))?;
	assert!(node("dtn://example/").is(&name));
	assert!(!node("dtn://Example/").is(&name));
	assert!(!source().is(&name));
	Ok(())
}

tb_cases! {
	fn an_other_name_of_another_form_names_no_node((type_id, tag): (ObjectIdentifier, Tag)) -> Result<()> {
		let value = Any::new(tag, b"ipn:10.0".to_vec())?;
		let name = GeneralName::OtherName(OtherName { type_id, value });
		assert!(!source().is(&name));
		Ok(())
	}
	cases {
		under_another_identifier => (RECEIPT_ROLE, Tag::Ia5String),
		in_another_type => (BUNDLE_EID, Tag::Utf8String),
	}
}
