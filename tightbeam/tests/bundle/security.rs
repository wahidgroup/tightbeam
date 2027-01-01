//! The protected bundles that other encoders write, from the octets on a link
//! to the payload.

use core::time::Duration;
use std::sync::Arc;

use tightbeam::builder::{FrameBuilder, TypeBuilder};
use tightbeam::bundle::security::{
	Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextKeys, Demand, Destinations, IntegrityKey, KeyRing,
	RulePolicy, SecurityRefusal, SourceCheck,
};
use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleRefusal, NodeId};
use tightbeam::crypto::key::Aes256GcmKeyProvider;
use tightbeam::crypto::policy::Secp256k1Policy;
use tightbeam::crypto::sign::SigningIdentity;
use tightbeam::crypto::x509::store::{
	CertificateTrust, CertificateTrustBuilder, NoRevocation, TrustBuilder, TrustVerification,
};
use tightbeam::crypto::x509::KeyCurves;
use tightbeam::der::{Decode, Encode};
use tightbeam::testing::fixtures::{TestCertificate, TestIdentity, TestKey};
use tightbeam::testing::{TestMessage, TestResult};
use tightbeam::{tb_cases, Frame, TightBeamError, Version};

use super::{birth, decode, HOUR};

const LOCAL_NODE: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_local_node.bin");
const SIGNED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_signed.bin");
const ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_encrypted.bin");
const SIGNED_AND_ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_signed_and_encrypted.bin");
const BP7_SIGNED_AND_ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_signed_and_encrypted.bin");
const SIGNED_FRAME: &[u8] = include_bytes!("../../fuzz/bundle/seeds/frame_signed_for_its_bundle.bin");
const SIGNED_FRAME_NO_CRC: &[u8] = include_bytes!("../../fuzz/bundle/seeds/frame_signed_without_payload_crc.bin");
const FOREIGN_FRAME: &[u8] = include_bytes!("../../fuzz/bundle/seeds/frame_signed_for_another_bundle.bin");
const FRAME_SENT_ON: &[u8] = include_bytes!("../../fuzz/bundle/seeds/frame_signed_by_another_source.bin");

/// The node of the bundle source, which signs each signed bundle.
const SOURCE: &str = "ipn:10.0";

/// The node on the path that encrypts the signed bundle.
const GATEWAY: &str = "ipn:15.0";

/// The policy `demands` with the integrity key of the source and the
/// confidentiality key of the node `encrypting`.
fn with_keys(demands: RulePolicy, encrypting: &str) -> Result<RulePolicy, SecurityRefusal> {
	let mut keys = KeyRing::default();
	keys.add_integrity_key(SOURCE.parse()?, Destinations::Each, IntegrityKey::shared([0x42; 48])?)?;

	let key = ConfidentialityKey::wrapping([0x42; 32])?;
	keys.add_confidentiality_key(encrypting.parse()?, Destinations::Each, key)?;

	let keys: Arc<dyn ContextKeys> = Arc::new(keys);
	Ok(demands
		.with_integrity_context(BibHmacSha2::new(Arc::clone(&keys)))
		.with_confidentiality_context(BcbAesGcm::new(keys)))
}

/// Encryption by the gateway, and a signature of the source that the gateway
/// encrypted.
fn both_nodes() -> Result<RulePolicy, SecurityRefusal> {
	Ok(RulePolicy::new()
		.with_demand(Demand::confidentiality().with_source(GATEWAY.parse()?))
		.with_demand(Demand::integrity()))
}

tb_cases! {
	async fn a_protected_bundle_gives_its_payload(
		(octets, encrypting, demands): (&[u8], &str, RulePolicy)
	) -> Result<(), SecurityRefusal> {
		let policy = with_keys(demands, encrypting)?;
		let opened = decode(octets)?.open(&policy, Arrival::Link).await?;
		assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
		assert!(opened.meets(&Demand::integrity()));
		Ok(())
	}
	cases {
		with_a_signature => (SIGNED, SOURCE, RulePolicy::new().with_demand(Demand::integrity())),
		with_encryption => (ENCRYPTED, SOURCE, RulePolicy::new().with_demand(Demand::confidentiality())),
		with_a_signature_that_a_gateway_encrypts => (SIGNED_AND_ENCRYPTED, GATEWAY, both_nodes()?),
		with_a_signature_and_encryption_of_bp7_rs => (BP7_SIGNED_AND_ENCRYPTED, GATEWAY, both_nodes()?),
	}
}

/// A relay admits the bundle as it arrived, and the signature becomes readable
/// at the destination.
#[tokio::test]
async fn a_relay_admits_what_the_destination_opens() -> Result<(), SecurityRefusal> {
	let from_gateway = RulePolicy::new().with_demand(Demand::confidentiality().with_source(GATEWAY.parse()?));
	let admitted = decode(SIGNED_AND_ENCRYPTED)?
		.admit(&with_keys(from_gateway, GATEWAY)?, Arrival::Link)
		.await?;
	assert_eq!(admitted.bundle().encoding().to_vec(), SIGNED_AND_ENCRYPTED);
	assert!(!admitted.meets(&Demand::integrity()));

	let opened = admitted.open(&with_keys(both_nodes()?, GATEWAY)?).await?;
	assert_eq!(opened.bundle().payload(), [1, 2, 3, 4]);
	Ok(())
}

#[tokio::test]
async fn a_bundle_to_the_local_node_takes_no_encryption() -> Result<(), SecurityRefusal> {
	let bundle = decode(LOCAL_NODE)?;
	let source: NodeId = SOURCE.parse()?;
	assert!(bundle.destination().is_local_node());
	assert_eq!(bundle.departure(&source, Duration::ZERO).err(), Some(BundleRefusal::LocalNode));

	let mut keys = KeyRing::default();
	keys.add_confidentiality_key(source.clone(), Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;

	let sealed = bundle
		.with_confidentiality(&BcbAesGcm::new(Arc::new(keys)), &source, None)
		.await;
	assert_eq!(sealed.err().map(SecurityRefusal::from), Some(BundleRefusal::LocalNode.into()));
	Ok(())
}

/// Reads the bundle `octets` as an application whose error is the one of the
/// crate.
async fn receive(octets: &[u8], policy: &RulePolicy) -> Result<Bundle, TightBeamError> {
	let admitted = decode(octets)?.admit(policy, Arrival::Link).await?;
	Ok(admitted.open(policy).await?.into_bundle())
}

#[tokio::test]
async fn each_refusal_converts_to_the_error_of_the_crate() -> Result<(), TightBeamError> {
	let demanding = with_keys(RulePolicy::new().with_demand(Demand::confidentiality()), SOURCE)?;
	assert_eq!(receive(ENCRYPTED, &demanding).await?.payload(), [1, 2, 3, 4]);
	assert!(matches!(
		receive(&[], &demanding).await,
		Err(TightBeamError::BundleError(BundleRefusal::NotABundle))
	));
	assert!(matches!(
		receive(SIGNED, &demanding).await,
		Err(TightBeamError::BundleSecurityError(SecurityRefusal::MissingOperation {
			target: 1,
			..
		}))
	));
	assert!(matches!(
		receive(ENCRYPTED, &RulePolicy::new().without_demand()).await,
		Err(TightBeamError::BundleSecurityError(SecurityRefusal::UncheckedOperation {
			target: 1,
			..
		}))
	));
	Ok(())
}

/// A handler runs on the tasks of a runtime, so each call moves to one.
#[tokio::test]
async fn a_task_protects_and_opens_a_bundle() -> TestResult {
	let policy = with_keys(RulePolicy::new().with_demand(Demand::confidentiality()), SOURCE)?;
	let mut keys = KeyRing::default();
	keys.add_confidentiality_key(SOURCE.parse()?, Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;

	let context = BcbAesGcm::new(Arc::new(keys));
	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?);

	let opened = tokio::spawn(async move {
		let sealed = builder.with_confidentiality(&context).build(HOUR, b"telemetry").await?;
		let admitted = sealed.admit(&policy, Arrival::Link).await?;
		admitted.open(&policy).await
	});
	assert_eq!(opened.await??.bundle().payload(), b"telemetry");
	Ok(())
}

/// The provider that wraps the content key of a Frame also keeps the key of a
/// station, and the ground holds the same key in memory.
#[tokio::test]
async fn the_house_key_provider_encrypts_a_bundle() -> TestResult {
	let station: NodeId = SOURCE.parse()?;
	let provider = Aes256GcmKeyProvider::new(vec![0x42; 32], b"station-kek".to_vec())?;
	let mut keys = KeyRing::default();
	let key = ConfidentialityKey::wrapping_with_provider(provider)?;
	keys.add_confidentiality_key(station, Destinations::Each, key)?;

	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let sealed = BundleBuilder::new("ipn:20.1".parse()?, birth)
		.with_source("ipn:10.1".parse()?)
		.with_confidentiality(&BcbAesGcm::new(Arc::new(keys)))
		.build(HOUR, b"telemetry")
		.await?;

	let ground = with_keys(RulePolicy::new().with_demand(Demand::confidentiality()), SOURCE)?;
	let opened = sealed.open(&ground, Arrival::Link).await?;
	assert_eq!(opened.bundle().payload(), b"telemetry");
	Ok(())
}

/// The station has no key, and it sends the bundle that comes back.
#[tokio::test]
async fn a_bundle_that_an_operation_refuses_departs_in_the_clear() -> Result<(), SecurityRefusal> {
	let station: NodeId = SOURCE.parse()?;
	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
		.with_source("ipn:10.1".parse()?)
		.build(HOUR, b"telemetry")?;

	let keyless = BibHmacSha2::new(Arc::new(KeyRing::default()));
	let refused = bundle
		.with_integrity(&keyless, &station, None)
		.await
		.err()
		.ok_or(SecurityRefusal::FailedCheck)?;
	assert_eq!(refused.refusal(), SecurityRefusal::UnknownKey);

	let bundle = refused.into_bundle();
	assert_eq!(bundle.payload(), b"telemetry");
	assert!(bundle.departure(&station, Duration::ZERO).is_ok());
	Ok(())
}

/// The frame of the station, up to its signature.
fn reading() -> FrameBuilder<TestMessage> {
	let frame = FrameBuilder::from(Version::V2).with_id("reading").with_order(1);
	frame.with_message(TestMessage::sample(None)).with_lifetime(3_600)
}

/// The identity of the station, whose certificate names its node.
fn station() -> SigningIdentity {
	let key = TestKey::insecure_fixed_signing();
	TestIdentity::presenting(TestCertificate::with_bundle_endpoints(&key, &[SOURCE]), &key)
}

/// The station signs its frame and its bundle at once.
#[tokio::test]
async fn a_station_signs_its_frame_and_its_bundle_once() -> TestResult {
	let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth(None)?).with_source("ipn:10.1".parse()?);
	let station = tokio::spawn(async move { bundle.with_frame(reading()).build(&station()).await });
	assert_eq!(station.await??.encoding().to_vec(), SIGNED_FRAME);
	Ok(())
}

/// The trust of the ground in the certificate of the station.
fn trust_in_the_station() -> Result<Arc<dyn CertificateTrust>, TightBeamError> {
	let builder = CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation);
	Ok(Arc::new(builder.with_certificate(station().certificate().clone())?.build()))
}

/// Each destination of the station holds its key for encryption. One of them
/// can encrypt a frame in the name of the station, and cannot sign it.
#[tokio::test]
async fn a_holder_of_the_shared_key_signs_nothing_for_the_station() -> TestResult {
	let mut keys = KeyRing::default();
	keys.add_confidentiality_key(SOURCE.parse()?, Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;

	let context = BcbAesGcm::new(Arc::new(keys));
	let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth(None)?).with_source("ipn:10.1".parse()?);

	let forged = bundle.clone().with_confidentiality(&context);
	let forged = forged.build(HOUR, reading().build()?.to_der()?).await?;
	let signed = bundle.with_frame(reading()).with_confidentiality(&context);
	let signed = signed.build(&station()).await?;
	let policy = RulePolicy::new()
		.with_demand(Demand::confidentiality())
		.with_demand(Demand::signature())
		.with_confidentiality_context(context)
		.with_frame_trust(trust_in_the_station()?);

	let refused = decode(&forged.encoding().to_vec())?.open(&policy, Arrival::Link).await;
	assert!(matches!(
		refused.err(),
		Some(SecurityRefusal::MissingOperation { target: 1, .. })
	));

	let opened = decode(&signed.encoding().to_vec())?.open(&policy, Arrival::Link).await?;
	assert_eq!(Frame::from_der(opened.bundle().payload())?.metadata().id(), b"reading");
	Ok(())
}

// The ground checks both before the application reads the frame. A node on the
// way can remove the CRC of the payload block.
tb_cases! {
	async fn one_signature_proves_a_frame_and_its_bundle(octets: &[u8]) -> TestResult {
		let trust = trust_in_the_station()?;
		let policy = RulePolicy::new().with_demand(Demand::signature()).with_frame_trust(Arc::clone(&trust));

		let opened = decode(octets)?.open(&policy, Arrival::Link).await?;
		assert_eq!(opened.bundle().lifetime(), HOUR);

		let frame = Frame::from_der(opened.bundle().payload())?;
		let TrustVerification::Verified(_, signature) = trust.verify_frame(&frame) else {
			return Err(TightBeamError::MissingSignature.into());
		};
		assert_eq!(opened.source_check(), &SourceCheck::Frame(signature));
		Ok(())
	}
	cases {
		as_the_station_sent_it => SIGNED_FRAME,
		without_the_crc_of_its_payload => SIGNED_FRAME_NO_CRC,
	}
}

// The station signed the frame for an earlier bundle of its own.
tb_cases! {
	async fn a_frame_of_another_bundle_reaches_no_application(octets: &[u8]) -> TestResult {
		let policy = RulePolicy::new().without_demand().with_frame_trust(trust_in_the_station()?);
		let opened = decode(octets)?.open(&policy, Arrival::Link).await;
		assert_eq!(opened.err(), Some(SecurityRefusal::ForeignFrame));
		Ok(())
	}
	cases {
		in_the_next_bundle_of_its_source => FOREIGN_FRAME,
		in_a_bundle_of_another_source => FRAME_SENT_ON,
	}
}
