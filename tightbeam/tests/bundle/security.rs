//! The protected bundles that other encoders write, from the octets on a link
//! to the payload.

use core::time::Duration;
use std::sync::Arc;

use tightbeam::bundle::security::{
	Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextKeys, Demand, Destinations, IntegrityKey, KeyRing,
	RulePolicy, SecurityRefusal,
};
use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleRefusal, NodeId};
use tightbeam::crypto::key::Aes256GcmKeyProvider;
use tightbeam::testing::TestResult;
use tightbeam::{tb_cases, TightBeamError};

use super::{decode, HOUR};

const LOCAL_NODE: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_local_node.bin");
const SIGNED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_signed.bin");
const ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_encrypted.bin");
const SIGNED_AND_ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bpsec_signed_and_encrypted.bin");
const BP7_SIGNED_AND_ENCRYPTED: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_signed_and_encrypted.bin");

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
	Ok(RulePolicy::new(Demand::confidentiality().by(GATEWAY.parse()?)).demanding(Demand::integrity()))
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
		with_a_signature => (SIGNED, SOURCE, RulePolicy::new(Demand::integrity())),
		with_encryption => (ENCRYPTED, SOURCE, RulePolicy::new(Demand::confidentiality())),
		with_a_signature_that_a_gateway_encrypts => (SIGNED_AND_ENCRYPTED, GATEWAY, both_nodes()?),
		with_a_signature_and_encryption_of_bp7_rs => (BP7_SIGNED_AND_ENCRYPTED, GATEWAY, both_nodes()?),
	}
}

/// A relay admits the bundle as it arrived, and the signature becomes readable
/// at the destination.
#[tokio::test]
async fn a_relay_admits_what_the_destination_opens() -> Result<(), SecurityRefusal> {
	let from_gateway = RulePolicy::new(Demand::confidentiality().by(GATEWAY.parse()?));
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
	let demanding = with_keys(RulePolicy::new(Demand::confidentiality()), SOURCE)?;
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
		receive(ENCRYPTED, &RulePolicy::without_demand()).await,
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
	let policy = with_keys(RulePolicy::new(Demand::confidentiality()), SOURCE)?;
	let mut keys = KeyRing::default();
	keys.add_confidentiality_key(SOURCE.parse()?, Destinations::Each, ConfidentialityKey::wrapping([0x42; 32])?)?;

	let context = BcbAesGcm::new(Arc::new(keys));
	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?);

	let opened = tokio::spawn(async move {
		let sealed = builder.build_with_confidentiality(HOUR, b"telemetry", &context).await?;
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
		.build_with_confidentiality(HOUR, b"telemetry", &BcbAesGcm::new(Arc::new(keys)))
		.await?;

	let ground = with_keys(RulePolicy::new(Demand::confidentiality()), SOURCE)?;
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
