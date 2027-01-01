//! `Bundle::decode`, `Bundle::admit`, and `Bundle::open` against arbitrary
//! bytes.
//!
//! Every byte that a neighbor node sends reaches the bundle decoder and the
//! security contexts before any check of its source succeeds. Each source has
//! the keys of the seeds, so the bytes choose which operations verify. The
//! frames of one station verify too, and no bytes hold its signing key.
//!
//! # Properties of each bundle that decodes
//!
//! - Its encoding is the input, also after an admission or a refusal.
//! - Its departure is a bundle of the same identity and payload, one hop further.
//! - A departure is refused for the hop limit or a LocalNode endpoint alone.
//! - A status report that it carries survives a second bundle.
//! - Once opened, it has the same identity and nothing encrypted.
//! - One call opens it as an admission and an opening do, or refuses it as one of them does.
//! - A frame proves the one bundle that the station signed it for, and verifies outside it too.
//! - Nothing but such a frame meets a demand for a signature.
//! - A payload in the clear survives a signature, and an encryption with its decryption.
//! - A frame that is refused in the clear is refused under both, with the same
//!   refusal. The relay can send the frame of another bundle on in its own one.
//! - An encryption is refused for a LocalNode endpoint alone.
//!
//! # Run
//!
//!   cargo afl build --bin fuzz_bundle --features "std,bpsec,testing-fuzz"
//!   cargo afl fuzz -i tightbeam/fuzz/bundle/seeds -o fuzz_out \
//!     target/debug/fuzz_bundle

#![allow(unexpected_cfgs)]
#![cfg(all(feature = "std", feature = "bpsec", feature = "testing-fuzz"))]

use core::time::Duration;
use std::sync::{Arc, LazyLock};

use tightbeam::bundle::security::{
	Admitted, Arrival, BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextKeys, Demand, Destinations, IntegrityKey,
	KeyRing, RefusedBundle, RulePolicy, SecurityRefusal, SecurityService, SourceCheck,
};
use tightbeam::bundle::{
	Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, BundleStatus, EndpointId, HopCount, Lifetime, NodeId,
	StatusReport,
};
use tightbeam::crypto::policy::Secp256k1Policy;
use tightbeam::crypto::x509::store::{
	CertificateTrust, CertificateTrustBuilder, NoRevocation, TrustBuilder, TrustVerification,
};
use tightbeam::crypto::x509::KeyCurves;
use tightbeam::der::Decode;
use tightbeam::runtime::ParkingExecutor;
use tightbeam::testing::fixtures::{TestCertificate, TestKey};
use tightbeam::testing::SeededStream;
use tightbeam::{tb_scenario, Frame};

/// The one bundle that the station signed a frame for.
const SIGNED_FRAME: &[u8] = include_bytes!("bundle/seeds/frame_signed_for_its_bundle.bin");

/// The HMAC key and the wrapping key of the seeds.
fn seed_keys() -> (IntegrityKey, ConfidentialityKey) {
	let integrity = IntegrityKey::shared([0x42; 48]).expect("the key fits HMAC with SHA-384");
	let confidentiality = ConfidentialityKey::wrapping([0x42; 32]).expect("the key fits AES key wrap");
	(integrity, confidentiality)
}

/// A key store that gives each source the keys of the seeds.
struct EachSource(Arc<IntegrityKey>, Arc<ConfidentialityKey>);

impl ContextKeys for EachSource {
	fn integrity_key(&self, _source: &NodeId, _destination: &EndpointId) -> Option<Arc<IntegrityKey>> {
		Some(Arc::clone(&self.0))
	}

	fn confidentiality_key(&self, _source: &NodeId, _destination: &EndpointId) -> Option<Arc<ConfidentialityKey>> {
		Some(Arc::clone(&self.1))
	}
}

/// The trust in the station of [`SIGNED_FRAME`].
static STATION: LazyLock<Arc<dyn CertificateTrust>> = LazyLock::new(|| {
	let certificate = TestCertificate::with_bundle_endpoints(&TestKey::insecure_fixed_signing(), &["ipn:10.0"]);
	let builder = CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation);
	let builder = builder.with_certificate(certificate);
	Arc::new(builder.expect("the certificate is within its validity period").build())
});

/// The policy that accepts each bundle whose operations verify under the keys
/// of the seeds, and that checks the frames of the station.
static EACH_SOURCE: LazyLock<RulePolicy> = LazyLock::new(|| {
	let (integrity, confidentiality) = seed_keys();
	let keys: Arc<dyn ContextKeys> = Arc::new(EachSource(Arc::new(integrity), Arc::new(confidentiality)));
	RulePolicy::new()
		.without_demand()
		.with_integrity_context(BibHmacSha2::new(Arc::clone(&keys)))
		.with_confidentiality_context(BcbAesGcm::new(keys))
		.with_frame_trust(Arc::clone(&STATION))
});

/// The contexts under the keys of the relay alone.
static RELAY: LazyLock<(BibHmacSha2, BcbAesGcm)> = LazyLock::new(|| {
	let (integrity, confidentiality) = seed_keys();
	let mut keys = KeyRing::default();
	keys.add_integrity_key(relay(), Destinations::Each, integrity)
		.expect("the ring is empty");
	keys.add_confidentiality_key(relay(), Destinations::Each, confidentiality)
		.expect("the two keys differ");

	let keys: Arc<dyn ContextKeys> = Arc::new(keys);
	(BibHmacSha2::new(Arc::clone(&keys)), BcbAesGcm::new(keys))
});

/// The node that sends each departure.
fn relay() -> NodeId {
	"ipn:4294967294.0".parse().expect("the URI names one node")
}

/// The bundle that `octets` hold. This target made them from an accepted
/// bundle, so they can have one block more than the default limits allow.
fn decode_made(octets: Vec<u8>) -> Bundle {
	let limits = BundleLimits::default()
		.with_max_octets(usize::MAX)
		.with_max_extension_blocks(usize::MAX);
	Bundle::decode(octets, &limits).expect("this target made a bundle")
}

/// Asserts that `bundle` leaves the relay as the same bundle, one hop further.
fn assert_departure(bundle: &Bundle) {
	let departure = match bundle.departure(&relay(), Duration::ZERO) {
		Ok(departure) => departure,
		Err(BundleRefusal::HopLimitExceeded | BundleRefusal::LocalNode) => return,
		Err(refusal) => panic!("a departure is refused: {refusal}"),
	};

	let next = decode_made(departure.to_vec());
	let stepped = bundle.hop_count().map(|hops| hops.step().expect("the departure stepped it"));
	assert_eq!(next.hop_count().map(HopCount::count), stepped.map(HopCount::count));
	assert_eq!(next.id(), bundle.id());
	assert_eq!(next.payload(), bundle.payload());
}

/// Asserts that a report that `bundle` carries reads back from a bundle that
/// this node makes.
fn assert_report(bundle: &Bundle) {
	let Ok(report) = StatusReport::try_from(bundle) else {
		return;
	};

	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let builder = BundleBuilder::new(EndpointId::Null, birth);

	let carrier = builder
		.build(Lifetime::from_millis(0), &report)
		.expect("the builder requests no report");
	assert_eq!(StatusReport::try_from(&carrier), Ok(report));
}

/// What the flags of `bundle` say: the reports that it requests, and then each
/// other flag.
fn flags_of(bundle: &Bundle) -> [bool; 8] {
	let reports = |status| bundle.requests_report_of(status);
	[
		reports(BundleStatus::Received),
		reports(BundleStatus::Forwarded),
		reports(BundleStatus::Delivered),
		reports(BundleStatus::Deleted),
		bundle.is_record(),
		bundle.may_fragment(),
		bundle.requests_status_time(),
		bundle.requests_acknowledgment(),
	]
}

/// Asserts that a frame which proves the source of `admitted` is the one of
/// [`SIGNED_FRAME`] in the same bundle, that it verifies alone, and that
/// nothing else meets a demand for a signature.
fn assert_source(admitted: &Admitted) {
	let is_signed = admitted.meets(&Demand::signature());
	let SourceCheck::Frame(proof) = admitted.source_check() else {
		assert!(!is_signed, "a bundle with no signed frame meets a demand for one");
		return;
	};
	assert!(is_signed, "a signed frame meets no demand for one");

	let bundle = admitted.bundle();
	let signed = decode_made(SIGNED_FRAME.to_vec());
	assert_eq!(bundle.payload(), signed.payload());
	assert_eq!(bundle.id(), signed.id());
	assert_eq!(bundle.destination(), signed.destination());
	assert_eq!(bundle.report_to(), signed.report_to());
	assert_eq!(bundle.lifetime(), signed.lifetime());
	assert_eq!(flags_of(bundle), flags_of(&signed));

	let frame = Frame::from_der(bundle.payload()).expect("the check read the frame");
	let TrustVerification::Verified(_, signature) = STATION.verify_frame(&frame) else {
		panic!("a frame that proves its bundle fails alone");
	};
	assert_eq!(&signature, proof);
}

/// Asserts that an admission keeps the octets `data` of `bundle`, that the
/// opened bundle has nothing encrypted, and that one call gives the same
/// bundle.
async fn assert_admission(bundle: Bundle, data: &[u8]) {
	let id = bundle.id();
	let at_once = decode_made(data.to_vec()).open(&*EACH_SOURCE, Arrival::Link).await;
	let admitted = match bundle.admit(&*EACH_SOURCE, Arrival::Link).await {
		Ok(admitted) => admitted,
		Err(refused) => {
			assert_eq!(refused.into_bundle().encoding().to_vec(), data, "a refusal keeps the octets");
			assert!(at_once.is_err(), "one call opens a bundle that no admission takes");
			return;
		}
	};
	assert_eq!(admitted.bundle().encoding().to_vec(), data, "an admission keeps the octets");
	assert_source(&admitted);

	let Ok(opened) = admitted.open(&*EACH_SOURCE).await else {
		assert!(at_once.is_err(), "one call opens a bundle that two calls refuse");
		return;
	};
	let at_once = at_once.expect("two calls open the bundle");
	assert_eq!(at_once.bundle().encoding().to_vec(), opened.bundle().encoding().to_vec());
	assert_eq!(at_once.source_check(), opened.source_check());
	assert_source(&opened);

	let opened = decode_made(opened.bundle().encoding().to_vec());
	let mut services = opened.security_operations().map(|operation| operation.service());
	assert!(services.all(|service| service == SecurityService::Integrity));
	assert_eq!(opened.id(), id);
}

/// Why a node that trusts no station refuses the frame in the payload of
/// `bundle`, under an operation of the relay.
///
/// The relay can send the frame of another bundle on in a bundle of its own.
async fn frame_refusal(bundle: Bundle) -> Option<SecurityRefusal> {
	let is_from_relay = bundle.source().node() == Some(relay());
	let refused = bundle.admit(&RulePolicy::new().without_demand(), Arrival::Local).await.err()?;
	let refusal = refused.refusal();
	if is_from_relay && refusal == SecurityRefusal::ForeignFrame {
		return None;
	}

	Some(refusal)
}

/// Asserts that the relay can protect the payload of the bundle `data`, and
/// that the protected bundle gives the payload back. A frame that the bundle
/// must not carry stays refused.
async fn assert_protection(data: &[u8]) {
	let plain = || decode_made(data.to_vec());
	let bundle = plain();
	let takes_operation = bundle
		.security_operations()
		.all(|operation| operation.target() != 1 && *operation.source() != relay());
	if bundle.extent().is_some() || !takes_operation {
		return;
	}

	let refusal = frame_refusal(plain()).await;
	let (hmac, gcm) = &*RELAY;
	let signed = plain().with_integrity(hmac, &relay(), None).await;
	let signed = signed.expect("the relay has a key");
	let policy = RulePolicy::new()
		.with_demand(Demand::integrity().with_source(relay()))
		.with_integrity_context(hmac.clone());

	let admitted = decode_made(signed.encoding().to_vec()).admit(&policy, Arrival::Local).await;
	assert_eq!(admitted.as_ref().err().map(RefusedBundle::refusal), refusal);
	if let Ok(admitted) = admitted {
		assert_eq!(admitted.bundle().payload(), bundle.payload());
	}

	let rng = &mut SeededStream(0);
	let sealed = match plain().with_confidentiality(gcm, &relay(), Some(rng)).await {
		Ok(sealed) => sealed,
		Err(refused) => {
			assert_eq!(refused.refusal(), SecurityRefusal::Bundle(BundleRefusal::LocalNode));
			assert_eq!(refused.into_bundle().encoding().to_vec(), data, "a refusal keeps the octets");
			return;
		}
	};

	let policy = RulePolicy::new()
		.with_demand(Demand::confidentiality().with_source(relay()))
		.with_confidentiality_context(gcm.clone());

	let opened = decode_made(sealed.encoding().to_vec()).open(&policy, Arrival::Local).await;
	assert_eq!(opened.as_ref().err(), refusal.as_ref());
	if let Ok(opened) = opened {
		assert_eq!(opened.bundle().payload(), bundle.payload());
		assert_eq!(opened.bundle().id(), bundle.id());
	}
}

tb_scenario! {
	fuzz: afl,
	raw: |data: &[u8]| {
		if let Ok(bundle) = Bundle::decode(data, &BundleLimits::default()) {
			assert_eq!(bundle.encoding().to_vec(), data, "a bundle keeps its octets");
			assert_departure(&bundle);
			assert_report(&bundle);
			ParkingExecutor::on_current_thread().block_on(async {
				assert_protection(data).await;
				assert_admission(bundle, data).await;
			});
		}
	}
}
