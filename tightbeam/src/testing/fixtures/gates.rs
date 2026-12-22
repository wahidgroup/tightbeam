//! The gates and frames of one hive, which the gate tests and the replay and
//! breaker models drive.

use std::sync::{Arc, LazyLock};

use crate::builder::TypeBuilder;
use crate::clock::{Clock, ManualClock, UnixMillis};
use crate::colony::hive::gates::{ClusterSecurityGate, GateLimits, REPLAY_GUARD_CAPACITY};
use crate::colony::protocol::{ClusterCommand, ClusterStatus, HeartbeatParams};
use crate::crypto::hash::Sha3_256;
use crate::crypto::sign::ecdsa::Secp256k1Signature;
use crate::crypto::sign::{PrehashSigner, VerifiedSignature};
use crate::crypto::x509::store::CertificateTrust;
use crate::crypto::x509::Certificate;
use crate::policy::SessionContext;
use crate::testing::fixtures::{flip_last, TestCertificate, TestClock, TestIdentity, TestKey, TestStore};
use crate::testing::TestFrame;
use crate::{Frame, Version};

/// Builds the certificate of the negation of the fixed test key, another key.
pub fn unlisted_peer() -> Certificate {
	TestCertificate::insecure_fixed_negation()
}

/// A session whose handshake proved the holder of `certificate`.
pub fn session_of(certificate: Certificate) -> SessionContext {
	SessionContext::for_peer(Arc::new(certificate))
}

/// The verified signatures of the fixed test key over the prehashes `1` to two
/// past the replay capacity, each distinct from the rest.
static SIGNATURES: LazyLock<Vec<VerifiedSignature>> = LazyLock::new(|| {
	let key = TestKey::insecure_fixed_signing();
	let sign = |index: u64| {
		let mut prehash = [0u8; 32];
		prehash[24..].copy_from_slice(&index.to_be_bytes());

		let signed: Secp256k1Signature = key.sign_prehash(&prehash).expect("the fixed key signs a prehash");
		let verified = VerifiedSignature::verify::<Secp256k1Signature, _>(key.verifying_key(), prehash, signed);
		verified.expect("a signature of the fixed key verifies under its key")
	};

	(1..=REPLAY_GUARD_CAPACITY as u64 + 2).map(sign).collect()
});

/// The verified signature of the fixed test key over the prehash `index + 1`.
pub fn accepted(index: usize) -> VerifiedSignature {
	SIGNATURES[index].clone()
}

/// A heartbeat of message id `id` that states `order` as its issue time, signed
/// by the fixed test identity. Two ids give two signatures at one order.
pub fn heartbeat_named(id: &[u8], order: UnixMillis) -> Frame {
	let probe = ClusterCommand::Heartbeat(HeartbeatParams { cluster_status: ClusterStatus::Healthy });
	let built = Version::V2
		.compose()
		.with_id(id)
		.with_order(order.get())
		.with_message(probe)
		.with_witness_hasher::<Sha3_256>()
		.build();

	TestFrame::signed_by(built.expect("a witnessed heartbeat builds"), &TestIdentity::insecure_fixed())
}

/// A heartbeat that states `order` as its issue time, signed by the fixed test
/// identity.
pub fn heartbeat_at(order: UnixMillis) -> Frame {
	heartbeat_named(b"command", order)
}

/// A session whose handshake proved the fixed test identity, the signer of each
/// fixture command.
pub fn member() -> SessionContext {
	session_of(TestCertificate::insecure_fixed())
}

/// A gate that verifies a frame and a session that proves its peer, the setup
/// of every admission test.
///
/// The gate and the frame's issue time read one clock, so the frame is fresh
/// until the test moves that clock.
pub struct VerifiedGate {
	/// The gate under test.
	pub gate: ClusterSecurityGate,
	/// The session of the fixed test identity, which sends each frame.
	pub sender: SessionContext,
	/// The clock that the gate and the frame's issue time read.
	pub clock: Arc<ManualClock>,
	/// A heartbeat of the fixed test identity, fresh on [`Self::clock`].
	pub signed: Frame,
}

/// Builds a [`VerifiedGate`] under `limits`, whose house store enrolls the
/// certificate of the fixed test identity.
pub fn verified_gate_with(limits: GateLimits) -> VerifiedGate {
	let clock = TestClock::manual();
	let trust: Arc<dyn CertificateTrust> = Arc::new(TestStore::holding([TestCertificate::insecure_fixed()]));
	let gate = ClusterSecurityGate::new(trust, limits, TestClock::erased(&clock));

	VerifiedGate { gate, sender: member(), signed: heartbeat_at(clock.unix()), clock }
}

/// `frame` with the last octet of its signature flipped, so its signer
/// identifier still names its signer, and its signature verifies under no key.
pub fn forged(frame: &Frame) -> Frame {
	let signer = frame.nonrepudiation().expect("the frame carries a signature");
	let signature = signer.signature.as_bytes();
	TestFrame::tamper(frame, signature, flip_last(signature))
}
