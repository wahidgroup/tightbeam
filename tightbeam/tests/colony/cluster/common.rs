//! The shared fixtures of the colony cluster integration tests.
//!
//! Certificate identities, TLS configs, work probes, and peering preambles
//! live here, so scenario modules stay assertion-focused.
//!
//! # Certificates
//!
//! [`member_identity`] creates a distinct gateway certificate per
//! organization. [`cluster_certs`] gives a scenario one signing key that its
//! gateways share, so a multi-gateway topology on it cannot tell a relay from
//! an origin. Each call draws a fresh key, so each scenario trusts its own
//! identity alone.
//!
//! # Trust planes
//!
//! The hive plane refuses a signer that `peer_trust` also holds, so each
//! layout keeps the two apart:
//!
//! - Shared [`cluster_certs`] in `peer_trust`: hive frames sign with
//!   [`hive_plane_certs`] under [`split_hive_trust`].
//! - [`member_identity`] federations and organizations: `hive_trust` holds
//!   the combined store, and `peer_trust` leaves out the gateway itself.
//! - [`colony_identity`] floods: `peer_trust` holds each gateway's own
//!   certificate, so the echo of its rumor verifies, and publishes sign with
//!   [`hive_plane_certs`] under [`split_hive_trust`].
//! - Export boundaries: `exports.rs` puts the gateway's own organization on
//!   `hive_trust` and the external peer on `peer_trust`.
//!
//! # Work probes
//!
//! - [`submit_ping`] drives the public `SubmitWork` client surface end to end.
//! - [`emit_typed_work`] submits the signed ping frame ([`signed_work_frame`]) under a chosen type URN.
//! - [`work_refusal_status`] reads the transit status of a [`TightBeamError::WorkRefused`].
//! - [`emit_relayed_ping_work`] alone builds its own wire envelope, as a hop-exhaustion probe.

// Sibling scenario modules consume these re-exports through
// `use super::common::*`.
pub use core::num::{NonZeroU32, NonZeroUsize};
pub use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub use core::time::Duration;
pub use std::collections::HashSet;
pub use std::sync::{Arc, Mutex};

pub use tightbeam::builder::TypeBuilder;
pub use tightbeam::clock::{Clock, ManualClock, UnixMillis};
pub use tightbeam::cms::signed_data::SignerIdentifier;
pub use tightbeam::colony::cluster::{
	Admission, AdmittedDial, Cluster, ClusterConfig, ClusterError, ClusterTlsConfig, GossipAdmission, GossipConfig,
	GossipDigest, GossipJournal, HeartbeatConfig, InstanceMetrics, LoadBalancer, LocalClaim, MemoryGossipJournal,
	PeerAddress, PeerHint, PeerTable, RoundRobin, StochasticForager, TokenBucketAdmission,
};
pub use tightbeam::colony::hive::{Hive, HiveConfig, HiveTlsConfig, ServletBox};
pub use tightbeam::colony::protocol::{
	ClusterRequest, GossipPublish, GossipReconciliation, GossipRelay, GossipResponse, GossipRumor, GossipWant,
	PeerAdvertisement, PeerAdvertisementResponse, RegisterHiveRequest, RegisterHiveResponse, ServletAddressUpdate,
	ServletAddressUpdateResponse, ServletInfo,
};
pub use tightbeam::colony::servlet::{ServletConfig, ServletConfigBuilder, WithCertificate};
pub use tightbeam::colony::urn::ColonyNamespace;
pub use tightbeam::colony::work::{ClusterWorkRequest, ClusterWorkResponse};
pub use tightbeam::colony::SubmitWork;
pub use tightbeam::constants::{
	DEFAULT_COMMAND_FRESHNESS_WINDOW_MS, GOSSIP_FLOOD_LIFETIME, MAX_ADVERTISED_TYPES, MAX_GOSSIP_PAYLOAD_BYTES,
	MAX_PEER_BUCKET,
};
pub use tightbeam::crypto::key::Secp256k1KeyProvider;
pub use tightbeam::crypto::policy::Secp256k1Policy;
pub use tightbeam::crypto::profiles::DefaultCryptoProvider;
pub use tightbeam::crypto::sign::ecdsa::Secp256k1SigningKey;
pub use tightbeam::crypto::x509::store::{CertificateTrust, CertificateTrustBuilder, NoRevocation, TrustBuilder};
pub use tightbeam::crypto::x509::{Certificate, CertificateSpec, KeyCurves};
pub use tightbeam::der::Sequence;
pub use tightbeam::instrumentation::events;
pub use tightbeam::policy::{GatePolicy, SessionContext, TransitStatus};
pub use tightbeam::testing::{ClusterEnv, HiveEnv, ScenarioConfig, SetupEnv, TestIdentity, TestKey};
pub use tightbeam::trace::TraceCollector;
pub use tightbeam::transport::handshake::negotiation::TransportOffer;
pub use tightbeam::transport::handshake::PeerAuthentication;
pub use tightbeam::transport::tcp::r#async::TokioListener;
pub use tightbeam::transport::{ClientBuilder, ConnectionBuilder, ConnectionPool, GenericClient, PoolConfig};
pub use tightbeam::urn::Urn;
pub use tightbeam::{
	absent, at_least, at_most, decode, encode, exactly, tb_assert_spec, tb_process_spec, tb_scenario, Beamable, Frame,
	TightBeamError, Version,
};

pub(crate) use super::events::*;
pub use crate::common::hive::servlet_urn;
pub use crate::common::poll::poll_until;
pub use crate::common::security::{combined_trust, combined_validator};
pub use crate::common::x509::{signer_of, GatewayCerts};

use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::TcpSocket;

use tightbeam::colony::cluster::ClusterConfigBuilder;
use tightbeam::crypto::policy::VerificationPolicy;
use tightbeam::crypto::x509::error::CertificateValidationError;
use tightbeam::crypto::x509::policy::CertificateValidation;
use tightbeam::crypto::x509::{ErasedSigning, KeyPurposes, PeerCertificate, Signing};
use tightbeam::spki::SubjectPublicKeyInfoOwned;
use tightbeam::testing::TestCertificate;
use tightbeam::trace::{AssertionLabel, AssertionValue, IntoEventLabel};
use tightbeam::{cluster, compose, hive, servlet};

use crate::common::hive::{anonymous_hive_tls, issue_order, scenario_hive_config};
use crate::common::security::{expectation_failure, random_signing_key};

/// The address that the simulated peer gateway advertises itself at.
pub(crate) const PEER_GATEWAY_ADDR: &[u8] = b"127.0.0.1:9000";

/// The failed forwards that a peer trail tolerates before abandonment in the
/// infection-containment scenarios. It stays small, so the gate stays fast.
/// The containment specs assert exactly this many `CLUSTER_WORK_FAILED` events
/// before selection drops the peer.
pub const CONTAINMENT_ABANDON_LIMIT: NonZeroU32 = match NonZeroU32::new(3) {
	Some(limit) => limit,
	None => NonZeroU32::MIN,
};

pub type ClusterTestCerts = GatewayCerts;

/// The colony that the gateway identity of each scenario and every
/// [`member_identity`] belong to. Membership travels as a URI SAN on the
/// gateway certificate, and the subject names the gateway alone.
pub fn test_colony_urn() -> Urn<'static> {
	ColonyNamespace::default().colony("main").expect("static colony name")
}

/// A fresh gateway identity in the [`test_colony_urn`] colony.
///
/// A scenario holds one as its context, and its gateways, hives, and servlets
/// derive their identities from it. Only that scenario trusts it, so a dial
/// that a released port carries to another scenario's listener fails its
/// handshake.
pub fn cluster_certs() -> ClusterTestCerts {
	GatewayCerts::generate_colony(&test_colony_urn())
}

impl GatewayCerts {
	/// Generate a colony-member gateway identity on a fresh
	/// [`random_signing_key`].
	///
	/// The certificate carries `colony_urn` as a URI Subject Alternative Name
	/// (RFC 5280 section 4.2.1.6) with an empty subject, so membership binds
	/// to the SAN alone. Colony membership gates gossip and peer federation.
	pub fn generate_colony(colony_urn: &Urn<'_>) -> Self {
		let key = random_signing_key();
		let cert = TestCertificate::with_uri_sans(&key, &[&colony_urn.to_string()]);
		let trust = combined_trust(&[&cert]);
		Self { cert, key, trust }
	}
}

/// A fresh gateway identity in `colony`: a random key and a certificate that
/// carries the colony URN as a URI SAN.
///
/// A multi-gateway topology takes one of these per gateway, because the
/// gateways of a [`cluster_certs`] scenario share one signer fingerprint.
pub fn colony_identity(cn: impl AsRef<str>, colony: &Urn<'_>) -> (Certificate, Secp256k1SigningKey) {
	let cn = cn.as_ref();
	use tightbeam::testing::fixtures::TestCertificate;

	let key = random_signing_key();
	let cert = TestCertificate::with_cn_and_uri_sans(&key, cn, &[&colony.to_string()]);
	(cert, key)
}

/// A fresh gateway identity outside every colony, whose certificate names its
/// `CN` alone.
///
/// Transport trusts it where a store enrolls it, and it is outside every
/// flood. Its own `CN` keeps issuer resolution unambiguous in a store that
/// also anchors the shared gateway identity.
pub fn stranger_gateway_certs() -> ClusterTestCerts {
	use tightbeam::testing::fixtures::TestCertificate;

	let key = random_signing_key();
	let cert = TestCertificate::with_cn_and_uri_sans(&key, "Stranger Gateway", &[]);
	let trust = combined_trust(&[&cert]);

	GatewayCerts { cert, key, trust }
}

/// A peer trust store an operator replaces while the gateway runs.
///
/// It answers from `before` until [`Self::switch`], and from `after` from
/// then on. Each answer borrows from the store that gave it.
#[derive(Debug)]
pub struct SwitchTrust {
	before: Arc<dyn CertificateTrust>,
	after: Arc<dyn CertificateTrust>,
	switched: AtomicBool,
}

impl SwitchTrust {
	/// Creates the store in an [`Arc`] that the gateway reads and the test
	/// switches.
	pub fn new(before: Arc<dyn CertificateTrust>, after: Arc<dyn CertificateTrust>) -> Arc<Self> {
		Arc::new(Self { before, after, switched: AtomicBool::new(false) })
	}

	/// Replaces the store the gateway reads.
	pub fn switch(&self) {
		self.switched.store(true, Ordering::SeqCst);
	}

	fn current(&self) -> &dyn CertificateTrust {
		if self.switched.load(Ordering::SeqCst) {
			self.after.as_ref()
		} else {
			self.before.as_ref()
		}
	}
}

impl CertificateValidation for SwitchTrust {
	fn evaluate(&self, cert: &Certificate) -> Result<(), CertificateValidationError> {
		self.current().evaluate(cert)
	}
}

impl CertificateTrust for SwitchTrust {
	fn is_trusted(&self, cert: &Certificate) -> bool {
		self.current().is_trusted(cert)
	}

	fn verify_chain(&self, chain: &[Certificate]) -> Result<Arc<Certificate>, CertificateValidationError> {
		self.current().verify_chain(chain)
	}

	fn trust_anchor(&self, cert: &Certificate) -> Result<Arc<Certificate>, CertificateValidationError> {
		self.current().trust_anchor(cert)
	}

	fn find_by_signer_identifier(&self, sid: &SignerIdentifier) -> Option<&PeerCertificate<ErasedSigning>> {
		self.current().find_by_signer_identifier(sid)
	}

	fn find_by_public_key(&self, spki: &SubjectPublicKeyInfoOwned) -> Option<&Certificate> {
		self.current().find_by_public_key(spki)
	}

	fn to_policy_ref(&self) -> &dyn VerificationPolicy {
		self.current().to_policy_ref()
	}
}

/// A peer trust store that enrolls both certificates of a gateway that rotated
/// its certificate under one key, the enrolled one first.
///
/// Each lookup answers from `enrolled` when it can, and from `rotated`
/// otherwise. A key resolves to the enrolled certificate, and a `sid` that
/// names the rotated certificate alone resolves to that one (RFC 5652 §5.3).
#[derive(Debug)]
pub struct RotatingTrust {
	enrolled: Arc<dyn CertificateTrust>,
	rotated: Arc<dyn CertificateTrust>,
}

impl RotatingTrust {
	pub fn new(enrolled: Arc<dyn CertificateTrust>, rotated: Arc<dyn CertificateTrust>) -> Arc<Self> {
		Arc::new(Self { enrolled, rotated })
	}
}

impl CertificateValidation for RotatingTrust {
	fn evaluate(&self, cert: &Certificate) -> Result<(), CertificateValidationError> {
		self.enrolled.evaluate(cert).or_else(|_| self.rotated.evaluate(cert))
	}
}

impl CertificateTrust for RotatingTrust {
	fn is_trusted(&self, cert: &Certificate) -> bool {
		self.enrolled.is_trusted(cert) || self.rotated.is_trusted(cert)
	}

	fn verify_chain(&self, chain: &[Certificate]) -> Result<Arc<Certificate>, CertificateValidationError> {
		self.enrolled.verify_chain(chain).or_else(|_| self.rotated.verify_chain(chain))
	}

	fn trust_anchor(&self, cert: &Certificate) -> Result<Arc<Certificate>, CertificateValidationError> {
		self.enrolled.trust_anchor(cert).or_else(|_| self.rotated.trust_anchor(cert))
	}

	fn find_by_signer_identifier(&self, sid: &SignerIdentifier) -> Option<&PeerCertificate<ErasedSigning>> {
		let enrolled = self.enrolled.find_by_signer_identifier(sid);
		enrolled.or_else(|| self.rotated.find_by_signer_identifier(sid))
	}

	fn find_by_public_key(&self, spki: &SubjectPublicKeyInfoOwned) -> Option<&Certificate> {
		let enrolled = self.enrolled.find_by_public_key(spki);
		enrolled.or_else(|| self.rotated.find_by_public_key(spki))
	}

	fn to_policy_ref(&self) -> &dyn VerificationPolicy {
		self.enrolled.to_policy_ref()
	}
}

/// A [`colony_identity`] in the colony that [`test_colony_urn`] names.
pub fn member_identity(cn: impl AsRef<str>) -> (Certificate, Secp256k1SigningKey) {
	let cn = cn.as_ref();
	colony_identity(cn, &test_colony_urn())
}

/// The hive-plane identity of the scenario whose gateway identity is
/// `gateway`, disjoint from that gateway identity.
///
/// A fixture that puts the gateway certificate in `peer_trust` for relay
/// verification registers hives and signs origin publishes with this
/// identity, because peer membership wins on the hive plane.
///
/// - The key derives from the gateway key, so every closure of a scenario derives the one identity.
/// - The bundled trust store covers the gateway identity, so the hive can dial its gateway.
pub fn hive_plane_certs(gateway: &ClusterTestCerts) -> Arc<ClusterTestCerts> {
	use tightbeam::crypto::hash::{Digest, Sha3_256};
	use tightbeam::testing::fixtures::TestCertificate;

	let gateway_key = gateway.key.to_bytes();
	let seed = [b"hive plane".as_slice(), gateway_key.as_slice()].concat();
	let scalar = Sha3_256::digest(&seed);
	let raw = k256::ecdsa::SigningKey::from_bytes(&scalar).expect("a digest of a key is a valid scalar");
	let cert = TestCertificate::with_cn_and_uri_sans(&raw, "Hive Plane", &[&test_colony_urn().to_string()]);
	let trust = combined_trust(&[&gateway.cert, &cert]);
	let key = Secp256k1SigningKey::from(raw);

	Arc::new(GatewayCerts { cert, key, trust })
}

/// The gateway hive trust for a fixture whose `peer_trust` holds the gateway's
/// own certificate.
///
/// - The gateway identity serves the hive-pool dials between gateways.
/// - The hive-plane identity serves registration, address updates, and origin publishes.
/// - Federation and organization scenarios leave the gateway out of its own `peer_trust` and need no split.
pub fn split_hive_trust(gateway: &ClusterTestCerts) -> Arc<dyn CertificateTrust> {
	combined_trust(&[&gateway.cert, &hive_plane_certs(gateway).cert])
}

/// The colony-plane TLS of `certs` whose hive-plane trust store is
/// `hive_trust`.
pub fn cluster_tls_config_with_trust(
	certs: &ClusterTestCerts,
	hive_trust: Option<Arc<dyn CertificateTrust>>,
) -> ClusterTlsConfig {
	certs.cluster_tls().with_hive_trust(hive_trust)
}

/// The colony-plane TLS of `certs`, as [`GatewayCerts::cluster_tls`] builds it.
pub fn cluster_tls_config(certs: &ClusterTestCerts) -> ClusterTlsConfig {
	certs.cluster_tls()
}

/// The colony-plane TLS of `certs` whose accept plane requests the client
/// certificate and validates it against the certificate of `certs`, so the
/// gateway proves the peer of each session.
#[cfg(feature = "instrument")]
pub fn mutual_tls(certs: &ClusterTestCerts) -> ClusterTlsConfig {
	let mut tls = certs.cluster_tls();
	tls.client_authentication = PeerAuthentication::Anonymous.and(combined_validator(&[&certs.cert]));
	tls
}

/// A gateway configuration on `tls` whose heartbeat waits an hour between
/// beats, so the beat after the start falls past the end of a test.
#[cfg(feature = "instrument")]
pub fn quiet_conf(tls: ClusterTlsConfig) -> ClusterConfig {
	let mut conf = ClusterConfig::new(tls);
	conf.heartbeat.interval = Duration::from_secs(3_600);
	conf
}

/// A [`scenario_hive_config`] with no trust store, whose control plane
/// presents `certs` and admits an anonymous client, and whose pool offers the
/// standard mux.
pub fn hive_tls_config_no_trust(certs: &ClusterTestCerts) -> HiveConfig {
	let hive_tls = Arc::new(anonymous_hive_tls(certs.identity()));
	let mut conf = HiveConfig { hive_tls: Some(hive_tls), ..scenario_hive_config() };
	conf.pool.mux_offer = Some(Arc::new(TransportOffer::mux(8)));
	conf
}

/// A [`hive_tls_config_no_trust`] config whose trust store is the store of
/// `certs`.
pub fn hive_tls_config(certs: &ClusterTestCerts) -> HiveConfig {
	HiveConfig { trust_store: Some(Arc::clone(&certs.trust)), ..hive_tls_config_no_trust(certs) }
}

/// The builder of a servlet config on the fixture identity with the standard
/// mux offer, for a scenario that adds a gate, a hive context, or an
/// environment of its own before it builds.
pub fn servlet_tls_builder<M: tightbeam::Message>(
	certs: &ClusterTestCerts,
) -> Result<
	ServletConfigBuilder<TokioListener, M, DefaultCryptoProvider, (), WithCertificate<DefaultCryptoProvider>>,
	TightBeamError,
> {
	let builder = ServletConfig::<TokioListener, M, DefaultCryptoProvider>::builder();
	let builder = builder.with_identity(certs.identity(), vec![]);
	Ok(builder.with_mux_offer(Some(TransportOffer::mux(8))))
}

/// A servlet config on the fixture identity, for a servlet of any message
/// type `M`.
pub fn servlet_tls_config<M: tightbeam::Message>(
	certs: &ClusterTestCerts,
) -> Result<ServletConfig<TokioListener, M, DefaultCryptoProvider>, TightBeamError> {
	Ok(servlet_tls_builder(certs)?.with_config(Arc::new(())).build())
}

/// Whether another socket may bind beside a [`HeldPort`].
#[derive(Clone, Copy)]
pub enum PortSharing {
	/// The socket clears `SO_REUSEADDR`, so every other bind of the port
	/// conflicts with the hold.
	Exclusive,
	/// The socket sets `SO_REUSEADDR`, so a listener that names the port and
	/// sets it too binds beside the hold.
	Shared,
}

/// A port that a bound socket holds for as long as this value lives, against
/// a concurrent test that binds a port of its own.
///
/// - The socket holds the port in the bound state alone.
/// - A bind that asks the kernel for any port passes over the held one.
pub struct HeldPort {
	_socket: TcpSocket,
	address: SocketAddr,
}

impl HeldPort {
	/// Holds a fresh port on `host`, shared with other binds as `sharing`
	/// names.
	pub fn hold(host: Ipv4Addr, sharing: PortSharing) -> Self {
		let socket = TcpSocket::new_v4().expect("a TCP socket opens");
		let shared = matches!(sharing, PortSharing::Shared);

		socket.set_reuseaddr(shared).expect("SO_REUSEADDR sets");

		let any_port = SocketAddr::from((host, 0));
		socket.bind(any_port).expect("the host has a free port");

		let address = socket.local_addr().expect("a bound socket has an address");

		Self { _socket: socket, address }
	}

	/// The held port's address.
	pub fn address(&self) -> SocketAddr {
		self.address
	}
}

/// Starts the gateway on the scenario trace, so the cluster's built-in
/// lifecycle events land where the assertion specs verify them.
pub async fn start_cluster(trace: &TraceCollector, conf: ClusterConfig) -> Result<ClusterGateway, TightBeamError> {
	ClusterGateway::start(Arc::new(trace.share()), conf).await
}

/// The cluster error that `started` failed with, when it failed with one.
pub fn cluster_refusal<T>(started: &Result<T, TightBeamError>) -> Option<&ClusterError> {
	match started {
		Err(TightBeamError::ClusterError(error)) => Some(error.as_ref()),
		_ => None,
	}
}

/// A client of the gateway at `addr` that trusts the store of `certs`.
///
/// # Errors
///
/// - [`TightBeamError::TransportError`] -- the dial or the handshake fails.
pub async fn connect_cluster(
	certs: &ClusterTestCerts,
	addr: &<TokioListener as tightbeam::transport::Protocol>::Address,
) -> Result<GenericClient<TokioListener>, TightBeamError> {
	Ok(ClientBuilder::<TokioListener>::builder()
		.with_trust_store(Arc::clone(&certs.trust))
		.build()
		.connect(addr.to_owned())
		.await?)
}

/// A client that dials `server_trust`'s gateway under `identity`, for a
/// mutual-TLS gateway that captures the caller certificate.
pub async fn connect_with_identity(
	server_trust: Arc<dyn CertificateTrust>,
	identity: &ClusterTestCerts,
	addr: &<TokioListener as tightbeam::transport::Protocol>::Address,
) -> Result<GenericClient<TokioListener>, TightBeamError> {
	Ok(ClientBuilder::<TokioListener>::builder()
		.with_trust_store(server_trust)
		.with_client_identity(identity.identity())
		.build()
		.connect(addr.to_owned())
		.await?)
}

/// Emits `frame` through `client`, and returns the frame of the reply.
///
/// # Errors
///
/// - [`TightBeamError::TransportError`] -- the emit fails.
/// - [`TightBeamError::MissingResponse`] -- the other end answers with no frame.
pub async fn emit_frame(client: &mut GenericClient<TokioListener>, frame: Frame) -> Result<Frame, TightBeamError> {
	client.emit(frame, None).await?.ok_or(TightBeamError::MissingResponse)
}

/// A gate policy that denies every request, for scenarios that prove the
/// gateway enforces `with_gate_policy` on unary work and stream opens.
pub struct RejectAllPolicy;

impl GatePolicy for RejectAllPolicy {
	fn evaluate(&self, _message: Option<&Frame>, _session: &SessionContext) -> TransitStatus {
		TransitStatus::PermissionDenied
	}
}

/// Drains the assertions of `trace`, and returns the value of each one that
/// records `event`, in the order the trace recorded them.
pub fn recorded_values(trace: &TraceCollector, event: Urn<'static>) -> Vec<Option<AssertionValue>> {
	let label = AssertionLabel::Custom(event.into_label());
	let drained = trace.drain_assertions().into_iter();
	drained
		.filter(|recorded| recorded.label == label)
		.map(|recorded| recorded.value)
		.collect()
}

/// Checks a refused work reply: it carries no payload.
///
/// The gateway records the status of the refusal as an event, so the spec
/// pins the status there, and this check reads the reply alone.
pub fn check_refused_reply(response: &ClusterWorkResponse) {
	assert!(response.payload.is_none(), "a refused work reply carries no payload");
}

/// Signs `frame` with `key` under the canonical SHA3-256 convention.
///
/// One shared signer keeps every test frame on the same bytes-to-sign
/// formula the gateways verify. The signer identifier is the key identifier
/// of `key`, which every fixture certificate over `key` carries.
pub async fn sign_frame(mut frame: Frame, key: &Secp256k1SigningKey) -> Result<Frame, TightBeamError> {
	let identity = TestIdentity::of(key);
	frame.sign_with_provider(&identity).await?;
	Ok(frame)
}

/// The deterministic signing key of end-to-end work envelopes.
///
/// The client and the probe servlet both derive it, so each side verifies the
/// other's frame signature with no key distribution.
pub fn probe_signing_key() -> Secp256k1SigningKey {
	Secp256k1SigningKey::from(TestKey::insecure_fixed_signing())
}

/// Returns whether `frame` carries a signature that verifies against the
/// public half of `key` over the frame's to-be-signed bytes.
///
/// It adapts [`Frame::verify`] to a boolean for trace events, with the
/// self-signed certificate of `key` as the signer that any frame of `key`
/// names. A verified signature proves byte fidelity end to end.
pub fn frame_signature_verifies(frame: &Frame, key: &Secp256k1SigningKey) -> bool {
	let certificate = TestCertificate::self_signed(key);
	let signer = PeerCertificate::<Signing<DefaultCryptoProvider>>::parse(certificate, KeyPurposes::HOUSE.signer);
	let signer = signer.expect("a fixture certificate asserts digitalSignature");
	frame.verify(&signer).is_ok()
}

/// The name a peer gateway goes by in a route: the fingerprint of
/// `certificate` under the colony digest.
pub fn gateway_fingerprint(certificate: &Certificate) -> Vec<u8> {
	use tightbeam::crypto::hash::Sha3_256;
	use tightbeam::crypto::x509::utils::Fingerprint;

	let fingerprint = Fingerprint::<Sha3_256>::from_certificate(certificate);
	let fingerprint = fingerprint.expect("a fixture certificate encodes");
	fingerprint.as_slice().to_vec()
}

/// Signs a [`ClusterRequest::PublishGossip`] control frame to the gateway
/// that presents the certificate of `gateway`, with an issue-time order and
/// the lifetime that the publish requests.
pub async fn signed_publish_gossip(
	key: &Secp256k1SigningKey,
	gateway: &ClusterTestCerts,
	id: impl AsRef<[u8]>,
	body: GossipRumor,
	lifetime: u64,
) -> Result<Frame, TightBeamError> {
	signed_publish_gossip_at(key, gateway, id, body, lifetime, UnixMillis::now()).await
}

/// Signs a [`ClusterRequest::PublishGossip`] control frame to the gateway
/// that presents the certificate of `gateway`, issued at `issued_at`, the
/// reading of the clock its gateway judges freshness on.
pub async fn signed_publish_gossip_at(
	key: &Secp256k1SigningKey,
	gateway: &ClusterTestCerts,
	id: impl AsRef<[u8]>,
	body: GossipRumor,
	lifetime: u64,
	issued_at: UnixMillis,
) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	let publish = GossipPublish { rumor: body, gateway: signer_of(&gateway.cert) };
	let unsigned = Version::V2
		.compose()
		.with_id(id)
		.with_order(issued_at.get())
		.with_lifetime(lifetime)
		.with_message(ClusterRequest::PublishGossip(publish))
		.build()?;

	sign_frame(unsigned, key).await
}

/// Signs a control frame of `request` with `key`, issued at `order`, the
/// reading of the clock that its gateway judges freshness on.
///
/// # Errors
///
/// - [`TightBeamError`] -- the frame fails to build or to sign.
pub async fn signed_control_frame_with_order(
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
	request: ClusterRequest,
	order: u64,
) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	let unsigned = Version::V1
		.compose()
		.with_id(id)
		.with_order(order)
		.with_message(request)
		.build()?;

	sign_frame(unsigned, key).await
}

/// Signs a control frame of `request` with `key`, issued at the time of the
/// call, at an order of its own.
///
/// # Errors
///
/// - [`TightBeamError`] -- the frame fails to build or to sign.
pub async fn signed_control_frame_with(
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
	request: ClusterRequest,
) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	signed_control_frame_with_order(key, id, request, issue_order()).await
}

/// Signs a control frame of `request` with the key of `certs`, issued at the
/// time of the call.
///
/// # Errors
///
/// - [`TightBeamError`] -- the frame fails to build or to sign.
pub async fn signed_control_frame(
	certs: &ClusterTestCerts,
	id: impl AsRef<[u8]>,
	request: ClusterRequest,
) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	signed_control_frame_with(&certs.key, id, request).await
}

/// The default colony namespace, which holds every test colony.
pub fn colony_ns() -> ColonyNamespace {
	ColonyNamespace::default()
}

/// The URN of the hive at `hive_addr` in the default colony namespace.
pub fn hive_urn(hive_addr: &(impl AsRef<[u8]> + ?Sized)) -> Urn<'static> {
	let hive_addr = hive_addr.as_ref();
	ColonyNamespace::default()
		.hive(String::from_utf8_lossy(hive_addr).as_ref())
		.expect("test locators satisfy the mint grammar")
}

/// A registration for `hive_addr` with an empty servlet list, to the gateway
/// that presents the certificate of `gateway`.
pub fn registration_request(gateway: &ClusterTestCerts, hive_addr: impl AsRef<[u8]>) -> ClusterRequest {
	registration_request_serving(gateway, hive_addr, [])
}

/// A registration for `hive_addr` that declares `servlets`, to the gateway
/// that presents the certificate of `gateway`.
pub fn registration_request_serving(
	gateway: &ClusterTestCerts,
	hive_addr: impl AsRef<[u8]>,
	servlets: impl IntoIterator<Item = ServletInfo>,
) -> ClusterRequest {
	let hive_addr = hive_addr.as_ref();
	ClusterRequest::RegisterHive(RegisterHiveRequest {
		hive_addr: hive_addr.to_vec(),
		servlet_addresses: servlets.into_iter().collect(),
		metadata: None,
		gateway: signer_of(&gateway.cert),
	})
}

/// An address update of the hive at `hive_addr` that adds `added` and removes
/// `removed`, to the gateway that presents the certificate of `gateway`.
pub fn servlet_address_update(
	gateway: &ClusterTestCerts,
	hive_addr: impl AsRef<[u8]>,
	added: impl IntoIterator<Item = ServletInfo>,
	removed: impl IntoIterator<Item = Urn<'static>>,
) -> ClusterRequest {
	let hive_id = hive_urn(hive_addr.as_ref());
	let added: Vec<ServletInfo> = added.into_iter().collect();
	let removed: Vec<Urn<'static>> = removed.into_iter().collect();
	let gateway = signer_of(&gateway.cert);
	ClusterRequest::ServletAddressUpdate(ServletAddressUpdate { hive_id, added, removed, gateway })
}

/// A registration entry for servlet type `servlet_name` at `address`, served
/// under the scenario identity `certs`.
pub fn servlet_info(certs: &ClusterTestCerts, servlet_name: impl AsRef<str>, address: impl AsRef<[u8]>) -> ServletInfo {
	servlet_info_signed_by(servlet_name, address, signer_of(&certs.cert))
}

/// A registration entry for servlet type `servlet_name` at `address` that
/// names `signer` as the identity the servlet answers under.
pub fn servlet_info_signed_by(
	servlet_name: impl AsRef<str>,
	address: impl AsRef<[u8]>,
	signer: SignerIdentifier,
) -> ServletInfo {
	let servlet_name = servlet_name.as_ref();
	let address = address.as_ref();
	ServletInfo {
		servlet_id: servlet_urn(servlet_name)
			.servlet_instance(String::from_utf8_lossy(address).as_ref())
			.expect("a servlet type URN yields an instance URN"),
		address: address.to_vec(),
		signer,
	}
}

/// A `ServletInfo` whose instance locator disagrees with the route address,
/// served under the scenario identity `certs`.
pub fn servlet_info_mismatched(
	certs: &ClusterTestCerts,
	servlet_name: impl AsRef<str>,
	urn_addr: impl AsRef<[u8]>,
	route_addr: impl AsRef<[u8]>,
) -> ServletInfo {
	let servlet_name = servlet_name.as_ref();
	let urn_addr = urn_addr.as_ref();
	let route_addr = route_addr.as_ref();
	ServletInfo {
		servlet_id: servlet_urn(servlet_name)
			.servlet_instance(String::from_utf8_lossy(urn_addr).as_ref())
			.expect("a servlet type URN yields an instance URN"),
		address: route_addr.to_vec(),
		signer: signer_of(&certs.cert),
	}
}

/// Polls until the gateway has learned peer types, or the attempts run out,
/// and then waits for [`wait_for_direct_advertisement`], because a slate
/// rumor can install the routes first.
pub async fn wait_for_peer_types(
	trace: &TraceCollector,
	cluster: &ClusterGateway,
	attempts: u32,
	interval: Duration,
) -> Vec<tightbeam::colony::cluster::SharedId> {
	poll_until(attempts, interval, || {
		cluster.peer_servlets().is_ok_and(|types| !types.is_empty())
	})
	.await;
	wait_for_direct_advertisement(trace, attempts, interval).await;

	cluster.peer_servlets().expect("the gateway under test holds no poisoned lock")
}

/// Polls until `trace` holds a direct peer advertisement that a gateway
/// admitted, or the attempts run out.
///
/// A beat sends its slate as a direct advertisement and inside a slate rumor.
/// Either copy installs the routes, and only the direct copy records
/// [`events::CLUSTER_PEER_ADVERTISED`]. The spec judges the count, so the wait
/// returns no verdict.
pub async fn wait_for_direct_advertisement(trace: &TraceCollector, attempts: u32, interval: Duration) {
	let advertised = || trace.recorded(events::CLUSTER_PEER_ADVERTISED) > 0;
	poll_until(attempts, interval, advertised).await;
}

/// The request whose `value` the ping servlet doubles.
#[derive(Beamable, Sequence, Clone, Debug, PartialEq)]
pub struct PingRequest {
	/// The number the servlet doubles.
	pub value: u32,
}

/// The ping servlet's reply.
#[derive(Beamable, Sequence, Clone, Debug, PartialEq)]
pub struct PingResponse {
	/// Twice the request's `value`.
	pub doubled: u32,
}

servlet! {
	pub ClusterTestServlet<PingRequest, EnvConfig = ()>,
	protocol: TokioListener,
	handle: |req, frame, _ctx| async move {
		Ok(Some(compose! {
			V0: id: frame.metadata().id(),
				message: PingResponse { doubled: req.value * 2 }
		}?))
	}
}

servlet! {
	/// The gossip ingress servlet. It receives the origin-signed rumor frame,
	/// records whether the gateway key its environment holds signed it, and
	/// answers the ping the rumor carries.
	pub ClusterRumorServlet<GossipRumor, EnvConfig = Option<Secp256k1SigningKey>>,
	protocol: TokioListener,
	handle: |rumor, frame, ctx| async move {
		let ping: PingRequest = decode(&rumor.payload)?;
		let origin = ctx.env_config().as_ref();
		let signed_by_gateway = origin.is_some_and(|key| frame_signature_verifies(&frame, key));
		ctx.trace().event_with(GOSSIP_INGRESS_SIGNED_BY_GATEWAY, &[], signed_by_gateway)?;

		Ok(Some(compose! {
			V0: id: frame.metadata().id(),
				message: PingResponse { doubled: ping.value * 2 }
		}?))
	}
}

hive! {
	pub ClusterTestHive,
	protocol: TokioListener
}

cluster! {
	pub ClusterGateway,
	protocol: TokioListener
}

/// Starts a ping-servlet hive on the scenario trace, with an optional mux
/// offer for both the hive control server and the hive-to-cluster pool.
pub async fn start_ping_hive(
	trace: TraceCollector,
	certs: Arc<ClusterTestCerts>,
	mux_offer: Option<TransportOffer>,
) -> Result<ClusterTestHive, TightBeamError> {
	let servlet_conf = servlet_tls_config(&certs)?;
	let servlet = ClusterTestServlet::start(Arc::new(trace.share()), servlet_conf).await?;

	let mut conf = hive_tls_config(&certs);
	conf.pool.mux_offer = mux_offer.map(Arc::new);

	let mut hive = ClusterTestHive::new(Some(conf))?;
	hive.register(servlet_urn("ping"), servlet, |t| {
		ClusterTestServlet::start(t, ServletConfig::cleartext())
	})?;
	hive.establish(Arc::new(trace.share())).await?;
	Ok(hive)
}

/// Starts a hive on `certs` whose one servlet is the gossip ingress,
/// registered as the type `rumor`, which checks each rumor against
/// `origin_key`.
pub async fn start_rumor_hive(
	trace: TraceCollector,
	certs: Arc<ClusterTestCerts>,
	origin_key: Secp256k1SigningKey,
) -> Result<ClusterTestHive, TightBeamError> {
	let servlet_conf = servlet_tls_builder(&certs)?.with_config(Arc::new(Some(origin_key))).build();
	let servlet = ClusterRumorServlet::start(Arc::new(trace.share()), servlet_conf).await?;

	let mut hive = ClusterTestHive::new(Some(hive_tls_config(&certs)))?;
	hive.register(servlet_urn("rumor"), servlet, |t| {
		ClusterRumorServlet::start(t, ServletConfig::cleartext())
	})?;
	hive.establish(Arc::new(trace.share())).await?;
	Ok(hive)
}

/// Starts the rumor hive of the scenario whose gateway identity is `certs`.
///
/// The hive runs on the scenario's hive plane ([`hive_plane_certs`]) and
/// checks each rumor against the scenario's gateway key. The future owns
/// what it reads, so a `start:` closure returns it as is.
pub fn start_scenario_rumor_hive(
	trace: TraceCollector,
	certs: &ClusterTestCerts,
) -> impl core::future::Future<Output = Result<ClusterTestHive, TightBeamError>> {
	start_rumor_hive(trace, hive_plane_certs(certs), certs.key.to_owned())
}

/// A cluster configuration with an optional mux offer for both the gateway
/// server and the cluster-to-hive pool.
pub fn routing_cluster_conf(certs: &ClusterTestCerts, mux_offer: Option<TransportOffer>) -> ClusterConfig {
	let mut conf = ClusterConfig::new(certs.cluster_tls());
	conf.pool_config.mux_offer = mux_offer.map(Arc::new);
	conf
}

/// A [`quiet_conf`] gateway and one ping hive registered with it, each party
/// on a trace of its own.
///
/// The heartbeat of the gateway waits an hour, so the trace of the hive holds
/// the session of its own dial alone, and the registration is the one colony
/// decision on the trace of the gateway.
#[cfg(feature = "instrument")]
pub struct QuietRegistration {
	/// The identity that the gateway and the hive share.
	pub certs: Arc<ClusterTestCerts>,
	/// The trace that the gateway records on.
	pub gateway_trace: TraceCollector,
	/// The trace that the hive records on.
	pub hive_trace: TraceCollector,
	/// The gateway that the hive registered with.
	pub cluster: ClusterGateway,
	/// The ping hive.
	pub hive: ClusterTestHive,
}

#[cfg(feature = "instrument")]
impl QuietRegistration {
	/// Starts the gateway and the hive, and registers the hive with the
	/// gateway.
	pub async fn start() -> Self {
		let certs = Arc::new(cluster_certs());
		let gateway_trace = TraceCollector::new();
		let cluster = start_cluster(&gateway_trace, quiet_conf(certs.cluster_tls())).await;
		let cluster = cluster.expect("a quiet gateway starts on a free port");
		let hive_trace = TraceCollector::new();
		let hive = start_ping_hive(hive_trace.share(), Arc::clone(&certs), None).await;
		let hive = hive.expect("a ping hive establishes on a free port");

		let registered = hive.register_with_cluster(cluster.addr()).await;
		registered.expect("the gateway answers the registration of its hive");
		Self { certs, gateway_trace, hive_trace, cluster, hive }
	}

	/// Stops the hive, then the gateway.
	pub fn stop(self) {
		self.hive.stop();
		self.cluster.stop();
	}
}

/// A muxed gateway configuration whose hive trust holds the fixture identity
/// and `impostor`, so a servlet that serves under `impostor` completes the
/// handshake, and only the dial's signer binding tells it from the servlet a
/// registration names.
pub fn impostor_trusting_conf(certs: &ClusterTestCerts, impostor: &ClusterTestCerts) -> ClusterConfig {
	let trust = combined_trust(&[&certs.cert, &impostor.cert]);
	let tls = cluster_tls_config_with_trust(certs, Some(trust));

	with_mux_offer(ClusterConfig::new(tls))
}

/// Adds the standard eight-stream mux offer to a cluster configuration, so
/// the gateway serves routed streams and its pools open them.
pub fn with_mux_offer(mut conf: ClusterConfig) -> ClusterConfig {
	conf.pool_config.mux_offer = Some(Arc::new(TransportOffer::mux(8)));
	conf
}

/// Emits one ping work request through the gateway with
/// [`SubmitWork::submit_work_to`], and returns the servlet's decoded echo. The
/// spec asserts that the gateway routed it, as [`events::CLUSTER_WORK_ROUTED`]
/// records. A refusal surfaces as [`TightBeamError::WorkRefused`].
pub async fn submit_ping(certs: &ClusterTestCerts, cluster: &ClusterGateway) -> Result<PingResponse, TightBeamError> {
	let inner = signed_work_frame(&certs.key, b"test-work").await?;
	let mut client = connect_cluster(certs, cluster.addr()).await?;
	let servlet_frame = client.submit_work_to(servlet_urn("ping"), &inner).await?;

	servlet_frame.decode_message()
}

/// Registers the hive at `addr` with an empty servlet list through `client`
/// to the gateway that presents the certificate of `gateway`, signed by
/// `key`, and returns the answer of the gateway.
///
/// # Errors
///
/// - [`TightBeamError`] -- the frame fails to build or to sign.
/// - The errors of [`emit_frame`] -- the exchange with the gateway fails.
/// - The errors of [`Frame::decode_message`] -- the reply does not decode as a [`RegisterHiveResponse`].
pub async fn register_signed_hive(
	client: &mut GenericClient<TokioListener>,
	gateway: &ClusterTestCerts,
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
	addr: impl AsRef<[u8]>,
) -> Result<RegisterHiveResponse, TightBeamError> {
	register_signed_hive_serving(client, gateway, key, id, addr, []).await
}

/// Registers a hive that declares `servlets` to the gateway that presents the
/// certificate of `gateway`, signed by `key`.
pub async fn register_signed_hive_serving(
	client: &mut GenericClient<TokioListener>,
	gateway: &ClusterTestCerts,
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
	addr: impl AsRef<[u8]>,
	servlets: impl IntoIterator<Item = ServletInfo>,
) -> Result<RegisterHiveResponse, TightBeamError> {
	let id = id.as_ref();
	let request = registration_request_serving(gateway, addr, servlets);
	let frame = signed_control_frame_with(key, id, request).await?;
	emit_frame(client, frame).await?.decode_message()
}

/// Emits the address update `request` through `client`, signed by `key`, and
/// returns the answer of the gateway.
///
/// # Errors
///
/// - [`TightBeamError`] -- the frame fails to build or to sign.
/// - The errors of [`emit_frame`] -- the exchange with the gateway fails.
/// - The errors of [`Frame::decode_message`] -- the reply does not decode as
///   a [`ServletAddressUpdateResponse`].
pub async fn emit_servlet_update(
	client: &mut GenericClient<TokioListener>,
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
	request: ClusterRequest,
) -> Result<ServletAddressUpdateResponse, TightBeamError> {
	let id = id.as_ref();
	let frame = signed_control_frame_with(key, id, request).await?;
	emit_frame(client, frame).await?.decode_message()
}

/// Composes and signs one end-to-end client work frame whose message is the
/// standard ping input. Gateways must deliver this frame to the servlet
/// byte-for-byte.
pub async fn signed_work_frame(key: &Secp256k1SigningKey, id: impl AsRef<[u8]>) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	let unsigned = Version::V1
		.compose()
		.with_id(id)
		.with_order(issue_order())
		.with_message(PingRequest { value: 21 })
		.build()?;

	sign_frame(unsigned, key).await
}

/// Decodes the servlet's typed ping echo from its response frame.
pub fn decode_ping_echo(frame: &Frame) -> Result<PingResponse, TightBeamError> {
	frame.decode_message()
}

/// Resolves a work submission that a denial scenario expects the gateway to
/// refuse into the refusal's transit status.
///
/// A successful submission or a non-refusal error fails the scenario.
pub fn work_refusal_status(result: Result<Frame, TightBeamError>) -> Result<TransitStatus, TightBeamError> {
	match result {
		Err(TightBeamError::WorkRefused(status)) => Ok(status),
		Err(err) => Err(err),
		Ok(_) => Err(expectation_failure("work succeeded where the scenario expects a refusal")),
	}
}

/// Checks that a work submission resolved to a refusal whose status, as the
/// client reads it, is `expected`.
///
/// The gateway also records the status of each refusal as an event, so the
/// spec pins the gateway's side. A successful submission or a non-refusal
/// error fails the scenario.
pub fn check_work_refusal(
	result: Result<Frame, TightBeamError>,
	expected: TransitStatus,
) -> Result<(), TightBeamError> {
	let status = work_refusal_status(result)?;
	assert_eq!(status, expected, "the client reads the status of the refusal");
	Ok(())
}

/// Submits a signed ping client frame as unary work under `type_name`
/// through [`SubmitWork::submit_work_to`], and returns the servlet's
/// response frame.
///
/// The body is always [`PingRequest`], so export scenarios use this for
/// private types whose servlet is the ping servlet. A refusal surfaces as
/// [`TightBeamError::WorkRefused`].
pub async fn emit_typed_work(
	client: &mut GenericClient<TokioListener>,
	key: &Secp256k1SigningKey,
	type_name: impl AsRef<str>,
	id: impl AsRef<[u8]>,
) -> Result<Frame, TightBeamError> {
	let type_name = type_name.as_ref();
	let id = id.as_ref();
	let inner = signed_work_frame(key, id).await?;

	client.submit_work_to(servlet_urn(type_name), &inner).await
}

/// Submits the signed ping frame of `key` as unary work to the `ping` servlet
/// type through [`emit_typed_work`].
///
/// # Errors
///
/// - [`TightBeamError::WorkRefused`] -- the gateway refuses the work.
/// - [`TightBeamError`] -- the frame fails to build or to sign, or the exchange with the gateway fails.
pub async fn emit_ping_work(
	client: &mut GenericClient<TokioListener>,
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
) -> Result<Frame, TightBeamError> {
	let id = id.as_ref();
	emit_typed_work(client, key, "ping", id).await
}

/// Emits ping work with a spent relay budget, as a hop-exhaustion probe.
///
/// It composes the wire envelope itself, because the pre-spent
/// `hops_remaining` field is the wire shape under test, and
/// [`SubmitWork::submit_work_to`] cannot produce it.
pub async fn emit_relayed_ping_work(
	client: &mut GenericClient<TokioListener>,
	key: &Secp256k1SigningKey,
	id: impl AsRef<[u8]>,
) -> Result<ClusterWorkResponse, TightBeamError> {
	let id = id.as_ref();
	let inner = signed_work_frame(key, id).await?;
	let work_request = ClusterRequest::Work(ClusterWorkRequest::new(servlet_urn("ping"), &inner)?.into_relayed(0));

	let frame = Version::V0
		.compose()
		.with_id(id)
		.with_order(0)
		.with_message(work_request)
		.build()?;

	emit_frame(client, frame).await?.decode_message()
}

/// The namespace of the `elsewhere` realm, foreign to every test gateway.
pub fn foreign_namespace() -> ColonyNamespace {
	ColonyNamespace::new("tightbeam", "elsewhere").expect("static namespace parts are valid")
}

/// An instance URN in the `elsewhere` realm, foreign to every test gateway.
pub fn foreign_realm_instance(addr: &(impl AsRef<str> + ?Sized)) -> Urn<'static> {
	let addr = addr.as_ref();
	foreign_namespace()
		.servlet("ping")
		.expect("test names satisfy the mint grammar")
		.servlet_instance(addr)
		.expect("a servlet type URN yields an instance URN")
}

/// A gateway configuration that accepts peer advertisements. `peer_trust`
/// anchors the advertiser's certificate, and `peers` stays empty, so this
/// gateway only receives.
pub fn peering_cluster_conf(certs: &ClusterTestCerts) -> ClusterConfig {
	peering_cluster_conf_with_trust(certs, Arc::clone(&certs.trust))
}

/// Builds a configuration like [`peering_cluster_conf`], but with an explicit
/// peer trust store, for a scenario where more than one peer identity must
/// verify, such as a federation peer-exclusion layout or an export split-plane
/// scenario.
pub fn peering_cluster_conf_with_trust(
	certs: &ClusterTestCerts,
	peer_trust: Arc<dyn CertificateTrust>,
) -> ClusterConfig {
	let tls = certs.cluster_tls().with_peer_trust(peer_trust);
	ClusterConfig::new(tls)
}

/// An importer that trusts peers only on the peer plane, with an empty
/// `hive_trust`.
pub fn peering_peer_trust_only(certs: &ClusterTestCerts) -> ClusterConfig {
	let tls = cluster_tls_config(certs)
		.with_hive_trust(None)
		.with_peer_trust(Arc::clone(&certs.trust));
	ClusterConfig::new(tls)
}

/// A gateway configuration like [`peering_cluster_conf`] that restricts the
/// claimed peer dial addresses to `allowlist`.
pub fn peering_with_dial_allowlist(
	certs: &ClusterTestCerts,
	allowlist: impl IntoIterator<Item = String>,
) -> ClusterConfig {
	let tls = cluster_tls_config(certs).with_peer_trust(Arc::clone(&certs.trust));
	ClusterConfig::builder(tls)
		.with_peer_dial_allowlist(allowlist)
		.expect("fixture allowlist entries name sockets")
		.build()
}

/// An importer configuration whose peer trails abandon after
/// [`CONTAINMENT_ABANDON_LIMIT`] failed forwards.
pub fn containment_cluster_conf(certs: &ClusterTestCerts) -> ClusterConfig {
	let mut conf = peering_cluster_conf(certs);
	conf.pheromone.abandonment_limit = CONTAINMENT_ABANDON_LIMIT;
	conf
}

/// Builds a configuration like [`peering_cluster_conf`], but one that dials
/// `peers` as beat anchors. Peers must pass through the builder, because the
/// discovery table derives its un-evictable anchor set at build time.
pub fn peering_cluster_conf_with_peers(
	certs: &ClusterTestCerts,
	peers: impl IntoIterator<Item = String>,
) -> ClusterConfig {
	let peers: Vec<String> = peers.into_iter().collect();
	let tls = certs.cluster_tls().with_peer_trust(Arc::clone(&certs.trust));
	ClusterConfig::builder(tls)
		.with_peers(peers)
		.expect("fixture peers name sockets")
		.build()
}

/// The builder of a federating gateway bound at `bind` that advertises to
/// `peer` every 100 ms, which a test finishes.
pub fn federating_builder(
	certs: &ClusterTestCerts,
	bind: impl Into<String>,
	peer: impl Into<String>,
) -> ClusterConfigBuilder {
	let peer: String = peer.into();
	ClusterConfig::builder(certs.cluster_tls())
		.with_bind_addr(bind)
		.with_peers([peer])
		.expect("fixture peers name sockets")
		.with_advertise_interval(Duration::from_millis(100))
}

/// A gateway configuration that advertises to `peer` on a fast beat. The slate
/// stays unset, so each beat snapshots the hive registry.
pub fn advertising_cluster_conf(certs: &ClusterTestCerts, peer: impl Into<String>) -> ClusterConfig {
	let peer: String = peer.into();
	ClusterConfig::builder(certs.cluster_tls())
		.with_peers([peer])
		.expect("fixture peers name sockets")
		.with_advertise_interval(Duration::from_millis(100))
		.build()
}

/// Sends one advertisement of `types`, signed by `signer`, from a peer at
/// `gateway_addr`, and returns the status of the gateway's reply.
///
/// The gateway also records its accept or refuse decision as an event, so
/// the spec pins the gateway's side.
pub async fn advertise_peer_signed(
	connect_certs: &ClusterTestCerts,
	signer: &Secp256k1SigningKey,
	cluster: &ClusterGateway,
	gateway_addr: impl AsRef<[u8]>,
	types: impl IntoIterator<Item = Urn<'static>>,
) -> Result<TransitStatus, TightBeamError> {
	let gateway_addr = gateway_addr.as_ref();
	let types: Vec<Urn<'static>> = types.into_iter().collect();
	let request = ClusterRequest::AdvertisePeer(PeerAdvertisement {
		gateway_addr: gateway_addr.to_vec(),
		advertised_types: types,
	});

	let frame = signed_control_frame_with(signer, b"peer-advertise", request).await?;
	send_advertisement_frame(connect_certs, cluster, frame).await
}

/// Emits an already-signed advertisement frame, and returns the status of
/// the gateway's reply.
///
/// Replay scenarios resend a byte-identical frame. The gateway also records
/// its accept or refuse decision as an event, and a scenario reads the routes
/// it installed from the gateway.
pub async fn send_advertisement_frame(
	certs: &ClusterTestCerts,
	cluster: &ClusterGateway,
	frame: Frame,
) -> Result<TransitStatus, TightBeamError> {
	let mut client = connect_cluster(certs, cluster.addr()).await?;

	let response_frame = emit_frame(&mut client, frame).await?;
	let response: PeerAdvertisementResponse = response_frame.decode_message()?;

	Ok(response.status)
}

/// Sends one advertisement of `types` from a peer at `gateway_addr`, signed
/// with the fixture certificates' own key, and returns the status of the
/// gateway's reply.
pub async fn advertise_peer(
	certs: &ClusterTestCerts,
	cluster: &ClusterGateway,
	gateway_addr: impl AsRef<[u8]>,
	types: impl IntoIterator<Item = Urn<'static>>,
) -> Result<TransitStatus, TightBeamError> {
	let gateway_addr = gateway_addr.as_ref();
	let types: Vec<Urn<'static>> = types.into_iter().collect();
	advertise_peer_signed(certs, &certs.key, cluster, gateway_addr, types).await
}

/// Advertises a one-type ping slate from the simulated peer gateway, and
/// returns the status of the gateway's reply. It is the shared preamble of
/// every scenario that needs a peer route. The specs assert the install
/// through [`events::CLUSTER_PEER_ADVERTISED`].
pub async fn install_ping_peer(
	certs: &ClusterTestCerts,
	cluster: &ClusterGateway,
) -> Result<TransitStatus, TightBeamError> {
	advertise_peer(certs, cluster, PEER_GATEWAY_ADDR, vec![servlet_urn("ping")]).await
}
