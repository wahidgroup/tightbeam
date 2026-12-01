//! The integration tests of the tokio TCP transport, end to end over a
//! single-flight session on a loopback connection.
//!
//! - A cleartext exchange and a CMS exchange carry a request and its response.
//! - A client runs its server policy, and validates an intermediate path, at the reply of the server.
//! - A mutual server reads the validity of its client on the clock of its endpoint.
//! - A server ends the handshake of a silent client at its read deadline.
//! - A server refuses a handshake frame over the cap before it reads the body.
//! - A collector gate refuses a request and admits its retry.
//! - A lone handshake populates the peer certificate and sends no application frame.

#![cfg(all(
	feature = "transport-cms",
	feature = "transport-hpke",
	feature = "tcp",
	feature = "tokio",
	feature = "testing"
))]

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use tightbeam::crypto::key::Secp256k1KeyProvider;
use tightbeam::crypto::profiles::DefaultCryptoProvider;
use tightbeam::crypto::sign::SigningIdentity;
use tightbeam::crypto::x509::error::CertificateValidationError::{CertificateNotTrusted, Expired};
use tightbeam::crypto::x509::policy::{CertificateValidation, DirectTrustValidator};
use tightbeam::crypto::x509::store::CertificateTrust;
use tightbeam::policy::{GatePolicy, SessionContext, TransitStatus};
use tightbeam::testing::{TestCertificate, TestCertificateChain, TestCmsServer, TestFrame, TestIdentity, TestKey};
use tightbeam::transport::handshake::{HandshakeError, HandshakeProtocolKind};
use tightbeam::transport::policy::CollectorGateConfig;
use tightbeam::transport::state::EncryptedProtocolState;
use tightbeam::transport::tcp::r#async::{TcpTransport, TokioListener, TokioStream};
use tightbeam::transport::{
	ClientBuilder, ConnectionBuilder, EncryptedMessageIO, EndpointConfig, MessageEmitter, TransportEncryptionConfig,
	TransportError, TransportFailure, TransportLimits, TransportResult,
};
use tightbeam::Frame;

use crate::common::result::TestResult;
use crate::common::security::{combined_trust, fixed_signing_key};
use crate::common::transport::{bind_on_loopback, respond_with, TestCmsServerExt};
use crate::transport::fixtures::loopback_streams;

/// A reply that records each frame it serves and answers with `answer`,
/// beside the receiver of the recorded frames.
fn recording(answer: Option<Frame>) -> (impl Fn(Frame) -> Option<Frame> + Send + 'static, mpsc::Receiver<Frame>) {
	let (recorded, received) = mpsc::channel(2);
	let reply = move |frame: Frame| {
		// The receiver lives for the whole test, so a refused send shows
		// as the missing frame the assertion reads.
		let _ = recorded.try_send(frame);
		answer.clone()
	};

	(reply, received)
}

/// A cleartext exchange carries the request to the server and its
/// response back.
#[tokio::test]
async fn a_cleartext_exchange_carries_the_request_and_its_response() -> TestResult {
	let (listener, client_stream) = bind_and_connect().await;
	let request = TestFrame::v0(None, None);
	let expected_response = TestFrame::v0(None, None);
	let (reply, mut received) = recording(Some(expected_response.to_owned()));
	let server_handle = tokio::spawn(async move {
		let (mut transport, _peer) = listener.accept().await?;
		respond_with(&mut transport, reply).await
	});

	let mut transport = tcp_transport_from(client_stream);
	let response = transport.emit(request.to_owned(), None).await?;
	assert_eq!(received.recv().await, Some(request));
	assert_eq!(response, Some(expected_response));
	server_handle.await??;
	Ok(())
}

struct EncryptedTestServer {
	server: TestCmsServer,
	config: TransportEncryptionConfig<DefaultCryptoProvider>,
}

/// An endpoint of a fresh test server that signs with its signing
/// identity and opens the CMS opening with its key-agreement identity.
fn encrypted_test_server() -> EncryptedTestServer {
	let server = TestCmsServer::generate("Test Server");
	let config = server.encryption_config();
	EncryptedTestServer { server, config }
}

/// A store that holds the authority of `server`'s two certificates.
fn trust_store_for(server: &TestCmsServer) -> Arc<dyn CertificateTrust> {
	Arc::new(server.store())
}

fn spawn_accept_handle_request(listener: TokioListener) -> JoinHandle<TransportResult<()>> {
	tokio::spawn(async move {
		let (mut transport, _peer) = listener.accept().await?;
		respond_with(&mut transport, |_| None).await
	})
}

/// The task of a server of `config` that handles one request, beside a
/// raw stream that dialed it.
async fn dial_handling_server(
	config: TransportEncryptionConfig<DefaultCryptoProvider>,
) -> (JoinHandle<TransportResult<()>>, TcpStream) {
	let bound = bind_on_loopback(config).await;
	let (listener, server_addr) = bound.expect("a loopback port binds");

	let server = spawn_accept_handle_request(listener);
	let dialed = TcpStream::connect(server_addr)
		.await
		.expect("the loopback server takes the dial");
	(server, dialed)
}

async fn bind_and_connect() -> (TokioListener, TcpStream) {
	let listener = TokioListener::bind_cleartext("127.0.0.1:0")
		.await
		.expect("a loopback port binds");

	let listen_addr = listener.local_addr().expect("a bound listener has an address");
	let client_stream = TcpStream::connect(listen_addr)
		.await
		.expect("the loopback listener takes the dial");
	(listener, client_stream)
}

/// A client over `stream` that `builder` provisions, which must answer the
/// dialer rule.
fn client_over(stream: TcpStream, builder: ClientBuilder<TokioListener>) -> TcpTransport<TokioStream> {
	let adopted = builder.adopt(TokioStream::from(stream));
	let client = adopted.expect("the fixture names a peer authority or cleartext");
	client.into_transport()
}

/// A client that validates the server against `trust_store`.
fn trusting_client(stream: TcpStream, trust_store: Arc<dyn CertificateTrust>) -> TcpTransport<TokioStream> {
	client_over(stream, ClientBuilder::<TokioListener>::builder().with_trust_store(trust_store))
}

fn tcp_transport_from(stream: TcpStream) -> TcpTransport<TokioStream> {
	TcpTransport::new(TokioStream::from(stream), EndpointConfig::cleartext())
}

/// A validator that refuses every certificate: a direct-trust validator
/// with no anchor.
fn refusing_validator() -> Arc<dyn CertificateValidation> {
	Arc::new(DirectTrustValidator::default())
}

/// A mutual server reads the validity period of a client certificate on
/// the clock of its endpoint, so a clock past the end of the period
/// refuses a client that the host clock reads as current.
#[tokio::test]
async fn a_mutual_server_reads_validity_on_the_clock_of_its_endpoint() -> TestResult {
	let (peer, stream) = loopback_streams().await;
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let anchor = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
	let anchored: Arc<dyn CertificateValidation> =
		Arc::new(DirectTrustValidator::default().with_trust_chain([anchor])?);

	let endpoint = EndpointConfig::try_from(config.with_client_validators([anchored]))?;
	let endpoint = endpoint.with_clock(TestCertificate::clock_past_validity());
	let mut accepted = TcpTransport::new(TokioStream::from(stream), endpoint);
	let served = tokio::spawn(async move { respond_with(&mut accepted, |_| None).await });

	let builder = ClientBuilder::<TokioListener>::builder().with_trust_store(trust_store_for(&server));
	let builder = builder.with_client_identity(TestIdentity::insecure_fixed());

	let mut client = client_over(peer, builder);
	// The verdict on the closing is the server's, so the outcome of the
	// dial drops here. The close ends a server that admitted the client.
	let _ = client.ensure_handshake_complete().await;
	drop(client);

	let served = served.await?;
	assert!(matches!(
		served,
		Err(TransportError::HandshakeError(HandshakeError::CertificateValidationError(
			Expired
		)))
	));
	Ok(())
}

/// An HPKE client carries its server policy into the handshake, so a
/// policy that refuses the server's certificate refuses the server that
/// its store admits.
#[tokio::test]
async fn an_hpke_client_runs_its_server_policy_at_the_reply() {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (_server, client_stream) = dial_handling_server(config).await;
	let builder = ClientBuilder::<TokioListener>::builder().with_trust_store(trust_store_for(&server));
	let builder = builder.with_server_policy([refusing_validator()]);

	let mut transport = client_over(client_stream, builder);
	let dial = transport.ensure_handshake_complete().await;
	assert!(matches!(
		dial,
		Err(TransportError::HandshakeError(HandshakeError::CertificateValidationError(
			CertificateNotTrusted
		)))
	));
}

/// An HPKE client whose store holds the root alone admits a server whose
/// signing certificate an intermediate issued, because the endpoint's trust
/// validates the path the reply presents to that root (RFC 5280 § 6.1).
#[tokio::test]
async fn an_hpke_client_of_the_root_alone_admits_an_intermediate() -> TestResult {
	let TestCertificateChain { root, intermediate, leaf, leaf_key, .. } = TestCertificate::insecure_fixed_chain()?;
	let identity = SigningIdentity::new(leaf.to_owned(), Arc::new(Secp256k1KeyProvider::from(leaf_key)))?;
	let config = TransportEncryptionConfig::new(identity.with_chain([intermediate])?);
	let (_server, client_stream) = dial_handling_server(config).await;

	let mut transport = trusting_client(client_stream, combined_trust(&[&root]));
	transport.ensure_handshake_complete().await?;
	assert_eq!(transport.session_state().peer_certificate(), Some(&leaf));
	Ok(())
}

/// `ClientBuilder::with_server_policy` carries its policy into the dial,
/// so a policy that refuses the server's certificate refuses the server
/// that the builder's store admits, at the first exchange.
#[tokio::test]
async fn a_client_builder_runs_its_server_policy_on_the_dial() -> TestResult {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (listener, server_addr) = bind_on_loopback(config).await?;
	let _server = spawn_accept_handle_request(listener);

	let builder = ClientBuilder::<TokioListener>::builder().with_trust_store(trust_store_for(&server));
	let mut client = builder.with_server_policy([refusing_validator()]).connect(server_addr).await?;

	let exchange = client.emit(TestFrame::v0(None, None), None).await;
	assert!(matches!(
		exchange,
		Err(TransportError::HandshakeError(HandshakeError::CertificateValidationError(
			CertificateNotTrusted
		)))
	));
	Ok(())
}

/// A CMS exchange carries the request to the server and its response
/// back.
#[tokio::test]
async fn a_cms_exchange_carries_the_request_and_its_response() -> TestResult {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (listener, server_addr) = bind_on_loopback(config).await?;
	let request = TestFrame::v0(None, None);
	let expected_response = TestFrame::v0(None, None);
	let (reply, mut received) = recording(Some(expected_response.to_owned()));
	let server_handle = tokio::spawn(async move {
		let (transport, _peer) = listener.accept().await?;
		let mut transport = transport.with_handshake_protocol(HandshakeProtocolKind::Cms);
		respond_with(&mut transport, reply).await
	});

	let client_stream = TcpStream::connect(server_addr).await?;
	let builder = ClientBuilder::<TokioListener>::builder().with_trust_store(trust_store_for(&server));
	let builder = builder.with_cms_server(server.trust());
	let builder = builder.with_client_identity(TestIdentity::of(&fixed_signing_key(0x02)));

	let transport = client_over(client_stream, builder);
	let mut transport = transport.with_handshake_protocol(HandshakeProtocolKind::Cms);
	let response = transport.emit(request.to_owned(), None).await?;
	assert_eq!(received.recv().await, Some(request));
	assert_eq!(response, Some(expected_response));
	server_handle.await??;
	Ok(())
}

/// The handshake read deadline ends the handshake of a client that sends
/// nothing. The runtime clock is paused, so the deadline passes on the
/// runtime's timer and the test waits on no wall clock.
#[tokio::test(start_paused = true)]
async fn the_handshake_read_deadline_ends_a_silent_client() -> TestResult {
	let EncryptedTestServer { config, .. } = encrypted_test_server();
	let limits = TransportLimits { handshake_timeout: Duration::from_millis(500), ..*config.limits() };
	let (server_handle, _silent_client) = dial_handling_server(config.with_limits(limits)?).await;

	let joined = tokio::time::timeout(Duration::from_secs(5), server_handle).await;
	assert!(matches!(
		joined,
		Ok(Ok(Err(TransportError::OperationFailed(TransportFailure::DeadlineExceeded))))
	));
	Ok(())
}

/// The server refuses a handshake-phase frame by its declared length when
/// that length exceeds the 16 KiB handshake cap, before it reads the body.
/// The runtime clock is paused and the join budget is below the handshake
/// deadline, so a server that waited for the body would miss the budget.
#[tokio::test(start_paused = true)]
async fn a_handshake_frame_over_the_cap_is_refused_before_its_body() -> TestResult {
	let EncryptedTestServer { config, .. } = encrypted_test_server();
	let limits = TransportLimits { handshake_timeout: Duration::from_secs(5), ..*config.limits() };
	let (server_handle, mut client_stream) = dial_handling_server(config.with_limits(limits)?).await;
	let oversize_header = [0x30u8, 0x83, 0x01, 0x00, 0x00];
	client_stream.write_all(&oversize_header).await?;

	let joined = tokio::time::timeout(Duration::from_secs(4), server_handle).await;
	assert!(matches!(
		joined,
		Ok(Ok(Err(TransportError::OperationFailed(TransportFailure::SizeExceeded))))
	));
	Ok(())
}

/// A gate that answers its first request as busy and every later one as
/// admitted.
///
/// Each house gate decides its status from the frame and the session, so
/// a test that needs a status that changes between two equal requests
/// holds this double.
struct BusyFirstGate {
	first: AtomicBool,
}

impl BusyFirstGate {
	fn new() -> Self {
		Self { first: AtomicBool::new(true) }
	}
}

impl GatePolicy for BusyFirstGate {
	fn evaluate(&self, _msg: Option<&Frame>, _session: &SessionContext) -> TransitStatus {
		if self.first.swap(false, Ordering::SeqCst) {
			TransitStatus::ResourceExhausted
		} else {
			TransitStatus::Ok
		}
	}
}

/// An encrypted server's collector gate refuses the first request as
/// exhausted, so that request reaches no handler, and the retry passes
/// the gate.
#[tokio::test]
async fn a_gate_that_refuses_the_first_request_admits_the_retry() -> TestResult {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (listener, server_addr) = bind_on_loopback(config).await?;
	let request = TestFrame::v0(None, None);
	let (echo, mut received) = recording(Some(request.to_owned()));
	let server_handle = tokio::spawn(async move {
		let (transport, _peer) = listener.accept().await?;
		let mut transport = transport.with_collector_gate(BusyFirstGate::new());
		respond_with(&mut transport, &echo).await?;
		respond_with(&mut transport, &echo).await
	});

	let client_stream = TcpStream::connect(server_addr).await?;
	let mut transport = trusting_client(client_stream, trust_store_for(&server));
	let first_emit = transport.emit(request.to_owned(), None).await;

	transport.emit(request.to_owned(), None).await?;
	server_handle.await??;

	assert!(matches!(
		first_emit,
		Err(TransportError::OperationFailed(TransportFailure::ResourceExhausted))
	));
	assert_eq!((received.recv().await, received.recv().await), (Some(request), None));
	Ok(())
}

/// The task of a server of `config` that records the frame of the one
/// request it serves and answers it with no frame, beside the receiver of
/// the recorded frames and a dial to that server.
async fn dial_recording_server(
	config: TransportEncryptionConfig<DefaultCryptoProvider>,
) -> (JoinHandle<TransportResult<()>>, mpsc::Receiver<Frame>, TcpStream) {
	let bound = bind_on_loopback(config).await;
	let (listener, server_addr) = bound.expect("a loopback port binds");
	let (reply, received) = recording(None);
	let server_handle = tokio::spawn(async move {
		let (mut transport, _peer) = listener.accept().await?;
		respond_with(&mut transport, reply).await
	});

	let dialed = TcpStream::connect(server_addr)
		.await
		.expect("the loopback server takes the dial");
	(server_handle, received, dialed)
}

/// The gossip membership proof reads the peer certificate before the
/// gateway discloses any request (CWE-668), so the deferred single-flight
/// handshake must run on its own and populate the peer certificate.
#[tokio::test]
async fn a_lone_handshake_populates_the_peer_certificate() -> TestResult {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (_server_handle, _received, client_stream) = dial_recording_server(config).await;
	let mut transport = trusting_client(client_stream, trust_store_for(&server));
	let before = transport.session_state().peer_certificate().is_none();

	transport.ensure_handshake_complete().await?;

	assert!(before);
	assert_eq!(transport.session_state().peer_certificate(), Some(&server.signing));
	Ok(())
}

/// A lone handshake sends no application frame and a repeat of it does
/// nothing, so the one frame the server records is the request of the
/// later exchange.
#[tokio::test]
async fn a_lone_handshake_sends_no_application_frame() -> TestResult {
	let EncryptedTestServer { server, config } = encrypted_test_server();
	let (server_handle, mut received, client_stream) = dial_recording_server(config).await;
	let mut transport = trusting_client(client_stream, trust_store_for(&server));
	let request = TestFrame::v0(None, None);

	transport.ensure_handshake_complete().await?;
	transport.ensure_handshake_complete().await?;
	transport.emit(request.to_owned(), None).await?;
	server_handle.await??;

	assert_eq!((received.recv().await, received.recv().await), (Some(request), None));
	Ok(())
}
