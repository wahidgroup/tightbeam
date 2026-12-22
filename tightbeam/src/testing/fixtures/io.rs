//! The endpoint and the server orchestrator that the transport tests and the
//! model of the handshake rounds share.

use std::sync::Arc;

use crate::clock::{Clock, ManualClock};
use crate::crypto::profiles::DefaultCryptoProvider;
use crate::der::Encode;
use crate::transport::envelopes::WireEnvelope;
use crate::transport::io::{EncryptedMessageIO, MessageIO};
use crate::transport::state::{EncryptedProtocolState, EncryptionConfig, SessionPhase, SessionState};
use crate::transport::{CheckedLimits, TransportError, TransportResult};

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::clock::Timer;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::profiles::SecurityProfileDesc;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::marker::MaybeSendFuture;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::testing::fixtures::handshake::create_test_signed_data;
#[cfg(feature = "instrument")]
use crate::trace::TraceCollector;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::handshake::{EstablishedSession, HandshakeError, HandshakeMessage, ServerHandshakeProtocol};
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::state::{HandshakeSlot, ServerHandshakeSlot};

/// A probe whose stream yields at most one envelope and then reads EOF, in the
/// session phase that the case under test sets.
///
/// The cases place a session directly in a phase and hand it envelopes that no
/// peer of the house writes, so the probe stands in for a stream.
pub struct StreamProbe {
	/// The session state that the probe places in a phase.
	pub state: SessionState<DefaultCryptoProvider>,
	/// The limits that each read and write of the probe checks.
	pub limits: CheckedLimits,
	/// The manual clock that the probe reads and that its timers run on.
	pub clock: Arc<ManualClock>,
	/// Whether the probe offers a timer for a whole server round, as the async
	/// transport does.
	pub bounds_rounds: bool,
	/// The bytes that the next read yields once.
	pub inbound: Option<Vec<u8>>,
	/// Every buffer the probe wrote, in order.
	pub sent: Vec<Vec<u8>>,
	/// The trace that the probe records into, when a test attaches one.
	#[cfg(feature = "instrument")]
	pub trace: Option<TraceCollector>,
}

impl StreamProbe {
	/// Returns a provisioned endpoint placed directly in `phase`, whose stream
	/// is closed.
	pub fn at(phase: SessionPhase) -> Self {
		Self {
			state: SessionState::at(EncryptionConfig::provisioned(), phase),
			limits: CheckedLimits::default(),
			clock: Arc::new(ManualClock::default()),
			bounds_rounds: true,
			inbound: None,
			sent: Vec::new(),
			#[cfg(feature = "instrument")]
			trace: None,
		}
	}

	/// Returns the endpoint of [`Self::at`], whose stream yields `envelope`
	/// once before it closes.
	pub fn reading(phase: SessionPhase, envelope: WireEnvelope) -> Self {
		let mut probe = Self::at(phase);
		probe.inbound = Some(envelope.to_der().expect("a wire envelope encodes"));
		probe
	}

	/// Returns the endpoint of [`Self::at`], whose stream yields `bytes` once
	/// before it closes.
	pub fn reading_bytes(phase: SessionPhase, bytes: &[u8]) -> Self {
		let mut probe = Self::at(phase);
		probe.inbound = Some(bytes.to_vec());
		probe
	}
}

impl MessageIO for StreamProbe {
	fn clock(&self) -> &dyn Clock {
		self.clock.as_ref()
	}

	async fn read_envelope_bytes(&mut self) -> TransportResult<Vec<u8>> {
		self.inbound.take().ok_or(TransportError::ConnectionClosed)
	}

	async fn write_envelope_bytes(&mut self, buffer: &[u8]) -> TransportResult<()> {
		self.sent.push(buffer.to_vec());
		Ok(())
	}
}

impl EncryptedMessageIO for StreamProbe {}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl ServerHandshakeSlot for StreamProbe {
	fn handshake_slot(&mut self) -> &mut HandshakeSlot {
		self.state.handshake_slot()
	}

	fn handshake_timer(&mut self) -> Option<Timer> {
		let clock = Arc::clone(&self.clock) as Arc<dyn Clock>;
		self.bounds_rounds.then(|| Timer::new(clock))
	}

	/// The probe makes a timer for each round, so it keeps none.
	fn keep_handshake_timer(&mut self, _timer: Timer) {}
}

/// A server orchestrator that answers every request with `reply`, and counts
/// the rounds it ran in `rounds`. Its completion fails with `InvalidState`.
///
/// The cases read whether a round reaches the orchestrator, which no house
/// orchestrator reports, so the double counts the rounds.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub struct CountingServer {
	/// The count of the rounds that the double ran.
	pub rounds: Arc<AtomicUsize>,
	/// The reply that the double gives to every request.
	pub reply: Option<HandshakeMessage>,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl ServerHandshakeProtocol for CountingServer {
	fn handle_request<'a>(
		&'a mut self,
		_msg: HandshakeMessage,
	) -> MaybeSendFuture<'a, Result<Option<HandshakeMessage>, HandshakeError>> {
		self.rounds.fetch_add(1, Ordering::SeqCst);
		let reply = self.reply.clone();
		Box::pin(async move { Ok(reply) })
	}

	fn complete(self: Box<Self>) -> MaybeSendFuture<'static, Result<EstablishedSession, HandshakeError>> {
		Box::pin(async { Err(HandshakeError::InvalidState) })
	}

	fn is_complete(&self) -> bool {
		false
	}

	fn selected_profile(&self) -> Option<SecurityProfileDesc> {
		None
	}
}

/// A signed handshake container of one round.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub fn handshake_round() -> HandshakeMessage {
	HandshakeMessage::try_from(create_test_signed_data(b"round")).expect("a signed container encodes")
}

impl crate::transport::state::sealed::Sealed for StreamProbe {}

impl EncryptedProtocolState for StreamProbe {
	type CryptoProvider = DefaultCryptoProvider;

	fn limits(&self) -> &CheckedLimits {
		&self.limits
	}

	fn session_state(&self) -> &SessionState<DefaultCryptoProvider> {
		&self.state
	}

	fn session_state_mut(&mut self) -> &mut SessionState<DefaultCryptoProvider> {
		&mut self.state
	}

	#[cfg(feature = "instrument")]
	fn to_trace_ref(&self) -> Option<&TraceCollector> {
		self.trace.as_ref()
	}

	#[cfg(feature = "instrument")]
	fn with_trace(mut self, trace: TraceCollector) -> Self {
		self.trace = Some(trace);
		self
	}
}
