//! Envelope I/O over a transport, in cleartext and in encrypted form.

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use core::future::Future;

#[cfg(feature = "std")]
use std::sync::Arc;

use crate::asn1::Frame;
use crate::clock::Clock;
use crate::crypto::aead::{RecvCipher, SendCipher};
use crate::der::{Decode, Encode};
use crate::encode;
use crate::marker::MaybeSend;
use crate::policy::TransitStatus;
use crate::transport::builders::EnvelopeBuilder;
use crate::transport::envelopes::{ResponsePackage, TransportEnvelope, WireEnvelope};
use crate::transport::error::TransportError;
use crate::transport::state::EncryptedProtocolState;
use crate::transport::{CheckedLimits, TransportResult};
use crate::zeroize::Zeroizing;

#[cfg(feature = "instrument")]
use crate::instrumentation::events;
#[cfg(feature = "instrument")]
use crate::trace::TraceCollector;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke", feature = "instrument"))]
use crate::transport::error::ArrivalRefusal;
// Doc links name this import, so the docs build carries it.
#[cfg(doc)]
use crate::transport::error::TransportFailure;
#[cfg(feature = "instrument")]
use crate::transport::handshake::SessionPeer;
#[cfg(feature = "instrument")]
use crate::TightBeamError;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::state::{CollectStep, Round, ServerHandshakeSlot};

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
mod handshake {
	pub use crate::transport::handshake::{
		BoxedClientHandshake, ClientHandshakeProtocol, HandshakeMessage, HandshakeProvider,
	};
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use handshake::*;

/// The receive side of a split envelope link.
///
/// It decouples the [`MuxTransport`](crate::transport::multiplex::MuxTransport)
/// router from the link's protection policy. An implementation over an
/// encrypted link decrypts each record and enforces AEAD sequencing. One over a
/// cleartext link reads envelopes as they arrive.
pub trait EnvelopeSource: MaybeSend {
	/// Reads the next envelope from the link.
	///
	/// # Errors
	///
	/// - The link's read failure, such as a closed connection, a decode
	///   failure, or a decrypt failure on an encrypted link.
	fn read_envelope(&mut self) -> impl Future<Output = TransportResult<TransportEnvelope>> + MaybeSend;

	/// Returns the limits this half reads under. A plane built over the half,
	/// such as the mux, paces its keepalive against their operation timeout.
	fn limits(&self) -> CheckedLimits;

	/// Returns the number of envelopes that stay readable before the link
	/// demands a rekey.
	///
	/// The count tracks the peer's send counter on the ordered channel, so a
	/// rekey initiator watches the receive direction from the records alone.
	/// A link without keys reports the default, `u64::MAX`.
	fn remaining_records(&self) -> u64 {
		u64::MAX
	}

	/// Installs a fresh receive-direction cipher at an epoch key-switch
	/// boundary ([RFC 9846 § 4.7.3][rfc9846-4.7.3]).
	///
	/// The default fails closed, because a link without keys has no epoch to
	/// switch.
	///
	/// # Errors
	///
	/// - [`TransportError::MissingEncryption`] -- the default, on a link without keys.
	///
	/// [rfc9846-4.7.3]: https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3
	fn install_recv_cipher(&mut self, _cipher: RecvCipher) -> TransportResult<()> {
		Err(TransportError::MissingEncryption)
	}

	/// Returns the instrumentation collector that this half inherits from its
	/// connection, or `None` by default. A plane built over the half, such as
	/// the mux, adopts it.
	#[cfg(feature = "instrument")]
	fn trace(&self) -> Option<TraceCollector> {
		None
	}
}

/// The send side of a split envelope link, and the counterpart of
/// [`EnvelopeSource`].
pub trait EnvelopeSink: MaybeSend {
	/// Writes `envelope` to the link.
	///
	/// # Errors
	///
	/// - The link's write failure, such as a closed connection, an encode
	///   failure, or an encrypt failure on an encrypted link.
	fn write_envelope(&mut self, envelope: TransportEnvelope) -> impl Future<Output = TransportResult<()>> + MaybeSend;

	/// Returns the number of envelopes that stay writable before the link
	/// demands a rekey.
	///
	/// A link without keys reports `u64::MAX`.
	fn remaining_records(&self) -> u64;

	/// Installs a fresh send-direction cipher at an epoch key-switch boundary
	/// ([RFC 9846 § 4.7.3][rfc9846-4.7.3]).
	///
	/// The default fails closed, because a link without keys has no epoch to
	/// switch.
	///
	/// # Errors
	///
	/// - [`TransportError::MissingEncryption`] -- the default, on a link without keys.
	///
	/// [rfc9846-4.7.3]: https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3
	fn install_send_cipher(&mut self, _cipher: SendCipher) -> TransportResult<()> {
		Err(TransportError::MissingEncryption)
	}

	/// Returns the instrumentation collector that this half inherits from its
	/// connection, or `None` by default. A plane built over the half, such as
	/// the mux, adopts it.
	#[cfg(feature = "instrument")]
	fn trace(&self) -> Option<TraceCollector> {
		None
	}

	/// Returns the clock that this half inherits from its connection. A plane
	/// built over the half, such as the mux, adopts it, so one endpoint reads
	/// one clock.
	fn clock(&self) -> Arc<dyn Clock>;
}

/// The base I/O operations of a message transport.
///
/// The read and write futures carry an explicit send bound, so generic server
/// code, such as an accept loop or a single-flight server, can hold them
/// across task spawns. On wasm targets the bound is vacuous.
pub trait MessageIO {
	/// Returns the clock that this transport measures deadlines and backoff
	/// against.
	fn clock(&self) -> &dyn Clock;

	/// Reads raw DER-encoded envelope bytes from the transport.
	///
	/// A read while a handshake is pending MUST admit at most the cap of
	/// [`SessionPhase::read_policy`], because the handshake driver relies on
	/// that bound.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- the peer closed the stream.
	/// - The transport's own read failure.
	///
	/// [`SessionPhase::read_policy`]: crate::transport::state::SessionPhase::read_policy
	fn read_envelope_bytes(&mut self) -> impl Future<Output = TransportResult<Vec<u8>>> + MaybeSend;

	/// Writes raw DER-encoded envelope bytes to the transport.
	///
	/// # Errors
	///
	/// - The transport's own write failure.
	fn write_envelope_bytes(&mut self, buffer: &[u8]) -> impl Future<Output = TransportResult<()>> + MaybeSend;

	/// Decodes an envelope from DER bytes.
	///
	/// # Errors
	///
	/// - [`TransportError::DerError`] -- `buffer` is not a valid envelope.
	fn decode_envelope(buffer: &[u8]) -> TransportResult<TransportEnvelope> {
		Ok(TransportEnvelope::from_der(buffer)?)
	}

	/// Encodes an envelope as DER bytes.
	///
	/// # Errors
	///
	/// - The encode failure of an envelope that does not serialize.
	fn encode_envelope(envelope: &TransportEnvelope) -> TransportResult<Vec<u8>> {
		Ok(encode(envelope)?)
	}

	/// Reads and decodes a transport envelope.
	///
	/// An encrypted transport may override this method to parse a
	/// [`WireEnvelope`].
	///
	/// # Errors
	///
	/// - The errors of [`read_envelope_bytes`](Self::read_envelope_bytes) and
	///   [`decode_envelope`](Self::decode_envelope).
	fn read_decoded_envelope(&mut self) -> impl Future<Output = TransportResult<TransportEnvelope>> + MaybeSend
	where
		Self: MaybeSend,
	{
		async move {
			let bytes = self.read_envelope_bytes().await?;
			Self::decode_envelope(&bytes)
		}
	}

	/// Tries to read the next envelope, and tells an orderly close from an
	/// error.
	///
	/// - `Ok(Some(envelope))`: the method read a message.
	/// - `Ok(None)`: the peer closed the connection in order (EOF).
	/// - `Err(..)`: the connection failed unexpectedly.
	///
	/// A servlet loops on this method to keep its connection alive, and
	/// serves requests until the client closes the connection.
	///
	/// # Default
	///
	/// The default maps [`TransportError::ConnectionClosed`] to `Ok(None)`. An
	/// implementation that detects its own EOF conditions, such as
	/// `UnexpectedEof` for TCP, should override it to map them to `Ok(None)`.
	///
	/// # Errors
	///
	/// - The errors of [`read_decoded_envelope`](Self::read_decoded_envelope),
	///   apart from the close that maps to `Ok(None)`.
	fn try_read_decoded_envelope(
		&mut self,
	) -> impl Future<Output = TransportResult<Option<TransportEnvelope>>> + MaybeSend
	where
		Self: MaybeSend,
	{
		async move {
			match self.read_decoded_envelope().await {
				Ok(envelope) => Ok(Some(envelope)),
				Err(TransportError::ConnectionClosed) => Ok(None),
				Err(e) => Err(e),
			}
		}
	}
}

/// Message I/O with session encryption and the handshake drivers.
pub trait EncryptedMessageIO: MessageIO {
	/// Reads one wire envelope, enforces size ceilings, and classifies it.
	///
	/// The step is protocol-agnostic. It surfaces a handshake container as a
	/// decoded message for the caller's dispatcher, and it decrypts and returns
	/// everything else.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::SizeExceeded`] -- the wire envelope passes the
	///   ceiling of its mode.
	/// - [`TransportError::MissingEncryption`] -- cleartext traffic arrived
	///   where encryption is required, and the session resets.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::EncryptionFailed`] -- a record arrived on a
	///   session that holds no keys, and the session resets.
	/// - The open failure of a record that did not open, such as
	///   [`TransportFailure::TamperDetected`] or
	///   [`TransportFailure::RenewalBoundExceeded`], after the session resets.
	/// - The read and decode failures.
	///
	/// A traced session records a refused envelope as
	/// [`TRANSPORT_ENVELOPE_REFUSED`].
	///
	/// [`TRANSPORT_ENVELOPE_REFUSED`]: crate::instrumentation::events::TRANSPORT_ENVELOPE_REFUSED
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn collect_step(&mut self) -> TransportResult<CollectStep>
	where
		Self: EncryptedProtocolState + Sized,
	{
		let step: Result<CollectStep, ArrivalRefusal> = async {
			// A record opens in the buffer it arrived in, so the buffer wipes
			// when it drops. The session admits the arrival by its outer tag
			// before any decode, and names its peer in each refusal.
			let read = self.read_envelope_bytes().await;
			let mut wire_bytes = Zeroizing::new(read.map_err(|error| self.session_state().refuse(error))?);
			let limits = *self.limits();
			let contents = self.session_state_mut().admit_arrival(&mut wire_bytes, &limits)?;
			let envelope = Self::decode_envelope(contents).map_err(|error| self.session_state().refuse(error))?;
			let collected = self.session_state_mut().collect(envelope);

			collected.map_err(|error| self.session_state().refuse(error))
		}
		.await;

		#[cfg(feature = "instrument")]
		let step = TransportRefusal::audit_read(step, self.to_trace_ref());

		step.map_err(TransportError::from)
	}

	/// Wraps a message in a request [`TransportEnvelope`].
	///
	/// The default is protocol-agnostic.
	fn wrap_message(message: Frame) -> TransportEnvelope {
		TransportEnvelope::new_request(message)
	}

	/// Reads the bytes of one envelope, and names a close by the phase it
	/// interrupts.
	///
	/// The session phase already records whether a handshake is outstanding,
	/// so it decides how an end of stream reads and every caller on this
	/// session gets the same answer.
	///
	/// # Errors
	///
	/// - [`TransportError::PeerClosedBeforeHandshake`] -- the peer ended the
	///   stream while a handshake is pending, before the two ends agree a
	///   session.
	/// - [`TransportError::ConnectionClosed`] -- the peer ended the stream on a
	///   session already agreed, whether cleartext or encrypted.
	/// - The other read failures of [`read_envelope_bytes`](MessageIO::read_envelope_bytes).
	#[allow(async_fn_in_trait)]
	async fn read_session_bytes(&mut self) -> TransportResult<Vec<u8>>
	where
		Self: EncryptedProtocolState,
	{
		match self.read_envelope_bytes().await {
			Err(TransportError::ConnectionClosed) if self.session_state().phase().is_handshake_pending() => {
				Err(TransportError::PeerClosedBeforeHandshake)
			}
			other => other,
		}
	}

	/// Wraps and encrypts a message into a [`WireEnvelope`].
	///
	/// The default is protocol-agnostic. The endpoint's own [`TransportLimits`]
	/// size the envelope, so an oversized request fails locally with a typed
	/// `SizeExceeded` that returns the frame, ahead of any connection reset by
	/// the peer.
	///
	/// # Errors
	///
	/// - [`TransportError::MessageNotSent`] -- the envelope did not encode,
	///   encrypt, or fit its ceiling, and the frame travels with the error.
	/// - The errors of [`EncryptedProtocolState::apply_wire_mode`], before the handshake installs keys.
	///
	/// A traced session records a send that its cipher refuses at the record
	/// limit as [`TRANSPORT_REKEY_REQUIRED`].
	///
	/// [`TransportLimits`]: crate::transport::TransportLimits
	/// [`TRANSPORT_REKEY_REQUIRED`]: crate::instrumentation::events::TRANSPORT_REKEY_REQUIRED
	#[allow(async_fn_in_trait)]
	async fn wrap_and_encrypt_message(&mut self, message: Frame) -> TransportResult<WireEnvelope>
	where
		Self: EncryptedProtocolState,
	{
		let builder = EnvelopeBuilder::request(message).with_limits(*self.limits());
		let builder = self.apply_wire_mode(builder)?;
		let sealed = builder.finish();

		#[cfg(feature = "instrument")]
		let sealed = TransportRefusal::audit_send(sealed, self.to_trace_ref(), self.session_state().encryptor().ok());

		sealed
	}

	/// Decrypts a response from its encoded bytes.
	///
	/// The default is protocol-agnostic. The answer reads under the phase rule
	/// of the inbound collector, so the session admits it by its outer tag
	/// before any decode.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::SizeExceeded`] -- the answer passes the ceiling of
	///   its mode.
	/// - [`TransportError::MissingEncryption`] -- a cleartext answer arrived
	///   on an established session, and the session resets.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::EncryptionFailed`] -- an encrypted answer arrived
	///   on a session that holds no keys, and the session resets.
	/// - [`TransportError::DerError`] -- the bytes are not a wire envelope, or
	///   the contents of the wire envelope are not a transport envelope.
	/// - The open failure of an encrypted answer, after the session resets.
	///
	/// A traced session records a refused answer as
	/// [`TRANSPORT_ENVELOPE_REFUSED`].
	///
	/// [`TRANSPORT_ENVELOPE_REFUSED`]: crate::instrumentation::events::TRANSPORT_ENVELOPE_REFUSED
	#[allow(async_fn_in_trait)]
	async fn decrypt_response(&mut self, wire_bytes: impl Into<Vec<u8>>) -> TransportResult<TransportEnvelope>
	where
		Self: EncryptedProtocolState,
	{
		// A record opens in the buffer it arrived in, so the buffer wipes when
		// it drops. The session names its peer in each refusal.
		let mut wire_bytes = Zeroizing::new(wire_bytes.into());
		let limits = *self.limits();
		let admitted = self.session_state_mut().admit_arrival(&mut wire_bytes, &limits);
		let answer = admitted.and_then(|contents| {
			let decoded = Self::decode_envelope(contents);
			decoded.map_err(|error| self.session_state().refuse(error))
		});

		#[cfg(feature = "instrument")]
		let answer = TransportRefusal::audit_read(answer, self.to_trace_ref());

		answer.map_err(TransportError::from)
	}

	/// Dual-writes the outcome of a handshake at the transport driver
	/// interface, and returns the outcome.
	///
	/// - A completed handshake records the completion, and the settlement when the session holds a receipt.
	/// - A refused handshake records the audit event its error names: a receipt
	///   refusal, a rejected certificate or proof, a refusal of the authorizer,
	///   or a deadline that ends the handshake.
	///
	/// # Errors
	///
	/// - The error of a refused handshake. It comes first, so a fault the
	///   trace injects at its record leaves it in place.
	/// - The injected error, when the runtime fault model injects a fault at
	///   an event of a completed handshake.
	///
	/// # Examples
	///
	/// ```no_run
	/// use tightbeam::transport::tcp::r#async::{TcpTransport, TokioStream};
	/// use tightbeam::transport::{EncryptedMessageIO, TransportResult};
	///
	/// /// Record the outcome of the handshake that `transport` ran, and hand
	/// /// it on.
	/// fn settle(transport: &TcpTransport<TokioStream>, outcome: TransportResult<()>) -> TransportResult<()> {
	///     transport.emit_handshake_outcome(outcome)
	/// }
	/// ```
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	fn emit_handshake_outcome(&self, outcome: TransportResult<()>) -> TransportResult<()>
	where
		Self: EncryptedProtocolState,
	{
		let Some(trace) = self.to_trace_ref() else {
			return outcome;
		};

		if let Err(refusal) = &outcome {
			let audit = refusal.handshake_audit();
			let recorded = audit.map_or(Ok(()), |audit| audit.file(trace));

			// The error of the handshake names why the session failed, so it
			// comes ahead of a fault at its record.
			return outcome.and(recorded.map_err(TransportError::from));
		}

		// A multi-round server handshake reports `Ok` per round, so only the
		// encrypted phase marks the session as established.
		if !self.session_state().phase().requires_encryption() {
			return outcome;
		}

		trace.emit_event(events::SESSION_HANDSHAKE_COMPLETE)?;
		if self.session_state().receipt().is_some() {
			trace.emit_event(events::SESSION_RECEIPT_SETTLED)?;
		}

		outcome
	}

	/// Runs the client handshake when the session is provisioned.
	///
	/// # Errors
	///
	/// - The errors of [`perform_client_handshake`](Self::perform_client_handshake).
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn ensure_handshake_complete<P>(&mut self) -> TransportResult<()>
	where
		Self: Sized + EncryptedProtocolState<CryptoProvider = P>,
		P: HandshakeProvider,
	{
		let should_handshake = self.session_state().phase().awaits_handshake();
		if should_handshake {
			self.perform_client_handshake().await?;
		}

		Ok(())
	}

	/// Drives the protocol-agnostic client handshake state machine, with bytes
	/// in and bytes out.
	///
	/// Handshake messages cross this interface as containers, so the driver
	/// moves each one the same way for every protocol.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- a handshake message passes the wire ceiling.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::EncryptionFailed`] -- the server response arrived
	///   encrypted, and the session resets.
	/// - [`TransportError::InvalidState`] -- the session refuses the move to the handshaking phase.
	/// - The orchestrator, read, decode, write, and install failures.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn drive_client_handshake(&mut self, mut orchestrator: BoxedClientHandshake) -> TransportResult<()>
	where
		Self: Sized + MessageIO + EncryptedProtocolState,
	{
		// Step 1: Start the handshake and send the initial message.
		let initial_message = orchestrator.start().await?;
		self.write_handshake(initial_message).await?;

		// The phase moves to handshaking once the first message is out.
		let now = self.clock().monotonic();
		if !self.session_state_mut().begin_handshake(now) {
			return Err(TransportError::InvalidState);
		}

		// Step 2: Receive the server response. The handshaking phase holds the
		// read to the handshake ceiling and admits the response in cleartext
		// alone.
		let mut response_wire_bytes = self.read_session_bytes().await?;
		let limits = *self.limits();
		let response_contents = self.session_state_mut().admit_arrival(&mut response_wire_bytes, &limits)?;
		let response_envelope = Self::decode_envelope(response_contents)?;

		// Step 3: Handle the server response, which may yield the next message.
		let response = HandshakeMessage::try_from(response_envelope)?;
		let next_message = orchestrator.handle_response(response).await?;

		// Step 4: Send the next message, if any, for a multi-round handshake.
		if let Some(next_message) = next_message {
			self.write_handshake(next_message).await?;
		}

		// Step 5: Complete the handshake, which hands over everything it
		// agreed.
		let session = orchestrator.complete().await?;
		self.install_established(session)?;

		Ok(())
	}

	/// Performs the client-side handshake with the configured protocol.
	///
	/// # Errors
	///
	/// - [`TransportError::UnsupportedHandshakeProtocol`] -- this build lacks the configured protocol.
	/// - The orchestrator build failure, and the errors of
	///   [`drive_client_handshake`](Self::drive_client_handshake).
	/// - The injected error, when the runtime fault model injects a fault at
	///   an event of a completed handshake.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn perform_client_handshake<P>(&mut self) -> TransportResult<()>
	where
		Self: Sized + MessageIO + EncryptedProtocolState<CryptoProvider = P>,
		P: HandshakeProvider,
	{
		let orchestrator = self.session_state().endpoint().client_handshake()?;

		let outcome = self.drive_client_handshake(orchestrator).await;

		#[cfg(feature = "instrument")]
		let outcome = self.emit_handshake_outcome(outcome);

		outcome
	}

	/// Writes `message`, one handshake container, in cleartext within the
	/// handshake wire ceiling of this endpoint.
	///
	/// Every handshake message the drivers send passes through here, so the
	/// ceiling binds each round at one site.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- the transport envelope of
	///   `message` passes the handshake wire ceiling, and no byte of it is
	///   written.
	/// - The encode failure, and the errors of [`write_envelope_bytes`](MessageIO::write_envelope_bytes).
	///
	/// # Examples
	///
	/// ```no_run
	/// use tightbeam::transport::handshake::HandshakeMessage;
	/// use tightbeam::transport::tcp::r#async::{TcpTransport, TokioStream};
	/// use tightbeam::transport::{EncryptedMessageIO, TransportResult};
	///
	/// /// Send `round` as the next handshake message of `link`.
	/// async fn send(link: &mut TcpTransport<TokioStream>, round: HandshakeMessage) -> TransportResult<()> {
	///     link.write_handshake(round).await
	/// }
	/// ```
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn write_handshake(&mut self, message: HandshakeMessage) -> TransportResult<()>
	where
		Self: Sized + EncryptedProtocolState,
	{
		let envelope = TransportEnvelope::from(message);
		self.limits().admit_handshake_wire(&envelope)?;

		let wire_envelope = WireEnvelope::Cleartext(envelope);
		let wire_bytes = wire_envelope.to_der()?;
		self.write_envelope_bytes(&wire_bytes).await
	}

	/// Drives the protocol-agnostic server handshake state machine through
	/// one round.
	///
	/// The session admits the round before the orchestrator in the slot
	/// advances, so a refused round leaves the orchestrator where it was. A
	/// reply then goes out, and a completed handshake installs its session.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidState`] -- the session refuses the round, or
	///   the slot holds no orchestrator.
	/// - [`TransportError::InvalidMessage`] -- the reply passes the handshake wire ceiling.
	/// - The orchestrator, write, and install failures.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn drive_server_handshake(&mut self, request: HandshakeMessage) -> TransportResult<()>
	where
		Self: Sized + MessageIO + EncryptedProtocolState + ServerHandshakeSlot,
	{
		let now = self.clock().monotonic();
		let round = self.session_state_mut().advance_handshake(request, now).await?;
		match round {
			Round::Reply(reply) => self.write_handshake(reply).await,
			Round::Complete(session) => self.install_established(session),
		}
	}

	/// Performs the server-side handshake with the configured protocol.
	///
	/// # Deadline
	///
	/// The endpoint answers how its round binds, through
	/// [`ServerHandshakeSlot::handshake_timer`]:
	///
	/// - The async transport runs the whole round within the handshake
	///   deadline on its timer, and each write of the round within
	///   `operation_timeout`.
	/// - The blocking transport bounds each read by the deadline with its
	///   socket timeouts, and runs a hook of the round unbounded.
	/// - A clock whose [`Clock::timing`] is `Parks` runs the round of the async
	///   transport unbounded, and one whose timing is `Absent` refuses a round
	///   that waits.
	///
	/// # Errors
	///
	/// - [`TransportError::UnsupportedHandshakeProtocol`] -- this build lacks the configured protocol.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::DeadlineExceeded`] -- the handshake timed out.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::FailedPrecondition`] -- the polling thread has no
	///   timer for the clock of the endpoint, and the round waits.
	/// - The orchestrator build failure, and the errors of
	///   [`drive_server_handshake`](Self::drive_server_handshake).
	/// - The injected error, when the runtime fault model injects a fault at
	///   an event of a completed handshake.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[allow(async_fn_in_trait)]
	async fn perform_server_handshake<P>(&mut self, request: HandshakeMessage) -> TransportResult<()>
	where
		Self: Sized + MessageIO + EncryptedProtocolState<CryptoProvider = P> + ServerHandshakeSlot,
		P: HandshakeProvider,
	{
		// The orchestrator persists across rounds, so the slot builds it once.
		self.session_state_mut().occupy_handshake()?;

		// A deadline that ends the handshake is its outcome, so the record of
		// the outcome below files it. The round stamps its instants on the
		// clock of `MessageIO`, so the policy reads the same clock.
		let now = self.clock().monotonic();
		let policy = self.session_state().phase().read_policy(self.limits(), now);
		let outcome = match self.handshake_timer() {
			Some(mut timer) => {
				let bounded = {
					let round = core::pin::pin!(self.drive_server_handshake(request));
					policy.bound(&mut timer, now, round).await
				};

				self.keep_handshake_timer(timer);
				bounded.and_then(core::convert::identity)
			}
			None => match policy.remaining(now) {
				Ok(_) => self.drive_server_handshake(request).await,
				Err(expired) => Err(expired),
			},
		};

		#[cfg(feature = "instrument")]
		let outcome = self.emit_handshake_outcome(outcome);

		outcome
	}

	/// Performs a single request-response cycle.
	///
	/// It returns `(status, response, original_message)`. The original message
	/// is `Some` when `status` is not `Ok` and the request went out in
	/// cleartext, so the caller can evaluate a retry.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- the reply is not a response envelope.
	/// - The errors of
	///   [`wrap_and_encrypt_message`](Self::wrap_and_encrypt_message),
	///   [`write_envelope_bytes`](MessageIO::write_envelope_bytes),
	///   [`read_session_bytes`](Self::read_session_bytes), and
	///   [`decrypt_response`](Self::decrypt_response).
	#[allow(async_fn_in_trait)]
	async fn perform_emit_cycle(
		&mut self,
		message: Frame,
	) -> TransportResult<(TransitStatus, Option<Frame>, Option<Frame>)>
	where
		Self: Sized + MessageIO + EncryptedProtocolState,
	{
		let wire_envelope = self.wrap_and_encrypt_message(message).await?;
		let wire_bytes = wire_envelope.to_der()?;

		self.write_envelope_bytes(&wire_bytes).await?;

		let response_bytes = self.read_session_bytes().await?;
		let response_envelope = self.decrypt_response(response_bytes).await?;
		let ResponsePackage { status, message: response } = response_envelope.into_response()?;

		// A refused cleartext request returns its frame for retry evaluation.
		let refused = status != TransitStatus::Ok;
		let returned_message = refused.then(|| wire_envelope.cleartext_request()).flatten();

		let response_frame = response.map(|arc| Arc::try_unwrap(arc).unwrap_or_else(|a| (*a).clone()));
		let returned_frame = returned_message.map(|arc| Arc::try_unwrap(arc).unwrap_or_else(|a| (*a).clone()));
		Ok((status, response_frame, returned_frame))
	}
}

/// A refusal that the read or the send step of a transport makes about one
/// envelope, which the audit trail of its connection records.
#[cfg(feature = "instrument")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransportRefusal {
	/// The read step refused an inbound envelope for the failure it names,
	/// which files [`TRANSPORT_ENVELOPE_REFUSED`].
	///
	/// [`TRANSPORT_ENVELOPE_REFUSED`]: events::TRANSPORT_ENVELOPE_REFUSED
	Envelope(&'static str),
	/// The send cipher refused an outbound envelope at the record limit it
	/// holds, which files [`TRANSPORT_REKEY_REQUIRED`].
	///
	/// [`TRANSPORT_REKEY_REQUIRED`]: events::TRANSPORT_REKEY_REQUIRED
	RecordLimit(u64),
}

#[cfg(feature = "instrument")]
impl TransportRefusal {
	/// Files the refusal that `read`, the outcome of one read step, names in
	/// `trace`, with the key of the peer that the refusal names as evidence,
	/// and returns `read`.
	///
	/// # Errors
	///
	/// - The refusal of `read`. It comes first, so a fault the trace injects at
	///   its record leaves it in place.
	pub(crate) fn audit_read<T>(
		read: Result<T, ArrivalRefusal>,
		trace: Option<&TraceCollector>,
	) -> Result<T, ArrivalRefusal> {
		let refused = read.as_ref().err();
		let refusal = refused.and_then(ArrivalRefusal::refusal).map(Self::Envelope);
		let peer = refused.and_then(ArrivalRefusal::peer);
		let recorded = Self::record(refusal, trace, peer);

		// The refusal names why the step failed, so it comes ahead of a fault
		// at its record.
		read.and_then(|value| {
			recorded
				.map(|()| value)
				.map_err(|fault| ArrivalRefusal::new(TransportError::from(fault), None))
		})
	}

	/// Files the refusal that `sent`, the outcome of one seal under `cipher`,
	/// names in `trace`, and returns `sent`.
	///
	/// # Errors
	///
	/// - The error of `sent`. It comes first, so a fault the trace injects at its record leaves it in place.
	pub(crate) fn audit_send<T>(
		sent: TransportResult<T>,
		trace: Option<&TraceCollector>,
		cipher: Option<&SendCipher>,
	) -> TransportResult<T> {
		let failure = sent.as_ref().err().zip(cipher);
		let refusal = failure.and_then(|(error, cipher)| Self::of_send(error, cipher));
		let recorded = Self::record(refusal, trace, None);

		// The error names why the seal failed, so it comes ahead of a fault at
		// its record.
		sent.and_then(|value| recorded.map(|()| value).map_err(TransportError::from))
	}

	/// The refusal that `error`, the failure of a seal under `cipher`, names,
	/// or `None` for a failure other than the record limit of `cipher`.
	fn of_send(error: &TransportError, cipher: &SendCipher) -> Option<Self> {
		error.at_record_limit().then(|| Self::RecordLimit(cipher.rekey_limit()))
	}

	/// Files `refusal` in `trace` when both are present, with the key of
	/// `peer` as the evidence of an inbound refusal.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the event of the refusal.
	fn record(
		refusal: Option<Self>,
		trace: Option<&TraceCollector>,
		peer: Option<&SessionPeer>,
	) -> Result<(), TightBeamError> {
		let (Some(refusal), Some(trace)) = (refusal, trace) else {
			return Ok(());
		};

		refusal.file(trace, peer)
	}

	/// Files this refusal in `trace`, with the key of `peer` as the evidence
	/// of an inbound refusal.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the event of this refusal.
	fn file(self, trace: &TraceCollector, peer: Option<&SessionPeer>) -> Result<(), TightBeamError> {
		match self {
			Self::Envelope(failure) => {
				let event = events::TRANSPORT_ENVELOPE_REFUSED;
				let evidence = || peer.map(|peer| peer.key().as_der());
				trace.emit_event_with_value_and_rendered_evidence(event, failure, failure, evidence)
			}
			Self::RecordLimit(limit) => trace.emit_event_with_value(events::TRANSPORT_REKEY_REQUIRED, "send", limit),
		}
	}
}

/// The forged records and the trace reads that the transport tests share.
#[cfg(all(test, feature = "instrument"))]
pub(crate) mod fixtures {
	use super::*;
	use crate::testing::fixtures::TestTrace;
	use crate::urn::Urn;

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::crypto::aead::RecordDirection;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::testing::TestKey;

	/// The label and the payload hash of each event of kind `event` that
	/// `trace` holds, in the order it recorded them.
	pub(crate) fn records_of(trace: &TraceCollector, event: Urn<'static>) -> Vec<(Option<String>, Option<[u8; 32]>)> {
		let records = TestTrace::records(trace, event).into_iter();
		records
			.map(|record| (record.label.map(String::from), record.payload_hash))
			.collect()
	}

	/// The fault that a forged record carries.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[derive(Clone, Copy, Debug)]
	pub(crate) enum Forgery {
		/// A record of epoch 0 whose last octet is flipped. The octet lies in
		/// the tag of the record, so the record fails to open.
		TagFlipped,
		/// A record of the epoch this variant holds.
		AtEpoch(u32),
		/// A record of epoch 0 at the sequence this variant holds.
		AtSequence(u64),
		/// A record of epoch 0 with an OCTET STRING in place of its position.
		UndecodablePosition,
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	impl Forgery {
		/// The wire envelope of a record that the test keys of `direction` seal
		/// under this forgery.
		pub(crate) fn record(self, direction: RecordDirection) -> Vec<u8> {
			const PLAINTEXT: &[u8] = b"forged";

			let keys = TestKey::insecure_directional_keys();
			let key = match direction {
				RecordDirection::ClientToServer => keys.client_to_server,
				RecordDirection::ServerToClient => keys.server_to_client,
			};
			let epoch = match self {
				Forgery::AtEpoch(epoch) => epoch,
				_ => 0,
			};

			let sender = SendCipher::new(key, epoch, direction);
			let record = match self {
				Forgery::AtSequence(sequence) => sender.seal_at(PLAINTEXT, sequence),
				Forgery::UndecodablePosition => {
					let position = crate::der::asn1::OctetString::new([0u8; 4]);
					let position = position.expect("four octets fit an OCTET STRING");
					let position = crate::der::Any::encode_from(&position).expect("an OCTET STRING encodes");
					sender.seal_with_position(PLAINTEXT, position)
				}
				Forgery::TagFlipped | Forgery::AtEpoch(_) => sender.encrypt_next(PLAINTEXT),
			};
			let record = record.expect("the test keys seal a record");
			let wire = WireEnvelope::Encrypted(record)
				.to_der()
				.expect("a record encodes as a wire envelope");

			match self {
				Forgery::TagFlipped => crate::testing::fixtures::flip_last(wire),
				_ => wire,
			}
		}
	}
}

/// The endpoint and the server orchestrator that the transport tests and the
/// model of the handshake rounds share.
#[cfg(test)]
pub(crate) mod probes {
	use super::*;
	use crate::clock::ManualClock;
	use crate::crypto::profiles::DefaultCryptoProvider;
	use crate::transport::state::{EncryptionConfig, SessionPhase, SessionState};

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::clock::Timer;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::crypto::profiles::SecurityProfileDesc;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::marker::MaybeSendFuture;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::transport::handshake::tests::create_test_signed_data;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::transport::handshake::{EstablishedSession, HandshakeError, ServerHandshakeProtocol};
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::transport::state::HandshakeSlot;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use core::sync::atomic::{AtomicUsize, Ordering};

	/// A probe whose stream yields at most one envelope and then reads EOF, in
	/// the session phase that the case under test sets.
	///
	/// The cases place a session directly in a phase and hand it envelopes
	/// that no peer of the house writes, so the probe stands in for a stream.
	pub(crate) struct StreamProbe {
		pub(crate) state: SessionState<DefaultCryptoProvider>,
		pub(crate) limits: CheckedLimits,
		pub(crate) clock: Arc<ManualClock>,
		/// Whether the probe offers a timer for a whole server round, as the
		/// async transport does.
		pub(crate) bounds_rounds: bool,
		pub(crate) inbound: Option<Vec<u8>>,
		/// Every buffer the probe wrote, in order.
		pub(crate) sent: Vec<Vec<u8>>,
		#[cfg(feature = "instrument")]
		pub(crate) trace: Option<TraceCollector>,
	}

	impl StreamProbe {
		/// Returns a provisioned endpoint placed directly in `phase`, whose
		/// stream is closed.
		pub(crate) fn at(phase: SessionPhase) -> Self {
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
		pub(crate) fn reading(phase: SessionPhase, envelope: WireEnvelope) -> Self {
			let mut probe = Self::at(phase);
			probe.inbound = Some(envelope.to_der().expect("a wire envelope encodes"));
			probe
		}

		/// Returns the endpoint of [`Self::at`], whose stream yields `bytes`
		/// once before it closes.
		pub(crate) fn reading_bytes(phase: SessionPhase, bytes: &[u8]) -> Self {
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

	/// A server orchestrator that answers every request with `reply`, and
	/// counts the rounds it ran in `rounds`. Its completion fails with
	/// `InvalidState`.
	///
	/// The cases read whether a round reaches the orchestrator, which no
	/// house orchestrator reports, so the double counts the rounds.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) struct CountingServer {
		pub(crate) rounds: Arc<AtomicUsize>,
		pub(crate) reply: Option<HandshakeMessage>,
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
	pub(crate) fn handshake_round() -> HandshakeMessage {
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
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::clock::ManualClock;
	use crate::der::{ErrorKind, Tag};
	use crate::testing::{TestFrame, TestKey, TestResult};
	use crate::transport::envelopes::{RequestPackage, ResponsePackage};
	use crate::transport::error::TransportFailure;
	use crate::transport::state::SessionPhase;
	use crate::transport::TransportLimits;
	use crate::Version;

	use super::probes::StreamProbe;

	#[cfg(feature = "instrument")]
	use super::fixtures::records_of;
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::testing::fixtures::TestClock;
	#[cfg(feature = "instrument")]
	use crate::testing::fixtures::TestTrace;

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	mod slot_fixtures {
		pub use core::sync::atomic::{AtomicUsize, Ordering};

		pub use crate::crypto::profiles::SecurityProfileDesc;
		pub use crate::marker::MaybeSendFuture;
		pub(super) use crate::transport::framing::{FrameAssembler, Step};
		pub use crate::transport::handshake::{EstablishedSession, HandshakeError, ServerHandshakeProtocol};
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use super::probes::{handshake_round, CountingServer};
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use slot_fixtures::*;

	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	use super::fixtures::Forgery;
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	use crate::crypto::aead::RecordDirection;

	/// A minimal `MessageIO` probe, so ingress goes through `decode_envelope`.
	///
	/// The decode under test reads no stream, so the probe holds none.
	#[derive(Default)]
	struct DecodeProbe {
		clock: ManualClock,
	}

	impl MessageIO for DecodeProbe {
		fn clock(&self) -> &dyn Clock {
			&self.clock
		}

		async fn read_envelope_bytes(&mut self) -> TransportResult<Vec<u8>> {
			Err(TransportError::ConnectionClosed)
		}

		async fn write_envelope_bytes(&mut self, _buffer: &[u8]) -> TransportResult<()> {
			Ok(())
		}
	}

	/// A wire envelope under the cleartext tag whose contents, a NULL, decode
	/// to no transport envelope.
	const UNDECODABLE_CLEARTEXT: [u8; 4] = [0xa0, 0x02, 0x05, 0x00];

	/// A wire envelope under the record tag whose contents, a NULL, open under
	/// no receive cipher.
	const UNOPENED_RECORD: [u8; 4] = [0xa1, 0x02, 0x05, 0x00];

	/// A probe in `phase` whose slot holds a [`CountingServer`] that answers
	/// each round with a signed container, beside the count of its rounds.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn counting_slot(phase: SessionPhase) -> (StreamProbe, Arc<AtomicUsize>) {
		let rounds = Arc::new(AtomicUsize::new(0));
		let server = CountingServer { rounds: Arc::clone(&rounds), reply: Some(handshake_round()) };
		let mut probe = StreamProbe::at(phase);
		probe.handshake_slot().install(Box::new(server));

		(probe, rounds)
	}

	/// A server orchestrator whose every round waits forever, as for a hook
	/// that stalls.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	struct StalledServer;

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	impl ServerHandshakeProtocol for StalledServer {
		fn handle_request<'a>(
			&'a mut self,
			_msg: HandshakeMessage,
		) -> MaybeSendFuture<'a, Result<Option<HandshakeMessage>, HandshakeError>> {
			Box::pin(core::future::pending())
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

	/// A round runs within the handshake deadline on the handshake clock, so a
	/// round that stalls ends exactly at the deadline, and not before it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_stalled_round_ends_at_the_handshake_deadline_on_its_clock() {
		let mut probe = StreamProbe::at(SessionPhase::handshaking());
		probe.handshake_slot().install(Box::new(StalledServer));
		let clock = Arc::clone(&probe.clock);
		let deadline = probe.limits.handshake_timeout;

		let round = probe.perform_server_handshake(handshake_round());
		assert_eq!(TestClock::deadline_of(&clock, deadline, round), (true, true, true));
	}

	/// An endpoint that offers no timer for the round, as the blocking
	/// transport does, runs a stalled round past the handshake deadline.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_round_with_no_timer_runs_past_the_handshake_deadline() {
		let mut probe = StreamProbe::at(SessionPhase::handshaking());
		probe.bounds_rounds = false;
		probe.handshake_slot().install(Box::new(StalledServer));

		let clock = Arc::clone(&probe.clock);
		let deadline = probe.limits.handshake_timeout;

		let round = probe.perform_server_handshake(handshake_round());
		assert_eq!(TestClock::deadline_of(&clock, deadline, round), (true, true, false));
	}

	// The session phase decides how an end of stream reads. A session that
	// agreed its terms reports an ordinary close, so a pool evicts the
	// connection on a close that is distinct from a handshake failure.
	crate::tb_cases! {
		fn a_close_is_named_by_the_phase_it_interrupts((phase, expected): (SessionPhase, TransportError)) {
			let mut probe = StreamProbe::at(phase);

			let outcome = crate::runtime::rt::block_on(probe.read_session_bytes());
			let expected = core::mem::discriminant(&expected);
			assert!(matches!(&outcome, Err(error) if core::mem::discriminant(error) == expected));
		}
		cases {
			cleartext_session => (SessionPhase::Cleartext, TransportError::ConnectionClosed),
			provisioned_before_the_handshake => (SessionPhase::Provisioned, TransportError::PeerClosedBeforeHandshake),
			handshake_in_flight => (SessionPhase::handshaking(), TransportError::PeerClosedBeforeHandshake),
			established_session => (
				SessionPhase::encrypted(TestKey::insecure_client_keys()),
				TransportError::ConnectionClosed,
			),
		}
	}

	// An arrival that the session refuses trips the circuit breaker, so the
	// session drops what it held and returns to its provisioned start: a
	// cleartext envelope that is no handshake container during a handshake, a
	// cleartext envelope to an established session, which refuses it by its
	// outer tag before the contents decode, and a record during a handshake.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		fn a_refused_arrival_trips_the_breaker((mut probe, refused): (StreamProbe, fn(&TransportError) -> bool)) {
			let refusal = crate::runtime::rt::block_on(probe.collect_step());
			assert!(matches!(&refusal, Err(error) if refused(error)));
			assert!(matches!(probe.session_state().phase(), SessionPhase::Provisioned));
		}
		cases {
			a_cleartext_request_during_the_handshake => (
				StreamProbe::reading(
					SessionPhase::handshaking(),
					WireEnvelope::Cleartext(TransportEnvelope::Request(RequestPackage::new(TestFrame::prioritized()))),
				),
				|error| matches!(error, TransportError::MissingEncryption),
			),
			undecodable_cleartext_to_an_established_session => (
				StreamProbe::reading_bytes(
					SessionPhase::encrypted(TestKey::insecure_client_keys()),
					&UNDECODABLE_CLEARTEXT,
				),
				|error| matches!(error, TransportError::MissingEncryption),
			),
			a_record_during_the_handshake => (
				StreamProbe::reading_bytes(SessionPhase::handshaking(), &UNOPENED_RECORD),
				|error| matches!(error, TransportError::OperationFailed(TransportFailure::EncryptionFailed)),
			),
		}
	}

	/// An answer reads under the phase rule of the inbound collector, so an
	/// established session refuses a cleartext answer before it decodes.
	#[tokio::test]
	async fn an_established_session_refuses_a_cleartext_answer_before_it_decodes() {
		let mut probe = StreamProbe::at(SessionPhase::encrypted(TestKey::insecure_client_keys()));
		let refusal = probe.decrypt_response(UNDECODABLE_CLEARTEXT).await;
		assert!(matches!(refusal, Err(TransportError::MissingEncryption)));
	}

	/// An answer that fails to open on an established session trips the
	/// circuit breaker, as a record on the inbound collector does.
	#[tokio::test]
	async fn an_answer_that_fails_to_open_trips_the_breaker() {
		let mut probe = StreamProbe::at(SessionPhase::encrypted(TestKey::insecure_client_keys()));
		let refusal = probe.decrypt_response(UNOPENED_RECORD).await;
		assert!(matches!(refusal, Err(TransportError::InvalidMessage)));
		assert!(matches!(probe.session_state().phase(), SessionPhase::Provisioned));
	}

	/// An answer reads under the ceiling of its own mode, so the session
	/// refuses a cleartext answer past the cleartext ceiling, though it fits
	/// the encrypted one.
	#[tokio::test]
	async fn a_cleartext_answer_past_its_ceiling_is_refused() -> TestResult {
		let mut probe = StreamProbe::at(SessionPhase::Cleartext);
		// A handshake message of two octets takes four on the wire, so the
		// set admits a cleartext ceiling of four.
		let limits = TransportLimits {
			cleartext_envelope: UNDECODABLE_CLEARTEXT.len(),
			handshake_wire: 2,
			..*probe.limits
		};
		probe.limits = limits.checked()?;

		let response = TransportEnvelope::Response(ResponsePackage::new(TransitStatus::Ok, None));
		let answer = WireEnvelope::Cleartext(response).to_der()?;

		let refusal = probe.decrypt_response(answer).await;
		assert!(matches!(
			refusal,
			Err(TransportError::OperationFailed(TransportFailure::SizeExceeded))
		));
		Ok(())
	}

	/// The error of a refused handshake names why the session failed, so a
	/// fault the trace injects at the record of the refusal leaves it in place.
	#[cfg(all(
		feature = "instrument",
		feature = "testing-fault",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	#[test]
	fn a_fault_at_the_record_of_a_refused_handshake_keeps_its_error() {
		let injected = || TransportError::InvalidAddress;
		let mut probe = StreamProbe::at(SessionPhase::handshaking());
		probe.trace = Some(TestTrace::faulting(events::SESSION_CERT_REJECTED, injected, crate::bps!(10000)));

		let refusal = probe.emit_handshake_outcome(Err(HandshakeError::MutualAuthRequired.into()));
		assert!(matches!(
			refusal,
			Err(TransportError::HandshakeError(HandshakeError::MutualAuthRequired))
		));
	}

	/// The error of a refused envelope names why the read failed, so a fault
	/// the trace injects at the record of the refusal leaves it in place.
	#[cfg(all(
		feature = "instrument",
		feature = "testing-fault",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	#[tokio::test]
	async fn a_fault_at_the_record_of_a_refused_envelope_keeps_its_error() {
		let injected = || TransportError::InvalidAddress;
		let mut probe = StreamProbe::reading_bytes(SessionPhase::handshaking(), &UNOPENED_RECORD);
		probe.trace = Some(TestTrace::faulting(
			events::TRANSPORT_ENVELOPE_REFUSED,
			injected,
			crate::bps!(10000),
		));

		let expected = TransportFailure::EncryptionFailed;
		let refusal = probe.collect_step().await;
		assert!(matches!(refusal, Err(TransportError::OperationFailed(failure)) if failure == expected));
	}

	/// A traced session records an answer that it refuses, by the name of the
	/// failure and by the key of the peer of the session, which the refusal
	/// resets.
	#[cfg(feature = "instrument")]
	#[tokio::test]
	async fn a_traced_session_records_the_answer_it_refuses() {
		let trace = TestTrace::with_payloads();
		let (phase, peer_key) = SessionPhase::peered(TestKey::insecure_client_keys());
		let mut probe = StreamProbe::at(phase).with_trace(trace.share());
		let expected = (Some(String::from("MissingEncryption")), Some(peer_key));

		let refusal = probe.decrypt_response(UNDECODABLE_CLEARTEXT).await;
		assert!(matches!(refusal, Err(TransportError::MissingEncryption)));
		assert_eq!(records_of(&trace, events::TRANSPORT_ENVELOPE_REFUSED), [expected]);
	}

	/// Whether `error` is the [`TransportError::InvalidMessage`] of a record
	/// whose key refused it.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	fn is_invalid_message(error: &TransportError) -> bool {
		matches!(error, TransportError::InvalidMessage)
	}

	/// Whether `error` is the refusal of a record past a renewal bound of the
	/// receive key.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	fn is_past_the_renewal_bound(error: &TransportError) -> bool {
		matches!(error, TransportError::OperationFailed(TransportFailure::RenewalBoundExceeded))
	}

	/// Whether `error` is the decode failure of a position.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	fn is_der_error(error: &TransportError) -> bool {
		matches!(error, TransportError::DerError(_))
	}

	/// Whether `error` is the refusal of a cleartext envelope by a session
	/// that holds keys.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	fn is_missing_encryption(error: &TransportError) -> bool {
		matches!(error, TransportError::MissingEncryption)
	}

	/// The wire octets of an arrival, the cause its record names, and the
	/// test of the error that the read returns.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	type RefusedArrivalCase = (Vec<u8>, &'static str, fn(&TransportError) -> bool);

	// A traced session records an arrival that its inbound collector refuses,
	// by its cause and by the key of the peer of the session, which the
	// refusal resets, and its read returns the error of that cause. The
	// arrivals are a cleartext envelope to an established session, a wire
	// envelope that does not decode, and a forged record.
	#[cfg(all(
		feature = "instrument",
		any(feature = "transport-cms", feature = "transport-hpke")
	))]
	crate::tb_cases! {
		async fn a_traced_session_records_an_arrival_it_refuses((arrival, cause, returned): RefusedArrivalCase) {
			let trace = TestTrace::with_payloads();
			let (phase, peer_key) = SessionPhase::peered(TestKey::insecure_client_keys());
			let mut probe = StreamProbe::reading_bytes(phase, &arrival).with_trace(trace.share());
			let expected = (Some(String::from(cause)), Some(peer_key));

			let refusal = probe.collect_step().await;
			assert!(matches!(&refusal, Err(error) if returned(error)));
			assert_eq!(records_of(&trace, events::TRANSPORT_ENVELOPE_REFUSED), [expected]);
		}
		cases {
			of_cleartext_to_an_established_session => (
				UNDECODABLE_CLEARTEXT.to_vec(),
				"MissingEncryption",
				is_missing_encryption,
			),
			that_does_not_decode => (vec![0x05, 0x00], "DerError", is_der_error),
			whose_tag_fails => (
				Forgery::TagFlipped.record(RecordDirection::ServerToClient),
				"OpenFailed",
				is_invalid_message,
			),
			of_another_epoch => (
				Forgery::AtEpoch(1).record(RecordDirection::ServerToClient),
				"WrongEpoch",
				is_invalid_message,
			),
			past_the_record_limit => (
				Forgery::AtSequence(crate::constants::DEFAULT_REKEY_RECORD_LIMIT)
					.record(RecordDirection::ServerToClient),
				"OpenFailed",
				is_past_the_renewal_bound,
			),
			whose_position_does_not_decode => (
				Forgery::UndecodablePosition.record(RecordDirection::ServerToClient),
				"OpenFailed",
				is_der_error,
			),
		}
	}

	/// An established session whose send cipher holds a record limit of zero.
	#[cfg(any(feature = "instrument", feature = "tcp", feature = "async-transport"))]
	fn spent_phase() -> SessionPhase {
		// A ceiling larger than the renewal volume sets the record limit of
		// the send cipher to zero.
		SessionPhase::encrypted(TestKey::insecure_client_keys().with_envelope_ceiling(usize::MAX))
	}

	/// A traced session records a send that its cipher refuses at the record
	/// limit, in the direction of that cipher.
	#[cfg(feature = "instrument")]
	#[tokio::test]
	async fn a_traced_session_records_the_send_its_cipher_refuses() {
		let trace = TraceCollector::new();
		let mut probe = StreamProbe::at(spent_phase()).with_trace(trace.share());

		let expected = (Some(String::from("send")), None);
		let refusal = probe.wrap_and_encrypt_message(TestFrame::prioritized()).await;
		assert!(matches!(
			refusal,
			Err(TransportError::MessageNotSent(_, TransportFailure::RekeyRequired))
		));
		assert_eq!(records_of(&trace, events::TRANSPORT_REKEY_REQUIRED), [expected]);
	}

	/// An exchange whose request meets the record limit of the send cipher
	/// sends nothing, so it leaves the session established. The spent cipher
	/// keeps the connection out of a pool, which dials a fresh one.
	#[cfg(any(feature = "tcp", feature = "async-transport"))]
	#[tokio::test]
	async fn an_exchange_at_the_record_limit_keeps_its_session_out_of_the_pool() {
		use crate::transport::state::SettledExchange;

		let mut probe = StreamProbe::at(spent_phase());
		let frame = TestFrame::prioritized();
		let exchange = async move |endpoint: &mut StreamProbe| endpoint.perform_emit_cycle(frame).await;
		let refusal = probe.settled_exchange(exchange).await;

		let at_limit = matches!(refusal, Err(TransportError::MessageNotSent(_, TransportFailure::RekeyRequired)));
		let established = matches!(probe.session_state().phase(), SessionPhase::Encrypted(_));
		let leasable = probe.session_state().is_leasable();
		assert_eq!((at_limit, established, leasable), (true, true, false));
	}

	/// A round that the session refuses leaves the orchestrator in the slot
	/// where it was, so a cleartext session moves no handshake on.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[tokio::test]
	async fn a_refused_round_leaves_the_slot_unadvanced() {
		let (mut probe, rounds) = counting_slot(SessionPhase::Cleartext);

		let refused = probe.drive_server_handshake(handshake_round()).await;
		let invalid = matches!(refused, Err(TransportError::InvalidState));
		assert_eq!((invalid, rounds.load(Ordering::SeqCst)), (true, 0));
	}

	/// A reset drops the orchestrator in flight with the phase, so the next
	/// round finds the slot empty and advances no handshake the session
	/// dropped.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[tokio::test]
	async fn a_reset_mid_handshake_empties_the_slot() {
		let (mut probe, rounds) = counting_slot(SessionPhase::handshaking());
		probe.session_state_mut().reset();

		let refused = probe.drive_server_handshake(handshake_round()).await;
		let invalid = matches!(refused, Err(TransportError::InvalidState));
		assert_eq!((invalid, rounds.load(Ordering::SeqCst)), (true, 0));
	}

	/// A handshake reply past the handshake wire ceiling is refused before
	/// the endpoint writes a byte of it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[tokio::test]
	async fn a_handshake_reply_past_the_wire_ceiling_is_refused_before_the_write() -> TestResult {
		let (mut probe, _rounds) = counting_slot(SessionPhase::Provisioned);
		probe.limits = TransportLimits { handshake_wire: 16, ..*probe.limits }.checked()?;

		let refused = probe.drive_server_handshake(handshake_round()).await;
		let oversize = matches!(refused, Err(TransportError::InvalidMessage));
		assert_eq!((oversize, probe.sent.len()), (true, 0));
		Ok(())
	}

	/// The octets of the transport envelope that `message` travels in, the
	/// width the reader of a handshaking session caps.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn envelope_len(message: &HandshakeMessage) -> usize {
		let envelope = TransportEnvelope::from(message.clone());
		let len = envelope.encoded_len().expect("a handshake envelope encodes");
		usize::try_from(len).expect("a test envelope fits a usize")
	}

	/// The frame that a reader under `cap` takes off `wire`, through the one
	/// framing sequence of both planes.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn framed(wire: &[u8], cap: usize) -> TransportResult<Vec<u8>> {
		let mut assembler = FrameAssembler::new(cap);
		let mut unread = wire;
		loop {
			let wanted = assembler.wanted();
			let (read, rest) = unread.split_at_checked(wanted.len()).ok_or(TransportError::ConnectionClosed)?;
			wanted.copy_from_slice(read);
			unread = rest;

			if let Step::Done(frame) = assembler.advance()? {
				return Ok(frame);
			}
		}
	}

	/// A handshake message at the handshake wire ceiling passes the cap of a
	/// handshaking reader under the same ceiling, so the frame the writer sends
	/// is one the peer takes.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[tokio::test]
	async fn a_handshake_message_at_the_wire_ceiling_passes_the_cap_of_the_peer() -> TestResult {
		let message = handshake_round();
		let mut probe = StreamProbe::at(SessionPhase::Provisioned);
		probe.limits = TransportLimits { handshake_wire: envelope_len(&message), ..*probe.limits }.checked()?;
		probe.write_handshake(message).await?;

		let wire = probe.sent.concat();
		let policy = SessionPhase::handshaking().read_policy(&probe.limits, probe.clock.monotonic());
		let frame = framed(&wire, policy.cap())?;
		assert_eq!(frame, wire);
		Ok(())
	}

	/// A handshake message whose transport envelope passes the handshake wire
	/// ceiling by one octet is refused before the write, though its container
	/// alone fits. The writer measures the envelope that the reader caps.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[tokio::test]
	async fn a_handshake_envelope_past_the_wire_ceiling_is_refused_before_the_write() -> TestResult {
		let message = handshake_round();
		let mut probe = StreamProbe::at(SessionPhase::Provisioned);
		probe.limits = TransportLimits { handshake_wire: envelope_len(&message) - 1, ..*probe.limits }.checked()?;

		let refused = probe.write_handshake(message).await;
		let oversize = matches!(refused, Err(TransportError::InvalidMessage));
		assert_eq!((oversize, probe.sent.len()), (true, 0));
		Ok(())
	}

	/// An exchange takes a response as its answer, so a request that arrives
	/// in its place is refused.
	#[tokio::test]
	async fn a_request_envelope_as_an_answer_is_refused() {
		let answer = WireEnvelope::Cleartext(request_with(TestFrame::prioritized()));
		let mut probe = StreamProbe::reading(SessionPhase::Cleartext, answer);

		let refused = probe.perform_emit_cycle(TestFrame::prioritized()).await;
		assert!(matches!(refused, Err(TransportError::InvalidMessage)));
	}

	/// A request around `frame`.
	fn request_with(frame: Frame) -> TransportEnvelope {
		TransportEnvelope::Request(RequestPackage::new(frame))
	}

	/// A response of status `Ok` around `frame`, when one is given.
	fn response_with(frame: Option<Frame>) -> TransportEnvelope {
		TransportEnvelope::Response(ResponsePackage::new(TransitStatus::Ok, frame))
	}

	/// The encoding of the envelope that `carry` builds around the prioritized
	/// test frame, with the version of that frame forged to V0, which forbids
	/// the priority the frame keeps.
	fn forged_as_v0(carry: impl FnOnce(Frame) -> TransportEnvelope) -> Vec<u8> {
		let frame = TestFrame::prioritized();
		let envelope = carry(frame.clone());
		TestFrame::forge_version(&envelope, &frame, Version::V0)
	}

	/// The encoding of `envelope`.
	fn encoded(envelope: TransportEnvelope) -> Vec<u8> {
		crate::encode(&envelope).expect("a test envelope encodes")
	}

	/// The decode of an envelope at ingress.
	type Ingress = TransportResult<TransportEnvelope>;

	/// Whether `decoded` is the refusal of a frame that holds a field its
	/// version forbids.
	fn is_refused_by_its_version(decoded: &Ingress) -> bool {
		let refusal = ErrorKind::Value { tag: Tag::Sequence };
		matches!(decoded, Err(TransportError::DerError(error)) if error.kind() == refusal)
	}

	/// An encoding and the test of its decode at ingress.
	type IngressCase = (Vec<u8>, fn(&Ingress) -> bool);

	// Ingress admits a frame that holds the fields its version allows, and
	// refuses a frame that holds a field its version forbids.
	crate::tb_cases! {
		fn decode_ingress_refuses_a_field_the_frame_version_forbids((bytes, decoded_as): IngressCase) {
			let decoded = <DecodeProbe as MessageIO>::decode_envelope(&bytes);
			assert!(decoded_as(&decoded));
		}
		cases {
			request_v0_with_priority => (forged_as_v0(request_with), is_refused_by_its_version),
			request_v2_with_priority => (
				encoded(request_with(TestFrame::prioritized())),
				|decoded| matches!(decoded, Ok(TransportEnvelope::Request(_))),
			),
			response_v0_with_priority => (forged_as_v0(|frame| response_with(Some(frame))), is_refused_by_its_version),
			response_without_frame => (
				encoded(response_with(None)),
				|decoded| matches!(decoded, Ok(TransportEnvelope::Response(_))),
			),
		}
	}
}
