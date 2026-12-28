//! The DER data structures of the transport-layer envelopes.

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(feature = "transport-multiplex")]
use core::str::FromStr;

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(all(not(feature = "std"), feature = "transport-multiplex"))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::sync::Arc;

use crate::asn1::Frame;
use crate::crypto::aead::RecvCipher;
use crate::der::{
	Choice, Decode, Encode, EncodeValue, ErrorKind, Header, Length, Reader, Result as DerResult, SliceReader, Tag,
	TagNumber, Tagged, Writer,
};
#[cfg(feature = "transport-multiplex")]
use crate::error::UnknownName;
use crate::policy::TransitStatus;
use crate::transport::error::{ArrivalCause, TransportError, TransportFailure};
use crate::transport::TransportResult;
#[cfg(feature = "transport-multiplex")]
use crate::wire::wire_sequence;
use crate::Beamable;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::handshake::HandshakeMessage;

#[cfg(feature = "transport-multiplex")]
mod multiplex {
	pub use crate::cms::signed_data::SignerInfo;
	pub use crate::constants::DEFAULT_HOP_BUDGET;
	pub use crate::crypto::sign::Signed;
	pub use crate::der::asn1::OctetString;
	pub use crate::der::Enumerated;
	pub use crate::der::Sequence;
	pub use crate::der::{DecodeValue, FixedTag};
	pub use crate::urn::Urn;
}

#[cfg(feature = "transport-multiplex")]
use multiplex::*;

use crate::cms::content_info::ContentInfo;
use crate::cms::signed_data::SignedData;
use crate::crypto::cms::AuthEnvelopedData;
use crate::transport::wire_der::WireDer;

/// A request package that carries the message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestPackage {
	pub(crate) message: Arc<Frame>,
}

impl RequestPackage {
	/// A request that carries `message`.
	pub fn new(message: Frame) -> Self {
		Self { message: Arc::new(message) }
	}

	/// The request frame, shared so a reader takes a handle rather than a copy.
	pub fn message(&self) -> &Arc<Frame> {
		&self.message
	}
}

impl EncodeValue for RequestPackage {
	fn value_len(&self) -> DerResult<Length> {
		self.message.as_ref().encoded_len()
	}

	fn encode_value(&self, writer: &mut impl Writer) -> DerResult<()> {
		self.message.as_ref().encode(writer)
	}
}

impl Tagged for RequestPackage {
	fn tag(&self) -> Tag {
		Tag::Sequence
	}
}

impl<'a> Decode<'a> for RequestPackage {
	fn decode<R: Reader<'a>>(reader: &mut R) -> DerResult<Self> {
		reader.sequence(|reader| {
			let frame = Frame::decode(reader)?;
			Ok(Self { message: Arc::new(frame) })
		})
	}
}

/// A response package that carries a status and an optional message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResponsePackage {
	pub(crate) status: TransitStatus,
	pub(crate) message: Option<Arc<Frame>>,
}

impl ResponsePackage {
	/// The result that this response hands its caller.
	///
	/// A non-[`TransitStatus::Ok`] status is the error, so a caller reads the
	/// frame only where the responder reported success. The frame moves out of
	/// its `Arc` where this is the last holder, and copies only where another
	/// holder on the inbound path shares it.
	///
	/// # Errors
	///
	/// - [`TransportError`] -- the responder reported a status other than [`TransitStatus::Ok`].
	#[cfg(all(
		feature = "transport-multiplex",
		any(feature = "tokio", feature = "async-transport")
	))]
	pub(crate) fn resolve(self) -> Result<Option<Frame>, TransportError> {
		match self.status {
			TransitStatus::Ok => Ok(self
				.message
				.map(|frame| Arc::try_unwrap(frame).unwrap_or_else(|shared| (*shared).clone()))),
			status => Err(TransportError::from(status)),
		}
	}

	/// A response with `status` and the optional `message`.
	pub fn new(status: TransitStatus, message: Option<Frame>) -> Self {
		Self { status, message: message.map(Arc::new) }
	}

	/// The status the responder reported.
	pub fn status(&self) -> TransitStatus {
		self.status
	}

	/// The response frame, present when the responder sent one.
	pub fn message(&self) -> Option<&Arc<Frame>> {
		self.message.as_ref()
	}
}

impl EncodeValue for ResponsePackage {
	fn value_len(&self) -> DerResult<Length> {
		let message_len = match &self.message {
			Some(arc) => arc.as_ref().encoded_len()?,
			None => Length::ZERO,
		};
		[self.status.encoded_len()?, message_len]
			.into_iter()
			.try_fold(Length::ZERO, |acc, len| acc + len)
	}

	fn encode_value(&self, writer: &mut impl Writer) -> DerResult<()> {
		self.status.encode(writer)?;
		if let Some(arc) = &self.message {
			arc.as_ref().encode(writer)?;
		}

		Ok(())
	}
}

impl Tagged for ResponsePackage {
	fn tag(&self) -> Tag {
		Tag::Sequence
	}
}

impl<'a> Decode<'a> for ResponsePackage {
	fn decode<R: Reader<'a>>(reader: &mut R) -> DerResult<Self> {
		reader.sequence(|reader| {
			let status = TransitStatus::decode(reader)?;
			let message: Option<Frame> = Option::<Frame>::decode(reader)?;
			Ok(Self { status, message: message.map(Arc::new) })
		})
	}
}

/// The first u32 code that applications own in the multiplexing reason-code
/// space.
///
/// The TightBeam protocol reserves the codes below the floor. HTTP/2 error
/// codes and QUIC application-close codes set the precedent.
///
/// # Sources
///
/// - [RFC 9113 § 7](https://datatracker.ietf.org/doc/html/rfc9113#section-7)
/// - [RFC 9000 § 20.2](https://datatracker.ietf.org/doc/html/rfc9000#section-20.2)
#[cfg(feature = "transport-multiplex")]
pub const MUX_APPLICATION_CODE_FLOOR: u32 = 0x1000;

/// The reason an endpoint cancels a single stream
/// ([RFC 9113 § 6.4][rfc9113-6.4]).
///
/// The u32 code space is open:
///
/// - A known TB-reserved code decodes to its named variant.
/// - Every other code round-trips through [`CancelReason::Application`], so an
///   unknown code leaves the connection open.
/// - `Application(code)` with a TB-reserved `code` canonicalizes to the named variant on decode.
///
/// [rfc9113-6.4]: https://datatracker.ietf.org/doc/html/rfc9113#section-6.4
#[cfg(feature = "transport-multiplex")]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
	/// A party withdrew the stream: the requester its interest in the
	/// response, or a responder a reply that its drain cannot finish. The
	/// request may have run.
	#[default]
	Cancelled,
	/// The per-stream deadline elapsed before a response arrived.
	Timeout,
	/// The responder refused to process the stream.
	Rejected,
	/// An application-defined code at or above
	/// [`MUX_APPLICATION_CODE_FLOOR`], or a TB code newer than this build.
	Application(u32),
}

#[cfg(feature = "transport-multiplex")]
impl From<CancelReason> for u32 {
	fn from(reason: CancelReason) -> u32 {
		match reason {
			CancelReason::Cancelled => 0,
			CancelReason::Timeout => 1,
			CancelReason::Rejected => 2,
			CancelReason::Application(code) => code,
		}
	}
}

#[cfg(feature = "transport-multiplex")]
impl From<u32> for CancelReason {
	fn from(code: u32) -> Self {
		match code {
			0 => Self::Cancelled,
			1 => Self::Timeout,
			2 => Self::Rejected,
			code => Self::Application(code),
		}
	}
}

/// The reason the connection shuts down
/// ([RFC 9113 § 6.8][rfc9113-6.8]).
///
/// The open u32 code space follows the rules of [`CancelReason`].
///
/// [rfc9113-6.8]: https://datatracker.ietf.org/doc/html/rfc9113#section-6.8
#[cfg(feature = "transport-multiplex")]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoAwayReason {
	/// The sender initiated an orderly shutdown.
	#[default]
	Shutdown,
	/// The peer violated the multiplexing protocol.
	ProtocolError,
	/// The peer exceeded the cancel budget. This is the ENHANCE_YOUR_CALM code
	/// of [RFC 9113 § 7][rfc9113-7], and it hardens against CVE-2023-44487.
	///
	/// [rfc9113-7]: https://datatracker.ietf.org/doc/html/rfc9113#section-7
	EnhanceYourCalm,
	/// The session budget is spent down to the drain headroom. The epoch's
	/// negotiated data volume is exhausted, and the sender drains.
	BudgetExhausted,
	/// The settlement or the approval of a renewed session receipt was refused
	/// with a tightbeam code, one below [`MUX_APPLICATION_CODE_FLOOR`]. A code
	/// at or above the floor drains as [`Self::Application`] instead.
	SettlementFailed,
	/// An application-defined code at or above
	/// [`MUX_APPLICATION_CODE_FLOOR`], or a TB code newer than this build.
	Application(u32),
}

#[cfg(feature = "transport-multiplex")]
impl GoAwayReason {
	/// The stable kebab-case name for audit labels.
	///
	/// Application codes share one label and stay distinguishable by their
	/// numeric code.
	pub fn as_str(&self) -> &'static str {
		match self {
			Self::Shutdown => "shutdown",
			Self::ProtocolError => "protocol-error",
			Self::EnhanceYourCalm => "enhance-your-calm",
			Self::BudgetExhausted => "budget-exhausted",
			Self::SettlementFailed => "settlement-failed",
			Self::Application(_) => "application",
		}
	}
}

#[cfg(feature = "transport-multiplex")]
impl FromStr for GoAwayReason {
	type Err = UnknownName;

	/// Read a name that [`GoAwayReason::as_str`] writes.
	///
	/// [`GoAwayReason::Application`] shares one name across its codes, so its
	/// name reads as no reason.
	///
	/// # Errors
	///
	/// - [`UnknownName`] -- `name` is `application`, or no variant carries it.
	fn from_str(name: &str) -> Result<Self, Self::Err> {
		let is_named = |reason: &Self| !matches!(reason, Self::Application(_));
		let reasons = (0..MUX_APPLICATION_CODE_FLOOR).map(Self::from);
		let mut named = reasons.filter(is_named);

		named.find(|reason| reason.as_str() == name).ok_or(UnknownName)
	}
}

#[cfg(feature = "transport-multiplex")]
impl From<GoAwayReason> for u32 {
	fn from(reason: GoAwayReason) -> u32 {
		match reason {
			GoAwayReason::Shutdown => 0,
			GoAwayReason::ProtocolError => 1,
			GoAwayReason::EnhanceYourCalm => 2,
			GoAwayReason::BudgetExhausted => 3,
			GoAwayReason::SettlementFailed => 4,
			GoAwayReason::Application(code) => code,
		}
	}
}

#[cfg(feature = "transport-multiplex")]
impl From<u32> for GoAwayReason {
	fn from(code: u32) -> Self {
		match code {
			0 => Self::Shutdown,
			1 => Self::ProtocolError,
			2 => Self::EnhanceYourCalm,
			3 => Self::BudgetExhausted,
			4 => Self::SettlementFailed,
			code => Self::Application(code),
		}
	}
}

/// Chunk-bearing stream packages share one DER shape, and only the CHOICE
/// tag on [`MuxEnvelope`] tells them apart.
#[cfg(feature = "transport-multiplex")]
macro_rules! mux_chunk_package {
	($(#[$outer:meta])* $name:ident, last: $last_doc:literal) => {
		$(#[$outer])*
		#[derive(Sequence, Debug, Clone, PartialEq, Eq)]
		pub struct $name {
			pub(crate) stream_id: u32,
			pub(crate) last: bool,
			pub(crate) payload: OctetString,
		}

		impl $name {
			/// Builds a chunk package.
			///
			/// # Errors
			///
			/// - [`der::Error`] -- `payload` is longer than the DER length cap.
			pub fn new(stream_id: u32, last: bool, payload: impl Into<Vec<u8>>) -> DerResult<Self> {
				let payload = OctetString::new(payload)?;
				Ok(Self { stream_id, last, payload })
			}

			/// The stream this chunk belongs to.
			pub fn stream_id(&self) -> u32 {
				self.stream_id
			}

			#[doc = $last_doc]
			pub fn last(&self) -> bool {
				self.last
			}

			/// The chunk payload bytes.
			pub fn payload(&self) -> &[u8] {
				self.payload.as_bytes()
			}
		}
	};
}

/// The interaction shape of a mux stream, which the opening call stamps on the
/// Open record.
///
/// It tells the responder whether the body reassembles into one [`Frame`] and
/// which reply shape the initiator awaits, so dispatch reads the shape from
/// the record.
#[cfg(feature = "transport-multiplex")]
#[derive(Enumerated, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxStreamKind {
	/// The body reassembles into one frame, and the reply is a unary `End`.
	#[default]
	Unary = 0,
	/// The responder consumes the body incrementally, and the reply is a
	/// unary `End`.
	Streaming = 1,
	/// The responder consumes the body incrementally, and the reply streams
	/// back as `Data*` records ahead of the trailer that closes the stream.
	Duplex = 2,
}

/// The record that opens a stream and carries its first payload chunk
/// inline.
///
/// All streams share one grammar ([RFC 9113 § 8.1][rfc9113-8.1]):
///
/// ```text
/// initiator:  Open(kind, last?)  Data(...)*  Data(last)
/// responder:  Data(...)*         End(status, payload?)
/// either:     Cancel(code)       Credit(limit)
/// ```
///
/// - A unary request whose frame fits one chunk is a single `Open(last = true)` record.
/// - Chunks concatenate in arrival order into the message frame DER. The
///   ordered AEAD channel and its strict counter already prove order
///   and completeness, so chunks carry no sequence numbers.
/// - Stream correlation metadata travels inside the encrypted envelope payload.
///
/// [rfc9113-8.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.1
#[cfg(feature = "transport-multiplex")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxOpenPackage {
	pub(crate) stream_id: u32,
	pub(crate) last: bool,
	pub(crate) kind: MuxStreamKind,
	pub(crate) payload: OctetString,
	/// The optional grpc-style route (`:path`) that selects the responder's
	/// dispatch target. It is absent for a local stream whose address is
	/// already resolved, and present when a gateway must route or splice the
	/// open by servlet type.
	pub(crate) target: Option<Urn<'static>>,
	/// The relay budget, with the same contract as the unary `hops_remaining`
	/// field.
	///
	/// - The value is the gateway forwards left to the stream, and each hop decrements it.
	/// - The origin stamps the [`DEFAULT_HOP_BUDGET`] sentinel, and every
	///   gateway clamps to its own `max_hops`.
	/// - A gateway serves a `0` open locally and never re-forwards it.
	/// - DER omits the field on the common origin open, and the decoder refuses
	///   a present field that holds the default.
	pub(crate) hops_remaining: u8,
}

#[cfg(feature = "transport-multiplex")]
wire_sequence!(MuxOpenPackage {
	stream_id: plain,
	last: plain,
	kind: plain,
	payload: plain,
	target: plain,
	hops_remaining: default(DEFAULT_HOP_BUDGET),
});

#[cfg(feature = "transport-multiplex")]
impl MuxOpenPackage {
	/// Builds an unrouted open with the origin hop budget.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `payload` is longer than the DER length cap.
	pub fn new(stream_id: u32, last: bool, kind: MuxStreamKind, payload: impl Into<Vec<u8>>) -> DerResult<Self> {
		let payload = OctetString::new(payload)?;
		Ok(Self { stream_id, last, kind, payload, target: None, hops_remaining: DEFAULT_HOP_BUDGET })
	}

	/// Stamps a grpc-style route and a relay budget on this open.
	///
	/// A `None` target with the default budget reproduces an unrouted local
	/// open, so the routed and unrouted paths share one DER shape.
	pub fn with_route(mut self, target: Option<Urn<'static>>, hops_remaining: u8) -> Self {
		self.target = target;
		self.hops_remaining = hops_remaining;
		self
	}

	/// The stream this open allocates.
	pub fn stream_id(&self) -> u32 {
		self.stream_id
	}

	/// Whether this is the initiator's final chunk on the stream.
	pub fn last(&self) -> bool {
		self.last
	}

	/// The stream's interaction shape, which the call that opens it stamps.
	pub fn kind(&self) -> MuxStreamKind {
		self.kind
	}

	/// The first chunk of the initiator's payload.
	pub fn payload(&self) -> &[u8] {
		self.payload.as_bytes()
	}

	/// The grpc-style route that selects the responder's dispatch target, or
	/// `None` for an already-resolved local stream.
	pub fn target(&self) -> Option<&Urn<'static>> {
		self.target.as_ref()
	}

	/// The relay budget left on this open: the gateway forwards it may spend.
	/// A gateway serves a `0` open locally and never re-forwards it.
	pub fn hops_remaining(&self) -> u8 {
		self.hops_remaining
	}
}

#[cfg(feature = "transport-multiplex")]
mux_chunk_package! {
	/// A continuation chunk on an open stream, in either direction.
	///
	/// See [`MuxOpenPackage`] for the stream grammar.
	MuxDataPackage,
	last: "Whether this is the sender's final chunk on the stream."
}

/// The responder trailer that ends a stream, with the status and the final
/// payload chunk inline.
///
/// A unary response whose frame fits one chunk is a single `End` record. An
/// empty payload after zero `Data` chunks means a message-less response. A
/// frame encodes to at least one byte, so emptiness is unambiguous. See
/// [`MuxOpenPackage`] for the stream grammar.
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, PartialEq, Eq)]
pub struct MuxEndPackage {
	pub(crate) stream_id: u32,
	pub(crate) status: TransitStatus,
	pub(crate) payload: OctetString,
}

#[cfg(feature = "transport-multiplex")]
impl MuxEndPackage {
	/// Builds a trailer with `status` and the final `payload` chunk.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `payload` is longer than the DER length cap.
	pub fn new(stream_id: u32, status: TransitStatus, payload: impl Into<Vec<u8>>) -> DerResult<Self> {
		let payload = OctetString::new(payload)?;
		Ok(Self { stream_id, status, payload })
	}

	/// The stream this trailer ends.
	pub fn stream_id(&self) -> u32 {
		self.stream_id
	}

	/// The status the responder reported for the stream.
	pub fn status(&self) -> TransitStatus {
		self.status
	}

	/// The final payload chunk, which is empty for a message-less response.
	pub fn payload(&self) -> &[u8] {
		self.payload.as_bytes()
	}
}

/// A grant of absolute cumulative chunk credit on a stream, as QUIC
/// MAX_STREAM_DATA grants it ([RFC 9000 § 4.1][rfc9000-4.1]).
///
/// `limit` is the absolute total chunk count that the sender may have emitted
/// on the stream. Grants are idempotent and monotonic, so the flow-control
/// ledger stays correct under duplicated or reordered grants.
///
/// [rfc9000-4.1]: https://datatracker.ietf.org/doc/html/rfc9000#section-4.1
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxCreditPackage {
	pub(crate) stream_id: u32,
	pub(crate) limit: u64,
}

#[cfg(feature = "transport-multiplex")]
impl MuxCreditPackage {
	/// A grant that raises the chunk credit on `stream_id` to `limit`.
	pub fn new(stream_id: u32, limit: u64) -> Self {
		Self { stream_id, limit }
	}

	/// The stream the grant applies to.
	pub fn stream_id(&self) -> u32 {
		self.stream_id
	}

	/// The absolute total chunk count the sender may have emitted on the
	/// stream.
	pub fn limit(&self) -> u64 {
		self.limit
	}
}

/// The cancel of a single in-flight stream, which leaves the connection open.
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxCancelPackage {
	pub(crate) stream_id: u32,
	pub(crate) code: u32,
}

#[cfg(feature = "transport-multiplex")]
impl MuxCancelPackage {
	/// A cancel of `stream_id` for `reason`.
	pub fn new(stream_id: u32, reason: impl Into<u32>) -> Self {
		Self { stream_id, code: reason.into() }
	}

	/// The stream to cancel.
	pub fn stream_id(&self) -> u32 {
		self.stream_id
	}

	/// Why the sender cancelled the stream.
	pub fn reason(&self) -> CancelReason {
		CancelReason::from(self.code)
	}
}

/// A connection-level liveness probe ([RFC 9113 § 6.7][rfc9113-6.7]).
///
/// `opaque` is an initiator-chosen correlation value that the ack echoes
/// unchanged. A ping ends at the connection's reader, ahead of every stream
/// and the application handler, so pings keep idle connections alive through
/// intermediaries.
///
/// [rfc9113-6.7]: https://datatracker.ietf.org/doc/html/rfc9113#section-6.7
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxPingPackage {
	pub(crate) ack: bool,
	pub(crate) opaque: u64,
}

#[cfg(feature = "transport-multiplex")]
impl MuxPingPackage {
	/// A probe that carries `opaque`, or its answer when `ack` is true.
	pub fn new(ack: bool, opaque: u64) -> Self {
		Self { ack, opaque }
	}

	/// Whether this ping answers a peer probe.
	pub fn ack(&self) -> bool {
		self.ack
	}

	/// The correlation value that the probe initiator chose.
	pub fn opaque(&self) -> u64 {
		self.opaque
	}
}

/// An orderly connection shutdown.
///
/// Streams at or below `last_stream_id` drain to completion, and the
/// receiver refuses newer streams.
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoAwayPackage {
	pub(crate) last_stream_id: u32,
	pub(crate) code: u32,
}

#[cfg(feature = "transport-multiplex")]
impl GoAwayPackage {
	/// A shutdown that drains the streams up to `last_stream_id`, for
	/// `reason`.
	pub fn new(last_stream_id: u32, reason: impl Into<u32>) -> Self {
		Self { last_stream_id, code: reason.into() }
	}

	/// The highest stream id that drains to completion.
	pub fn last_stream_id(&self) -> u32 {
		self.last_stream_id
	}

	/// Why the sender shuts the connection down.
	pub fn reason(&self) -> GoAwayReason {
		GoAwayReason::from(self.code)
	}
}

/// The first rekey leg, client to server, which carries the client
/// randomness and the client's rekey ephemeral public key.
///
/// The renewal follows [RFC 9846 § 4.7.3][rfc9846-4.7.3] with an explicit
/// three-leg exchange, and each renewal runs a fresh agreement between the
/// two ephemerals.
///
/// [rfc9846-4.7.3]: https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, PartialEq, Eq)]
pub struct MuxRekeyRequestPackage {
	pub(crate) client_random: OctetString,
	pub(crate) client_ephemeral: OctetString,
}

#[cfg(feature = "transport-multiplex")]
impl MuxRekeyRequestPackage {
	/// Builds a request that carries `client_random` and `client_share`, the
	/// octets of the client's rekey share of the negotiated key exchange: a
	/// compressed SEC 1 point for the house exchange.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `client_random` or `client_share` is longer than the DER length cap.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::exchange::{Ecdhe, KeyExchange, KeyShare};
	/// use tightbeam::crypto::k256::Secp256k1;
	/// use tightbeam::random::OsRng;
	/// use tightbeam::transport::envelopes::MuxRekeyRequestPackage;
	///
	/// let (_pending, share) = Ecdhe::<Secp256k1>::offer(&mut OsRng);
	/// let request = MuxRekeyRequestPackage::new([0x01; 32], share.to_octets())?;
	///
	/// // The request carries the octets of the share, a compressed point.
	/// let carried = request.client_ephemeral();
	/// assert_eq!(carried, share.to_octets().as_slice());
	/// assert!(matches!(carried.first(), Some(0x02 | 0x03)));
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn new(client_random: impl Into<Vec<u8>>, client_share: impl AsRef<[u8]>) -> DerResult<Self> {
		let client_random = OctetString::new(client_random)?;
		let client_ephemeral = OctetString::new(client_share.as_ref())?;
		Ok(Self { client_random, client_ephemeral })
	}

	/// The client randomness that opens the renewal.
	pub fn client_random(&self) -> &[u8] {
		self.client_random.as_bytes()
	}

	/// The octets of the client's rekey share: a compressed SEC 1 point for
	/// the house exchange.
	pub fn client_ephemeral(&self) -> &[u8] {
		self.client_ephemeral.as_bytes()
	}
}

/// The second rekey leg, server to client. It carries the server randomness,
/// the server's rekey ephemeral, and the server-signed epoch receipt.
///
/// `epoch_receipt` is DER-optional for a future keys-only renewal in the TLS
/// KeyUpdate shape ([RFC 9846 § 4.7.3][rfc9846-4.7.3]). A receipt is required
/// if and only if budgets are present, so its absence on a budget-bearing
/// session is a protocol violation.
///
/// [rfc9846-4.7.3]: https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, PartialEq)]
pub struct MuxRekeyResponsePackage {
	pub(crate) server_random: OctetString,
	pub(crate) server_ephemeral: OctetString,
	pub(crate) epoch_receipt: Option<Box<Signed<SignedData>>>,
}

#[cfg(feature = "transport-multiplex")]
impl MuxRekeyResponsePackage {
	/// Builds a response that carries `server_random`, `server_share`, the
	/// octets of the server's rekey share of the negotiated key exchange (a
	/// compressed SEC 1 point for the house exchange), and the optional
	/// `epoch_receipt`.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `server_random` or `server_share` is longer than the DER length cap.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::exchange::{Ecdhe, KeyExchange, KeyShare};
	/// use tightbeam::crypto::k256::Secp256k1;
	/// use tightbeam::random::OsRng;
	/// use tightbeam::transport::envelopes::MuxRekeyResponsePackage;
	///
	/// let (_pending, offer) = Ecdhe::<Secp256k1>::offer(&mut OsRng);
	/// let (share, _secret) = Ecdhe::<Secp256k1>::respond(&offer, &mut OsRng)?;
	/// let response = MuxRekeyResponsePackage::new([2; 32], share.to_octets(), None)?;
	///
	/// // The response carries the octets of the share, a compressed point.
	/// let carried = response.server_ephemeral();
	/// assert_eq!(carried, share.to_octets().as_slice());
	/// assert!(matches!(carried.first(), Some(0x02 | 0x03)));
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn new(
		server_random: impl Into<Vec<u8>>,
		server_share: impl AsRef<[u8]>,
		epoch_receipt: Option<Signed<SignedData>>,
	) -> DerResult<Self> {
		let server_random = OctetString::new(server_random)?;
		let server_ephemeral = OctetString::new(server_share.as_ref())?;
		let epoch_receipt = epoch_receipt.map(Box::new);
		Ok(Self { server_random, server_ephemeral, epoch_receipt })
	}

	/// The server randomness for the renewal.
	pub fn server_random(&self) -> &[u8] {
		self.server_random.as_bytes()
	}

	/// The octets of the server's rekey share: a compressed SEC 1 point for
	/// the house exchange.
	pub fn server_ephemeral(&self) -> &[u8] {
		self.server_ephemeral.as_bytes()
	}

	/// The server-signed epoch receipt, which a budget-bearing session
	/// requires.
	pub fn epoch_receipt(&self) -> Option<&Signed<SignedData>> {
		self.epoch_receipt.as_deref()
	}
}

/// The third rekey leg, client to server, which carries the client
/// `SignerInfo` that the server appends to complete the dual-signed epoch
/// receipt.
#[cfg(feature = "transport-multiplex")]
#[derive(Sequence, Debug, Clone, PartialEq)]
pub struct MuxRekeyAckPackage {
	pub(crate) countersignature: Option<Box<Signed<SignerInfo>>>,
}

#[cfg(feature = "transport-multiplex")]
impl MuxRekeyAckPackage {
	/// An acknowledgement that carries the client countersignature, if any.
	pub fn new(countersignature: Option<Signed<SignerInfo>>) -> Self {
		Self { countersignature: countersignature.map(Box::new) }
	}

	/// The client `SignerInfo` that completes the dual-signed epoch receipt,
	/// present when the response carried a receipt.
	pub fn countersignature(&self) -> Option<&Signed<SignerInfo>> {
		self.countersignature.as_deref()
	}
}

/// The server-to-client key-switch marker that closes a rekey exchange.
///
/// It means the server settled the epoch receipt and switched its send
/// cipher. It encodes as an empty SEQUENCE, which the derive macro cannot
/// produce, so this file implements the DER traits directly.
#[cfg(feature = "transport-multiplex")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxRekeyDonePackage {}

#[cfg(feature = "transport-multiplex")]
impl EncodeValue for MuxRekeyDonePackage {
	fn value_len(&self) -> DerResult<Length> {
		Ok(Length::ZERO)
	}

	fn encode_value(&self, _writer: &mut impl Writer) -> DerResult<()> {
		Ok(())
	}
}

/// The package is an empty `SEQUENCE`, so the decoder refuses a length past
/// zero (X.690 § 8.1.3).
#[cfg(feature = "transport-multiplex")]
impl<'a> DecodeValue<'a> for MuxRekeyDonePackage {
	fn decode_value<R: Reader<'a>>(_reader: &mut R, header: Header) -> DerResult<Self> {
		if header.length != Length::ZERO {
			return Err(Tag::Sequence.length_error());
		}
		Ok(Self {})
	}
}

#[cfg(feature = "transport-multiplex")]
impl FixedTag for MuxRekeyDonePackage {
	const TAG: Tag = Tag::Sequence;
}

/// Every multiplexing message, nested under one [`TransportEnvelope`] arm.
///
/// The one arm lets the mux plane evolve while the top-level envelope grammar
/// stays fixed, and only mux code matches a mux variant.
#[cfg(feature = "transport-multiplex")]
#[derive(Choice, Clone, Debug, PartialEq)]
pub enum MuxEnvelope {
	/// Opens a stream and carries its first chunk.
	#[asn1(context_specific = "0", constructed = "true")]
	Open(MuxOpenPackage),
	/// A continuation chunk on an open stream.
	#[asn1(context_specific = "1", constructed = "true")]
	Data(MuxDataPackage),
	/// The responder trailer that ends a stream.
	#[asn1(context_specific = "2", constructed = "true")]
	End(MuxEndPackage),
	/// A grant of chunk credit on a stream.
	#[asn1(context_specific = "3", constructed = "true")]
	Credit(MuxCreditPackage),
	/// Cancels one stream and leaves the connection open.
	#[asn1(context_specific = "4", constructed = "true")]
	Cancel(MuxCancelPackage),
	/// Starts an orderly connection shutdown.
	#[asn1(context_specific = "5", constructed = "true")]
	GoAway(GoAwayPackage),
	/// A liveness probe or its answer.
	#[asn1(context_specific = "6", constructed = "true")]
	Ping(MuxPingPackage),
	/// The first rekey leg, client to server.
	#[asn1(context_specific = "7", constructed = "true")]
	RekeyRequest(MuxRekeyRequestPackage),
	/// The second rekey leg, server to client.
	#[asn1(context_specific = "8", constructed = "true")]
	RekeyResponse(MuxRekeyResponsePackage),
	/// The third rekey leg, client to server.
	#[asn1(context_specific = "9", constructed = "true")]
	RekeyAck(MuxRekeyAckPackage),
	/// The server marker that closes a rekey exchange.
	#[asn1(context_specific = "10", constructed = "true")]
	RekeyDone(MuxRekeyDonePackage),
}

/// The transport envelope that wraps every message at the transport layer.
///
/// The transport handles it internally, so it stays transparent to users.
#[derive(Beamable, Choice, Clone, Debug, PartialEq)]
pub enum TransportEnvelope {
	/// A single-flight request.
	#[asn1(context_specific = "0", constructed = "true")]
	Request(RequestPackage),
	/// The response to a single-flight request.
	#[asn1(context_specific = "1", constructed = "true")]
	Response(ResponsePackage),
	// Tags 2, 5, and 6 stay reserved, in that order, for the `EnvelopedData`
	// and `EncryptedData` containers and the HPKE key exchange that archived
	// captures hold, so a capture never decodes a stale meaning.
	/// A signed handshake container, kept with the bytes that carried it.
	#[asn1(context_specific = "3", constructed = "true")]
	SignedData(Box<WireDer<SignedData>>),
	/// An authenticated-enveloped handshake container, kept with the bytes
	/// that carried it.
	#[asn1(context_specific = "7", constructed = "true")]
	AuthEnvelopedData(Box<WireDer<AuthEnvelopedData>>),
	/// A `ContentInfo` of type `id-data`, the HPKE hello, kept with the bytes
	/// that carried it.
	#[asn1(context_specific = "8", constructed = "true")]
	Data(Box<WireDer<ContentInfo>>),
	/// A multiplexing message.
	#[cfg(feature = "transport-multiplex")]
	#[asn1(context_specific = "4", constructed = "true")]
	Mux(MuxEnvelope),
}

/// The `[0]` tag of a cleartext wire envelope, which tags its transport
/// envelope explicitly.
const CLEARTEXT_TAG: Tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N0 };

/// The `[1]` tag of an encrypted wire envelope, which tags its record
/// explicitly.
const RECORD_TAG: Tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N1 };

/// The outermost envelope, in cleartext or in encrypted form: a `CHOICE` of
/// a transport envelope under `[0]` and a record under `[1]`, each tagged
/// explicitly. [`WireEnvelope::arrive`] reads it.
// A wire envelope lives for one encode, so its record stays inline, off the
// heap, on the hot path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum WireEnvelope {
	/// A transport envelope sent in cleartext, as handshake containers and
	/// cleartext endpoints send it.
	Cleartext(TransportEnvelope),
	/// A transport envelope sealed under the session's send cipher, as one
	/// record: an `AuthEnvelopedData` with one `KEKRecipientInfo` under the
	/// direction's key, whose authenticated attributes carry the record's
	/// epoch and sequence number.
	Encrypted(AuthEnvelopedData),
}

/// The explicit tag wraps the arm's own encoding, so the value is that
/// encoding whole.
impl EncodeValue for WireEnvelope {
	fn value_len(&self) -> DerResult<Length> {
		match self {
			Self::Cleartext(envelope) => envelope.encoded_len(),
			Self::Encrypted(record) => record.encoded_len(),
		}
	}

	fn encode_value(&self, writer: &mut impl Writer) -> DerResult<()> {
		match self {
			Self::Cleartext(envelope) => envelope.encode(writer),
			Self::Encrypted(record) => record.encode(writer),
		}
	}
}

/// Each arm names its tag.
impl Tagged for WireEnvelope {
	fn tag(&self) -> Tag {
		match self {
			Self::Cleartext(_) => CLEARTEXT_TAG,
			Self::Encrypted(_) => RECORD_TAG,
		}
	}
}

/// A wire envelope as it arrived: a cleartext envelope decoded, or the record
/// of an encrypted one left in the buffer it arrived in.
pub enum Arrived<'a> {
	/// A transport envelope sent in cleartext.
	Cleartext(TransportEnvelope),
	/// The DER of the record's `AuthEnvelopedData`, a slice of the arrived
	/// buffer that the session's receive cipher opens in place.
	Encrypted(&'a mut [u8]),
}

/// A wire envelope with its outer header read and the contents of its arm
/// left undecoded in the buffer it arrived in.
///
/// The variant is the wire mode the outer tag named, so a reader applies the
/// ceiling and the session phase of that mode before a byte of the contents
/// decodes, from one read of the tag.
pub(crate) enum ArrivingEnvelope<'a> {
	/// The DER of a transport envelope sent in cleartext.
	Cleartext(&'a [u8]),
	/// The DER of the record's `AuthEnvelopedData`, which the session's
	/// receive cipher opens in place.
	Encrypted(&'a mut [u8]),
}

impl<'a> ArrivingEnvelope<'a> {
	/// The wire mode the outer tag named.
	pub(crate) const fn mode(&self) -> WireMode {
		match self {
			Self::Cleartext(_) => WireMode::Cleartext,
			Self::Encrypted(_) => WireMode::Encrypted,
		}
	}

	/// Admits this arrival under `recv`, the receive cipher of the reader, or
	/// `None` for a reader that holds no keys, and returns the DER of the
	/// transport envelope it carries.
	///
	/// - A reader that holds keys admits records alone, and opens each in place.
	/// - A reader that holds no keys admits cleartext alone.
	///
	/// # Errors
	///
	/// - [`TransportError::MissingEncryption`] -- cleartext arrived on a reader that holds keys (CWE-319).
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::EncryptionFailed`] -- a record arrived on a reader
	///   that holds no keys.
	/// - The cause of a record that `recv` refused to open, which [`ArrivalCause::of_open`] names.
	pub(crate) fn admit_under(self, recv: Option<&mut RecvCipher>) -> Result<&'a [u8], ArrivalCause> {
		match (recv, self) {
			(Some(key), Self::Encrypted(record)) => key.open(record).map_err(ArrivalCause::of_open),
			(Some(_), Self::Cleartext(_)) => Err(TransportError::MissingEncryption.into()),
			(None, Self::Cleartext(contents)) => Ok(contents),
			(None, Self::Encrypted(_)) => {
				Err(TransportError::OperationFailed(TransportFailure::EncryptionFailed).into())
			}
		}
	}

	/// Decodes the transport envelope of a cleartext arrival, and keeps the
	/// record of an encrypted one in place.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- the cleartext contents are no transport envelope.
	fn arrive(self) -> DerResult<Arrived<'a>> {
		match self {
			Self::Cleartext(contents) => Ok(Arrived::Cleartext(TransportEnvelope::from_der(contents)?)),
			Self::Encrypted(record) => Ok(Arrived::Encrypted(record)),
		}
	}
}

impl WireEnvelope {
	/// Reads `wire`, the DER of one wire envelope. A cleartext envelope
	/// decodes, and the record of an encrypted one stays in `wire`, so its
	/// content opens in the buffer it arrived in.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `wire` is no wire envelope, or carries bytes past it.
	pub fn arrive(wire: &mut [u8]) -> DerResult<Arrived<'_>> {
		Self::admit(wire)?.arrive()
	}

	/// The octets on the wire of a cleartext envelope whose transport envelope
	/// is `envelope_len` octets: the `[0]` header, then the envelope.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `envelope_len` passes the largest length DER encodes.
	pub(crate) fn cleartext_len(envelope_len: usize) -> DerResult<usize> {
		let envelope_len = Length::try_from(envelope_len)?;
		let header = Header::new(CLEARTEXT_TAG, envelope_len)?;
		let wire_len = (header.encoded_len()? + envelope_len)?;

		usize::try_from(wire_len)
	}

	/// Returns the frame of a cleartext request, which a refused exchange
	/// hands back for its retry. Any other envelope returns `None`, a sealed
	/// request among them, because its frame travels inside the record.
	///
	/// The envelope gives up its handle, so the caller holds the last one.
	pub(crate) fn into_cleartext_request(self) -> Option<Arc<Frame>> {
		match self {
			Self::Cleartext(TransportEnvelope::Request(package)) => Some(package.message),
			Self::Cleartext(_) | Self::Encrypted(_) => None,
		}
	}

	/// Reads the outer header of `wire`, the DER of one wire envelope, and
	/// lends the contents of its arm undecoded.
	///
	/// # Errors
	///
	/// - [`der::Error`] -- `wire` is no wire envelope, carries bytes past it,
	///   or starts with a tag other than either arm's.
	pub(crate) fn admit(wire: &mut (impl AsMut<[u8]> + ?Sized)) -> DerResult<ArrivingEnvelope<'_>> {
		let wire = wire.as_mut();
		let mut reader = SliceReader::new(wire)?;
		let header = Header::decode(&mut reader)?;
		reader.read_slice(header.length)?;
		reader.finish(())?;

		// Both arms tag their value explicitly, so the contents are the
		// envelope or the record, whole.
		let start = usize::try_from(header.encoded_len()?)?;
		let end = start.checked_add(usize::try_from(header.length)?).ok_or(ErrorKind::Overflow)?;
		let contents = wire.get_mut(start..end).ok_or(ErrorKind::Overflow)?;
		match header.tag {
			tag if tag == CLEARTEXT_TAG => Ok(ArrivingEnvelope::Cleartext(contents)),
			tag if tag == RECORD_TAG => Ok(ArrivingEnvelope::Encrypted(contents)),
			tag => Err(tag.value_error()),
		}
	}
}

/// Whether an envelope goes out as cleartext or as encrypted bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireMode {
	/// The sender emits raw `TransportEnvelope` bytes.
	Cleartext,
	/// The sender encrypts the encoded envelope before emission.
	Encrypted,
}

impl From<ResponsePackage> for TransportEnvelope {
	fn from(pkg: ResponsePackage) -> Self {
		Self::Response(pkg)
	}
}

impl From<Frame> for TransportEnvelope {
	fn from(msg: Frame) -> Self {
		Self::Request(RequestPackage { message: Arc::new(msg) })
	}
}

#[cfg(feature = "transport-multiplex")]
impl From<MuxEnvelope> for TransportEnvelope {
	fn from(envelope: MuxEnvelope) -> Self {
		Self::Mux(envelope)
	}
}

#[cfg(feature = "transport-multiplex")]
macro_rules! impl_mux_envelope_from {
	($($package:ty => $variant:ident),+ $(,)?) => {
		$(
			impl From<$package> for MuxEnvelope {
				fn from(pkg: $package) -> Self {
					Self::$variant(pkg)
				}
			}

			impl From<$package> for TransportEnvelope {
				fn from(pkg: $package) -> Self {
					Self::Mux(MuxEnvelope::$variant(pkg))
				}
			}
		)+
	};
}

#[cfg(feature = "transport-multiplex")]
impl_mux_envelope_from! {
	MuxOpenPackage => Open,
	MuxDataPackage => Data,
	MuxEndPackage => End,
	MuxCreditPackage => Credit,
	MuxCancelPackage => Cancel,
	GoAwayPackage => GoAway,
	MuxPingPackage => Ping,
	MuxRekeyRequestPackage => RekeyRequest,
	MuxRekeyResponsePackage => RekeyResponse,
	MuxRekeyAckPackage => RekeyAck,
	MuxRekeyDonePackage => RekeyDone,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl From<HandshakeMessage> for TransportEnvelope {
	fn from(message: HandshakeMessage) -> Self {
		match message {
			HandshakeMessage::SignedData(signed) => Self::SignedData(signed),
			HandshakeMessage::AuthEnvelopedData(enveloped) => Self::AuthEnvelopedData(enveloped),
			HandshakeMessage::Data(data) => Self::Data(data),
		}
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl TryFrom<TransportEnvelope> for HandshakeMessage {
	type Error = TransportError;

	/// Handshake messages travel in one of the three handshake containers, so
	/// this conversion refuses any other envelope on the handshake path.
	fn try_from(envelope: TransportEnvelope) -> Result<Self, Self::Error> {
		match envelope {
			TransportEnvelope::SignedData(signed) => Ok(Self::SignedData(signed)),
			TransportEnvelope::AuthEnvelopedData(enveloped) => Ok(Self::AuthEnvelopedData(enveloped)),
			TransportEnvelope::Data(data) => Ok(Self::Data(data)),
			_ => Err(TransportError::InvalidMessage),
		}
	}
}

impl TransportEnvelope {
	/// Creates a request envelope that carries `msg`.
	pub fn new_request(msg: Frame) -> Self {
		Self::Request(RequestPackage { message: Arc::new(msg) })
	}

	/// Lends the application frame of a single-flight request, or `None` for
	/// an envelope of any other kind.
	pub(crate) fn request_frame(&self) -> Option<&Arc<Frame>> {
		match self {
			Self::Request(package) => Some(&package.message),
			Self::Response(_) => None,
			Self::SignedData(_) | Self::AuthEnvelopedData(_) | Self::Data(_) => None,
			#[cfg(feature = "transport-multiplex")]
			Self::Mux(_) => None,
		}
	}

	/// Returns the application request frame inside a single-flight envelope.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- the envelope is any kind other than a request.
	pub(crate) fn into_request_frame(self) -> TransportResult<Arc<Frame>> {
		match self {
			Self::Request(msg) => Ok(msg.message),
			Self::Response(_) => Err(TransportError::InvalidMessage),
			Self::SignedData(_) | Self::AuthEnvelopedData(_) | Self::Data(_) => Err(TransportError::InvalidMessage),
			#[cfg(feature = "transport-multiplex")]
			Self::Mux(_) => Err(TransportError::InvalidMessage),
		}
	}

	/// Returns the response package of an envelope that answers a
	/// single-flight request.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- the envelope is any kind other
	///   than a response, a request among them.
	pub(crate) fn into_response(self) -> TransportResult<ResponsePackage> {
		match self {
			Self::Response(package) => Ok(package),
			Self::Request(_) => Err(TransportError::InvalidMessage),
			Self::SignedData(_) | Self::AuthEnvelopedData(_) | Self::Data(_) => Err(TransportError::InvalidMessage),
			#[cfg(feature = "transport-multiplex")]
			Self::Mux(_) => Err(TransportError::InvalidMessage),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::asn1::admission::fixtures::{der_refusal, tlv};
	use crate::testing::fixtures::{der_round_trip, TestEnvelope};
	use crate::testing::{TestFrame, TestResult};

	#[cfg(feature = "transport-multiplex")]
	use crate::crypto::exchange::{EcdheShare, KeyShare};
	#[cfg(feature = "transport-multiplex")]
	use crate::crypto::k256::PublicKey;
	#[cfg(feature = "transport-multiplex")]
	use crate::testing::{unhex, TestKey};

	/// A response of `status` that carries a frame of `message` when one is
	/// given.
	fn response(status: TransitStatus, message: Option<&str>) -> ResponsePackage {
		let message = message.map(|message| Arc::new(TestFrame::v0(Some(message), None)));
		ResponsePackage { status, message }
	}

	/// A message of many words.
	// cspell:disable-next-line
	const LOREM: &str = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.";

	// A request package of a frame of each message round-trips whole.
	crate::tb_cases! {
		fn a_request_package_round_trips(message: &str) {
			let original = RequestPackage::new(TestFrame::v0(Some(message), None));
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			short_message => "Hi",
			long_message => LOREM,
			empty_message => "",
			resource_exhausted => "ResourceExhausted",
			unauthenticated => "Unauthenticated",
			not_found => "NotFound",
		}
	}

	// A response package round-trips whole, with its frame or without one.
	crate::tb_cases! {
		fn a_response_package_round_trips(original: ResponsePackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			short_message => response(TransitStatus::Ok, Some("Hi")),
			long_message => response(TransitStatus::Ok, Some(LOREM)),
			empty_message => response(TransitStatus::Ok, Some("")),
			resource_exhausted => response(TransitStatus::ResourceExhausted, None),
			unauthenticated => response(TransitStatus::Unauthenticated, None),
			not_found => response(TransitStatus::NotFound, None),
		}
	}

	/// A request lends the frame it carries, and a response that carries a
	/// frame lends none, so only a request hands a frame back for its retry.
	#[test]
	fn the_request_frame_is_the_frame_of_a_request_alone() {
		let frame = TestFrame::v0(Some("lent"), None);
		let request = TransportEnvelope::new_request(frame.clone());
		let response = TransportEnvelope::Response(ResponsePackage::new(TransitStatus::Ok, Some(frame.clone())));

		let lent = (request.request_frame().map(Arc::as_ref), response.request_frame());
		assert_eq!(lent, (Some(&frame), None));
	}

	/// The DER of `package` with one octet of its length fields raised by one.
	fn with_a_corrupted_length(package: &impl Encode, position: usize) -> Vec<u8> {
		let mut encoded = package.to_der().expect("a test package encodes");
		encoded[position] = encoded[position].wrapping_add(1);
		encoded
	}

	/// A corrupted encoding and the decode refusal of its package type.
	type CorruptedCase = (Vec<u8>, fn(&[u8]) -> Option<ErrorKind>);

	// A package whose length octets a corruption raised is refused at the
	// decode. The octets near the start of an encoding hold the length octets
	// of its nested sequences.
	crate::tb_cases! {
		fn a_corrupted_length_is_refused((encoded, decode): CorruptedCase) {
			assert_eq!(decode(&encoded), Some(ErrorKind::Noncanonical { tag: Tag::Integer }));
		}
		cases {
			request => (
				with_a_corrupted_length(&RequestPackage::new(TestFrame::v0(None, None)), 5),
				|encoded| der_refusal(RequestPackage::from_der(encoded)),
			),
			response => (
				with_a_corrupted_length(&response(TransitStatus::Ok, Some("")), 8),
				|encoded| der_refusal(ResponsePackage::from_der(encoded)),
			),
		}
	}

	#[cfg(feature = "transport-multiplex")]
	fn frame_payload(label: impl AsRef<str>) -> Vec<u8> {
		let frame = TestFrame::v0(Some(label.as_ref()), None);
		frame.to_der().expect("a test frame encodes")
	}

	// A mux open package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_open_package_round_trips(original: MuxOpenPackage) -> TestResult {
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			unary => MuxOpenPackage::new(1, true, MuxStreamKind::Unary, frame_payload("open-unary"))?,
			chunked => MuxOpenPackage::new(3, false, MuxStreamKind::Streaming, frame_payload("open-chunked"))?,
			duplex => MuxOpenPackage::new(5, false, MuxStreamKind::Duplex, frame_payload("open-duplex"))?,
			last_stream_id => MuxOpenPackage::new(u32::MAX, false, MuxStreamKind::Unary, Vec::new())?,
			unrouted_budget => MuxOpenPackage::new(7, false, MuxStreamKind::Unary, Vec::new())?.with_route(None, 3),
		}
	}

	/// An unrouted open carries no target and the origin budget.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn an_unrouted_open_carries_no_target_and_the_origin_budget() -> TestResult {
		let unrouted = MuxOpenPackage::new(9, false, MuxStreamKind::Streaming, frame_payload("open-local"))?;
		assert_eq!((unrouted.target(), unrouted.hops_remaining()), (None, DEFAULT_HOP_BUDGET));
		Ok(())
	}

	/// The grpc-style route with a spent budget survives encoding.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_routed_open_round_trips_its_spent_budget() -> TestResult {
		let target = crate::urn!("tb", "servlet:ledger");
		let unrouted = MuxOpenPackage::new(9, false, MuxStreamKind::Streaming, frame_payload("open-local"))?;
		let routed = unrouted.with_route(Some(target.clone()), 0);

		let decoded = der_round_trip(&routed);
		assert_eq!((decoded.target(), decoded.hops_remaining()), (Some(&target), 0));
		Ok(())
	}

	/// A default open encodes to the exact octets of the unrouted shape: the
	/// stream ID, the last flag, the kind, and the payload. The DER-optional
	/// target and the DEFAULT-budget hops encode to zero octets, so a peer
	/// that knows neither field decodes the open unchanged.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn an_unrouted_open_is_wire_stable() -> TestResult {
		let payload = frame_payload("open-stable");
		let package = MuxOpenPackage::new(11, true, MuxStreamKind::Unary, payload.clone())?;
		let fields = [
			tlv(Tag::Integer, &[11]),
			tlv(Tag::Boolean, &[0xFF]),
			tlv(Tag::Enumerated, &[0x00]),
			tlv(Tag::OctetString, &payload),
		];

		let unrouted = tlv(Tag::Sequence, &fields.concat());
		let encoded = package.to_der()?;
		assert_eq!(encoded, unrouted);
		Ok(())
	}

	/// A routed open encodes its target and its budget after the payload, in
	/// schema order, and decodes back to the same budget.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_routed_open_is_wire_stable() -> TestResult {
		let payload = frame_payload("open-routed");
		let unrouted = MuxOpenPackage::new(11, true, MuxStreamKind::Unary, payload.clone())?;
		let package = unrouted.with_route(Some(crate::urn!("tb", "servlet:ledger")), 3);
		let fields = [
			tlv(Tag::Integer, &[11]),
			tlv(Tag::Boolean, &[0xFF]),
			tlv(Tag::Enumerated, &[0x00]),
			tlv(Tag::OctetString, &payload),
			tlv(Tag::Utf8String, b"urn:tb:servlet:ledger"),
			tlv(Tag::Integer, &[3]),
		];

		let routed = tlv(Tag::Sequence, &fields.concat());
		let encoded = package.to_der()?;
		assert_eq!(encoded, routed);
		assert_eq!(MuxOpenPackage::from_der(&encoded)?.hops_remaining(), 3);
		Ok(())
	}

	/// An open that writes the origin budget as a field is refused as
	/// non-canonical, alone and inside the transport envelope, so the
	/// unrouted open keeps its one encoding.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_present_origin_budget_is_refused_as_noncanonical() {
		let fields = [
			tlv(Tag::Integer, &[11]),
			tlv(Tag::Boolean, &[0xFF]),
			tlv(Tag::Enumerated, &[0x00]),
			tlv(Tag::OctetString, &frame_payload("open-explicit-budget")),
			tlv(Tag::Integer, &[0x00, DEFAULT_HOP_BUDGET]),
		];

		let open = Tag::ContextSpecific { constructed: true, number: TagNumber::N0 };
		let mux = Tag::ContextSpecific { constructed: true, number: TagNumber::N4 };
		let noncanonical = Some(ErrorKind::Noncanonical { tag: Tag::Integer });

		let explicit = tlv(Tag::Sequence, &fields.concat());
		let enveloped = tlv(mux, &tlv(open, &explicit));
		assert_eq!(der_refusal(MuxOpenPackage::from_der(&explicit)), noncanonical);
		assert_eq!(der_refusal(TransportEnvelope::from_der(&enveloped)), noncanonical);
	}

	// A mux data package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_data_package_round_trips(original: MuxDataPackage) -> TestResult {
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			a_chunk => MuxDataPackage::new(1, false, vec![0xAB; 64])?,
			a_last_chunk => MuxDataPackage::new(1, true, vec![0xCD])?,
			an_empty_last_chunk => MuxDataPackage::new(u32::MAX, true, Vec::new())?,
		}
	}

	// A mux end package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_end_package_round_trips(original: MuxEndPackage) -> TestResult {
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			ok => MuxEndPackage::new(1, TransitStatus::Ok, frame_payload("end-unary"))?,
			resource_exhausted => MuxEndPackage::new(3, TransitStatus::ResourceExhausted, Vec::new())?,
			unauthenticated => MuxEndPackage::new(u32::MAX, TransitStatus::Unauthenticated, Vec::new())?,
		}
	}

	// A mux credit package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_credit_package_round_trips(original: MuxCreditPackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			no_credit => MuxCreditPackage::new(1, 0),
			some_credit => MuxCreditPackage::new(3, 4096),
			the_most_credit => MuxCreditPackage::new(u32::MAX, u64::MAX),
		}
	}

	// A mux cancel package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_cancel_package_round_trips(original: MuxCancelPackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			cancelled => MuxCancelPackage::new(1, CancelReason::Cancelled),
			timeout => MuxCancelPackage::new(3, CancelReason::Timeout),
			application => MuxCancelPackage::new(5, CancelReason::Application(MUX_APPLICATION_CODE_FLOOR + 7)),
			rejected => MuxCancelPackage::new(u32::MAX, CancelReason::Rejected),
		}
	}

	// A mux ping package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_ping_package_round_trips(original: MuxPingPackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			first_ping => MuxPingPackage::new(false, 0),
			an_ack => MuxPingPackage::new(true, 1),
			the_last_opaque => MuxPingPackage::new(false, u64::MAX),
		}
	}

	/// A `SignerInfo` the CMS signer made over an epoch receipt body, for
	/// encoding round trips.
	#[cfg(feature = "transport-multiplex")]
	fn sample_signer_info() -> Signed<SignerInfo> {
		use crate::crypto::sign::ecdsa::Secp256k1Signature;
		use crate::crypto::sign::{CmsSigner, SignedContent};
		use crate::oids::SESSION_RECEIPT_CONTENT;
		use crate::testing::{TestIdentity, TestKey};

		let key = TestIdentity::certified(TestKey::insecure_fixed_signing());
		let content = SignedContent::new(SESSION_RECEIPT_CONTENT, b"epoch-receipt-body");
		let signed = CmsSigner::sign_with::<Secp256k1Signature, _>(&key, content);
		signed.expect("the test key signs the sample content")
	}

	/// A single-signer `SignedData` the CMS signer assembled, for encoding
	/// round trips.
	#[cfg(feature = "transport-multiplex")]
	fn sample_signed_data() -> Signed<SignedData> {
		use crate::crypto::sign::{CmsSigner, SignedContent};
		use crate::oids::SESSION_RECEIPT_CONTENT;

		let content = SignedContent::new(SESSION_RECEIPT_CONTENT, b"epoch-receipt-body");
		let signed = CmsSigner::signed_data(content, sample_signer_info(), None);
		signed.expect("the sample signer info signs the sample content")
	}

	/// The generator of secp256k1 (SEC 2 v2.0 §2.4.1), read from its
	/// uncompressed form, as the octets of the house share a rekey leg carries.
	#[cfg(feature = "transport-multiplex")]
	fn secp256k1_generator() -> Vec<u8> {
		let point = PublicKey::from_sec1_bytes(&TestKey::SEC2_SECP256K1_G_UNCOMPRESSED);
		let point = point.expect("the generator of SEC 2 is a point of secp256k1");
		EcdheShare::from(point).to_octets()
	}

	/// The DER of a rekey request of 32 `0x01` octets of randomness and the
	/// secp256k1 generator: a SEQUENCE of two OCTET STRINGs, the second of
	/// which holds the 33-octet compressed point. An independent DER encoding
	/// (Python) gave these octets.
	#[cfg(feature = "transport-multiplex")]
	const SECP256K1_REKEY_REQUEST: &str = "304504200101010101010101010101010101010101010101010101010101010101010101\
		04210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

	/// The DER of a rekey response of 32 `0x02` octets of randomness, the
	/// secp256k1 generator, and no receipt, which an independent DER encoding
	/// (Python) gave.
	#[cfg(feature = "transport-multiplex")]
	const SECP256K1_REKEY_RESPONSE: &str = "304504200202020202020202020202020202020202020202020202020202020202020202\
		04210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

	/// A rekey request of a secp256k1 point carries its compressed form,
	/// whatever form the point came from.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_secp256k1_rekey_request_matches_its_known_answer() -> TestResult {
		let request = MuxRekeyRequestPackage::new([0x01u8; 32], secp256k1_generator())?;
		assert_eq!(request.to_der()?, unhex(SECP256K1_REKEY_REQUEST));
		Ok(())
	}

	/// A rekey response of a secp256k1 point carries its compressed form,
	/// whatever form the point came from.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_secp256k1_rekey_response_matches_its_known_answer() -> TestResult {
		let response = MuxRekeyResponsePackage::new([0x02u8; 32], secp256k1_generator(), None)?;
		assert_eq!(response.to_der()?, unhex(SECP256K1_REKEY_RESPONSE));
		Ok(())
	}

	// A mux rekey request package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_rekey_request_package_round_trips(original: MuxRekeyRequestPackage) -> TestResult
		{
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			zero_randomness => MuxRekeyRequestPackage::new([0u8; 32], secp256k1_generator())?,
			full_randomness => MuxRekeyRequestPackage::new([0xFF; 32], secp256k1_generator())?,
			no_randomness => MuxRekeyRequestPackage::new(Vec::new(), secp256k1_generator())?,
		}
	}

	// A mux rekey response package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_rekey_response_package_round_trips(original: MuxRekeyResponsePackage) -> TestResult
		{
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			with_a_receipt => {
				MuxRekeyResponsePackage::new([7u8; 32], secp256k1_generator(), Some(sample_signed_data()))?
			},
			with_no_receipt => MuxRekeyResponsePackage::new([9u8; 32], secp256k1_generator(), None)?,
		}
	}

	// A mux rekey ack package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_rekey_ack_package_round_trips(original: MuxRekeyAckPackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			with_a_countersignature => MuxRekeyAckPackage::new(Some(sample_signer_info())),
			with_no_countersignature => MuxRekeyAckPackage::new(None),
		}
	}

	/// The done package of a rekey round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_mux_rekey_done_package_round_trips() {
		let original = MuxRekeyDonePackage::default();
		assert_eq!(der_round_trip(&original), original);
	}

	// A GoAway package round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_go_away_package_round_trips(original: GoAwayPackage) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			shutdown => GoAwayPackage::new(0, GoAwayReason::Shutdown),
			protocol_error => GoAwayPackage::new(7, GoAwayReason::ProtocolError),
			enhance_your_calm => GoAwayPackage::new(9, GoAwayReason::EnhanceYourCalm),
			application => GoAwayPackage::new(11, GoAwayReason::Application(MUX_APPLICATION_CODE_FLOOR)),
			budget_exhausted => GoAwayPackage::new(13, GoAwayReason::BudgetExhausted),
			settlement_failed => GoAwayPackage::new(15, GoAwayReason::SettlementFailed),
			last_stream_id => GoAwayPackage::new(u32::MAX, GoAwayReason::Shutdown),
		}
	}

	// A GoAway reason names its label.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_go_away_reason_names_its_label((reason, label): (GoAwayReason, &str)) {
			assert_eq!(reason.as_str(), label);
		}
		cases {
			shutdown => (GoAwayReason::Shutdown, "shutdown"),
			protocol_error => (GoAwayReason::ProtocolError, "protocol-error"),
			enhance_your_calm => (GoAwayReason::EnhanceYourCalm, "enhance-your-calm"),
			budget_exhausted => (GoAwayReason::BudgetExhausted, "budget-exhausted"),
			settlement_failed => (GoAwayReason::SettlementFailed, "settlement-failed"),
			application => (GoAwayReason::Application(MUX_APPLICATION_CODE_FLOOR), "application"),
		}
	}

	// Each case is a known code and its reason. A code past the floor reads
	// as an application reason. A reserved code that no reason names
	// reads as an application reason too.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_cancel_reason_and_its_code_map_both_ways((code, reason): (u32, CancelReason)) {
			assert_eq!(CancelReason::from(code), reason);
			assert_eq!(u32::from(reason), code);
		}
		cases {
			reserved_unknown => (0x0FFF, CancelReason::Application(0x0FFF)),
			cancelled => (0, CancelReason::Cancelled),
			timeout => (1, CancelReason::Timeout),
			rejected => (2, CancelReason::Rejected),
			application => (
				MUX_APPLICATION_CODE_FLOOR + 42,
				CancelReason::Application(MUX_APPLICATION_CODE_FLOOR + 42),
			),
		}
	}

	// Each case is a known code and its reason. A code past the floor reads
	// as an application reason. A reserved code that no reason names
	// reads as an application reason too.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_go_away_reason_and_its_code_map_both_ways((code, reason): (u32, GoAwayReason)) {
			assert_eq!(GoAwayReason::from(code), reason);
			assert_eq!(u32::from(reason), code);
		}
		cases {
			reserved_unknown => (0x0FFF, GoAwayReason::Application(0x0FFF)),
			shutdown => (0, GoAwayReason::Shutdown),
			protocol_error => (1, GoAwayReason::ProtocolError),
			enhance_your_calm => (2, GoAwayReason::EnhanceYourCalm),
			budget_exhausted => (3, GoAwayReason::BudgetExhausted),
			settlement_failed => (4, GoAwayReason::SettlementFailed),
			application => (
				MUX_APPLICATION_CODE_FLOOR + 42,
				GoAwayReason::Application(MUX_APPLICATION_CODE_FLOOR + 42),
			),
		}
	}

	// A mux envelope round-trips whole.
	#[cfg(feature = "transport-multiplex")]
	crate::tb_cases! {
		fn a_mux_envelope_round_trips(original: TransportEnvelope) -> TestResult {
			assert_eq!(der_round_trip(&original), original);
			Ok(())
		}
		cases {
			open => {
				TransportEnvelope::from(MuxOpenPackage::new(1, true, MuxStreamKind::Unary, frame_payload("mux-open"))?)
			},
			data => TransportEnvelope::from(MuxDataPackage::new(1, false, vec![0xEF; 16])?),
			end => TransportEnvelope::from(MuxEndPackage::new(1, TransitStatus::Ok, frame_payload("mux-end"))?),
			credit => TransportEnvelope::from(MuxCreditPackage::new(1, 128)),
			cancel => TransportEnvelope::from(MuxCancelPackage::new(5, CancelReason::Cancelled)),
			go_away => TransportEnvelope::from(GoAwayPackage::new(3, GoAwayReason::Shutdown)),
			ping => TransportEnvelope::from(MuxPingPackage::new(false, 7)),
			rekey_request => TransportEnvelope::from(MuxRekeyRequestPackage::new([1u8; 32], secp256k1_generator())?),
			rekey_response => TransportEnvelope::from(MuxRekeyResponsePackage::new(
				[2u8; 32],
				secp256k1_generator(),
				Some(sample_signed_data()),
			)?),
			rekey_ack => TransportEnvelope::from(MuxRekeyAckPackage::new(Some(sample_signer_info()))),
			rekey_done => TransportEnvelope::from(MuxRekeyDonePackage::default()),
		}
	}

	/// An authenticated-enveloped handshake container travels under context
	/// tag 7 of the transport envelope.
	#[test]
	fn an_authenticated_envelope_travels_under_tag_7() -> TestResult {
		let sealed = TestEnvelope::empty_auth_enveloped(crate::oids::AES_256_GCM);

		let envelope = TransportEnvelope::AuthEnvelopedData(Box::new(WireDer::new(sealed)?));
		let encoded = envelope.to_der()?;
		assert_eq!(encoded.first(), Some(&0xA7));
		Ok(())
	}

	/// Tag 6 stays reserved, so an envelope under it decodes as no message
	/// and an archived capture never takes a stale meaning. The bytes are a
	/// SEQUENCE of one empty OCTET STRING under `[6]`, the shape of the HPKE
	/// key exchange the tag is reserved for.
	#[test]
	fn an_envelope_under_the_reserved_tag_6_is_refused() {
		let reserved = [0xA6, 0x04, 0x30, 0x02, 0x04, 0x00];
		let decoded = TransportEnvelope::from_der(&reserved);

		let actual = Tag::ContextSpecific { constructed: true, number: TagNumber::new(6) };
		assert_eq!(der_refusal(decoded), Some(ErrorKind::TagUnexpected { expected: None, actual }));
	}

	/// A cleartext wire envelope is its transport envelope under the
	/// constructed context tag `[0]`, `0xA0`, tagged explicitly.
	#[test]
	fn a_cleartext_wire_envelope_tags_its_envelope_explicitly() -> TestResult {
		let envelope = TransportEnvelope::from(TestFrame::v0(None, None));
		let inner = envelope.to_der()?;
		let wire = WireEnvelope::Cleartext(envelope).to_der()?;

		let tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N0 };
		assert_eq!(wire, tlv(tag, &inner));
		Ok(())
	}

	/// [`WireEnvelope::arrive`] refuses a wire envelope whose tag names neither
	/// arm: here a transport envelope under the constructed context tag `[2]`,
	/// `0xA2`.
	#[test]
	fn a_wire_envelope_under_the_unknown_tag_2_is_refused() -> TestResult {
		let inner = TransportEnvelope::from(TestFrame::v0(None, None)).to_der()?;
		let tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N2 };
		let mut wire = tlv(tag, &inner);

		let refused = WireEnvelope::arrive(&mut wire);
		assert!(matches!(refused, Err(error) if error.kind() == ErrorKind::Value { tag }));
		Ok(())
	}

	/// The wire envelope is the whole read, so the reader refuses an encrypted
	/// one with an octet past it before the record reaches a key.
	#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
	#[test]
	fn an_encrypted_wire_envelope_with_a_trailing_octet_is_refused() -> TestResult {
		use crate::testing::TestKey;

		let keys = TestKey::insecure_client_keys();
		let record = keys.send().encrypt_next(b"record".to_vec())?;
		let mut wire = [WireEnvelope::Encrypted(record).to_der()?, vec![0x00]].concat();

		let refused = WireEnvelope::arrive(&mut wire);
		assert!(matches!(refused, Err(error) if matches!(error.kind(), ErrorKind::TrailingData { .. })));
		Ok(())
	}

	/// A `RekeyDone` is an empty `SEQUENCE`, so the decoder refuses one that
	/// claims five octets and holds none.
	#[cfg(feature = "transport-multiplex")]
	#[test]
	fn a_rekey_done_that_claims_contents_is_refused() {
		let forged = [0xa4, 0x04, 0xaa, 0x02, 0x30, 0x05];

		let refused = TransportEnvelope::from_der(&forged);
		let claimed_contents = ErrorKind::Length { tag: Tag::Sequence };
		assert_eq!(refused.map_err(|error| error.kind()), Err(claimed_contents));
	}

	#[cfg(feature = "transport-multiplex")]
	mod goaway_names {
		use super::*;
		use crate::tb_cases;

		tb_cases! {
			fn a_reason_reads_back_from_its_name(reason: GoAwayReason) {
				assert_eq!(reason.as_str().parse(), Ok(reason));
			}
			cases {
				shutdown => GoAwayReason::Shutdown,
				protocol_error => GoAwayReason::ProtocolError,
				enhance_your_calm => GoAwayReason::EnhanceYourCalm,
				budget_exhausted => GoAwayReason::BudgetExhausted,
				settlement_failed => GoAwayReason::SettlementFailed,
			}
		}

		#[test]
		fn an_application_name_carries_no_code_to_read() {
			let name = GoAwayReason::Application(7).as_str();

			assert_eq!(name.parse::<GoAwayReason>(), Err(UnknownName));
		}

		#[test]
		fn an_unknown_reason_name_is_refused() {
			assert_eq!("no-such-reason".parse::<GoAwayReason>(), Err(UnknownName));
		}
	}
}
