//! The connection-wide state that the drivers and the stream handles share:
//! stream allocation, sender-side flow control, budgets, the GoAway drain,
//! and the rekey phase.

use core::future::{poll_fn, Future};
use core::num::NonZeroU32;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use core::task::{Context, Poll, Waker};
use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

#[cfg(not(all(test, tightbeam_loom)))]
use std::sync::{Mutex, MutexGuard};

#[cfg(all(test, tightbeam_loom))]
use loom::sync::{Mutex, MutexGuard};

use futures::channel::{mpsc, oneshot};

use super::body::{BodyEvent, DrainNote, ForwardOutcome, ForwardedStream, GrantWindow, StreamBody};
use super::flow::{cap_as_usize, ChunkSize};
use super::outbound::Outbound;
use super::pending::{PendingReplies, ReservationKey};
use super::reassembly::ReassemblyBudget;
use crate::policy::TransitStatus;
use crate::transport::envelopes::{
	CancelReason, GoAwayReason, MuxOpenPackage, MuxStreamKind, ResponsePackage, TransportEnvelope,
};
use crate::transport::error::TransportFailure;
use crate::transport::handshake::negotiation::MuxSettings;
use crate::transport::multiplex::MuxRole;
use crate::transport::{TransportError, TransportResult};
use crate::urn::Urn;
use crate::Frame;

#[cfg(feature = "instrument")]
use crate::instrumentation::events;
#[cfg(feature = "instrument")]
use crate::trace::{InternalEvent, TraceCollector};
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::handshake::receipt::StoredReceipt;

/// Wakes every parked waker and empties the set.
fn wake_all(wakers: &mut Vec<Waker>) {
	for waker in wakers.drain(..) {
		waker.wake();
	}
}

/// Registers the waker of `cx`. The clone only raises a reference count.
pub fn park_waker(waiters: &mut Vec<Waker>, cx: &Context<'_>) {
	let waker = cx.waker();
	if !waiters.iter().any(|parked| parked.will_wake(waker)) {
		waiters.push(waker.clone());
	}
}

/// The identity of a locally-initiated stream, whose ID the atomic open
/// assigns at the first send.
///
/// - It is vacant until the Open record enqueues, then holds the assigned ID.
///   Stream IDs start at 1 (client) or 2 (server), so zero means "not opened
///   yet".
/// - The parts that outlive the open (sinks, response futures, reply bodies,
///   cancel guards) share it, so each acts on the real ID once it exists and
///   stands down when the connection refuses the open.
/// - Each reader acts on the ID alone and reads the state of its stream under
///   the lock of the connection, so the atomic publishes only the ID.
pub struct OpenSlot(AtomicU32);

impl OpenSlot {
	const VACANT: u32 = 0;

	fn vacant() -> Arc<Self> {
		Arc::new(Self(AtomicU32::new(Self::VACANT)))
	}

	/// Returns a slot for a stream whose ID is already known, such as a
	/// peer-initiated body or a reply, so the slot starts assigned.
	pub fn assigned(stream_id: u32) -> Arc<Self> {
		Arc::new(Self(AtomicU32::new(stream_id)))
	}

	fn assign(&self, stream_id: u32) {
		self.0.store(stream_id, AtomicOrdering::Release);
	}

	/// The assigned stream ID, or `None` while the slot is vacant.
	pub fn get(&self) -> Option<u32> {
		match self.0.load(AtomicOrdering::Acquire) {
			Self::VACANT => None,
			stream_id => Some(stream_id),
		}
	}
}

/// A cap slot held for a stream until it sends its Open record.
///
/// [`Self::poll_open`] assigns the stream ID in the critical section that
/// enqueues the Open, so Opens reach the peer in strictly increasing ID order
/// ([RFC 9113 § 5.1.1][rfc9113-5.1.1]), however the initiations interleave. The pending table holds the stream from its
/// reservation on.
///
/// # Drop
///
/// - An unopened reservation cancels its stream: the cap slot goes back, and the caller reads a cancel.
/// - A reservation that a failure or a GoAway resolved first finds its slot freed and its waiters woken.
/// - An opened reservation leaves its stream in place, where the stream answers to its ID.
///
/// [rfc9113-5.1.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-5.1.1
pub struct StreamReservation {
	shared: Arc<MuxShared>,
	/// The stream's place in the pending table, until it opens.
	key: Option<ReservationKey>,
	slot: Arc<OpenSlot>,
}

impl StreamReservation {
	/// Clones a handle to the stream's late-assigned identity. The clone only
	/// raises a reference count.
	pub fn slot(&self) -> Arc<OpenSlot> {
		Arc::clone(&self.slot)
	}

	/// Opens the stream through the atomic open of
	/// [`MuxShared::poll_open_enqueue`], on the connection that reserved it.
	///
	/// The reservation names its own connection, so the open always runs
	/// there. On another connection, its key would name another stream.
	///
	/// # Errors
	///
	/// - The errors of [`MuxShared::poll_open_enqueue`].
	pub fn poll_open(
		&mut self,
		request: &mut OpenRequest<'_>,
		outbound: &mut mpsc::Sender<Outbound>,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<u32>> {
		// The clone raises a reference count and leaves the reservation free
		// to give up its key.
		let shared = Arc::clone(&self.shared);
		shared.poll_open_enqueue(self, request, outbound, cx)
	}
}

impl Drop for StreamReservation {
	fn drop(&mut self) {
		let Some(key) = self.key.take() else {
			return;
		};

		let mut state = self.shared.lock();
		// An end of the connection that resolved the stream first also freed
		// its cap slot and woke the waiters.
		if state.pending.cancel(key) {
			state.wake_slot_waiters();
		}
	}
}

/// One stream's Open record, handed to [`StreamReservation::poll_open`].
pub struct OpenRequest<'a> {
	/// Whether the Open carries a unary, streaming, or duplex request.
	pub kind: MuxStreamKind,
	/// Whether this Open closes the send half in the same record.
	pub last: bool,
	/// The chunk bytes that the Open record carries.
	pub payload: &'a [u8],
	/// The record count that this Open seeds the sender ledger with: the
	/// payload's chunk count, or the whole message's count for a unary emit.
	pub records: u64,
	/// The grpc-style route stamped on the Open record, or `None` for an
	/// unrouted local open.
	pub target: Option<Urn<'static>>,
	/// The relay budget stamped beside the route: the number of gateway
	/// forwards the stream has left. A gateway that holds an open at `0` serves
	/// it locally and forwards nothing.
	pub hops_remaining: u8,
}

/// The outcome delivered to a pending stream's oneshot slot.
pub enum StreamOutcome {
	/// A correlated response arrived.
	Response(ResponsePackage),
	/// The peer cancelled or refused the stream.
	Cancelled(CancelReason),
	/// A GoAway ended the stream: the peer's, with a `last_stream_id` below
	/// it, one in either direction before it opened, or this endpoint's, whose
	/// drain reached the control reserve before the stream ended.
	Draining,
}

impl StreamOutcome {
	/// The result that the caller reads for one pending stream.
	///
	/// # Errors
	///
	/// - [`TransportError`] -- the response carries a status other than `Ok`, so the responder refused.
	/// - [`TransportError::Draining`] -- a GoAway ended the stream before the peer served it.
	/// - [`CancelReason::cancel_error`] -- the peer cancelled.
	pub(crate) fn resolve(self) -> TransportResult<Option<Frame>> {
		match self {
			Self::Response(response) => response.resolve(),
			Self::Cancelled(reason) => Err(reason.cancel_error()),
			Self::Draining => Err(TransportError::Draining),
		}
	}
}

/// The client-side renewal state across the key-switch boundaries. A server
/// endpoint and a session without rekey materials stay `Idle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyPhase {
	/// No renewal is in flight.
	Idle,
	/// The client wrote `RekeyRequest` and awaits the server's response.
	AwaitingResponse,
	/// The client verified the response. Admissions of c2s traffic stay
	/// parked while owed chunks flush ahead of the `RekeyAck`.
	FlushingAck,
	/// The client wrote `RekeyAck` and switched the send cipher. Admissions of
	/// c2s traffic stay parked until `RekeyDone` activates the fresh epoch
	/// budget.
	AwaitingDone,
}

/// What the passing of a renewal deadline finds.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
	/// The renewal concluded before its deadline, so the connection stays.
	Concluded,
	/// The renewal was in flight, so the shutdown began and the renewal was
	/// abandoned. It holds the last peer stream ID of the GoAway to write, or
	/// `None` when a GoAway went out before.
	Expired { last_peer: Option<u32> },
}

/// What moves a client-side renewal to its next phase.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RekeyEvent {
	/// The writer opened a `RekeyRequest`.
	Request,
	/// The reader admitted the server's `RekeyResponse`.
	Response,
	/// The writer wrote the `RekeyAck`.
	Ack,
	/// The reader admitted the server's `RekeyDone`.
	Done,
}

impl RekeyPhase {
	/// Whether a renewal is in flight, from its request to its `RekeyDone`.
	pub fn in_flight(self) -> bool {
		self != Self::Idle
	}

	/// Whether the writer holds the `RekeyAck` back while owed chunks flush.
	fn holds_ack(self) -> bool {
		self == Self::FlushingAck
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl RekeyPhase {
	/// The phase after `event`, or `None` when this phase refuses it.
	///
	/// It is the table of the renewal's steps, so each step moves on from the
	/// phase before it alone. An abandoned renewal returns to `Idle` from any
	/// phase, and that write reads no phase.
	fn after(self, event: RekeyEvent) -> Option<Self> {
		match (self, event) {
			(Self::Idle, RekeyEvent::Request) => Some(Self::AwaitingResponse),
			(Self::AwaitingResponse, RekeyEvent::Response) => Some(Self::FlushingAck),
			(Self::FlushingAck, RekeyEvent::Ack) => Some(Self::AwaitingDone),
			(Self::AwaitingDone, RekeyEvent::Done) => Some(Self::Idle),
			_ => None,
		}
	}

	/// The leg that the peer still sends when the renewal is abandoned in
	/// this phase: the `RekeyResponse` of a request, or the `RekeyDone` of a
	/// written `RekeyAck`. A held `RekeyAck` never reaches the peer, so the
	/// peer sends nothing more.
	fn owed_leg(self) -> Option<RekeyEvent> {
		match self {
			Self::AwaitingResponse => Some(RekeyEvent::Response),
			Self::AwaitingDone => Some(RekeyEvent::Done),
			Self::Idle | Self::FlushingAck => None,
		}
	}
}

/// The disposition of a stream that the peer initiates.
pub enum PeerStream {
	/// The endpoint accepts and processes the stream.
	Accept,
	/// This endpoint already sent its GoAway, and the stream is newer than its
	/// `last_stream_id`, so the endpoint refuses it before any work on it.
	RejectDraining,
}

/// The rule for a stream that the peer opens (RFC 9113 §5.1.1), over what
/// the connection has seen of the peer's streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerOpenRule {
	/// The role of the peer.
	peer: MuxRole,
	/// The highest stream ID the peer opened, or 0 before the first.
	last: u32,
	/// The `last_stream_id` of the GoAway this endpoint sent, if any.
	goaway_sent: Option<u32>,
}

impl PeerOpenRule {
	/// The disposition of `stream_id`, a stream the peer opens.
	///
	/// # Errors
	///
	/// - [`InvalidPeerStream`] -- the peer does not initiate `stream_id`, or
	///   `stream_id` is not above every stream the peer opened.
	fn admit(self, stream_id: u32) -> Result<PeerStream, InvalidPeerStream> {
		if !self.peer.initiates(stream_id) || stream_id <= self.last {
			return Err(InvalidPeerStream);
		}

		let draining = self.goaway_sent.is_some_and(|last_stream_id| stream_id > last_stream_id);
		let disposition = if draining {
			PeerStream::RejectDraining
		} else {
			PeerStream::Accept
		};

		Ok(disposition)
	}
}

/// The refusal of a stream ID that breaks the rule of [`PeerOpenRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InvalidPeerStream;

impl From<InvalidPeerStream> for TransportError {
	fn from(InvalidPeerStream: InvalidPeerStream) -> Self {
		Self::InvalidMessage
	}
}

/// The sender-side flow-control ledger for one stream direction, after QUIC
/// MAX_STREAM_DATA ([RFC 9000 § 4.1][rfc9000-4.1]).
///
/// Requests and responses on the same stream stay distinct here. An endpoint
/// sends request chunks only on IDs it allocated, and response chunks only on
/// IDs the peer allocated.
///
/// [rfc9000-4.1]: https://datatracker.ietf.org/doc/html/rfc9000#section-4.1
struct SendStream {
	/// The count of chunks already permitted onto the outbound queue.
	sent: u64,
	/// The absolute cumulative chunk limit that the peer granted.
	limit: u64,
	/// The count of registered chunks that wait for a permit, which the drain
	/// accounting reads.
	unsent: u64,
	/// The wakers of the producers that wait on this stream, for credit or
	/// for a renewal gate.
	wakers: Vec<Waker>,
}

impl SendStream {
	/// An empty ledger under the initial credit `limit`.
	fn new(limit: u64) -> Self {
		Self { sent: 0, limit, unsent: 0, wakers: Vec::new() }
	}

	/// Parks the producer of `cx` until the next change of this stream.
	fn park(&mut self, cx: &Context<'_>) {
		park_waker(&mut self.wakers, cx);
	}

	/// Wakes every producer parked on this stream.
	fn wake(&mut self) {
		wake_all(&mut self.wakers);
	}
}

impl Drop for SendStream {
	/// Each end of a stream drops its ledger, so every producer that waits on
	/// the stream wakes and reads the end.
	fn drop(&mut self) {
		self.wake();
	}
}

/// A step that the producer of one stream asks for. Each kind carries its
/// own rule for the renewal gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendStep {
	/// The stream owes this many more chunk records.
	Owe(u64),
	/// The stream enqueues one owed chunk against its credit.
	Chunk,
	/// A push of the open stream debits the session budget.
	Debit,
}

impl SendStep {
	/// Whether a renewal gate of `state` holds this step back.
	///
	/// - Owed records grow only while the hard floor is down, so the chunks that the floor counted are the chunks that the `RekeyAck` waits for.
	/// - From the response on, each owed chunk passes the floor, because the ack waits for every one of them.
	/// - A client debit waits out a renewal, so it belongs to one epoch. A draining connection skips the wait, because the renewal is dead and owed traffic must flush.
	fn held(self, state: &MuxState) -> bool {
		match self {
			Self::Owe(_) => state.rekey_hard_floor,
			Self::Chunk => state.rekey_hard_floor && !state.rekey.holds_ack(),
			Self::Debit => state.opens_renewals && state.rekey.in_flight() && !state.pending.is_draining(),
		}
	}
}

/// The outcome of an outbound session-budget debit.
pub enum BudgetStanding {
	/// Spendable credits remain, or the session is unmetered.
	Healthy,
	/// The balance fell to the drain reserve, so the caller renews in band or
	/// starts the [`GoAwayReason::BudgetExhausted`] drain.
	Exhausting,
}

/// The mutable connection state behind the [`MuxShared`] lock.
struct MuxState {
	/// The next locally-initiated stream ID, or `None` once the ID space is
	/// exhausted. IDs are strictly monotonic over the nonzero values.
	next_stream_id: Option<u32>,
	/// The highest peer-initiated stream ID seen, or 0 before the first.
	last_peer_stream_id: u32,
	/// The reserved streams, open streams, and pings that await their
	/// answer. It decides admission and owns the cap-relevant open-stream
	/// count (see [`StreamReservation`]).
	pending: PendingReplies,
	/// The next correlation value for a locally-initiated ping.
	next_ping_opaque: u64,
	/// The sender-side flow-control ledgers, one per stream.
	send_streams: HashMap<u32, SendStream>,
	/// The credits left in the outbound session budget, or `None` for an
	/// unmetered session.
	send_budget: Option<u64>,
	/// The chunks producers registered that wait for a permit, across all
	/// streams. The writer adds them to its drain headroom, so owed chunks
	/// always fit inside the records left.
	unsent_chunks: u64,
	/// The `last_stream_id` this endpoint advertised in its GoAway, once sent.
	goaway_sent: Option<u32>,
	/// The `last_stream_id` received in the peer's GoAway.
	goaway_received: Option<u32>,
	/// The reason that the peer's GoAway carries, once received. A local
	/// shutdown leaves this empty, because the caller already knows why.
	goaway_reason: Option<GoAwayReason>,
	/// The wakers parked until the pending table drains at shutdown.
	drain_wakers: Vec<Waker>,
	/// The wakers parked until a stream slot frees while the cap is full.
	slot_wakers: Vec<Waker>,
	/// The wakers parked until a locally-initiated stream reserves its slot,
	/// or the connection fails.
	open_wakers: Vec<Waker>,
	/// The in-band renewal state. Only a client with rekey materials ever
	/// leaves `Idle`.
	rekey: RekeyPhase,
	/// `true` while a renewal is in flight with send records down to the
	/// drain headroom. New streams and new owed records park until the
	/// `RekeyAck` or the end of the renewal lifts it, and data chunks park
	/// until the response arrives.
	rekey_hard_floor: bool,
	/// The leg that the peer still sends for a renewal that this endpoint
	/// abandoned, which crosses the abandonment on the wire. Each abandonment
	/// begins the shutdown, so no later renewal opens beside it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	abandoned_leg: Option<RekeyEvent>,
	/// Whether this endpoint opens renewals: rekey materials are attached in
	/// a role that opens them. [`MuxShared::mark_rekey_attached`] derives it
	/// from the role, so the readers read one value.
	opens_renewals: bool,
	/// Whether a renewal request that the writer writes next meets the spend
	/// floor of its epoch. The writer sets it after each record, and no
	/// renewal opens while it is `false`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	request_spend_met: bool,
	/// The wakers parked on renewal transitions that hold no stream ledger:
	/// admissions before an Open, Opens on the hard floor, and the writer that
	/// waits for owed chunks to quiesce ahead of the `RekeyAck`. The producer
	/// of a stream parks on its ledger.
	rekey_wakers: Vec<Waker>,
}

impl MuxState {
	/// Detaches the outcome sender of the pending stream `stream_id`, and
	/// releases its sender ledger. Returns `None` for an unknown ID.
	fn release_pending(&mut self, stream_id: u32) -> Option<oneshot::Sender<StreamOutcome>> {
		let entry = self.pending.take_stream(stream_id);
		if entry.is_some() {
			// The stream is over, so the release of its sender ledger wakes a
			// producer parked on credit, and that producer stops.
			self.drop_send_stream(stream_id);
			self.wake_drain_waiters();
			self.wake_slot_waiters();
		}

		entry
	}

	/// Drops a stream's sender ledger. Its unflushed chunks return to the
	/// drain accounting, and the drop of the ledger wakes each producer parked
	/// on it to observe the removal.
	fn drop_send_stream(&mut self, stream_id: u32) {
		if let Some(ended) = self.send_streams.remove(&stream_id) {
			self.unsent_chunks = self.unsent_chunks.saturating_sub(ended.unsent);
			drop(ended);

			self.wake_on_quiesce();
		}
	}

	/// Wakes every task parked until the pending table drains.
	fn wake_drain_waiters(&mut self) {
		wake_all(&mut self.drain_wakers);
	}

	/// Wakes every task parked until a stream slot frees.
	fn wake_slot_waiters(&mut self) {
		wake_all(&mut self.slot_wakers);
	}

	/// Wakes every task parked until a locally-initiated stream opens.
	fn wake_open_waiters(&mut self) {
		wake_all(&mut self.open_wakers);
	}

	/// Wakes every task parked on a renewal transition: the waiters with no
	/// stream ledger, and the producer of each stream, whose steps the
	/// renewal gates.
	pub fn wake_rekey_waiters(&mut self) {
		wake_all(&mut self.rekey_wakers);
		for stream in self.send_streams.values_mut() {
			stream.wake();
		}
	}

	/// Wakes the writer once owed chunks quiesce while it holds a `RekeyAck`
	/// back, because the ack trails every old-epoch chunk.
	fn wake_on_quiesce(&mut self) {
		if self.unsent_chunks == 0 && self.rekey.holds_ack() {
			self.wake_rekey_waiters();
		}
	}

	/// Decides the `step` of the producer of `stream_id`, and does the work of
	/// the step on the ledger of the stream.
	///
	/// It reads the end of the stream first, then the renewal gate of the
	/// step, then the credit of a chunk. A held step parks `cx` on the ledger,
	/// which each end of the stream and each renewal transition wakes. A debit
	/// does no work on the ledger, so its caller debits under the same lock.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::Cancelled`] -- the ledger is gone. The stream
	///   resolved underneath the producer through a cancel, a response, a
	///   GoAway, or a connection failure, and the outcome channel carries the
	///   real outcome.
	/// - [`TransportError::ConnectionClosed`] -- a chunk is at its credit limit
	///   and the connection has failed. No grant can arrive, so a reply whose
	///   ledger registered after the failure sweep would park for good.
	fn poll_send_step(&mut self, stream_id: u32, step: SendStep, cx: &Context<'_>) -> Poll<TransportResult<()>> {
		let held = step.held(self);
		let closed = self.pending.is_closed();
		let Some(stream) = self.send_streams.get_mut(&stream_id) else {
			return Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled)));
		};
		if held {
			stream.park(cx);
			return Poll::Pending;
		}

		match step {
			SendStep::Owe(chunks) => {
				stream.unsent = stream.unsent.saturating_add(chunks);
				self.unsent_chunks = self.unsent_chunks.saturating_add(chunks);
			}
			SendStep::Chunk => {
				if stream.sent >= stream.limit {
					if closed {
						return Poll::Ready(Err(TransportError::ConnectionClosed));
					}

					stream.park(cx);
					return Poll::Pending;
				}

				stream.sent = stream.sent.saturating_add(1);
				stream.unsent = stream.unsent.saturating_sub(1);
				self.unsent_chunks = self.unsent_chunks.saturating_sub(1);
				self.wake_on_quiesce();
			}
			SendStep::Debit => {}
		}

		Poll::Ready(Ok(()))
	}

	/// The ID a new locally-initiated stream would take, while the connection
	/// admits one.
	///
	/// An exhausted ID space ends admission as a GoAway does, so it joins
	/// [`PendingReplies::refusal`] here and a caller receives the ID it can
	/// use straight away.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- a driver of the connection ended.
	/// - [`TransportError::Draining`] -- a GoAway ended admission, or the ID space is exhausted.
	fn admissible_stream_id(&self) -> TransportResult<u32> {
		if let Some(refusal) = self.pending.refusal() {
			return Err(refusal);
		}

		self.next_stream_id.ok_or(TransportError::Draining)
	}

	/// Whether a renewal may open in this state: the rekey table admits a
	/// request, and the connection admits work.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn admits_renewal(&self) -> bool {
		self.rekey.after(RekeyEvent::Request).is_some() && self.pending.refusal().is_none()
	}

	/// Keeps the leg that the peer still sends for the renewal that this
	/// endpoint abandons in its current phase. An abandonment from `Idle`
	/// keeps the leg of the renewal that an earlier abandonment ended.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn keep_owed_leg(&mut self) {
		if let Some(leg) = self.rekey.owed_leg() {
			self.abandoned_leg = Some(leg);
		}
	}

	/// Takes the leg that the peer still sends for an abandoned renewal when
	/// it is `leg`, and returns whether it took it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn take_owed(&mut self, leg: RekeyEvent) -> bool {
		let owed = self.abandoned_leg.take_if(|owed| *owed == leg);
		owed.is_some()
	}
}

/// The connection-wide mux state that the drivers and the stream handles
/// share through an `Arc`.
pub struct MuxShared {
	/// The handshake role of this endpoint, which fixes whether its stream
	/// IDs are odd or even. [`Self::new`] sets it once.
	role: MuxRole,
	state: Mutex<MuxState>,
	/// The number of concurrent streams this endpoint may initiate, as the
	/// peer advertised.
	pub local_cap: u32,
	/// The largest chunk payload this endpoint may send, as the peer
	/// advertised.
	pub send_chunk_size: ChunkSize,
	/// The bytes per session-budget credit, negotiated for both directions.
	pub credit_unit: NonZeroU32,
	/// The initial per-stream chunk limit for outbound data, as the peer
	/// advertised.
	initial_send_credit: u64,
	/// The initial per-stream chunk limit granted to the peer. It is the
	/// local receive window, which duplex reply bodies size from.
	pub initial_recv_credit: u64,
	/// The connection collector inherited from the split halves.
	/// Control-plane events land here (see [`crate::instrumentation::events`]).
	#[cfg(feature = "instrument")]
	pub trace: Option<TraceCollector>,
	/// The reply forwarders for open locally-initiated duplex streams. The
	/// atomic open registers each one under its stream ID, and the reader
	/// drives it to forward each response chunk as it arrives, in place of a
	/// reassembly. A forwarder waits in the pending table until its stream
	/// opens.
	///
	/// # Partition
	///
	/// Forwarder registries partition by initiator. This map holds only
	/// locally-initiated stream IDs, and the reader's `peer_bodies` holds only
	/// peer-initiated ones. Every teardown path (cancel, GoAway, connection
	/// failure) must clear its side of both registries, and the pending table
	/// for a stream that has not opened.
	///
	/// # Lock order
	///
	/// This lock nests under the state lock, and never the other way. Each
	/// insert and each removal takes the locked state as a witness, so a
	/// forwarder enters and leaves this map in the critical section that opens
	/// or ends its pending entry.
	duplex_recv: Mutex<HashMap<u32, ForwardedStream>>,
	/// The reassembly ceiling that every peer stream on this connection
	/// shares: the unary reassembly of the reader, and the collect of each
	/// stream body.
	reassembly_budget: Arc<ReassemblyBudget>,
	/// The credits reserved so owed traffic can flush during a budget drain.
	/// See [`MuxSettings::send_budget_reserve`].
	budget_drain_headroom: u64,
	/// The records that the writer keeps for the end of each stream. See
	/// [`MuxSettings::control_reserve_records`].
	control_reserve: u64,
	/// The negotiated outbound budget, restored at each epoch boundary. The
	/// credit-match invariant keeps the epoch receipt budgets equal to the
	/// initial terms.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	initial_send_budget: Option<u64>,
	/// The dual-signed receipt of the current epoch. A renewal rotates it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	session_receipt: Mutex<Option<Arc<StoredReceipt>>>,
}

impl MuxShared {
	/// Returns the shared state for `role` under the negotiated `settings`,
	/// with no stream open.
	pub fn new(role: MuxRole, settings: &MuxSettings) -> Self {
		Self {
			role,
			local_cap: settings.local_initiated_cap(),
			send_chunk_size: ChunkSize::new(cap_as_usize(settings.send_chunk_size())),
			credit_unit: settings.credit_unit(),
			initial_send_credit: settings.initial_send_credit(),
			initial_recv_credit: settings.initial_recv_credit(),
			duplex_recv: Mutex::new(HashMap::new()),
			reassembly_budget: Arc::new(ReassemblyBudget::default()),
			budget_drain_headroom: settings.send_budget_reserve(),
			control_reserve: settings.control_reserve_records(),
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			initial_send_budget: settings.send_budget(),
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			session_receipt: Mutex::new(None),
			#[cfg(feature = "instrument")]
			trace: None,
			state: Mutex::new(MuxState {
				next_stream_id: Some(role.first_local_stream_id()),
				last_peer_stream_id: 0,
				pending: PendingReplies::default(),
				next_ping_opaque: 0,
				send_streams: HashMap::new(),
				send_budget: settings.send_budget(),
				unsent_chunks: 0,
				goaway_sent: None,
				goaway_received: None,
				goaway_reason: None,
				drain_wakers: Vec::new(),
				slot_wakers: Vec::new(),
				open_wakers: Vec::new(),
				rekey: RekeyPhase::Idle,
				rekey_hard_floor: false,
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				abandoned_leg: None,
				opens_renewals: false,
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				request_spend_met: false,
				rekey_wakers: Vec::new(),
			}),
		}
	}

	/// The handshake role of this endpoint, which fixes whether its stream
	/// IDs are odd or even.
	pub fn role(&self) -> MuxRole {
		self.role
	}

	/// The control reserve of [`MuxSettings::control_reserve_records`].
	pub(crate) fn control_reserve(&self) -> u64 {
		self.control_reserve
	}

	/// Ends `stream_id` on this side, as the writer ends it below the control
	/// reserve. A local stream resolves as draining once this endpoint sent
	/// its GoAway, and as cancelled before it. Its duplex reply body takes the
	/// same failure, and the sender ledger of the stream goes, which wakes
	/// each producer parked on it.
	pub(crate) fn end_on_drain(&self, stream_id: u32) {
		let (outcome, failure) = match self.shutdown_begun() {
			true => (StreamOutcome::Draining, TransportError::Draining),
			false => (
				StreamOutcome::Cancelled(CancelReason::Cancelled),
				CancelReason::Cancelled.cancel_error(),
			),
		};
		if let Some(sender) = self.end_local(stream_id, BodyEvent::Failed(failure)) {
			// A dropped receiver is an initiator that gave up, which leaves
			// nothing to resolve.
			let _ = sender.send(outcome);
		}

		self.finish_send_stream(stream_id);
	}

	/// The reassembly budget of this connection, which every peer stream
	/// charges.
	pub(crate) fn reassembly_budget(&self) -> Arc<ReassemblyBudget> {
		Arc::clone(&self.reassembly_budget)
	}

	/// Locks the connection state, and recovers the guard from a poisoned lock.
	fn lock(&self) -> MutexGuard<'_, MuxState> {
		self.state.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// The session-budget credits that an outbound payload debits at the
	/// peer's receive chunk size and the negotiated credit unit.
	pub fn credits_for(&self, payload_len: usize) -> u64 {
		self.send_chunk_size.credits(payload_len, self.credit_unit)
	}

	/// The chunk records that an outbound payload occupies at the peer's
	/// receive chunk size.
	pub fn records_for(&self, payload_len: usize) -> u64 {
		self.send_chunk_size.records(payload_len)
	}

	/// A future that resolves once the connection would admit a
	/// locally-initiated stream. Its creation only raises a reference count.
	pub fn stream_slot(self: &Arc<Self>) -> StreamSlot {
		StreamSlot { shared: Arc::clone(self) }
	}

	/// A future that resolves once the pending table drains. Its creation
	/// only raises a reference count.
	pub fn drain_pending(self: &Arc<Self>) -> DrainPending {
		DrainPending { shared: Arc::clone(self) }
	}

	/// Locks the duplex reply registry, and recovers the guard from a poisoned
	/// lock.
	fn duplex_lock(&self) -> MutexGuard<'_, HashMap<u32, ForwardedStream>> {
		self.duplex_recv.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// Registers the reply forwarder for a locally-initiated duplex stream,
	/// under `_locked`. The table admitted the stream, so no forwarder lands
	/// on a failed connection.
	fn insert_duplex(&self, _locked: &MuxState, stream_id: u32, forwarder: ForwardedStream) {
		self.duplex_lock().insert(stream_id, forwarder);
	}

	/// Detaches the reply forwarder of `stream_id`, under `_locked`.
	fn take_duplex(&self, _locked: &MuxState, stream_id: u32) -> Option<ForwardedStream> {
		self.duplex_lock().remove(&stream_id)
	}

	/// Ends the locally-initiated stream `stream_id` in one critical section:
	/// `close` gives a duplex reply body its end, and then the pending entry of
	/// the stream releases, which wakes a push parked on credit.
	///
	/// - Each party that ends the stream finds its forwarder and its entry together, so one party ends it.
	/// - The body holds its end before the release, so a producer that wakes
	///   to the release finds the end in the reply.
	///
	/// Returns a pair: what `close` returned, or `None` for a stream with no
	/// duplex body, and the outcome sender of the entry, or `None` for a
	/// stream with no entry.
	pub(crate) fn end_local_with<R>(
		&self,
		stream_id: u32,
		close: impl FnOnce(&mut ForwardedStream) -> R,
	) -> (Option<R>, Option<oneshot::Sender<StreamOutcome>>) {
		let mut state = self.lock();

		let closed = self.take_duplex(&state, stream_id).map(|mut forwarder| close(&mut forwarder));
		let entry = state.release_pending(stream_id);
		(closed, entry)
	}

	/// Ends the locally-initiated stream `stream_id` through
	/// [`Self::end_local_with`], and gives a duplex reply body `terminal`.
	/// Returns the outcome sender of the pending entry of the stream.
	///
	/// A reply body already dropped has no reader for the end, and the stream
	/// ends either way.
	pub fn end_local(&self, stream_id: u32, terminal: BodyEvent) -> Option<oneshot::Sender<StreamOutcome>> {
		let (_forwarded, entry) = self.end_local_with(stream_id, |forwarder| forwarder.forward(terminal));
		entry
	}

	/// Forwards one reply chunk into a duplex body, and moves `chunk` into the
	/// body when the registry holds a forwarder for the stream. It returns
	/// `None`, with `chunk` whole, when the registry holds none.
	pub fn forward_duplex_chunk(&self, stream_id: u32, chunk: &mut Vec<u8>) -> Option<ForwardOutcome> {
		let mut map = self.duplex_lock();
		let stream = map.get_mut(&stream_id)?;

		let forwarded = stream.accept_and_forward(core::mem::take(chunk));
		Some(forwarded)
	}

	/// The grant arithmetic of a duplex reply body, while its forwarder is
	/// registered.
	pub(crate) fn duplex_limits(&self, stream_id: u32) -> Option<GrantWindow> {
		let map = self.duplex_lock();
		let stream = map.get(&stream_id)?;
		Some(stream.limits())
	}

	/// Raises a duplex reply body's granted limit.
	pub fn set_duplex_limit(&self, stream_id: u32, limit: u64) {
		if let Some(stream) = self.duplex_lock().get_mut(&stream_id) {
			stream.raise_limit(limit);
		}
	}

	/// Fails the duplex replies that the peer's GoAway disowned, under
	/// `_locked`: the streams above its high-water mark, which the peer leaves
	/// unanswered.
	fn fail_duplex_above(&self, _locked: &MuxState, last_stream_id: u32) {
		let mut map = self.duplex_lock();
		map.retain(|stream_id, stream| {
			if *stream_id <= last_stream_id {
				return true;
			}

			// A reply body already dropped has no reader for the failure,
			// and the GoAway disowned the stream either way.
			let _ = stream.forward(BodyEvent::Failed(TransportError::Draining));
			false
		});
	}

	/// Drops every duplex reply forwarder on connection failure, under
	/// `_locked`, so the bodies observe the closed channel.
	fn fail_all_duplex(&self, _locked: &MuxState) {
		self.duplex_lock().clear();
	}

	/// Moves the rekey phase on `event`, and reports whether the table of
	/// [`RekeyPhase::after`] admitted it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn advance_rekey(state: &mut MuxState, event: RekeyEvent) -> bool {
		let Some(next) = state.rekey.after(event) else {
			return false;
		};

		state.rekey = next;
		true
	}

	/// Registers an empty sender-side ledger for a stream about to carry
	/// outbound chunk records, which [`Self::add_send_records`] then owes.
	pub fn register_send_stream(&self, stream_id: u32) {
		let mut state = self.lock();
		state.send_streams.insert(stream_id, SendStream::new(self.initial_send_credit));
	}

	/// Drops a stream's sender ledger outside the pending-table paths, such as
	/// for response streams and abandoned sends.
	pub fn finish_send_stream(&self, stream_id: u32) {
		self.lock().drop_send_stream(stream_id);
	}

	/// Extends a registered sender ledger by `chunks` outbound records, or
	/// parks `cx` on the ledger while the rekey hard floor holds.
	///
	/// Streamed replies learn their length one push at a time.
	///
	/// # Rekey floor
	///
	/// The writer parks the floor only while the records left carry the owed
	/// chunks and the `RekeyAck`, and the ack waits for each owed chunk. Owed
	/// records therefore grow only while the floor is down. A record that
	/// waits here registers once the ack or the end of the renewal lifts the
	/// floor, or it meets the end of its stream first.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::Cancelled`] -- the ledger is gone, because the
	///   stream ended through a cancel, a response, a GoAway, or a connection
	///   failure.
	pub fn poll_add_send_records(
		&self,
		stream_id: u32,
		chunks: u64,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<()>> {
		self.lock().poll_send_step(stream_id, SendStep::Owe(chunks), cx)
	}

	/// Extends a registered sender ledger by `chunks` outbound records once
	/// the rekey hard floor is down, through [`Self::poll_add_send_records`].
	///
	/// # Errors
	///
	/// - The errors of [`Self::poll_add_send_records`].
	pub async fn add_send_records(&self, stream_id: u32, chunks: u64) -> TransportResult<()> {
		poll_fn(|cx| self.poll_add_send_records(stream_id, chunks, cx)).await
	}

	/// Resolves once the peer's grant admits the stream's next chunk, and
	/// consumes one unit of credit.
	#[cfg(test)]
	pub fn poll_send_chunk(&self, stream_id: u32, cx: &mut Context<'_>) -> Poll<TransportResult<()>> {
		self.lock().poll_send_step(stream_id, SendStep::Chunk, cx)
	}

	/// Consumes one unit of stream credit and enqueues the chunk's envelope in
	/// one critical section, so each data envelope that passes the floor check
	/// enters the queue ahead of a rekey `RekeyAck` boundary (strict park).
	///
	/// The caller MUST have reserved queue capacity through `poll_ready` on
	/// `outbound` first.
	///
	/// # Rekey floor
	///
	/// Chunks also park on the rekey hard floor while the renewal awaits its
	/// response, because send records at the drain headroom are reserved for
	/// control and the exchange legs. From the response on, each owed chunk
	/// passes the floor, because the `RekeyAck` waits for every one of them.
	/// The writer parks the floor only while the records left carry them.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::Cancelled`] -- the stream's ledger is gone.
	/// - [`TransportError::ConnectionClosed`] -- the envelope slot is empty, or
	///   a driver of the connection ended.
	pub fn poll_send_enqueue(
		&self,
		stream_id: u32,
		outbound: &mut mpsc::Sender<Outbound>,
		envelope: &mut Option<TransportEnvelope>,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<()>> {
		let mut state = self.lock();
		match state.poll_send_step(stream_id, SendStep::Chunk, cx) {
			Poll::Ready(Ok(())) => {}
			other => return other,
		}

		let Some(envelope) = envelope.take() else {
			return Poll::Ready(Err(TransportError::ConnectionClosed));
		};
		let enqueued = outbound
			.start_send(Outbound::Envelope(envelope))
			.map_err(|_| TransportError::ConnectionClosed);

		Poll::Ready(enqueued)
	}

	/// Applies a peer credit grant.
	///
	/// The grant is idempotent and monotonic, so only a limit above the
	/// current one changes anything. It discards a grant for an unknown stream,
	/// because a grant that races stream completion is benign.
	pub fn apply_credit_grant(&self, stream_id: u32, limit: u64) {
		let mut state = self.lock();
		let Some(stream) = state.send_streams.get_mut(&stream_id) else {
			return;
		};
		if limit <= stream.limit {
			return;
		}

		stream.limit = limit;
		stream.wake();
	}

	/// Debits `credits` from the budget in `state`.
	///
	/// `reserved` spends into the drain reserve. A non-reserved debit fails
	/// fast once the spendable balance above the reserve falls short, which
	/// keeps the reserve intact for the drain.
	fn debit_budget(
		state: &mut MuxState,
		headroom: u64,
		credits: u64,
		reserved: bool,
	) -> TransportResult<BudgetStanding> {
		let Some(balance) = state.send_budget else {
			return Ok(BudgetStanding::Healthy);
		};

		let spendable = if reserved {
			balance
		} else {
			balance.saturating_sub(headroom)
		};
		if credits > spendable {
			return Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted));
		}

		let remaining = balance.saturating_sub(credits);
		state.send_budget = Some(remaining);
		if remaining <= headroom {
			return Ok(BudgetStanding::Exhausting);
		}

		Ok(BudgetStanding::Healthy)
	}

	/// Debits `credits` from the outbound session budget through
	/// [`Self::debit_budget`], for tests. Production paths wait out renewals
	/// through [`Self::admit_debit`].
	#[cfg(test)]
	pub fn debit_send_budget(&self, credits: u64, reserved: bool) -> TransportResult<BudgetStanding> {
		let mut state = self.lock();
		Self::debit_budget(&mut state, self.budget_drain_headroom, credits, reserved)
	}

	/// Debits the outbound session budget between renewals, for a send that
	/// holds no stream ledger yet.
	///
	/// Client admissions park across a renewal so every debit belongs to one
	/// epoch. Budgets reset at `RekeyDone`, and a debit issued mid-renewal
	/// could otherwise straddle the boundary. A draining connection skips the
	/// park, because the renewal is dead and owed traffic must flush.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::BudgetExhausted`] -- the budget cannot carry
	///   `credits`.
	pub fn poll_admit_debit(
		&self,
		credits: u64,
		reserved: bool,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<BudgetStanding>> {
		let mut state = self.lock();
		if SendStep::Debit.held(&state) {
			park_waker(&mut state.rekey_wakers, cx);
			return Poll::Pending;
		}

		Poll::Ready(Self::debit_budget(&mut state, self.budget_drain_headroom, credits, reserved))
	}

	/// Debits the outbound session budget for a push of the open stream
	/// `stream_id`, as [`Self::poll_admit_debit`] does, and parks `cx` on the
	/// ledger of the stream. A stream that ended refuses the push before the
	/// debit.
	///
	/// # Errors
	///
	/// - The errors of [`Self::poll_admit_debit`].
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::Cancelled`] -- the ledger is gone, because the
	///   stream ended through a cancel, a response, a GoAway, or a connection
	///   failure.
	pub fn poll_admit_stream_debit(
		&self,
		stream_id: u32,
		credits: u64,
		reserved: bool,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<BudgetStanding>> {
		let mut state = self.lock();
		match state.poll_send_step(stream_id, SendStep::Debit, cx) {
			Poll::Ready(Ok(())) => {}
			Poll::Ready(Err(ended)) => return Poll::Ready(Err(ended)),
			Poll::Pending => return Poll::Pending,
		}

		Poll::Ready(Self::debit_budget(&mut state, self.budget_drain_headroom, credits, reserved))
	}

	/// Debits the outbound budget, and waits out any renewal in flight, for an
	/// emit or a response that holds no stream ledger yet.
	///
	/// # Errors
	///
	/// - The errors of [`poll_admit_debit`](Self::poll_admit_debit).
	/// - The injected error, when the runtime fault model injects a fault at
	///   the record of a refusal, in place of the refusal.
	pub async fn admit_debit(&self, credits: u64, reserved: bool) -> TransportResult<BudgetStanding> {
		let admitted = poll_fn(|cx| self.poll_admit_debit(credits, reserved, cx)).await;
		self.trace_admission(admitted, credits, reserved)
	}

	/// Debits the outbound budget for a push of the open stream `stream_id`,
	/// and waits out any renewal in flight.
	///
	/// # Errors
	///
	/// - The errors of [`poll_admit_stream_debit`](Self::poll_admit_stream_debit).
	/// - The injected error, when the runtime fault model injects a fault at
	///   the record of a refusal, in place of the refusal.
	pub async fn admit_stream_debit(
		&self,
		stream_id: u32,
		credits: u64,
		reserved: bool,
	) -> TransportResult<BudgetStanding> {
		let admitted = poll_fn(|cx| self.poll_admit_stream_debit(stream_id, credits, reserved, cx)).await;
		self.trace_admission(admitted, credits, reserved)
	}

	/// Returns `admitted`, and records a debit of `credits` that the budget
	/// refused on the connection's trail, as `MUX_BUDGET_REFUSED`. Every
	/// admission of emits, pushes, and responses returns through here.
	///
	/// # Errors
	///
	/// - The error in `admitted`.
	/// - The injected error, when the runtime fault model injects a fault at
	///   the record of a refusal, in place of the refusal.
	#[cfg(feature = "instrument")]
	fn trace_admission(
		&self,
		admitted: TransportResult<BudgetStanding>,
		credits: u64,
		reserved: bool,
	) -> TransportResult<BudgetStanding> {
		if let Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted)) = admitted {
			self.trace_budget_refusal(credits, reserved)?;
		}

		admitted
	}

	/// Returns `admitted`. A build without `instrument` keeps no trail.
	///
	/// # Errors
	///
	/// - The error in `admitted`.
	#[cfg(not(feature = "instrument"))]
	#[expect(unused_variables)]
	fn trace_admission(
		&self,
		admitted: TransportResult<BudgetStanding>,
		credits: u64,
		reserved: bool,
	) -> TransportResult<BudgetStanding> {
		admitted
	}

	/// Traces a debit of `credits` that the outbound budget refused, as
	/// `MUX_BUDGET_REFUSED`. The label names whether the debit could spend
	/// the drain reserve, and the credits it asked for are the value.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the trace.
	#[cfg(feature = "instrument")]
	fn trace_budget_refusal(&self, credits: u64, reserved: bool) -> TransportResult<()> {
		let Some(trace) = self.trace.as_ref() else {
			return Ok(());
		};

		let debit = if reserved {
			"reserved"
		} else {
			"unreserved"
		};
		Ok(trace.emit_event_with_value(events::MUX_BUDGET_REFUSED, debit, credits)?)
	}

	/// Returns `credits` to the outbound budget, for a debit whose payload
	/// stays unsent.
	///
	/// The balance caps at the terms of the epoch, so a refund that lands
	/// after a renewal restored the budget stops at those terms.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(crate) fn refund_budget(&self, credits: u64) {
		let mut state = self.lock();
		let Some(balance) = state.send_budget else {
			return;
		};

		let refunded = balance.saturating_add(credits);
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		let refunded = self.initial_send_budget.map_or(refunded, |terms| refunded.min(terms));
		state.send_budget = Some(refunded);
	}

	/// The credits left in the outbound budget, or `None` when the session is
	/// unmetered.
	#[cfg(any(test, feature = "testing-fdr"))]
	pub fn send_budget(&self) -> Option<u64> {
		self.lock().send_budget
	}

	/// Takes the pending ping of `opaque`, and reports whether one was there.
	#[cfg(test)]
	pub(crate) fn takes_ping(&self, opaque: u64) -> bool {
		self.lock().pending.take_ping(opaque).is_some()
	}

	/// The chunks that producers registered and that wait for a permit, across
	/// all streams.
	pub fn unsent_chunks(&self) -> u64 {
		self.lock().unsent_chunks
	}

	/// The current renewal phase, which the writer's renewal deadline reads.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn rekey_phase(&self) -> RekeyPhase {
		self.lock().rekey
	}

	/// Records whether a renewal request that the writer writes next meets
	/// the spend floor of its epoch.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn note_request_spend(&self, met: bool) {
		self.lock().request_spend_met = met;
	}

	/// Whether a renewal request that the writer writes next meets the spend
	/// floor of its epoch, as the writer last recorded.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn request_spend_met(&self) -> bool {
		self.lock().request_spend_met
	}

	/// Whether this endpoint may open a renewal at this instant. It requires
	/// the client role with rekey materials, an `Idle` phase, and a connection
	/// that admits work.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn renewal_ready(&self) -> bool {
		let state = self.lock();
		state.opens_renewals && state.admits_renewal()
	}

	/// Marks rekey materials attached, which in a role that opens renewals
	/// activates the renewal triggers and the admission gate.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn mark_rekey_attached(&self) {
		self.lock().opens_renewals = self.role.opens_renewals();
	}

	/// Transitions `Idle` to `AwaitingResponse` exactly once.
	///
	/// `open` runs under the state lock, so concurrent triggers collapse to a
	/// single opened renewal, and an `open` failure leaves the phase
	/// untouched. It returns `None` when a renewal is already in flight, the
	/// connection admits no work, or `open` declined.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn enter_renewal<T>(&self, open: impl FnOnce() -> Option<T>) -> Option<T> {
		let mut state = self.lock();
		if !state.admits_renewal() {
			return None;
		}

		let request = open()?;
		Self::advance_rekey(&mut state, RekeyEvent::Request).then_some(request)
	}

	/// Whether a held `RekeyAck` may be written: the renewal holds it, and
	/// every owed c2s chunk enqueued. Otherwise it parks `cx` on the rekey
	/// waker set, so the caller re-polls when the last owed chunk flushes.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn poll_ack_due(&self, cx: &Context<'_>) -> bool {
		let mut state = self.lock();
		if state.rekey.holds_ack() && state.unsent_chunks == 0 {
			return true;
		}

		park_waker(&mut state.rekey_wakers, cx);
		false
	}

	/// Admits a `RekeyResponse` (client) and enters
	/// [`RekeyPhase::FlushingAck`], where c2s admissions stay parked while owed
	/// chunks flush ahead of the `RekeyAck`.
	///
	/// The phase check and the move are one step under the lock, so a
	/// response that arrives out of order leaves the phase as it is. It
	/// returns whether it admitted the response.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn admit_rekey_response(&self) -> bool {
		let mut state = self.lock();
		if !Self::advance_rekey(&mut state, RekeyEvent::Response) {
			return false;
		}

		// The response releases the chunks parked on the hard floor, and owed
		// chunks may already be quiescent for the writer, so every parked task
		// wakes.
		state.wake_rekey_waiters();
		true
	}

	/// Whether a `RekeyResponse` that [`Self::admit_rekey_response`] refused is
	/// the late response of a renewal that this endpoint abandoned, which the
	/// reader passes over once.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn pass_abandoned_response(&self) -> bool {
		self.lock().take_owed(RekeyEvent::Response)
	}

	/// Records that the writer writes the `RekeyAck` (client), ahead of the
	/// write. The send cipher is active after the Ack, which lifts the
	/// hard-floor park.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn mark_ack_written(&self) {
		let mut state = self.lock();
		if !Self::advance_rekey(&mut state, RekeyEvent::Ack) {
			return;
		}

		state.rekey_hard_floor = false;
		state.wake_rekey_waiters();
	}

	/// Closes a renewal that completed (client, on `RekeyDone`), and reports
	/// whether the renewal closed.
	///
	/// - The phase check, the send budget reset, and the receipt rotation all
	///   happen under the lock, before any parked admission wakes, so an
	///   admission that debits the new epoch also reads its receipt.
	/// - A `RekeyDone` that arrives before the writer wrote the `RekeyAck` leaves the phase as it is.
	/// - The `RekeyDone` of a renewal that this endpoint abandoned after its
	///   `RekeyAck` closes it too, because the peer switched its send cipher
	///   at it.
	/// - A draining connection keeps its send budget. Its debits skip the
	///   park of the renewal, so a debit after the `RekeyAck` spends the old
	///   budget while the peer counts it in the new epoch, and the budget that
	///   it keeps stays at or below the peer's count.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn complete_renewal(&self, receipt: StoredReceipt) -> bool {
		let mut state = self.lock();
		let owed = state.take_owed(RekeyEvent::Done);
		if !owed && !Self::advance_rekey(&mut state, RekeyEvent::Done) {
			return false;
		}

		if !state.pending.is_draining() {
			state.send_budget = self.initial_send_budget;
		}

		// The receipt slot is always the inner lock, so the rotation here
		// keeps the lock order.
		self.rotate_receipt(receipt);
		Self::release_renewal(&mut state);
		true
	}

	/// Abandons the renewal from any phase after the attempt dies or meets a
	/// refusal. Admissions resume, the hard floor lifts, and parked tasks wake.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn finish_renewal(&self) {
		let mut state = self.lock();
		Self::abandon_renewal(&mut state);
	}

	/// Returns the renewal to `Idle` from any phase, and keeps the leg that the
	/// peer still sends for it. Apart from a completed renewal, this is the
	/// only write of `Idle`.
	fn abandon_renewal(state: &mut MuxState) {
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		state.keep_owed_leg();
		state.rekey = RekeyPhase::Idle;
		Self::release_renewal(state);
	}

	/// Lifts the hard floor and wakes everything parked on the renewal.
	fn release_renewal(state: &mut MuxState) {
		state.rekey_hard_floor = false;
		state.wake_rekey_waiters();
	}

	/// Parks new streams, new owed records, and data chunks, because send
	/// records are down to the drain headroom while a renewal is in flight. The
	/// response releases the owed chunks, and what else remains is reserved for
	/// control and the exchange legs.
	///
	/// # Phase check
	///
	/// The phase check and the park are one step under the lock. Only a
	/// renewal in flight can lift the floor, so a floor set after the reader
	/// closed the renewal would park data until the connection died. With the
	/// phase `Idle` it leaves the floor down and returns `false`, and the
	/// caller falls through to the drain decision.
	///
	/// # Fit check
	///
	/// The released chunks precede the `RekeyAck`, so the floor parks only
	/// while the `remaining` send records carry each owed chunk and the ack.
	/// The count and the park share the lock, and owed records stop growing
	/// at the park, so the chunks that the park counts are the chunks that
	/// the ack waits for. Otherwise it returns `false`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn park_hard_floor(&self, remaining: u64) -> bool {
		let mut state = self.lock();
		let owed_and_ack_fit = remaining > state.unsent_chunks;
		if !state.rekey.in_flight() || !owed_and_ack_fit {
			return false;
		}

		state.rekey_hard_floor = true;
		true
	}

	/// Restores the outbound budget to the negotiated terms at the `RekeyDone`
	/// boundary. The credit-match invariant keeps the epoch receipt's terms
	/// equal to the initial ones.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn reset_send_budget(&self) {
		self.lock().send_budget = self.initial_send_budget;
	}

	/// Publishes the completed epoch receipt to the handle accessors.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn rotate_receipt(&self, receipt: impl Into<Arc<StoredReceipt>>) {
		let mut slot = self.session_receipt.lock().unwrap_or_else(PoisonError::into_inner);
		*slot = Some(receipt.into());
	}

	/// The current epoch's dual-signed receipt, once a handshake or a renewal
	/// published one.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn session_receipt(&self) -> Option<Arc<StoredReceipt>> {
		let slot = self.session_receipt.lock().unwrap_or_else(PoisonError::into_inner);
		slot.as_ref().map(Arc::clone)
	}

	/// Records that a responder answered a stream with a fault of this
	/// endpoint: [`TransitStatus::Internal`] from a local inconsistency, or the
	/// status of a dispatch method that failed. The peer-observed status then
	/// has a local investigation trail.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the record.
	///
	/// [`TransitStatus::Internal`]: crate::policy::TransitStatus::Internal
	pub(crate) fn note_internal_error(&self) -> TransportResult<()> {
		#[cfg(feature = "instrument")]
		self.emit_event(events::MUX_INTERNAL_ERROR)?;
		Ok(())
	}

	/// Records that the responder refused a peer stream with `status`, as
	/// `MUX_STREAM_REFUSED`. The status names why, and it is the value a spec
	/// asserts.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the record.
	pub(crate) fn note_stream_refused(&self, status: TransitStatus) -> TransportResult<()> {
		#[cfg(feature = "instrument")]
		if let Some(trace) = self.trace.as_ref() {
			trace.emit_event_with_value(events::MUX_STREAM_REFUSED, status.as_str(), status)?;
		}

		#[cfg(not(feature = "instrument"))]
		let _ = status;

		Ok(())
	}

	/// Records that the responder routed one peer stream to the dispatch method
	/// of its kind, as the internal event `ROUTE_STEP`.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the record.
	pub(crate) fn note_route_step(&self) -> TransportResult<()> {
		#[cfg(feature = "instrument")]
		if let Some(trace) = self.trace.as_ref() {
			trace.emit_internal_event(InternalEvent::RouteStep)?;
		}

		Ok(())
	}

	/// Traces an admission refusal that a drain caused.
	///
	/// `MUX_EMIT_DRAINING` names a drain, so it fires for
	/// [`TransportError::Draining`] alone.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the trace.
	#[cfg(feature = "instrument")]
	fn trace_refusal(&self, refusal: &TransportError) -> TransportResult<()> {
		if matches!(refusal, TransportError::Draining) {
			self.emit_event(events::MUX_EMIT_DRAINING)?;
		}
		Ok(())
	}

	/// Writes a control-plane event twice: the core kind URN into the
	/// instrument log, and the stable label for spec assertions and CSP
	/// alphabets.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(feature = "instrument")]
	pub fn emit_event(&self, event: Urn<'static>) -> TransportResult<()> {
		let Some(trace) = self.trace.as_ref() else {
			return Ok(());
		};

		Ok(trace.emit_event(event)?)
	}

	/// Records a GoAway control event. The reason name labels why, and its
	/// code is the assertable value.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(feature = "instrument")]
	pub fn emit_goaway_event(&self, event: Urn<'static>, reason: GoAwayReason) -> TransportResult<()> {
		let Some(trace) = self.trace.as_ref() else {
			return Ok(());
		};

		Ok(trace.emit_event_with_value(event, reason.as_str(), u32::from(reason))?)
	}

	/// Reserves a cap slot for a locally-initiated stream, whose ID the open
	/// assigns later.
	///
	/// [`Self::poll_open_enqueue`] assigns the ID when the Open record
	/// enqueues, so it always matches the send order. This call checks
	/// admission (live drivers, the drain, the cap, the ID space) at the
	/// caller-visible initiation point.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- a driver of the connection ended.
	/// - [`TransportError::Draining`] -- a GoAway ended admission, or the ID space is exhausted.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::StreamsExhausted`] -- the open load is at the
	///   local cap.
	/// - The injected error, when the runtime fault model injects a fault at the event of the refusal.
	pub fn reserve_stream_slot(
		self: &Arc<Self>,
		sender: oneshot::Sender<StreamOutcome>,
	) -> TransportResult<StreamReservation> {
		self.reserve_slot(sender, None, OpenSlot::vacant())
	}

	/// Reserves a cap slot for a duplex stream, with the body that its reply
	/// streams into.
	///
	/// The reply forwarder waits with the reservation in the pending table and
	/// registers under the assigned ID when the Open record enqueues. A
	/// connection that fails or drains before then ends the body.
	///
	/// # Errors
	///
	/// - The errors of [`reserve_stream_slot`](Self::reserve_stream_slot).
	pub fn reserve_duplex_slot(
		self: &Arc<Self>,
		drained: mpsc::Sender<DrainNote>,
	) -> TransportResult<(StreamReservation, StreamBody)> {
		let slot = OpenSlot::vacant();
		let budget = self.reassembly_budget();
		let (body, reply) = StreamBody::pair(Arc::clone(&slot), self.initial_recv_credit, drained, budget);
		// The reply travels through the body, so the outcome has no reader and
		// the pending entry holds the cap slot and the forwarder alone.
		let (outcome, _) = oneshot::channel();
		let reservation = self.reserve_slot(outcome, Some(reply), slot)?;

		Ok((reservation, body))
	}

	/// Admits one reservation, with the reply forwarder of a duplex.
	///
	/// # Errors
	///
	/// - The errors of [`reserve_stream_slot`](Self::reserve_stream_slot).
	fn reserve_slot(
		self: &Arc<Self>,
		outcome: oneshot::Sender<StreamOutcome>,
		reply: Option<ForwardedStream>,
		slot: Arc<OpenSlot>,
	) -> TransportResult<StreamReservation> {
		let mut state = self.lock();
		if let Err(refusal) = state.admissible_stream_id() {
			drop(state);

			#[cfg(feature = "instrument")]
			self.trace_refusal(&refusal)?;

			return Err(refusal);
		}
		if state.pending.open_load() >= cap_as_usize(self.local_cap) {
			drop(state);

			#[cfg(feature = "instrument")]
			self.emit_event(events::MUX_STREAMS_EXHAUSTED)?;

			return Err(TransportError::OperationFailed(TransportFailure::StreamsExhausted));
		}

		let key = state.pending.reserve(outcome, reply)?;
		state.wake_open_waiters();
		drop(state);

		Ok(StreamReservation { shared: Arc::clone(self), key: Some(key), slot })
	}

	/// The atomic open: it assigns the next stream ID and enqueues the stream's
	/// Open record in one critical section, so Opens reach the peer in strictly
	/// increasing ID order, however concurrent initiations interleave.
	///
	/// The caller MUST have reserved queue capacity through `poll_ready` on
	/// `outbound` first.
	///
	/// # Preconditions
	///
	/// It reads admission first, so a reservation that a GoAway or a failure
	/// ended refuses at once, and then the rekey hard floor, which holds an
	/// Open as it holds any growth of owed records. Each check runs before it
	/// consumes the ID, so a `Pending` leaves the ID and the queue slot free.
	/// The fresh ledger's initial credit is at least one, so the Open's own
	/// credit debit proceeds at once.
	///
	/// # Errors
	///
	/// - [`TransportError::Draining`] -- admission ended after the reservation.
	/// - [`TransportError::InvalidState`] -- the reservation already opened.
	/// - [`TransportError::DerError`] -- the Open record does not encode.
	/// - [`TransportError::ConnectionClosed`] -- a driver of the connection ended.
	fn poll_open_enqueue(
		&self,
		reservation: &mut StreamReservation,
		request: &mut OpenRequest<'_>,
		outbound: &mut mpsc::Sender<Outbound>,
		cx: &mut Context<'_>,
	) -> Poll<TransportResult<u32>> {
		let mut state = self.lock();
		let stream_id = match state.admissible_stream_id() {
			Ok(stream_id) => stream_id,
			Err(refusal) => return Poll::Ready(Err(refusal)),
		};

		let seed = SendStep::Owe(request.records);
		if seed.held(&state) {
			park_waker(&mut state.rekey_wakers, cx);
			return Poll::Pending;
		}

		// This builds the record before anything registers, so an Open that
		// does not encode leaves the reservation whole.
		let package = match MuxOpenPackage::new(stream_id, request.last, request.kind, request.payload) {
			Ok(package) => package,
			Err(err) => return Poll::Ready(Err(TransportError::DerError(err))),
		};
		let Some(key) = reservation.key.take() else {
			// Unreachable by construction: a reservation opens once.
			return Poll::Ready(Err(TransportError::InvalidState));
		};

		let reply = match state.pending.open(key, stream_id) {
			Ok(reply) => reply,
			// Unreachable by construction: the decider read this table under
			// the same lock, and it refuses after each end that resolves a
			// reservation.
			Err(refusal) => return Poll::Ready(Err(refusal)),
		};

		state.next_stream_id = stream_id.checked_add(2);
		reservation.slot.assign(stream_id);
		// Seed the ledger, then take the Open's own credit. The floor is down
		// and the initial grant floor is one, so both steps apply at once.
		state.send_streams.insert(stream_id, SendStream::new(self.initial_send_credit));

		let seeded = state.poll_send_step(stream_id, seed, cx);
		let credited = state.poll_send_step(stream_id, SendStep::Chunk, cx);
		if let (Poll::Ready(Err(err)), _) | (_, Poll::Ready(Err(err))) = (seeded, credited) {
			return Poll::Ready(Err(err));
		}

		// The forwarder registers before the Open can reach the peer, so a
		// reply chunk always finds it.
		if let Some(forwarder) = reply {
			self.insert_duplex(&state, stream_id, forwarder);
		}

		let package = package.with_route(request.target.take(), request.hops_remaining);
		let enqueued = outbound
			.start_send(Outbound::Envelope(package.into()))
			.map_err(|_| TransportError::ConnectionClosed);

		if enqueued.is_err() {
			// The Open stayed off the queue, so each registration that waits
			// on it drops here, and each dropped sender ends its half of the
			// stream.
			drop(self.take_duplex(&state, stream_id));
			drop(state.release_pending(stream_id));
		}

		Poll::Ready(enqueued.map(|()| stream_id))
	}

	/// Detaches a pending stream's outcome sender and releases its sender
	/// ledger, or returns `None` for an unknown ID. It ends the stream through
	/// [`Self::end_local_with`], so a duplex reply body reads its closed
	/// channel.
	pub fn remove_pending(&self, stream_id: u32) -> Option<oneshot::Sender<StreamOutcome>> {
		let (_closed, entry) = self.end_local_with(stream_id, |_forwarder| {});
		entry
	}

	/// Registers a locally-initiated ping and returns its correlation value.
	///
	/// It refuses the ping while the connection drains, because a peer that
	/// honors the GoAway contract reserves the records it has left for owed
	/// stream traffic (see [`MuxSettings::drain_reserve_records`]).
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- a driver of the connection ended.
	/// - [`TransportError::Draining`] -- a GoAway went out or came in.
	/// - The injected error, when the runtime fault model injects a fault at the event of the refusal.
	pub fn allocate_ping(&self, sender: oneshot::Sender<()>) -> TransportResult<u64> {
		let mut state = self.lock();
		if let Some(refusal) = state.pending.refusal() {
			drop(state);

			#[cfg(feature = "instrument")]
			self.trace_refusal(&refusal)?;

			return Err(refusal);
		}

		let opaque = state.next_ping_opaque;
		state.pending.admit_ping(opaque, sender)?;
		state.next_ping_opaque = opaque.wrapping_add(1);

		Ok(opaque)
	}

	/// Resolves a pending ping. It discards an unknown correlation value
	/// silently, because a stale ack that races a dropped ping future is
	/// benign.
	pub fn resolve_ping(&self, opaque: u64) {
		if let Some(sender) = self.lock().pending.take_ping(opaque) {
			// A dropped receiver is a ping future already gone, and its late
			// ack is as benign as a stale one.
			let _ = sender.send(());
		}
	}

	/// Forgets a pending ping, and drops its sender unresolved.
	pub fn remove_pending_ping(&self, opaque: u64) {
		self.lock().pending.forget_ping(opaque);
	}

	/// Whether this endpoint already sent its GoAway.
	pub fn shutdown_begun(&self) -> bool {
		self.lock().goaway_sent.is_some()
	}

	/// Whether the writer reserves its remaining records for owed stream
	/// traffic: this endpoint sent its GoAway, or the rekey hard floor parks
	/// data until a renewal ends.
	pub(crate) fn reserves_records(&self) -> bool {
		let state = self.lock();
		state.goaway_sent.is_some() || state.rekey_hard_floor
	}

	/// Drops every pending slot on connection failure.
	///
	/// - Receivers observe cancellation.
	/// - Producers parked on a stream observe the drop of its ledger.
	/// - Any renewal in flight is dead, and the peer abandoned its `RekeyDone`,
	///   so parked admissions resume and meet the failure.
	/// - Admission ends for good under the lock that clears the tables, so a
	///   stream or ping after the sweep fails at once with
	///   [`TransportError::ConnectionClosed`], because its driver is gone.
	pub fn fail_all_pending(&self) {
		let mut state = self.lock();
		state.pending.close();
		// An Open registers its reply forwarder under this lock, after the
		// table admits it, so the clear here, behind the close, catches every
		// forwarder the table admitted.
		self.fail_all_duplex(&state);

		state.send_streams.clear();
		state.unsent_chunks = 0;
		Self::abandon_renewal(&mut state);
		state.wake_drain_waiters();
		state.wake_slot_waiters();
		state.wake_open_waiters();
	}

	/// Resolves pending streams above `last_stream_id` as draining, because the
	/// peer's GoAway disowned them. A stream that holds only a reservation
	/// resolves the same way, because a GoAway ends admission. It records the
	/// peer's reason for [`MuxShared::goaway_reason`].
	///
	/// A duplex reply above the mark takes `Draining` in its body before the
	/// pending entries release, as [`Self::end_local_with`] orders one end.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at
	///   the event of the GoAway, after every stream above `last_stream_id`
	///   resolved.
	pub fn fail_pending_above(&self, last_stream_id: u32, reason: GoAwayReason) -> TransportResult<()> {
		{
			let mut state = self.lock();
			state.goaway_received = Some(last_stream_id);
			state.goaway_reason = Some(reason);

			// An Open registers its reply forwarder under this lock, so the
			// sweep here catches every duplex reply above the watermark.
			self.fail_duplex_above(&state, last_stream_id);

			if let Some(first_dropped) = last_stream_id.checked_add(1) {
				for (stream_id, sender) in state.pending.take_streams_from(first_dropped) {
					// A dropped receiver is an initiator that gave up before
					// the GoAway, which leaves nothing to resolve.
					let _ = sender.send(StreamOutcome::Draining);
					// The peer's credit for a stream it disowned has ended, so
					// the ledger goes and a producer parked on it wakes.
					state.drop_send_stream(stream_id);
				}
			}

			state.pending.drain();
			state.wake_drain_waiters();
			state.wake_slot_waiters();
			state.wake_rekey_waiters();
		}

		#[cfg(feature = "instrument")]
		self.emit_goaway_event(events::MUX_GOAWAY_RECV, reason)?;
		Ok(())
	}

	/// Halts the allocator and records the GoAway watermark. A stream that
	/// holds only a reservation resolves as draining, because a GoAway ends
	/// admission.
	///
	/// It returns the `last_stream_id` to advertise, or `None` when shutdown
	/// already began.
	pub fn begin_shutdown(&self) -> Option<u32> {
		Self::halt(&mut self.lock())
	}

	/// The [`Self::begin_shutdown`] of a state that the caller holds.
	fn halt(state: &mut MuxState) -> Option<u32> {
		if state.goaway_sent.is_some() {
			return None;
		}

		state.goaway_sent = Some(state.last_peer_stream_id);
		state.pending.drain();
		state.wake_slot_waiters();
		state.wake_rekey_waiters();

		Some(state.last_peer_stream_id)
	}

	/// Ends a renewal whose deadline passed. The check, the shutdown, and the
	/// abandonment share one lock, so a renewal that the reader concluded
	/// first keeps the connection.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn expire_renewal(&self) -> Expiry {
		let mut state = self.lock();
		if !state.rekey.in_flight() {
			return Expiry::Concluded;
		}

		let last_peer = Self::halt(&mut state);
		Self::abandon_renewal(&mut state);
		Expiry::Expired { last_peer }
	}

	/// Ends any renewal in flight on a refusal, and begins the shutdown. The
	/// shutdown and the abandonment share one lock, so no renewal opens
	/// between them.
	///
	/// It returns the `last_stream_id` to advertise, or `None` when shutdown
	/// already began.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn refuse_renewal(&self) -> Option<u32> {
		let mut state = self.lock();
		let last_peer = Self::halt(&mut state);
		Self::abandon_renewal(&mut state);
		last_peer
	}

	/// Validates and records the ID of a stream that the peer initiates, per
	/// [RFC 9113 § 5.1.1][rfc9113-5.1.1].
	///
	/// - The ID is odd or even to match the peer's role.
	/// - The ID is nonzero.
	/// - The ID is strictly greater than every earlier peer-initiated ID.
	///
	/// # Errors
	///
	/// - [`TransportError::InvalidMessage`] -- the ID breaks one of the rules above.
	///
	/// [rfc9113-5.1.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-5.1.1
	pub fn register_peer_stream(&self, stream_id: u32) -> TransportResult<PeerStream> {
		let mut state = self.lock();
		let rule = PeerOpenRule {
			peer: self.role.peer(),
			last: state.last_peer_stream_id,
			goaway_sent: state.goaway_sent,
		};

		let disposition = rule.admit(stream_id)?;

		state.last_peer_stream_id = stream_id;

		Ok(disposition)
	}

	/// The highest peer-initiated stream ID seen, or 0 before the first.
	pub fn last_peer_stream_id(&self) -> u32 {
		self.lock().last_peer_stream_id
	}

	/// Whether a new locally-initiated stream fits at this instant. It fits
	/// while both drivers run, before a GoAway in either direction, with a live
	/// ID space, and with an open load under the cap.
	pub fn has_stream_headroom(&self) -> bool {
		let state = self.lock();

		let under_cap = state.pending.open_load() < cap_as_usize(self.local_cap);
		let admits = state.admissible_stream_id().is_ok();
		admits && under_cap
	}

	/// Whether any locally-initiated stream is pending or reserved.
	pub fn has_pending_streams(&self) -> bool {
		let state = self.lock();
		state.pending.open_load() > 0
	}

	/// Resolves once a locally-initiated stream is pending or reserved, at
	/// once while one is.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- the connection failed, so no stream opens on it.
	pub fn poll_stream_opened(&self, cx: &mut Context<'_>) -> Poll<TransportResult<()>> {
		let mut state = self.lock();
		if state.pending.is_closed() {
			return Poll::Ready(Err(TransportError::ConnectionClosed));
		}
		if state.pending.open_load() > 0 {
			return Poll::Ready(Ok(()));
		}

		park_waker(&mut state.open_wakers, cx);

		Poll::Pending
	}

	/// Whether `stream_id` awaits its response.
	pub fn is_pending(&self, stream_id: u32) -> bool {
		self.lock().pending.holds_stream(stream_id)
	}

	/// Keeps the entries of `streams` whose stream awaits its response, under
	/// one hold of the lock.
	pub fn retain_pending<V>(&self, streams: &mut HashMap<u32, V>) {
		let state = self.lock();
		streams.retain(|stream_id, _| state.pending.holds_stream(*stream_id));
	}

	/// The reason that the peer's GoAway carried, once received.
	pub fn goaway_reason(&self) -> Option<GoAwayReason> {
		self.lock().goaway_reason
	}

	/// Resolves once the connection would admit a locally-initiated stream.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- a driver of the connection ended.
	/// - [`TransportError::Draining`] -- a GoAway ended admission, or the ID space is exhausted.
	pub fn poll_stream_slot(&self, cx: &mut Context<'_>) -> Poll<TransportResult<()>> {
		let mut state = self.lock();
		if let Err(refusal) = state.admissible_stream_id() {
			return Poll::Ready(Err(refusal));
		}
		if state.pending.open_load() < cap_as_usize(self.local_cap) {
			return Poll::Ready(Ok(()));
		}

		park_waker(&mut state.slot_wakers, cx);

		Poll::Pending
	}
}

/// A future that resolves once the connection would admit a locally-initiated
/// stream, or fails once admission has ended for good.
pub struct StreamSlot {
	shared: Arc<MuxShared>,
}

impl Future for StreamSlot {
	type Output = TransportResult<()>;

	fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportResult<()>> {
		self.shared.poll_stream_slot(cx)
	}
}

/// A future that resolves once the pending table drains: every in-flight local
/// stream completed, failed, or met a cancel.
pub struct DrainPending {
	shared: Arc<MuxShared>,
}

impl Future for DrainPending {
	type Output = ();

	fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
		let mut state = self.shared.lock();
		if state.pending.stream_count() == 0 {
			return Poll::Ready(());
		}

		park_waker(&mut state.drain_wakers, cx);

		Poll::Pending
	}
}

impl CancelReason {
	/// The transport error a caller observes for this cancel reason.
	pub fn cancel_error(&self) -> TransportError {
		match self {
			CancelReason::Cancelled => TransportError::OperationFailed(TransportFailure::Cancelled),
			CancelReason::Timeout => TransportError::OperationFailed(TransportFailure::DeadlineExceeded),
			CancelReason::Rejected => TransportError::OperationFailed(TransportFailure::ResourceExhausted),
			// An app-coded cancel counts as a cancel, so it maps to `Cancelled`
			// whatever its code.
			CancelReason::Application(_) => TransportError::OperationFailed(TransportFailure::Cancelled),
		}
	}
}

#[cfg(test)]
impl MuxShared {
	/// Connection state of `role` under `settings`, shared.
	pub(crate) fn fixture(role: MuxRole, settings: &MuxSettings) -> Arc<Self> {
		Arc::new(MuxShared::new(role, settings))
	}

	/// The state of [`Self::fixture`], whose reassemblies charge `budget`.
	pub(crate) fn budgeted_fixture(role: MuxRole, settings: &MuxSettings, budget: Arc<ReassemblyBudget>) -> Arc<Self> {
		let mut shared = MuxShared::new(role, settings);
		shared.reassembly_budget = budget;
		Arc::new(shared)
	}

	/// Connection state of `role` under `settings` that records into `trace`.
	#[cfg(feature = "instrument")]
	pub(crate) fn traced(role: MuxRole, settings: &MuxSettings, trace: TraceCollector) -> Self {
		let mut shared = MuxShared::new(role, settings);
		shared.trace = Some(trace);
		shared
	}
}

/// The facts of one connection that decide its next step, which the
/// connection model of the suite reads as the name of a state.
#[cfg(all(feature = "testing", mux_rekey))]
impl MuxShared {
	/// Each fact of the shared state that a later step reads, with the ledger
	/// of each of `stream_ids`.
	///
	/// Each waker list names each waker that it holds by the place of its
	/// party in `parties`, where a party with no waker is [`None`]. A waker of
	/// no party reads as [`None`], so a stale waker stays a fact.
	pub fn facts<'a>(
		&self,
		stream_ids: impl IntoIterator<Item = u32>,
		parties: impl IntoIterator<Item = Option<&'a Waker>>,
	) -> String {
		let parties: Vec<Option<&Waker>> = parties.into_iter().collect();
		let named = |wakers: &[Waker]| {
			let party_of = |waker: &Waker| {
				parties
					.iter()
					.position(|party| party.is_some_and(|party| party.will_wake(waker)))
			};
			let mut named: Vec<Option<usize>> = wakers.iter().map(party_of).collect();
			named.sort_unstable();
			named
		};

		let state = self.lock();
		let MuxState {
			next_stream_id,
			last_peer_stream_id,
			pending,
			// Pings take no part in the model.
			next_ping_opaque: _,
			send_streams,
			send_budget,
			unsent_chunks,
			goaway_sent,
			goaway_received,
			goaway_reason,
			drain_wakers,
			slot_wakers,
			open_wakers,
			rekey,
			rekey_hard_floor,
			abandoned_leg,
			opens_renewals,
			request_spend_met,
			rekey_wakers,
		} = &*state;
		let ledgers: Vec<_> = stream_ids
			.into_iter()
			.map(|stream_id| send_streams.get(&stream_id))
			.map(|ledger| ledger.map(|ledger| (ledger.unsent, ledger.sent, ledger.limit, named(&ledger.wakers))))
			.collect();

		let admission = (pending.refusal(), pending.open_load(), next_stream_id, last_peer_stream_id);
		let budget = (send_budget, unsent_chunks);
		let goaway = (goaway_sent, goaway_received, goaway_reason);
		let renewal = (
			rekey,
			rekey_hard_floor,
			abandoned_leg,
			opens_renewals,
			request_spend_met,
			named(rekey_wakers),
		);
		let parked = (named(drain_wakers), named(slot_wakers), named(open_wakers));
		format!("{admission:?} {budget:?} {goaway:?} {renewal:?} {ledgers:?} {parked:?}")
	}

	/// The chunks of `stream_id` that wait to enqueue.
	pub fn owed(&self, stream_id: u32) -> u64 {
		let state = self.lock();
		state.send_streams.get(&stream_id).map_or(0, |ledger| ledger.unsent)
	}

	/// Whether the owed chunks of the connection differ from the sum of the
	/// owed chunks of each ledger.
	pub fn owed_count_drifts(&self) -> bool {
		let state = self.lock();
		let ledgers: u64 = state.send_streams.values().map(|ledger| ledger.unsent).sum();
		ledgers != state.unsent_chunks
	}

	/// Whether the rekey hard floor holds.
	pub fn hard_floor(&self) -> bool {
		self.lock().rekey_hard_floor
	}

	/// The cap slots that the pending table holds: one for each open stream
	/// and one for each reserved stream.
	pub fn open_load(&self) -> usize {
		self.lock().pending.open_load()
	}

	/// Whether the pending table admits new streams, which a GoAway in either
	/// direction or the end of a driver ends.
	pub fn admits_streams(&self) -> bool {
		self.lock().pending.refusal().is_none()
	}

	/// Whether a producer of `stream_id` waits for a credit grant: it parked
	/// on the ledger, and the ledger is at its credit limit.
	pub fn awaits_credit(&self, stream_id: u32) -> bool {
		let state = self.lock();
		let ledger = state.send_streams.get(&stream_id);
		ledger.is_some_and(|ledger| !ledger.wakers.is_empty() && ledger.sent >= ledger.limit)
	}
}

#[cfg(test)]
mod tests {
	use super::super::fixtures::{drained, noop_cx};
	use super::super::link::{MuxLink, Pulse};
	use super::*;

	use crate::constants::DEFAULT_HOP_BUDGET;
	use crate::testing::fixtures::wake::FlagWake;
	use crate::testing::TestResult;
	use crate::transport::envelopes::MuxEnvelope;

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	use crate::transport::envelopes::MuxPingPackage;

	#[cfg(feature = "instrument")]
	use super::super::fixtures::poll_now;
	#[cfg(feature = "instrument")]
	use crate::testing::fixtures::TestTrace;
	#[cfg(feature = "instrument")]
	use crate::trace::AssertionValue;

	/// The stream cap of a [`link_in`] link.
	const LINK_CAP: u32 = 2;

	// The cases check every renewal event from every renewal phase, so the
	// table admits each step from the phase before it alone.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		fn the_rekey_table((phase, event, after): (RekeyPhase, RekeyEvent, Option<RekeyPhase>)) {
			assert_eq!(phase.after(event), after);
		}
		cases {
			idle_requests => (RekeyPhase::Idle, RekeyEvent::Request, Some(RekeyPhase::AwaitingResponse)),
			idle_refuses_response => (RekeyPhase::Idle, RekeyEvent::Response, None),
			idle_refuses_ack => (RekeyPhase::Idle, RekeyEvent::Ack, None),
			idle_refuses_done => (RekeyPhase::Idle, RekeyEvent::Done, None),
			awaiting_response_refuses_request => (RekeyPhase::AwaitingResponse, RekeyEvent::Request, None),
			awaiting_response_admits_response => (RekeyPhase::AwaitingResponse, RekeyEvent::Response, Some(RekeyPhase::FlushingAck)),
			awaiting_response_refuses_ack => (RekeyPhase::AwaitingResponse, RekeyEvent::Ack, None),
			awaiting_response_refuses_done => (RekeyPhase::AwaitingResponse, RekeyEvent::Done, None),
			flushing_ack_refuses_request => (RekeyPhase::FlushingAck, RekeyEvent::Request, None),
			flushing_ack_refuses_response => (RekeyPhase::FlushingAck, RekeyEvent::Response, None),
			flushing_ack_writes_ack => (RekeyPhase::FlushingAck, RekeyEvent::Ack, Some(RekeyPhase::AwaitingDone)),
			flushing_ack_refuses_done => (RekeyPhase::FlushingAck, RekeyEvent::Done, None),
			awaiting_done_refuses_request => (RekeyPhase::AwaitingDone, RekeyEvent::Request, None),
			awaiting_done_refuses_response => (RekeyPhase::AwaitingDone, RekeyEvent::Response, None),
			awaiting_done_refuses_ack => (RekeyPhase::AwaitingDone, RekeyEvent::Ack, None),
			awaiting_done_completes => (RekeyPhase::AwaitingDone, RekeyEvent::Done, Some(RekeyPhase::Idle)),
		}
	}

	// A renewal is in flight off `Idle`, and the writer holds the ack back in
	// `FlushingAck` alone.
	crate::tb_cases! {
		fn a_rekey_phase_names_its_state((phase, in_flight, holds_ack): (RekeyPhase, bool, bool)) {
			assert_eq!((phase.in_flight(), phase.holds_ack()), (in_flight, holds_ack));
		}
		cases {
			idle => (RekeyPhase::Idle, false, false),
			awaiting_response => (RekeyPhase::AwaitingResponse, true, false),
			flushing_ack => (RekeyPhase::FlushingAck, true, true),
			awaiting_done => (RekeyPhase::AwaitingDone, true, false),
		}
	}

	/// Receives the peer's GoAway of `reason` above `last_stream_id` on
	/// `shared`, whose trace injects no fault.
	fn receive_goaway(shared: &MuxShared, last_stream_id: u32, reason: GoAwayReason) {
		let received = shared.fail_pending_above(last_stream_id, reason);
		received.expect("a state with no fault model records the GoAway");
	}

	/// Puts `outcome` in the pending table as the open stream `stream_id`.
	fn hold_pending(shared: &MuxShared, stream_id: u32, outcome: oneshot::Sender<StreamOutcome>) {
		let mut state = shared.lock();
		let key = state.pending.reserve(outcome, None).expect("the reader runs");
		state.pending.open(key, stream_id).expect("the reservation is fresh");
	}

	fn slot() -> oneshot::Sender<StreamOutcome> {
		oneshot::channel().0
	}

	fn ping_slot() -> oneshot::Sender<()> {
		oneshot::channel().0
	}

	/// An Open of a unary request that closes its send half and carries no
	/// payload.
	fn unary_request() -> OpenRequest<'static> {
		OpenRequest {
			kind: MuxStreamKind::Unary,
			last: true,
			payload: &[],
			records: 1,
			target: None,
			hops_remaining: DEFAULT_HOP_BUDGET,
		}
	}

	/// Polls the Open of a unary request under `reservation` once, with a
	/// writer queue that has room.
	fn enqueue(shared: &MuxShared, reservation: &mut StreamReservation) -> Poll<TransportResult<u32>> {
		let (mut outbound, _wire) = mpsc::channel(4);
		let mut request = unary_request();

		shared.poll_open_enqueue(reservation, &mut request, &mut outbound, &mut noop_cx())
	}

	/// Opens one stream through the production path. It reserves a slot, then
	/// atomically assigns the ID and enqueues the Open record.
	///
	/// # Panics
	///
	/// - The Open parks, which a writer queue with room never makes it do.
	fn open_one(shared: &Arc<MuxShared>) -> TransportResult<u32> {
		let mut reservation = shared.reserve_stream_slot(slot())?;
		match enqueue(shared, &mut reservation) {
			Poll::Ready(result) => result,
			Poll::Pending => panic!("a writer queue with room takes the Open at once"),
		}
	}

	/// Opens `count` streams on `shared`, and returns the ID of each in the
	/// order it opened.
	fn open_streams(shared: &Arc<MuxShared>, count: usize) -> Vec<u32> {
		(0..count)
			.map(|_| open_one(shared).expect("a test stream opens under the cap"))
			.collect()
	}

	/// Allocates `count` pings on `shared`, and returns the correlation value
	/// of each, in the order of allocation.
	fn allocate_pings(shared: &MuxShared, count: usize) -> Vec<u64> {
		(0..count)
			.map(|_| shared.allocate_ping(ping_slot()).expect("a test ping allocates on a live link"))
			.collect()
	}

	fn poll_slot(shared: &MuxShared) -> Poll<TransportResult<()>> {
		let mut cx = noop_cx();
		shared.poll_stream_slot(&mut cx)
	}

	/// A state that a test brings a client link to before it asks the link a
	/// question.
	#[derive(Clone, Copy, Debug)]
	enum LinkState {
		/// A link with every slot of its cap free.
		Fresh,
		/// A link with every slot of its cap open.
		AtCap,
		/// A link whose local side began its shutdown.
		LocalShutdown,
		/// A link that received the peer's GoAway of the reason it holds.
		PeerGoAway(GoAwayReason),
		/// A link whose reader ended on a failure.
		Failed,
		/// A link whose local side began its shutdown before its reader failed.
		FailedWhileDraining,
		/// A link that opened the last stream ID of its space.
		IdSpaceSpent,
	}

	/// A client link of [`LINK_CAP`] streams in `state`.
	fn link_in(state: LinkState) -> Arc<MuxShared> {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(LINK_CAP));
		match state {
			LinkState::Fresh => {}
			LinkState::AtCap => {
				open_streams(&shared, LINK_CAP as usize);
			}
			LinkState::LocalShutdown => {
				shared.begin_shutdown();
			}
			LinkState::PeerGoAway(reason) => receive_goaway(&shared, 0, reason),
			LinkState::Failed => shared.fail_all_pending(),
			LinkState::FailedWhileDraining => {
				shared.begin_shutdown();
				shared.fail_all_pending();
			}
			LinkState::IdSpaceSpent => {
				shared.lock().next_stream_id = Some(u32::MAX);
				open_streams(&shared, 1);
			}
		}
		shared
	}

	/// Whether `answer` refuses as [`TransportError::Draining`].
	fn is_draining<T>(answer: &TransportResult<T>) -> bool {
		matches!(answer, Err(TransportError::Draining))
	}

	/// Whether `answer` refuses as [`TransportError::ConnectionClosed`].
	fn is_closed<T>(answer: &TransportResult<T>) -> bool {
		matches!(answer, Err(TransportError::ConnectionClosed))
	}

	// A cancel reason maps to the failure its stream ends with.
	crate::tb_cases! {
		fn a_cancel_reason_maps_to_its_failure((reason, failure): (CancelReason, TransportFailure)) {
			let error = reason.cancel_error();
			assert!(matches!(
				error,
				TransportError::OperationFailed(got) if got == failure
			));
		}
		cases {
			rejected => (CancelReason::Rejected, TransportFailure::ResourceExhausted),
			timeout => (CancelReason::Timeout, TransportFailure::DeadlineExceeded),
			cancelled => (CancelReason::Cancelled, TransportFailure::Cancelled),
			application => (CancelReason::Application(0x1000), TransportFailure::Cancelled),
		}
	}

	// Each role opens increasing stream IDs of its own parity.
	crate::tb_cases! {
		fn each_role_opens_increasing_ids_of_its_parity((role, ids): (MuxRole, &[u32])) {
			let shared = MuxShared::fixture(role, &MuxSettings::symmetric(8));
			assert_eq!(open_streams(&shared, ids.len()), ids);
		}
		cases {
			client => (MuxRole::Client, &[1, 3, 5]),
			server => (MuxRole::Server, &[2, 4]),
		}
	}

	/// An open slot reads vacant until the open assigns its ID, and then reads
	/// the ID.
	#[test]
	fn an_open_slot_reads_vacant_until_the_open_assigns_its_id() {
		let slot = OpenSlot::vacant();
		let before = slot.get();

		slot.assign(3);
		assert_eq!((before, slot.get()), (None, Some(3)));
	}

	// A new connection starts with no open by the peer and no GoAway, which is
	// the start that the proof of the peer open rule builds by hand.
	crate::tb_cases! {
		fn a_new_connection_starts_with_no_peer_open_and_no_goaway(role: MuxRole) {
			let shared = MuxShared::fixture(role, &MuxSettings::symmetric(8));
			assert_eq!(shared.last_peer_stream_id(), 0);
			assert!(!shared.shutdown_begun());
		}
		cases {
			client => MuxRole::Client,
			server => MuxRole::Server,
		}
	}

	// A link at its cap refuses an open as exhausted, and a link that drains
	// or failed refuses it by its end.
	crate::tb_cases! {
		fn a_link_that_cannot_open_refuses_the_open((state, refused): (LinkState, fn(&TransportResult<u32>) -> bool)) {
			let shared = link_in(state);
			let opened = open_one(&shared);
			assert!(refused(&opened));
		}
		cases {
			at_cap => (
				LinkState::AtCap,
				|opened| matches!(opened, Err(TransportError::OperationFailed(TransportFailure::StreamsExhausted))),
			),
			local_shutdown => (LinkState::LocalShutdown, is_draining),
			peer_goaway => (LinkState::PeerGoAway(GoAwayReason::Shutdown), is_draining),
			id_space_spent => (LinkState::IdSpaceSpent, is_draining),
			failed => (LinkState::Failed, is_closed),
		}
	}

	/// The first shutdown names the highest peer stream it admits, and a
	/// second shutdown names none.
	#[test]
	fn a_shutdown_names_its_watermark_once() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));

		let first = shared.begin_shutdown();
		let second = shared.begin_shutdown();
		assert_eq!((first, second), (Some(0), None));
	}

	/// A completed stream frees its cap slot for the next open.
	#[test]
	fn a_completed_stream_frees_its_cap_slot() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(1));
		open_streams(&shared, 1);

		let removed = shared.remove_pending(1);
		let reopened = open_streams(&shared, 1);
		assert!(removed.is_some());
		assert_eq!(reopened, [3]);
	}

	/// The atomic open gives the lower ID to whichever initiation sends its
	/// Open first, whatever the reservation order, so Opens reach the peer in
	/// strictly increasing ID order.
	#[test]
	fn ids_follow_the_open_order_and_not_the_reservation_order() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(4));
		let early = shared.reserve_stream_slot(slot())?;
		let first = open_one(&shared);

		drop(early);

		assert!(matches!(first, Ok(1)));
		assert!(matches!(open_one(&shared), Ok(3)));
		Ok(())
	}

	/// A reservation holds its cap slot until it drops.
	#[test]
	fn a_reservation_holds_its_cap_slot_until_it_drops() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(1));
		let held = shared.reserve_stream_slot(slot())?;
		let refused = open_one(&shared);

		drop(held);

		assert!(matches!(
			refused,
			Err(TransportError::OperationFailed(TransportFailure::StreamsExhausted))
		));
		assert!(matches!(open_one(&shared), Ok(1)));
		Ok(())
	}

	/// An open parked on the rekey hard floor holds its reservation, so the
	/// same reservation opens once the floor lifts.
	#[test]
	fn an_open_parked_on_the_rekey_floor_keeps_its_reservation() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(4));
		let mut reservation = shared.reserve_stream_slot(slot())?;

		shared.lock().rekey_hard_floor = true;
		let parked = enqueue(&shared, &mut reservation);
		shared.lock().rekey_hard_floor = false;

		let opened = enqueue(&shared, &mut reservation);
		assert!(matches!(parked, Poll::Pending));
		assert!(matches!(opened, Poll::Ready(Ok(1))));
		Ok(())
	}

	/// An end of the link and the test of the open it leaves.
	type ReserveGapCase = (fn(&MuxShared), fn(&TransportResult<u32>) -> bool);

	// An end that lands between reservation and enqueue stops the Open. The
	// reservation succeeds while admission is open, so this is the window the
	// enqueue itself has to close (CWE-362).
	crate::tb_cases! {
		fn an_end_between_reserve_and_enqueue_refuses_the_open(
			(end, refused): ReserveGapCase
		) -> TestResult {
			let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
			let mut reservation = shared.reserve_stream_slot(slot())?;
			end(&shared);

			let enqueued = enqueue(&shared, &mut reservation);
			assert!(matches!(&enqueued, Poll::Ready(answer) if refused(answer)));
			Ok(())
		}
		cases {
			goaway => (|shared| receive_goaway(shared, 0, GoAwayReason::Shutdown), is_draining),
			failure => (MuxShared::fail_all_pending, is_closed),
		}
	}

	// A link that drains refuses a new ping as draining, and a failed link
	// refuses it as closed, even one that began a drain first.
	crate::tb_cases! {
		fn a_link_that_ended_refuses_a_ping((state, refused): (LinkState, fn(&TransportResult<u64>) -> bool)) {
			let shared = link_in(state);
			let pinged = shared.allocate_ping(ping_slot());
			assert!(refused(&pinged));
		}
		cases {
			local_shutdown => (LinkState::LocalShutdown, is_draining),
			peer_goaway => (LinkState::PeerGoAway(GoAwayReason::Shutdown), is_draining),
			failed => (LinkState::Failed, is_closed),
			failed_while_draining => (LinkState::FailedWhileDraining, is_closed),
		}
	}

	// A peer of a server opens odd IDs alone, and ID 0 is reserved.
	crate::tb_cases! {
		fn an_invalid_peer_stream_id_is_refused(id: u32) {
			let server = MuxShared::fixture(MuxRole::Server, &MuxSettings::symmetric(8));
			assert!(matches!(server.register_peer_stream(id), Err(TransportError::InvalidMessage)));
		}
		cases {
			reserved_zero => 0,
			the_server_parity => 2,
		}
	}

	/// A peer stream ID at or below the last one the peer opened is refused.
	#[test]
	fn a_peer_stream_id_at_or_below_the_last_is_refused() {
		let server = MuxShared::fixture(MuxRole::Server, &MuxSettings::symmetric(8));
		assert!(matches!(server.register_peer_stream(5), Ok(PeerStream::Accept)));
		assert!(matches!(server.register_peer_stream(3), Err(TransportError::InvalidMessage)));
		assert!(matches!(server.register_peer_stream(5), Err(TransportError::InvalidMessage)));
		assert!(matches!(server.register_peer_stream(7), Ok(PeerStream::Accept)));
	}

	/// A peer stream above the watermark of a local GoAway is rejected as
	/// draining.
	#[test]
	fn a_peer_stream_above_the_goaway_watermark_is_rejected_as_draining() {
		let server = MuxShared::fixture(MuxRole::Server, &MuxSettings::symmetric(8));
		assert!(matches!(server.register_peer_stream(1), Ok(PeerStream::Accept)));
		assert!(matches!(server.begin_shutdown(), Some(1)));
		assert!(matches!(server.register_peer_stream(3), Ok(PeerStream::RejectDraining)));
	}

	/// A received GoAway fails the pending streams above its watermark alone.
	#[test]
	fn a_goaway_fails_the_pending_streams_above_its_watermark_alone() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		let (sender_low, mut receiver_low) = oneshot::channel();
		let (sender_high, mut receiver_high) = oneshot::channel();

		hold_pending(&shared, 1, sender_low);
		hold_pending(&shared, 3, sender_high);
		receive_goaway(&shared, 1, GoAwayReason::Shutdown);

		assert!(matches!(receiver_low.try_recv(), Ok(None)));
		assert!(matches!(receiver_high.try_recv(), Ok(Some(StreamOutcome::Draining))));
	}

	/// Pings take increasing correlation values from zero.
	#[test]
	fn pings_allocate_increasing_opaque_values() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		assert_eq!(allocate_pings(&shared, 3), [0, 1, 2]);
	}

	/// An event on a link whose ping 0 is pending, and the test of what the
	/// receiver of that ping then reads.
	type PingEndCase = (fn(&MuxShared), fn(&Result<Option<()>, oneshot::Canceled>) -> bool);

	// A pending ping ends by the event that answers it: its ack resolves it,
	// an ack of a ping that left the pending table resolves nothing, so the
	// ping reads as cancelled, and a connection failure fails it.
	crate::tb_cases! {
		fn a_pending_ping_ends_by_the_event_that_answers_it((event, received): PingEndCase) {
			let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
			let (sender, mut receiver) = oneshot::channel();
			let allocated = shared.allocate_ping(sender);

			event(&shared);

			assert!(matches!(allocated, Ok(0)));
			assert!(received(&receiver.try_recv()));
		}
		cases {
			an_ack => (|shared| shared.resolve_ping(0), |read| matches!(read, Ok(Some(())))),
			a_stale_ack => (
				|shared| {
					shared.remove_pending_ping(0);
					shared.resolve_ping(0);
				},
				|read| matches!(read, Err(oneshot::Canceled)),
			),
			a_connection_failure => (MuxShared::fail_all_pending, |read| matches!(read, Err(oneshot::Canceled))),
		}
	}

	/// A failed connection is not ready to renew, even with its rekey
	/// materials attached.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_failed_connection_is_not_ready_to_renew() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		shared.mark_rekey_attached();
		shared.fail_all_pending();
		assert!(!shared.renewal_ready());
	}

	/// A server answers renewals and opens none, so its budget reserve takes
	/// the GoAway drain.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_server_is_not_ready_to_renew() {
		let shared = MuxShared::fixture(MuxRole::Server, &MuxSettings::symmetric(8));
		shared.mark_rekey_attached();
		assert!(!shared.renewal_ready());
	}

	/// A failed connection enters no renewal. The sweep returns the phase to
	/// `Idle`, so the phase alone would let a renewal open on a connection that
	/// cannot answer it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_failed_connection_enters_no_renewal() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		shared.fail_all_pending();
		assert!(shared.enter_renewal(|| Some(())).is_none());
	}

	/// A failed link refuses a reservation as closed.
	#[test]
	fn a_failed_link_refuses_a_reservation() {
		let shared = link_in(LinkState::Failed);
		let reserved = shared.reserve_stream_slot(slot());
		assert!(matches!(reserved, Err(TransportError::ConnectionClosed)));
	}

	/// Counts the `MUX_EMIT_DRAINING` events one refused ping leaves, on a
	/// connection that `end` has brought to its end.
	#[cfg(feature = "instrument")]
	fn drain_events_of_a_refused_ping(end: fn(&MuxShared)) -> usize {
		let trace = TraceCollector::new();
		let shared = MuxShared::traced(MuxRole::Client, &MuxSettings::symmetric(8), trace.share());
		end(&shared);

		let refused = shared.allocate_ping(ping_slot());
		refused.expect_err("an ended connection refuses a ping");

		TestTrace::records(&trace, events::MUX_EMIT_DRAINING).len()
	}

	// A refused ping traces a drain on a link that drains, and none on a
	// failed link, because the event names a drain.
	#[cfg(feature = "instrument")]
	crate::tb_cases! {
		fn a_refused_ping_traces_a_drain_by_its_end((end, drains): (fn(&MuxShared), usize)) {
			assert_eq!(drain_events_of_a_refused_ping(end), drains);
		}
		cases {
			local_shutdown => (
				|shared| {
					shared.begin_shutdown();
				},
				1,
			),
			failure => (MuxShared::fail_all_pending, 0),
		}
	}

	// A link has stream headroom while its cap has a free slot and it neither
	// drains nor failed.
	crate::tb_cases! {
		fn a_link_reports_its_stream_headroom((state, expected): (LinkState, bool)) {
			let shared = link_in(state);
			assert_eq!(shared.has_stream_headroom(), expected);
		}
		cases {
			fresh => (LinkState::Fresh, true),
			at_cap => (LinkState::AtCap, false),
			local_shutdown => (LinkState::LocalShutdown, false),
			failed => (LinkState::Failed, false),
		}
	}

	/// The pending streams track the streams in flight.
	#[test]
	fn pending_streams_track_the_streams_in_flight() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		assert!(!shared.has_pending_streams());

		open_streams(&shared, 1);

		assert!(shared.has_pending_streams());
		assert!(shared.remove_pending(1).is_some());
		assert!(!shared.has_pending_streams());
	}

	/// A reserved slot (`open_stream` before the first push) must pin the
	/// connection against the idle prune as a pending ID does.
	#[test]
	fn a_reserved_slot_counts_as_pending() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		let before = shared.has_pending_streams();
		let reservation = shared.reserve_stream_slot(slot())?;
		let held = shared.has_pending_streams();

		drop(reservation);

		assert_eq!((before, held, shared.has_pending_streams()), (false, true, false));
		Ok(())
	}

	// The GoAway reason a link reports comes from the peer alone, so a local
	// shutdown reports none.
	crate::tb_cases! {
		fn the_goaway_reason_comes_from_the_peer_alone((state, expected): (LinkState, Option<GoAwayReason>)) {
			let shared = link_in(state);

			assert_eq!(shared.goaway_reason(), expected);
		}
		cases {
			live => (LinkState::Fresh, None),
			peer_enhance_your_calm => (
				LinkState::PeerGoAway(GoAwayReason::EnhanceYourCalm),
				Some(GoAwayReason::EnhanceYourCalm),
			),
			local_shutdown => (LinkState::LocalShutdown, None),
		}
	}

	/// A state of the link and the test of its slot poll.
	type SlotPollCase = (LinkState, fn(&Poll<TransportResult<()>>) -> bool);

	// A slot poll is ready while the cap has room, pends at the cap, and
	// refuses by the end of a link that drains or failed.
	crate::tb_cases! {
		fn a_slot_poll_answers_by_link_state((state, answered): SlotPollCase) {
			let shared = link_in(state);
			assert!(answered(&poll_slot(&shared)));
		}
		cases {
			ready_with_headroom => (LinkState::Fresh, |polled| matches!(polled, Poll::Ready(Ok(())))),
			pending_at_cap => (LinkState::AtCap, |polled| matches!(polled, Poll::Pending)),
			draining_local => (
				LinkState::LocalShutdown,
				|polled| matches!(polled, Poll::Ready(Err(TransportError::Draining))),
			),
			draining_peer => (
				LinkState::PeerGoAway(GoAwayReason::Shutdown),
				|polled| matches!(polled, Poll::Ready(Err(TransportError::Draining))),
			),
			failed => (
				LinkState::Failed,
				|polled| matches!(polled, Poll::Ready(Err(TransportError::ConnectionClosed))),
			),
		}
	}

	/// A case that builds a link and parks the waker of `cx` on one waker list.
	#[cfg(all(feature = "testing-fdr", mux_rekey))]
	type ParkCase = fn(&mut Context<'_>) -> Arc<MuxShared>;

	// The facts name each parked waker on each waker list by the place of its
	// party, and name a waker of no party as none, so two states that park
	// different parties differ.
	#[cfg(all(feature = "testing-fdr", mux_rekey))]
	crate::tb_cases! {
		fn the_facts_name_the_party_of_each_parked_waker(park: ParkCase) {
			let (parked, idle) = (FlagWake::parked(), FlagWake::parked());
			let shared = park(&mut parked.cx());

			let ordered = shared.facts([1], [Some(parked.waker()), Some(idle.waker())]);
			let swapped = shared.facts([1], [Some(idle.waker()), Some(parked.waker())]);
			let unnamed = shared.facts([1], [None, None]);
			assert_ne!(ordered, swapped);
			assert_ne!(ordered, unnamed);
		}
		cases {
			ledger => |cx| {
				let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(1, None));
				owe(&shared, 1, 2);
				let first = shared.poll_send_chunk(1, &mut noop_cx());
				let parked = shared.poll_send_chunk(1, cx);
				assert_eq!((first.is_ready(), parked.is_pending()), (true, true));
				shared
			},
			rekey => |cx| {
				let shared = link_in(LinkState::Fresh);
				assert!(!shared.poll_ack_due(cx));
				shared
			},
			drain => |cx| {
				let shared = link_in(LinkState::AtCap);
				assert!(Pin::new(&mut shared.drain_pending()).poll(cx).is_pending());
				shared
			},
			slot => |cx| {
				let shared = link_in(LinkState::AtCap);
				assert!(shared.poll_stream_slot(cx).is_pending());
				shared
			},
			open => |cx| {
				let shared = link_in(LinkState::Fresh);
				assert!(shared.poll_stream_opened(cx).is_pending());
				shared
			},
		}
	}

	/// An event on the link and the test of the slot poll it wakes.
	type WakeCase = (fn(&MuxShared), fn(&Poll<TransportResult<()>>) -> bool);

	// A slot poll parked at the cap wakes on the event that answers it: a
	// freed slot, a shutdown, or a failure.
	crate::tb_cases! {
		fn a_parked_slot_poll_wakes_on_the_event_that_answers_it(
			(event, answered): WakeCase
		) {
			let shared = link_in(LinkState::AtCap);
			let parked = FlagWake::parked();
			let pending = shared.poll_stream_slot(&mut parked.cx());

			event(&shared);

			let woken = shared.poll_stream_slot(&mut parked.cx());
			assert!(matches!(pending, Poll::Pending));
			assert!(parked.woken());
			assert!(answered(&woken));
		}
		cases {
			slot_frees => (
				|shared| {
					shared.remove_pending(1).expect("stream 1 is pending");
				},
				|polled| matches!(polled, Poll::Ready(Ok(()))),
			),
			shutdown => (
				|shared| {
					shared.begin_shutdown();
				},
				|polled| matches!(polled, Poll::Ready(Err(TransportError::Draining))),
			),
			failure => (
				MuxShared::fail_all_pending,
				|polled| matches!(polled, Poll::Ready(Err(TransportError::ConnectionClosed))),
			),
		}
	}

	/// A reserved stream holds a cap slot before it has an ID, so each
	/// question about room counts it.
	#[test]
	fn a_reserved_slot_counts_against_the_headroom() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(1));
		let _held = shared.reserve_stream_slot(slot())?;
		assert!(!shared.has_stream_headroom());
		assert!(matches!(poll_slot(&shared), Poll::Pending));
		Ok(())
	}

	/// A slot poll parked on a reservation wakes when the reservation drops.
	#[test]
	fn a_parked_slot_poll_wakes_when_a_reservation_drops() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(1));
		let held = shared.reserve_stream_slot(slot())?;
		let parked = FlagWake::parked();
		let pending = shared.poll_stream_slot(&mut parked.cx());

		drop(held);

		assert!(matches!(pending, Poll::Pending));
		assert!(parked.woken());
		assert!(matches!(shared.poll_stream_slot(&mut parked.cx()), Poll::Ready(Ok(()))));
		Ok(())
	}

	fn metered_settings(initial_send_credit: u64, send_budget: Option<u64>) -> MuxSettings {
		let settings = MuxSettings::symmetric(4).with_initial_credit(initial_send_credit);
		settings.with_send_budget(send_budget)
	}

	/// Registers a ledger for `stream_id` that owes `chunks` records.
	fn owe(shared: &MuxShared, stream_id: u32, chunks: u64) {
		shared.register_send_stream(stream_id);
		// The setups leave the rekey floor down, so the records register at once.
		let _ = shared.poll_add_send_records(stream_id, chunks, &mut noop_cx());
	}

	/// A chunk parks at the credit limit of its stream and resumes on a
	/// grant.
	#[test]
	fn a_chunk_parks_at_its_credit_limit_and_resumes_on_a_grant() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(1, None));
		owe(&shared, 1, 2);

		let first = shared.poll_send_chunk(1, &mut noop_cx());
		let parked = FlagWake::parked();
		let pending = shared.poll_send_chunk(1, &mut parked.cx());

		shared.apply_credit_grant(1, 2);

		assert!(matches!(first, Poll::Ready(Ok(()))));
		assert!(matches!(pending, Poll::Pending));
		assert!(parked.woken());
		assert!(matches!(shared.poll_send_chunk(1, &mut noop_cx()), Poll::Ready(Ok(()))));
	}

	/// Only the reader applies a grant, so a ledger registered after it ended
	/// fails at its limit, with nothing to wait for.
	#[test]
	fn a_chunk_at_its_limit_fails_after_a_connection_failure() {
		let shared = MuxShared::fixture(MuxRole::Server, &metered_settings(1, None));
		shared.fail_all_pending();
		owe(&shared, 2, 2);

		let first = shared.poll_send_chunk(2, &mut noop_cx());
		let at_limit = shared.poll_send_chunk(2, &mut noop_cx());
		assert!(matches!(first, Poll::Ready(Ok(()))));
		assert!(matches!(at_limit, Poll::Ready(Err(TransportError::ConnectionClosed))));
	}

	/// The peer's credit for a stream its GoAway disowned has ended, so a
	/// producer parked on that stream has to wake with the sweep.
	#[test]
	fn a_goaway_wakes_a_producer_parked_above_its_watermark() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(1, None));
		open_streams(&shared, 1);

		let parked = FlagWake::parked();
		let pending = shared.poll_send_chunk(1, &mut parked.cx());

		receive_goaway(&shared, 0, GoAwayReason::Shutdown);

		let resumed = shared.poll_send_chunk(1, &mut parked.cx());
		assert!(matches!(pending, Poll::Pending));
		assert!(parked.woken());
		assert!(matches!(
			resumed,
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled)))
		));
	}

	/// An Open that the writer queue refuses stays off the queue, so the
	/// stream, the ledger, and the reply forwarder that wait on it all drop.
	#[test]
	fn an_open_that_does_not_enqueue_registers_nothing() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(8));
		let (drained, _notes) = mpsc::channel(1);
		let (mut reservation, mut body) = shared.reserve_duplex_slot(drained)?;
		let (mut outbound, wire) = mpsc::channel(4);

		drop(wire);

		let mut request = OpenRequest { kind: MuxStreamKind::Duplex, ..unary_request() };
		let enqueued = reservation.poll_open(&mut request, &mut outbound, &mut noop_cx());
		assert!(matches!(enqueued, Poll::Ready(Err(TransportError::ConnectionClosed))));
		assert!(!shared.has_pending_streams());
		assert!(matches!(
			shared.poll_send_chunk(1, &mut noop_cx()),
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled)))
		));
		assert!(matches!(
			body.poll_chunk_now(),
			Poll::Ready(Err(TransportError::ConnectionClosed))
		));
		Ok(())
	}

	/// A chunk fails as cancelled once its ledger drops.
	#[test]
	fn a_chunk_fails_after_its_ledger_drops() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(1, None));
		owe(&shared, 1, 1);
		shared.finish_send_stream(1);
		assert!(matches!(
			shared.poll_send_chunk(1, &mut noop_cx()),
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled)))
		));
	}

	/// A grant at or below the current credit limit leaves the limit as it
	/// is.
	#[test]
	fn a_grant_below_the_limit_leaves_the_limit() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(2, None));
		owe(&shared, 1, 4);
		shared.apply_credit_grant(1, 1);

		let mut cx = noop_cx();
		assert!(matches!(shared.poll_send_chunk(1, &mut cx), Poll::Ready(Ok(()))));
		assert!(matches!(shared.poll_send_chunk(1, &mut cx), Poll::Ready(Ok(()))));
		assert!(matches!(shared.poll_send_chunk(1, &mut cx), Poll::Pending));
	}

	/// The unsent chunks fall with each sent chunk and each finished stream.
	#[test]
	fn unsent_chunks_track_each_send_and_each_finished_stream() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(8, None));
		owe(&shared, 1, 3);
		owe(&shared, 3, 2);
		assert_eq!(shared.unsent_chunks(), 5);

		let mut cx = noop_cx();
		assert!(matches!(shared.poll_send_chunk(1, &mut cx), Poll::Ready(Ok(()))));
		assert_eq!(shared.unsent_chunks(), 4);

		shared.finish_send_stream(1);
		assert_eq!(shared.unsent_chunks(), 2);

		shared.finish_send_stream(3);
		assert_eq!(shared.unsent_chunks(), 0);
	}

	/// A send budget fails a debit past its spendable credits fast, and lets
	/// owed traffic alone spend its drain reserve.
	#[test]
	fn a_budget_fails_fast_and_spends_its_reserve_on_owed_traffic_alone() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		// Of 10 credits, 5 are reserved, so a debit of 4 stays `Healthy`.
		assert!(matches!(shared.debit_send_budget(4, false), Ok(BudgetStanding::Healthy)));
		// With 6 credits left and 1 spendable, a debit of 6 must fail fast
		// in place of a park.
		assert!(matches!(
			shared.debit_send_budget(6, false),
			Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted))
		));
		// The last spendable credit tips the balance into the reserve.
		assert!(matches!(shared.debit_send_budget(1, false), Ok(BudgetStanding::Exhausting)));
		// Owed (reserved) traffic spends inside the reserve.
		assert!(matches!(shared.debit_send_budget(5, true), Ok(BudgetStanding::Exhausting)));
		// The reserve also refuses an overdraft.
		assert!(matches!(
			shared.debit_send_budget(1, true),
			Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted))
		));
	}

	/// What an admission of a debit of `credits` past a budget of 10 credits
	/// leaves: whether the budget refused it as exhausted, and the labels and
	/// the values of its refusal records.
	#[cfg(feature = "instrument")]
	fn refusal_records(credits: u64, reserved: bool) -> (bool, Vec<Option<String>>, Vec<Option<AssertionValue>>) {
		let trace = TraceCollector::new();
		let shared = MuxShared::traced(MuxRole::Client, &MuxSettings::budgeted(10), trace.share());

		let refused = poll_now(shared.admit_debit(credits, reserved));
		let exhausted = matches!(
			refused,
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted)))
		);

		let labels = TestTrace::labels(&trace, events::MUX_BUDGET_REFUSED);
		let values = trace.drain_assertions().into_iter().map(|record| record.value).collect();
		(exhausted, labels, values)
	}

	// The refusal of a debit names whether the debit could spend the drain
	// reserve, and carries the credits it asked for as its value.
	#[cfg(feature = "instrument")]
	crate::tb_cases! {
		fn a_refused_debit_records_its_refusal((reserved, label): (bool, &str)) {
			let expected = (true, vec![Some(label.to_owned())], vec![Some(AssertionValue::from(11u64))]);
			assert_eq!(refusal_records(11, reserved), expected);
		}
		cases {
			unreserved => (false, "unreserved"),
			reserved => (true, "reserved"),
		}
	}

	/// A refund that lands after a renewal restored the budget stops at the
	/// terms of the epoch.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_refund_after_a_renewal_stays_within_the_terms() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		shared.debit_send_budget(4, false)?;
		shared.reset_send_budget();
		shared.refund_budget(4);
		assert_eq!(shared.send_budget(), Some(10));
		Ok(())
	}

	/// An unmetered budget stays healthy under any debit.
	#[test]
	fn an_unmetered_budget_stays_healthy() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(1, None));
		assert!(matches!(shared.debit_send_budget(u64::MAX, false), Ok(BudgetStanding::Healthy)));
	}

	/// The send records left that carry one owed chunk and the `RekeyAck`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	const ONE_CHUNK_AND_ACK: u64 = 2;

	/// The outcome of one poll of a producer, in a form that compares.
	#[derive(Debug, PartialEq, Eq)]
	enum Polled {
		Pending,
		Ready,
		Cancelled,
		Draining,
		Failed,
	}

	impl<T> From<Poll<TransportResult<T>>> for Polled {
		fn from(poll: Poll<TransportResult<T>>) -> Self {
			match poll {
				Poll::Pending => Self::Pending,
				Poll::Ready(Ok(_)) => Self::Ready,
				Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled))) => Self::Cancelled,
				Poll::Ready(Err(TransportError::Draining)) => Self::Draining,
				Poll::Ready(Err(_)) => Self::Failed,
			}
		}
	}

	/// A producer of one stream that a renewal holds back.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[derive(Debug, Clone, Copy)]
	enum Producer {
		/// A trailer or a push that owes one more record, which the floor holds.
		Owe,
		/// An owed chunk, which the floor holds until the response.
		Chunk,
		/// A push that debits the budget, which the renewal holds.
		Debit,
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	impl Producer {
		/// Polls this producer of `stream_id` once under `cx`.
		fn poll(self, shared: &MuxShared, stream_id: u32, cx: &mut Context<'_>) -> Polled {
			match self {
				Self::Owe => shared.poll_add_send_records(stream_id, 1, cx).into(),
				Self::Chunk => {
					let (mut outbound, _wire) = mpsc::channel(4);
					let mut envelope = Some(TransportEnvelope::from(MuxPingPackage::new(false, 0)));
					shared.poll_send_enqueue(stream_id, &mut outbound, &mut envelope, cx).into()
				}
				Self::Debit => shared.poll_admit_stream_debit(stream_id, 0, false, cx).into(),
			}
		}
	}

	/// An end of one stream while its producer waits.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[derive(Debug, Clone, Copy)]
	enum End {
		/// A cancel or an early answer removes the stream.
		Cancel,
		/// The peer's GoAway disowns every stream.
		GoAway,
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	impl End {
		/// Ends `stream_id` on `shared`.
		fn of(self, shared: &MuxShared, stream_id: u32) {
			match self {
				Self::Cancel => drop(shared.remove_pending(stream_id)),
				Self::GoAway => receive_goaway(shared, 0, GoAwayReason::Shutdown),
			}
		}
	}

	/// Puts a client-side shared state into an in-flight renewal.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn begin_client_renewal(shared: &MuxShared) {
		shared.mark_rekey_attached();

		let mut state = shared.lock();

		state.rekey = RekeyPhase::AwaitingResponse;
	}

	/// An admission parks across a renewal and resumes when it finishes.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn an_admission_parks_across_a_renewal_and_resumes() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		begin_client_renewal(&shared);

		let parked = FlagWake::parked();
		let pending = shared.poll_admit_debit(1, false, &mut parked.cx());

		shared.finish_renewal();

		let admitted = shared.poll_admit_debit(1, false, &mut noop_cx());
		assert!(matches!(pending, Poll::Pending));
		assert!(parked.woken());
		assert!(matches!(admitted, Poll::Ready(Ok(BudgetStanding::Healthy))));
	}

	/// A waker that records whether the epoch receipt had rotated when it
	/// woke.
	struct ReceiptWitness {
		shared: Arc<MuxShared>,
		rotated: core::sync::atomic::AtomicBool,
	}

	impl futures::task::ArcWake for ReceiptWitness {
		fn wake_by_ref(arc_self: &Arc<Self>) {
			let rotated = arc_self.shared.session_receipt().is_some();
			arc_self.rotated.store(rotated, core::sync::atomic::Ordering::SeqCst);
		}
	}

	/// An admission released by a completed renewal debits the new epoch, so
	/// it must find the new epoch's receipt already in place when it wakes.
	#[tokio::test]
	async fn a_released_admission_reads_the_new_epoch_receipt() {
		use crate::transport::rekey::ClientRekey;

		let (mut client, mut server) = ClientRekey::fixture_pair();
		let (client_install, _) = client.exchange_with(&mut server).await;

		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		begin_client_renewal(&shared);
		assert!(shared.admit_rekey_response());

		shared.mark_ack_written();

		let witness = Arc::new(ReceiptWitness { shared: Arc::clone(&shared), rotated: Default::default() });
		let waker = futures::task::waker(Arc::clone(&witness));
		let parked = shared.poll_admit_debit(1, false, &mut Context::from_waker(&waker));
		assert!(matches!(parked, Poll::Pending));

		assert!(shared.complete_renewal(client_install.receipt));
		assert!(witness.rotated.load(core::sync::atomic::Ordering::SeqCst));
	}

	/// The hard floor parks a chunk while the renewal awaits its response. The
	/// response releases it, also past a floor that the writer parks again,
	/// because the writer holds the `RekeyAck` until each owed chunk enqueues.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn the_hard_floor_releases_owed_chunks_once_the_ack_waits_on_them() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(2, None));
		owe(&shared, 1, 1);
		begin_client_renewal(&shared);
		assert!(shared.park_hard_floor(ONE_CHUNK_AND_ACK));

		let (mut outbound, _outbound_rx) = mpsc::channel(4);
		let ping = MuxPingPackage::new(false, 0);
		let mut slot = Some(TransportEnvelope::from(ping));
		let parked = FlagWake::parked();
		let pending = shared.poll_send_enqueue(1, &mut outbound, &mut slot, &mut parked.cx());
		assert!(matches!(pending, Poll::Pending));

		assert!(shared.admit_rekey_response());
		assert!(parked.woken());
		assert!(shared.park_hard_floor(ONE_CHUNK_AND_ACK));

		let enqueued = shared.poll_send_enqueue(1, &mut outbound, &mut slot, &mut noop_cx());
		let ack_due = shared.poll_ack_due(&noop_cx());
		assert!(matches!(enqueued, Poll::Ready(Ok(()))));
		assert!(ack_due);
	}

	/// A record that a stream owes after the park, such as the trailer of a
	/// closed request sink, waits until the `RekeyAck` lifts the floor. The ack
	/// then trails the chunk that the park counted alone, and keeps the record
	/// that the park counted for it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_record_owed_past_the_park_waits_for_the_ack() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(4, None));
		owe(&shared, 1, 1);
		begin_client_renewal(&shared);
		assert!(shared.park_hard_floor(ONE_CHUNK_AND_ACK));

		let before_response = shared.poll_add_send_records(1, 1, &mut noop_cx());
		assert!(shared.admit_rekey_response());

		let (mut outbound, _outbound_rx) = mpsc::channel(4);
		let mut owed = Some(TransportEnvelope::from(MuxPingPackage::new(false, 0)));
		let enqueued = shared.poll_send_enqueue(1, &mut outbound, &mut owed, &mut noop_cx());
		let ack_due = shared.poll_ack_due(&noop_cx());
		let trailer = FlagWake::parked();
		let before_ack = shared.poll_add_send_records(1, 1, &mut trailer.cx());
		shared.mark_ack_written();

		let after_ack = shared.poll_add_send_records(1, 1, &mut trailer.cx());
		assert_eq!(Polled::from(enqueued), Polled::Ready);
		assert!(trailer.woken());
		assert_eq!(
			(
				Polled::from(before_response),
				ack_due,
				Polled::from(before_ack),
				Polled::from(after_ack)
			),
			(Polled::Pending, true, Polled::Pending, Polled::Ready)
		);
		assert_eq!(shared.unsent_chunks(), 1);
	}

	// A producer that waits on a stream during a renewal wakes at each end of
	// the stream, and its next poll meets the end while the renewal holds.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		fn a_parked_producer_meets_the_end_of_its_stream((producer, end): (Producer, End)) -> TestResult {
			let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(4, None));
			let mut reservation = shared.reserve_stream_slot(slot())?;
			let mut request = OpenRequest { records: 2, last: false, ..unary_request() };
			let (mut outbound, _wire) = mpsc::channel(4);
			let Poll::Ready(opened) = reservation.poll_open(&mut request, &mut outbound, &mut noop_cx()) else {
				return Err("a writer queue with room takes the Open at once".into());
			};

			let stream_id = opened?;
			begin_client_renewal(&shared);
			assert!(shared.park_hard_floor(ONE_CHUNK_AND_ACK));

			let parked = FlagWake::parked();
			let before = producer.poll(&shared, stream_id, &mut parked.cx());

			end.of(&shared, stream_id);

			let after = producer.poll(&shared, stream_id, &mut parked.cx());
			assert_eq!((before, parked.woken(), after), (Polled::Pending, true, Polled::Cancelled));
			Ok(())
		}
		cases {
			an_owed_record_at_a_cancel => (Producer::Owe, End::Cancel),
			an_owed_record_at_a_goaway => (Producer::Owe, End::GoAway),
			a_chunk_at_a_cancel => (Producer::Chunk, End::Cancel),
			a_chunk_at_a_goaway => (Producer::Chunk, End::GoAway),
			a_debit_at_a_cancel => (Producer::Debit, End::Cancel),
			a_debit_at_a_goaway => (Producer::Debit, End::GoAway),
		}
	}

	/// An Open that waits on the floor meets the end of admission at its next
	/// poll, while the floor still holds.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn an_open_on_the_floor_meets(end: fn(&MuxShared)) -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(4, None));
		let mut reservation = shared.reserve_stream_slot(slot())?;
		begin_client_renewal(&shared);
		assert!(shared.park_hard_floor(ONE_CHUNK_AND_ACK));

		let parked = FlagWake::parked();
		let (mut outbound, _wire) = mpsc::channel(4);
		let mut request = unary_request();
		let before = Polled::from(reservation.poll_open(&mut request, &mut outbound, &mut parked.cx()));

		end(&shared);

		let after = Polled::from(reservation.poll_open(&mut request, &mut outbound, &mut parked.cx()));
		assert_eq!((before, parked.woken(), after), (Polled::Pending, true, Polled::Draining));
		Ok(())
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn an_open_on_the_floor_meets_a_goaway_of_the_peer() -> TestResult {
		an_open_on_the_floor_meets(|shared| receive_goaway(shared, 0, GoAwayReason::Shutdown))
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn an_open_on_the_floor_meets_a_local_shutdown() -> TestResult {
		an_open_on_the_floor_meets(|shared| {
			// The watermark that the shutdown returns goes to the writer, which
			// this test leaves out.
			let _ = shared.begin_shutdown();
		})
	}

	/// A push of a stream that ended refuses before it debits the budget.
	#[test]
	fn a_push_of_an_ended_stream_refuses_before_its_debit() -> TestResult {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(4, Some(100)));
		let stream_id = open_one(&shared)?;
		drop(shared.remove_pending(stream_id));

		let pushed = Polled::from(shared.poll_admit_stream_debit(stream_id, 10, false, &mut noop_cx()));
		assert_eq!((pushed, shared.send_budget()), (Polled::Cancelled, Some(100)));
		Ok(())
	}

	/// The park counts the owed chunks under its lock, so records that cannot
	/// carry each owed chunk and the `RekeyAck` leave the floor down.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn the_hard_floor_stays_down_when_the_owed_chunks_and_ack_cannot_fit() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(2, None));
		owe(&shared, 1, 1);
		begin_client_renewal(&shared);

		let parked = shared.park_hard_floor(ONE_CHUNK_AND_ACK - 1);
		assert_eq!((parked, shared.lock().rekey_hard_floor), (false, false));
	}

	/// The writer observes a renewal in flight, then parks the floor, and the
	/// reader can close that renewal between the two steps. Only a phase
	/// change lifts a parked floor, so the park decides under the state lock:
	/// with the renewal gone it leaves the floor down and chunks pass.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn the_hard_floor_stays_down_once_the_renewal_closed() {
		let shared = MuxShared::fixture(MuxRole::Client, &metered_settings(2, None));
		owe(&shared, 1, 1);
		begin_client_renewal(&shared);

		// The reader abandons the renewal after the writer saw it in flight.
		shared.finish_renewal();

		assert!(!shared.park_hard_floor(ONE_CHUNK_AND_ACK));

		let (mut outbound, _outbound_rx) = mpsc::channel(4);
		let ping = MuxPingPackage::new(false, 0);
		let mut slot = Some(TransportEnvelope::from(ping));

		let enqueued = shared.poll_send_enqueue(1, &mut outbound, &mut slot, &mut noop_cx());
		assert!(matches!(enqueued, Poll::Ready(Ok(()))));
	}

	/// Whether a client whose renewal deadline passed before the response,
	/// and that drains after the expiry when `drains`, admits the late
	/// response, and whether it passes over it twice.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn passes_after_an_expiry(drains: bool) -> (bool, [bool; 2]) {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		begin_client_renewal(&shared);

		let expired = shared.expire_renewal();
		assert!(matches!(expired, Expiry::Expired { .. }));

		if drains {
			shared.finish_renewal();
		}

		let admitted = shared.admit_rekey_response();
		let passes = [shared.pass_abandoned_response(), shared.pass_abandoned_response()];
		(admitted, passes)
	}

	// The response of a renewal whose deadline passed crosses the expiry on
	// the wire, and the drain after the expiry abandons the renewal again.
	// The client passes over that one response and refuses a second. Each
	// case is whether the client drains after the expiry.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		fn an_expired_renewal_passes_over_its_one_late_response(drains: bool) {
			assert_eq!(passes_after_an_expiry(drains), (false, [true, false]));
		}
		cases {
			expired => false,
			drained_after => true,
		}
	}

	/// A client whose renewal took its response, with its `RekeyAck` written
	/// when `written`, and the receipt of the `RekeyDone` that the server
	/// sends for the ack.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	async fn client_past_the_response(written: bool) -> (Arc<MuxShared>, StoredReceipt) {
		use crate::transport::rekey::ClientRekey;

		let (mut client, mut server) = ClientRekey::fixture_pair();
		let (install, _) = client.exchange_with(&mut server).await;
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		begin_client_renewal(&shared);

		let admitted = shared.admit_rekey_response();
		assert!(admitted);

		if written {
			shared.mark_ack_written();
		}

		(shared, install.receipt)
	}

	// A late `RekeyDone` closes an expired renewal once, and only after a
	// written ack. Each case is (whether the ack was written, whether the done
	// closes the renewal).
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		async fn a_late_done_closes_an_expired_renewal_once_after_its_ack((written, closes): (bool, bool)) {
			let (shared, receipt) = client_past_the_response(written).await;
			let expired = shared.expire_renewal();
			assert!(matches!(expired, Expiry::Expired { .. }));

			let closed = shared.complete_renewal(receipt.clone());
			let closed_again = shared.complete_renewal(receipt);
			assert_eq!((closed, closed_again), (closes, false));
		}
		cases {
			ack_written => (true, true),
			ack_held => (false, false),
		}
	}

	// A `RekeyDone` resets the send budget of a client that admits work. A
	// client whose deadline passed drains, so it keeps the budget that its
	// debits after the `RekeyAck` spent, as the peer counts them in the new
	// epoch. Each case is (whether the deadline passed before the done, the
	// budget after the done).
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	crate::tb_cases! {
		async fn a_done_resets_the_send_budget_unless_the_client_drains((expires, budget): (bool, Option<u64>)) {
			let (shared, receipt) = client_past_the_response(true).await;
			if expires {
				let expired = shared.expire_renewal();
				assert!(matches!(expired, Expiry::Expired { .. }));
			}

			let debited = shared.debit_send_budget(4, true);
			assert!(debited.is_ok());

			let closed = shared.complete_renewal(receipt);
			assert_eq!((closed, shared.send_budget()), (true, budget));
		}
		cases {
			admits_work => (false, Some(10)),
			drains => (true, Some(6)),
		}
	}

	/// A refused renewal begins the shutdown under the lock of its
	/// abandonment, so no renewal opens after it.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	#[test]
	fn a_refused_renewal_opens_no_renewal_after_it() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::budgeted(10));
		begin_client_renewal(&shared);

		let admitted = shared.admit_rekey_response();
		assert!(admitted);

		let last_peer = shared.refuse_renewal();
		let reopened = shared.enter_renewal(|| Some(()));
		assert_eq!(
			(last_peer.is_some(), shared.rekey_phase(), reopened),
			(true, RekeyPhase::Idle, None)
		);
	}

	/// Fills the queue of `outbound` through a clone of it, until the queue
	/// refuses a command.
	fn saturate(outbound: &mpsc::Sender<Outbound>) {
		let mut filler = outbound.clone();
		while filler.try_send(Outbound::Close).is_ok() {}
	}

	/// A cancel enqueued while the queue is saturated travels, because the
	/// teardown clone's guaranteed slot admits it past a full buffer. The
	/// channel capacity is the buffer plus the senders.
	#[test]
	fn a_stream_cancel_passes_a_saturated_queue() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(2));
		open_streams(&shared, 1);

		let (outbound, mut wire) = mpsc::channel(0);
		saturate(&outbound);

		let (link, _) = MuxLink::new(shared, outbound, Pulse::fixture());
		link.enqueue_stream_cancel(1, CancelReason::Cancelled);

		let queued = drained(&mut wire);
		let last = queued.last().and_then(Outbound::mux);
		assert!(matches!(last, Some(MuxEnvelope::Cancel(package)) if package.stream_id() == 1));
	}

	/// A peer GoAway disowns duplex replies above its watermark, so those
	/// bodies fail with Draining and the rest stay live.
	#[test]
	fn a_goaway_fails_the_duplex_replies_it_disowns() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(4));
		let (feedback, _notes) = mpsc::channel(0);
		let budget = shared.reassembly_budget();
		let (mut kept, below) = StreamBody::pair(OpenSlot::assigned(1), 4, feedback.clone(), Arc::clone(&budget));
		let (mut disowned, above) = StreamBody::pair(OpenSlot::assigned(3), 4, feedback, budget);

		let state = shared.lock();
		shared.insert_duplex(&state, 1, below);
		shared.insert_duplex(&state, 3, above);
		shared.fail_duplex_above(&state, 1);

		assert!(matches!(kept.poll_chunk_now(), Poll::Pending));
		assert!(matches!(disowned.poll_chunk_now(), Poll::Ready(Err(TransportError::Draining))));
		assert!(shared.take_duplex(&state, 1).is_some());
		assert!(shared.take_duplex(&state, 3).is_none());
	}

	/// A duplex Open that registers its reply while a peer GoAway waits for
	/// the state lock still fails with Draining, because the sweep runs under
	/// that lock.
	#[test]
	fn a_goaway_fails_a_duplex_reply_that_registers_as_it_lands() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(4));
		let (feedback, _notes) = mpsc::channel(0);
		let budget = shared.reassembly_budget();
		let (mut disowned, above) = StreamBody::pair(OpenSlot::assigned(3), 4, feedback, budget);
		let (locked, held) = std::sync::mpsc::channel();

		std::thread::scope(|scope| {
			let opener = &shared;
			scope.spawn(move || {
				let state = opener.lock();

				locked.send(()).expect("the test waits for the lock");
				// The GoAway reaches the lock while the Open registers.
				std::thread::sleep(core::time::Duration::from_millis(50));
				opener.insert_duplex(&state, 3, above);

				drop(state);
			});

			held.recv().expect("the opener holds the lock");
			receive_goaway(&shared, 1, GoAwayReason::Shutdown);
		});

		assert!(matches!(disowned.poll_chunk_now(), Poll::Ready(Err(TransportError::Draining))));
	}

	/// A wait for the next stream wakes and ends when the connection fails, so
	/// a keepalive that waits for a stream ends with its link.
	#[test]
	fn a_wait_for_a_stream_ends_when_the_connection_fails() {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(2));
		let (flag, waker) = FlagWake::pair();
		let mut cx = Context::from_waker(&waker);
		assert!(shared.poll_stream_opened(&mut cx).is_pending());

		shared.fail_all_pending();

		assert!(flag.woken());

		let ended = shared.poll_stream_opened(&mut noop_cx());
		assert!(matches!(ended, Poll::Ready(Err(TransportError::ConnectionClosed))));
	}
}

/// Code proofs of the rule for a stream the peer opens, which `cargo kani`
/// runs over both roles, every last peer ID, every GoAway mark, and every
/// stream ID. One open from any state that holds the invariant keeps it, and
/// the start state of a connection holds it, so the rule holds over every
/// run of opens.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// Whether `peer` opens `stream_id` by the HTTP/2 convention, stated apart
	/// from [`MuxRole::initiates`]: a client opens the odd IDs, and a server
	/// opens the even IDs above 0.
	fn opened_by(peer: MuxRole, stream_id: u32) -> bool {
		match peer {
			MuxRole::Client => stream_id % 2 == 1,
			MuxRole::Server => stream_id % 2 == 0 && stream_id != 0,
		}
	}

	/// The invariant of the opens of the peer: before the first open the last
	/// ID is 0, and after it the last ID is an ID that the peer opens.
	fn holds_the_invariant(rule: PeerOpenRule) -> bool {
		rule.last == 0 || opened_by(rule.peer, rule.last)
	}

	/// The rule of one open by the peer, from any last ID that holds the
	/// invariant and any GoAway mark, as [`PeerOpenRule::admit`] and its
	/// control decide it (RFC 9113 §5.1.1):
	///
	/// - An open passes exactly when the peer opens its ID and the ID lies above the last ID.
	/// - An open that passes is accepted at or below the GoAway mark, and it
	///   is refused as draining above the mark.
	/// - The ID of an open that passes becomes the last ID, as
	///   [`MuxShared::register_peer_stream`] records it, and the state holds
	///   the invariant again.
	///
	/// So the last ID rises with each open that passes, and no run of opens
	/// passes one ID twice.
	fn admits_each_peer_id_in_order(admit: impl Fn(PeerOpenRule, u32) -> Result<PeerStream, InvalidPeerStream>) {
		let peer: MuxRole = kani::any();
		let rule = PeerOpenRule { peer, last: kani::any(), goaway_sent: kani::any() };
		kani::assume(holds_the_invariant(rule));

		let stream_id: u32 = kani::any();
		let opened = opened_by(peer, stream_id);
		let passes = opened && stream_id > rule.last;
		let draining = rule.goaway_sent.is_some_and(|mark| stream_id > mark);

		kani::cover!(rule.last == 0, "the state before the first open");
		kani::cover!(rule.last > u32::MAX - 2, "the last ID is the largest ID that the peer opens");
		kani::cover!(passes && peer == MuxRole::Client, "a client peer opens an odd ID");
		kani::cover!(passes && peer == MuxRole::Server, "a server peer opens an even ID");
		kani::cover!(passes && rule.last != 0, "an open above an earlier open");
		kani::cover!(passes && rule.goaway_sent.is_none(), "an open before a GoAway");
		kani::cover!(passes && rule.goaway_sent == Some(stream_id), "an open at the GoAway mark");
		kani::cover!(passes && draining, "an open above the GoAway mark");
		kani::cover!(stream_id == 0, "the reserved ID 0");
		kani::cover!(stream_id != 0 && !opened, "an ID that this endpoint opens");
		kani::cover!(opened && stream_id == rule.last, "the last ID again");
		kani::cover!(opened && stream_id < rule.last, "an ID below the last");

		let admitted = admit(rule, stream_id);
		let next = match &admitted {
			Ok(_) => PeerOpenRule { last: stream_id, ..rule },
			Err(InvalidPeerStream) => rule,
		};
		assert!(holds_the_invariant(next));
		match admitted {
			Ok(disposition) => {
				assert!(passes && next.last > rule.last);
				assert!(matches!(disposition, PeerStream::RejectDraining) == draining);
			}
			Err(InvalidPeerStream) => assert!(!passes),
		}
	}

	/// [`PeerOpenRule`] holds the rule of [`admits_each_peer_id_in_order`].
	#[kani::proof]
	fn a_peer_opens_each_stream_id_once_and_in_order() {
		admits_each_peer_id_in_order(PeerOpenRule::admit);
	}

	/// A connection starts with no open by the peer and no GoAway, and this
	/// state holds the invariant of [`admits_each_peer_id_in_order`]. Kani
	/// does not model the OS random source that the hash tables of
	/// [`MuxShared::new`] read, so a unit test checks the start that it sets.
	#[kani::proof]
	fn the_start_of_a_connection_holds_the_invariant() {
		let peer: MuxRole = kani::any();
		let start = PeerOpenRule { peer, last: 0, goaway_sent: None };

		kani::cover!(peer == MuxRole::Client, "a client peer");
		kani::cover!(peer == MuxRole::Server, "a server peer");

		assert!(holds_the_invariant(start));
	}

	/// The control: an endpoint that reads the last ID one lower, so the last
	/// ID passes once more, breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn an_endpoint_that_admits_the_last_id_again_breaks_the_rule() {
		admits_each_peer_id_in_order(|rule: PeerOpenRule, stream_id: u32| {
			let lowered = PeerOpenRule { last: rule.last.saturating_sub(1), ..rule };
			lowered.admit(stream_id)
		});
	}
}
