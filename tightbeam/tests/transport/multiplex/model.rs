//! The integration tests of the client side of a multiplexed connection, which
//! the house checker reads as a model.
//!
//! The model is the state graph of the [`MuxShared`] that the reader, the
//! writer, and the callers share:
//!
//! - From each state it reaches, a search calls each step that one of them can take.
//! - Every edge of the graph is therefore a call into that state.
//! - A step that parks a party waits for its waker, so a lost wake shows as a stall.
//! - The peer sends its renewal records, a credit grant, a reply, an early end, and its GoAway, in any order.
//! - The caller of the first stream closes its sink, whose trailer is a producer apart from the caller.
//!
//! Three properties are CSP refinements of the graph:
//!
//! - Each renewal ends, from every state that holds one, over the steps that complete work.
//! - Each stream resolves, from every state that holds one, before and after a GoAway, over the same steps.
//! - Each producer whose stream ended finishes on its own wake, over its own polls alone.
//!
//! Two properties hold in every state:
//!
//! - The owed chunks of the connection are the sum of the owed chunks of each ledger.
//! - Under a cap below the stream count, each live stream holds one cap slot,
//!   no more streams live than the cap, and a connection that admits streams
//!   and holds no live stream admits a reservation.

use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Wake;

use futures::channel::{mpsc, oneshot};
use tightbeam::constants::DEFAULT_HOP_BUDGET;
use tightbeam::policy::TransitStatus;
use tightbeam::testing::fdr::{Completion, Graph, Model};
use tightbeam::transport::envelopes::{
	GoAwayReason, MuxDataPackage, MuxStreamKind, ResponsePackage, TransportEnvelope,
};
use tightbeam::transport::handshake::negotiation::{MuxBudgets, MuxSettings};
use tightbeam::transport::handshake::receipt::StoredReceipt;
use tightbeam::transport::multiplex::{
	Expiry, MuxRole, MuxShared, OpenRequest, Outbound, RekeyPhase, StreamOutcome, StreamReservation,
};
use tightbeam::TightBeamError;

use crate::common::result::TestResult;
use crate::common::security::expectation_failure;
use crate::common::transport::{establish_mutual_transports, MutualSessionHooks};

use super::common::chunked_offer;

/// The streams of one model connection.
const STREAMS: usize = 2;

/// The local cap of the capped graph, below the stream count, so a
/// reservation waits for the slot of the other stream.
const CAPPED: u32 = 1;

/// The chunk records of each stream: the Open record and one owed chunk.
const RECORDS: u64 = 2;

/// The credit that the peer grants each stream: its records and the trailer
/// of a close.
const GRANT: u64 = RECORDS + 1;

/// The label of the closer of the first stream among the producers, after
/// the caller of each stream.
const CLOSER: usize = STREAMS;

/// The initial credit of each stream, which the Open record spends, so the
/// owed chunk waits for a grant.
const INITIAL_CREDIT: u64 = 1;

/// The most states that the search reaches before it fails, which bounds a
/// model that grows without end.
const MAX_STATES: usize = 20_000;

/// The budgets of the handshake that settles the receipt of the model.
const BUDGETS: MuxBudgets = MuxBudgets { client_to_server: 1_000_000, server_to_client: 1_000_000 };

/// One step that the reader, the writer, a caller, or the peer takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// A caller reserves a cap slot.
	Reserve(usize),
	/// A caller's Open record takes its ID and enqueues.
	Open(usize),
	/// A caller enqueues the owed chunk of its request.
	Send(usize),
	/// The reader applies the peer's credit grant for the stream.
	Grant(usize),
	/// The reader resolves the stream with the reply of the peer.
	Answer(usize),
	/// A caller gives up the stream.
	Cancel(usize),
	/// The caller of the first stream closes its sink, which owes a trailer.
	Close,
	/// The peer ends the first stream before it holds the whole request.
	PeerEnd,
	/// The writer opens a renewal.
	RenewalRequest,
	/// The reader admits the `RekeyResponse` of the peer.
	RenewalResponse,
	/// The writer writes the `RekeyAck` once it is due.
	RenewalAck,
	/// The reader admits the `RekeyDone` of the peer.
	RenewalDone,
	/// The writer's renewal deadline passes.
	RenewalExpire,
	/// The writer parks the hard floor, at its record limit.
	HardFloor,
	/// This endpoint sends its GoAway.
	GoAwaySend,
	/// The reader takes a GoAway of the peer that disowns every stream.
	GoAwayDisownsAll,
	/// The reader takes a GoAway of the peer that keeps the first stream.
	GoAwayKeepsFirst,
	/// A driver of the connection ends.
	Fail,
}

impl Step {
	/// Every step of the model.
	fn all() -> Vec<Step> {
		let per_stream = (0..STREAMS).flat_map(|stream| {
			[
				Step::Reserve(stream),
				Step::Open(stream),
				Step::Send(stream),
				Step::Grant(stream),
				Step::Answer(stream),
				Step::Cancel(stream),
			]
		});
		let connection = [
			Step::Close,
			Step::PeerEnd,
			Step::RenewalRequest,
			Step::RenewalResponse,
			Step::RenewalAck,
			Step::RenewalDone,
			Step::RenewalExpire,
			Step::HardFloor,
			Step::GoAwaySend,
			Step::GoAwayDisownsAll,
			Step::GoAwayKeepsFirst,
			Step::Fail,
		];

		per_stream.chain(connection).collect()
	}

	/// Whether this step completes work that is already under way, as a
	/// cooperative peer and a live connection take it. A new renewal, a new
	/// stream, a close, a floor park, an early end, a GoAway, a deadline, a
	/// failure, and a cancel complete none.
	fn completes_work(self) -> bool {
		matches!(
			self,
			Step::Open(_)
				| Step::Send(_)
				| Step::Grant(_)
				| Step::Answer(_)
				| Step::RenewalResponse
				| Step::RenewalAck
				| Step::RenewalDone
		)
	}

	/// Whether this step is a producer's own poll, which it takes after its
	/// wake.
	fn is_a_producer_poll(self) -> bool {
		matches!(self, Step::Send(_) | Step::Close)
	}
}

/// The flag of one parked party, which its waker sets.
#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
	fn wake(self: Arc<Self>) {
		self.0.store(true, Ordering::SeqCst);
	}
}

/// A party parked on a poll, with the waker that it parked under.
struct Parked {
	flag: Arc<WakeFlag>,
	waker: Waker,
}

impl Parked {
	fn new() -> Self {
		let flag = Arc::new(WakeFlag::default());
		let waker = Waker::from(Arc::clone(&flag));
		Self { flag, waker }
	}

	/// A poll context over the waker of this party.
	fn cx(&self) -> Context<'_> {
		Context::from_waker(&self.waker)
	}

	/// Whether the waker of this party fired.
	fn woken(&self) -> bool {
		self.flag.0.load(Ordering::SeqCst)
	}
}

/// Where one stream of the model stands.
enum Stream {
	/// No caller asked for it.
	Absent,
	/// It holds a cap slot and has no ID.
	Reserved(StreamReservation, oneshot::Receiver<StreamOutcome>),
	/// Its Open went out under this ID.
	Open(u32, oneshot::Receiver<StreamOutcome>),
	/// Its outcome arrived, or its caller gave it up.
	Resolved(Option<u32>),
}

/// The close of the sink of the first stream, a producer apart from the
/// caller that reads the outcome.
enum Closer {
	/// The sink has not closed.
	Idle,
	/// Its trailer waits on this waker to owe its record.
	Waiting(Parked),
	/// Its trailer is owed, and the caller sends it.
	Owed,
	/// The close met the end of its stream, or its caller gave it up.
	Ended,
}

impl Closer {
	/// The name of this close among the facts of a state.
	fn fact(&self) -> &'static str {
		match self {
			Self::Idle => "idle",
			Self::Waiting(parked) if parked.woken() => "woken",
			Self::Waiting(_) => "waiting",
			Self::Owed => "owed",
			Self::Ended => "ended",
		}
	}

	/// The waker that the trailer parked on at its last poll.
	fn waker(&self) -> Option<&Waker> {
		match self {
			Self::Waiting(parked) => Some(&parked.waker),
			Self::Idle | Self::Owed | Self::Ended => None,
		}
	}
}

/// Whether `parked` holds a party that its waker has not woken.
fn waits(parked: &Option<Parked>) -> bool {
	parked.as_ref().is_some_and(|parked| !parked.woken())
}

/// The waker of the party that `parked` holds.
fn waker_of(parked: &Option<Parked>) -> Option<&Waker> {
	parked.as_ref().map(|parked| &parked.waker)
}

/// One connection that the search drives through a path of steps.
struct Connection {
	shared: Arc<MuxShared>,
	outbound: mpsc::Sender<Outbound>,
	/// The writer queue, which the model leaves unread.
	_wire: mpsc::Receiver<Outbound>,
	streams: Vec<Stream>,
	/// The caller of each stream while its Open or chunk is parked. The
	/// caller of a chunk stays parked past the outcome of its stream, until
	/// its own poll meets the end.
	callers: Vec<Option<Parked>>,
	/// The close of the sink of the first stream.
	closer: Closer,
	/// The writer while it waits for the owed chunks of its ack.
	writer: Option<Parked>,
	/// Whether the writer holds the `RekeyAck` of an admitted response.
	holds_ack: bool,
	receipt: StoredReceipt,
}

impl Connection {
	/// A connection whose local cap is `cap`.
	fn new(receipt: &StoredReceipt, cap: u32) -> Self {
		let settings = MuxSettings::symmetric(cap).with_initial_credit(INITIAL_CREDIT);
		let shared = Arc::new(MuxShared::new(MuxRole::Client, &settings));
		shared.mark_rekey_attached();

		let (outbound, _wire) = mpsc::channel(64);
		let streams = (0..STREAMS).map(|_| Stream::Absent).collect();
		let callers = (0..STREAMS).map(|_| None).collect();
		let receipt = receipt.clone();

		Self {
			shared,
			outbound,
			_wire,
			streams,
			callers,
			closer: Closer::Idle,
			writer: None,
			holds_ack: false,
			receipt,
		}
	}

	/// The ID of the stream at `index`, once its Open went out.
	fn id_of(&self, index: usize) -> Option<u32> {
		match self.streams.get(index)? {
			Stream::Open(id, _) => Some(*id),
			Stream::Resolved(id) => *id,
			Stream::Absent | Stream::Reserved(..) => None,
		}
	}

	/// Marks each stream whose outcome arrived as resolved. The caller of an
	/// Open reads that outcome and stops. The caller of a chunk stays, because
	/// its own poll has to meet the end.
	fn observe(&mut self) {
		for (stream, caller) in self.streams.iter_mut().zip(self.callers.iter_mut()) {
			let arrived = match stream {
				Stream::Reserved(_, outcome) | Stream::Open(_, outcome) => !matches!(outcome.try_recv(), Ok(None)),
				Stream::Absent | Stream::Resolved(_) => false,
			};
			if arrived {
				let id = match stream {
					Stream::Open(id, _) => Some(*id),
					_ => None,
				};

				*stream = Stream::Resolved(id);

				if id.is_none() {
					*caller = None;
				}
			}
		}
	}

	/// Calls the code for `step`. A refused call returns its refusal, which
	/// the facts record by staying the same, so the model discards it.
	fn perform(&mut self, step: Step) {
		match step {
			Step::Reserve(index) => self.reserve(index),
			Step::Open(index) => self.open(index),
			Step::Send(index) => self.send(index),
			Step::Grant(index) => self.grant(index),
			Step::Answer(index) => self.answer(index),
			Step::Cancel(index) => self.cancel(index),
			Step::Close => self.close(),
			Step::PeerEnd => self.peer_end(),
			Step::RenewalRequest => {
				let _ = self.shared.enter_renewal(|| Some(()));
			}
			Step::RenewalResponse => self.admit_response(),
			Step::RenewalAck => self.write_ack(),
			Step::RenewalDone => {
				let _ = self.shared.complete_renewal(self.receipt.clone());
			}
			Step::RenewalExpire => self.expire_renewal(),
			Step::HardFloor => {
				// The record counters stay outside the model, so the records
				// left always carry the owed chunks and the ack.
				let _ = self.shared.park_hard_floor(u64::MAX);
			}
			Step::GoAwaySend => {
				let _ = self.shared.begin_shutdown();
			}
			Step::GoAwayDisownsAll => self.receive_goaway(0),
			Step::GoAwayKeepsFirst => {
				if let Some(first) = self.id_of(0) {
					self.receive_goaway(first);
				}
			}
			Step::Fail => self.shared.fail_all_pending(),
		}
	}

	fn reserve(&mut self, index: usize) {
		let Some(stream @ Stream::Absent) = self.streams.get_mut(index) else {
			return;
		};

		let (sender, outcome) = oneshot::channel();
		if let Ok(reservation) = self.shared.reserve_stream_slot(sender) {
			*stream = Stream::Reserved(reservation, outcome);
		}
	}

	/// The caller of a reservation passes the budget admission and sends its
	/// Open, once its waker lets it.
	fn open(&mut self, index: usize) {
		if self.callers.get(index).is_some_and(waits) {
			return;
		}

		let Some(Stream::Reserved(reservation, _)) = self.streams.get_mut(index) else {
			return;
		};
		let mut request: OpenRequest<'_> = OpenRequest {
			kind: MuxStreamKind::Unary,
			last: false,
			payload: &[],
			records: RECORDS,
			target: None,
			hops_remaining: DEFAULT_HOP_BUDGET,
		};

		let parked = Parked::new();
		// The session is unmetered, so the admission parks across a renewal and
		// debits nothing.
		let admitted = self.shared.poll_admit_debit(0, false, &mut parked.cx());
		let opened = match admitted {
			Poll::Ready(Ok(_)) => reservation.poll_open(&mut request, &mut self.outbound, &mut parked.cx()),
			Poll::Ready(Err(refusal)) => Poll::Ready(Err(refusal)),
			Poll::Pending => Poll::Pending,
		};

		let waiting = opened.is_pending().then_some(parked);
		self.set_caller(index, waiting);

		let Poll::Ready(Ok(id)) = opened else {
			return;
		};

		// The Open reaches the writer queue, so the writer polls again.
		self.writer = None;

		let Some(stream) = self.streams.get_mut(index) else {
			return;
		};
		let Stream::Reserved(_, outcome) = core::mem::replace(stream, Stream::Absent) else {
			return;
		};

		*stream = Stream::Open(id, outcome);
	}

	fn set_caller(&mut self, index: usize, parked: Option<Parked>) {
		if let Some(caller) = self.callers.get_mut(index) {
			*caller = parked;
		}
	}

	/// The chunks of the stream at `index` that wait to enqueue.
	fn owed(&self, index: usize) -> u64 {
		let Some(id) = self.id_of(index) else {
			return 0;
		};

		self.shared.owed(id)
	}

	/// The caller of an open stream enqueues its owed chunk once its waker
	/// lets it. A woken caller polls again, also after its stream ended, and
	/// stops when its poll meets the end.
	fn send(&mut self, index: usize) {
		if self.callers.get(index).is_some_and(waits) {
			return;
		}

		let woken = self.callers.get(index).is_some_and(Option::is_some);
		let open = matches!(self.streams.get(index), Some(Stream::Open(..)));
		if !woken && (!open || self.owed(index) == 0) {
			return;
		}

		let Some(id) = self.id_of(index) else {
			return;
		};

		let package = MuxDataPackage::new(id, true, vec![0u8]).expect("a one octet chunk encodes");
		let mut envelope = Some(TransportEnvelope::from(package));
		let parked = Parked::new();
		let sent = self
			.shared
			.poll_send_enqueue(id, &mut self.outbound, &mut envelope, &mut parked.cx());
		if matches!(sent, Poll::Ready(Ok(()))) {
			// The chunk reaches the writer queue, so the writer polls again.
			self.writer = None;
		}

		let waiting = sent.is_pending().then_some(parked);
		self.set_caller(index, waiting);
	}

	/// The peer grants the stream credit for each record it can owe.
	fn grant(&mut self, index: usize) {
		if let Some(Stream::Open(id, _)) = self.streams.get(index) {
			self.shared.apply_credit_grant(*id, GRANT);
		}
	}

	/// The sink of the open first stream closes, and its trailer owes one
	/// more record once its waker lets it. A woken trailer polls again, also
	/// after its stream ended, and stops when its poll meets the end.
	fn close(&mut self) {
		match &self.closer {
			Closer::Idle if matches!(self.streams.first(), Some(Stream::Open(..))) => {}
			Closer::Waiting(parked) if parked.woken() => {}
			Closer::Idle | Closer::Waiting(_) | Closer::Owed | Closer::Ended => return,
		}

		let Some(id) = self.id_of(0) else {
			return;
		};

		let parked = Parked::new();
		self.closer = match self.shared.poll_add_send_records(id, 1, &mut parked.cx()) {
			Poll::Ready(Ok(())) => Closer::Owed,
			Poll::Ready(Err(_)) => Closer::Ended,
			Poll::Pending => Closer::Waiting(parked),
		};
	}

	/// The peer ends the open first stream with its reply, whatever the
	/// stream still owes.
	fn peer_end(&mut self) {
		let Some(Stream::Open(id, _)) = self.streams.first() else {
			return;
		};
		let Some(sender) = self.shared.remove_pending(*id) else {
			return;
		};

		let response = ResponsePackage::new(TransitStatus::Ok, None);
		// The receiver lives in the stream, which reads the reply next.
		let _ = sender.send(StreamOutcome::Response(response));
	}

	/// The peer answers a stream once it holds the whole request.
	fn answer(&mut self, index: usize) {
		let (Some(Stream::Open(id, _)), 0) = (self.streams.get(index), self.owed(index)) else {
			return;
		};
		let Some(sender) = self.shared.remove_pending(*id) else {
			return;
		};

		let response = ResponsePackage::new(TransitStatus::Ok, None);
		// The receiver lives in the stream, which reads the reply next.
		let _ = sender.send(StreamOutcome::Response(response));
	}

	fn cancel(&mut self, index: usize) {
		let Some(stream) = self.streams.get_mut(index) else {
			return;
		};

		match stream {
			Stream::Reserved(..) => *stream = Stream::Resolved(None),
			Stream::Open(id, _) => {
				let id = *id;
				let _ = self.shared.remove_pending(id);
				*stream = Stream::Resolved(Some(id));
			}
			Stream::Absent | Stream::Resolved(_) => return,
		}

		// A caller that gives up drops its sink, and its close with it.
		if index == 0 {
			self.closer = Closer::Ended;
		}

		self.set_caller(index, None);
	}

	/// The reader admits a response, whose ack then reaches the writer.
	fn admit_response(&mut self) {
		if self.shared.admit_rekey_response() {
			self.holds_ack = true;
			self.writer = None;
		}
	}

	/// The writer writes the ack it holds once [`MuxShared::poll_ack_due`]
	/// lets it, and polls again only after its waker fires.
	fn write_ack(&mut self) {
		if !self.holds_ack || waits(&self.writer) {
			return;
		}

		let parked = Parked::new();
		if self.shared.poll_ack_due(&parked.cx()) {
			self.shared.mark_ack_written();
			self.holds_ack = false;
			self.writer = None;
		} else {
			self.writer = Some(parked);
		}
	}

	/// The writer's renewal deadline passes, whatever the renewal did.
	fn expire_renewal(&mut self) {
		if let Expiry::Expired { .. } = self.shared.expire_renewal() {
			self.holds_ack = false;
			self.writer = None;
		}
	}

	/// The reader takes one GoAway of the peer.
	fn receive_goaway(&mut self, last_stream_id: u32) {
		self.shared
			.fail_pending_above(last_stream_id, GoAwayReason::Shutdown)
			.expect("a state with no fault model records the GoAway");
	}

	/// The indices of the streams that `holds` picks.
	fn picked(&self, holds: impl Fn(&Stream) -> bool) -> Vec<usize> {
		let indexed = self.streams.iter().enumerate();
		indexed.filter(|(_, stream)| holds(stream)).map(|(index, _)| index).collect()
	}

	/// The streams that wait for their outcome.
	fn unresolved(&self) -> Vec<usize> {
		self.picked(|stream| matches!(stream, Stream::Reserved(..) | Stream::Open(..)))
	}

	/// Whether a GoAway went out or came in.
	fn after_goaway(&self) -> bool {
		self.shared.shutdown_begun() || self.shared.goaway_reason().is_some()
	}

	/// The producers that still wait on a stream that ended: the caller of
	/// each stream by its index, and the closer as [`CLOSER`].
	fn stranded(&self) -> Vec<usize> {
		let ended = |index: usize| matches!(self.streams.get(index), Some(Stream::Resolved(Some(_))));
		let callers =
			(0..STREAMS).filter(|index| ended(*index) && self.callers.get(*index).is_some_and(Option::is_some));

		let closer = (ended(0) && matches!(self.closer, Closer::Waiting(_))).then_some(CLOSER);
		callers.chain(closer).collect()
	}
}

/// What the search keeps about one state.
struct Reached {
	in_renewal: bool,
	/// The floor holds while the ack waits on an owed chunk.
	floored_while_ack_waits: bool,
	/// A caller waits on a waker for a credit grant.
	caller_awaits_credit: bool,
	after_goaway: bool,
	reserved: bool,
	unresolved: Vec<usize>,
	/// The producers that still wait on a stream that ended.
	stranded: Vec<usize>,
	/// The owed chunks of the connection differ from the sum of its ledgers.
	drifts: bool,
	/// The cap slots that the shared state counts.
	load: usize,
	/// The streams that hold a cap slot.
	live: usize,
	/// The streams that no caller asked for.
	absent: Vec<usize>,
	/// Whether the pending table admits new streams.
	admits: bool,
}

impl Reached {
	fn of(connection: &Connection) -> Self {
		let phase = connection.shared.rekey_phase();
		let unresolved = connection.unresolved();
		let live = unresolved.len();
		let owed = unresolved.iter().any(|index| connection.owed(*index) > 0);
		let floored = connection.shared.hard_floor();
		let reserved = connection.streams.iter().any(|stream| matches!(stream, Stream::Reserved(..)));

		Self {
			in_renewal: phase.in_flight(),
			floored_while_ack_waits: floored && phase == RekeyPhase::FlushingAck && owed,
			caller_awaits_credit: (0..STREAMS).any(|index| {
				let waiting = connection.callers.get(index).is_some_and(waits);
				let id = connection.id_of(index);
				waiting && id.is_some_and(|id| connection.shared.awaits_credit(id))
			}),
			after_goaway: connection.after_goaway(),
			reserved,
			unresolved,
			stranded: connection.stranded(),
			drifts: connection.shared.owed_count_drifts(),
			load: connection.shared.open_load(),
			live,
			absent: connection.picked(|stream| matches!(stream, Stream::Absent)),
			admits: connection.shared.admits_streams(),
		}
	}
}

/// Every fact of a connection that a later step reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts {
	streams: Vec<&'static str>,
	ids: Vec<u32>,
	/// Whether each caller holds a poll, and whether it waits on its waker.
	callers: Vec<(bool, bool)>,
	closer: &'static str,
	/// Whether the writer waits on its waker, and whether it holds an ack.
	writer: (bool, bool),
	/// The facts of the shared state, as [`MuxShared::facts`] reads them, with
	/// the caller of each stream, the close, and the writer as its parties.
	shared: String,
}

impl Model for Connection {
	type Step = Step;
	type Reached = Reached;
	type Facts = Facts;

	fn steps() -> Vec<Step> {
		Step::all()
	}

	/// Calls the code for `step`, then reads the outcome of each stream.
	fn take(&mut self, step: Step) {
		self.perform(step);
		self.observe();
	}

	fn facts(&self) -> Facts {
		let ids: Vec<u32> = (0..STREAMS).map(|index| self.id_of(index).unwrap_or(0)).collect();
		let streams: Vec<&'static str> = self
			.streams
			.iter()
			.map(|stream| match stream {
				Stream::Absent => "absent",
				Stream::Reserved(..) => "reserved",
				Stream::Open(..) => "open",
				Stream::Resolved(_) => "resolved",
			})
			.collect();

		let callers: Vec<(bool, bool)> = self.callers.iter().map(|caller| (caller.is_some(), waits(caller))).collect();
		let closer = self.closer.fact();
		let writer = (waits(&self.writer), self.holds_ack);
		let parties = self
			.callers
			.iter()
			.map(waker_of)
			.chain([self.closer.waker(), waker_of(&self.writer)]);
		let shared = self.shared.facts(ids.iter().copied(), parties);

		Facts { streams, ids, callers, closer, writer, shared }
	}

	fn reached(&self) -> Reached {
		Reached::of(self)
	}
}

/// The receipt that a budgeted handshake settles, which a completed renewal
/// of the model rotates in.
async fn settled_receipt() -> Result<StoredReceipt, TightBeamError> {
	let offer = || chunked_offer(1).with_budgets(BUDGETS);
	let session = establish_mutual_transports(offer(), offer(), MutualSessionHooks::default()).await?;
	let receipt = session.client.session_receipt().cloned();

	receipt.ok_or_else(|| expectation_failure("a budgeted handshake settles a receipt"))
}

/// The graph of the model connection under the local cap `cap`.
async fn graph_under(cap: u32) -> Result<Graph<Connection>, TightBeamError> {
	let receipt = settled_receipt().await?;
	Ok(Graph::search(|| Connection::new(&receipt, cap), MAX_STATES))
}

/// The graph of the model connection, whose cap admits every stream.
async fn graph() -> Result<Graph<Connection>, TightBeamError> {
	graph_under(STREAMS as u32).await
}

/// Whether the state at `from` holds an absent stream whose reservation is
/// no edge of `graph`.
fn refuses_a_reservation(graph: &Graph<Connection>, from: usize, state: &Reached) -> bool {
	let reserves = |index: usize| graph.edges().any(|edge| edge.0 == from && edge.1 == Step::Reserve(index));
	state.absent.iter().any(|index| !reserves(*index))
}

/// The search reaches the floor while the ack waits on an owed chunk, a caller
/// parked for credit, a GoAway with a stream to resolve, and each producer
/// waiting on a stream that ended, so no completion holds for want of its
/// hazard. No reservation survives a GoAway.
#[tokio::test]
async fn the_connection_model_reaches_each_hazard() -> TestResult {
	let graph = graph().await?;
	let states = graph.states();
	let floored = states.iter().any(|state| state.floored_while_ack_waits);
	let parked = states.iter().any(|state| state.caller_awaits_credit);
	let stranded = (0..=CLOSER).all(|producer| states.iter().any(|state| state.stranded.contains(&producer)));
	let mut after_goaway = states.iter().filter(|state| state.after_goaway);
	let to_resolve = after_goaway.clone().any(|state| !state.unresolved.is_empty());
	let left_reserved = after_goaway.any(|state| state.reserved);

	assert_eq!(
		(floored, parked, stranded, to_resolve, left_reserved),
		(true, true, true, true, false)
	);
	Ok(())
}

/// Each renewal ends, from every state that holds one.
#[tokio::test]
async fn the_connection_model_ends_each_renewal() -> TestResult {
	let graph = graph().await?;
	let renewal = graph.completion(|state| state.in_renewal, |state| !state.in_renewal, Step::completes_work);
	assert_eq!(renewal, Completion::HOLDS);
	Ok(())
}

/// Each stream resolves, from every state that holds it.
#[tokio::test]
async fn the_connection_model_resolves_each_stream() -> TestResult {
	let graph = graph().await?;
	let outcomes: Vec<_> = (0..STREAMS)
		.map(|stream| {
			let holds = |state: &Reached| state.unresolved.contains(&stream);
			let done = |state: &Reached| !state.unresolved.contains(&stream);
			graph.completion(holds, done, Step::completes_work)
		})
		.collect();
	assert_eq!(outcomes, vec![Completion::HOLDS; STREAMS]);
	Ok(())
}

/// Each producer whose stream ended finishes on its own wake: from every
/// state that holds one, its own polls alone reach the end, with no step of
/// the renewal or the peer.
#[tokio::test]
async fn the_connection_model_wakes_each_producer_at_the_end_of_its_stream() -> TestResult {
	let graph = graph().await?;
	let outcomes: Vec<_> = (0..=CLOSER)
		.map(|producer| {
			let holds = |state: &Reached| state.stranded.contains(&producer);
			let done = |state: &Reached| !state.stranded.contains(&producer);
			graph.completion(holds, done, Step::is_a_producer_poll)
		})
		.collect();
	assert_eq!(outcomes, vec![Completion::HOLDS; CLOSER + 1]);
	Ok(())
}

/// The owed chunks of the connection are the sum of the owed chunks of each
/// ledger, in every state.
#[tokio::test]
async fn the_connection_model_keeps_the_owed_count_of_its_ledgers() -> TestResult {
	let graph = graph().await?;
	let drifted = graph.states().iter().any(|state| state.drifts);
	assert!(!drifted);
	Ok(())
}

/// Under a cap below the stream count, the search reaches a full cap on a
/// connection that admits streams, where the reservation of an absent stream
/// finds no slot, so the cap properties hold with their hazard.
#[tokio::test]
async fn the_capped_model_reaches_a_full_cap() -> TestResult {
	let graph = graph_under(CAPPED).await?;
	let refuses = |(from, state): (usize, &Reached)| {
		let full = state.live == CAPPED as usize && state.admits;
		full && refuses_a_reservation(&graph, from, state)
	};

	let reached = graph.states().iter().enumerate().any(refuses);
	assert!(reached);
	Ok(())
}

/// Under a cap below the stream count, each live stream holds one cap slot,
/// in every state.
#[tokio::test]
async fn the_capped_model_holds_one_slot_for_each_live_stream() -> TestResult {
	let graph = graph_under(CAPPED).await?;
	let miscounted: Vec<(usize, usize)> = graph
		.states()
		.iter()
		.filter(|state| state.load != state.live)
		.map(|state| (state.load, state.live))
		.collect();
	assert!(miscounted.is_empty(), "{miscounted:?}");
	Ok(())
}

/// Under a cap below the stream count, no more streams live than the cap, in
/// every state.
#[tokio::test]
async fn the_capped_model_lives_within_its_cap() -> TestResult {
	let graph = graph_under(CAPPED).await?;
	let crowded: Vec<usize> = graph
		.states()
		.iter()
		.map(|state| state.live)
		.filter(|live| *live > CAPPED as usize)
		.collect();
	assert!(crowded.is_empty(), "{crowded:?}");
	Ok(())
}

/// Under a cap below the stream count, a connection that admits streams and
/// holds no live stream admits the reservation of each absent stream, so no
/// slot outlives its stream.
#[tokio::test]
async fn the_capped_model_frees_each_slot_with_its_stream() -> TestResult {
	let graph = graph_under(CAPPED).await?;

	let refused: Vec<usize> = graph
		.states()
		.iter()
		.enumerate()
		.filter(|(_, state)| state.live == 0 && state.admits)
		.filter(|(from, state)| refuses_a_reservation(&graph, *from, state))
		.map(|(from, _)| from)
		.collect();
	assert!(refused.is_empty(), "{refused:?}");
	Ok(())
}
