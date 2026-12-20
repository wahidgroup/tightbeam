//! The server side of a multiplexed connection, which the house checker reads
//! as a model.
//!
//! The model is the state graph of the [`MuxShared`] of a server, which its
//! reader, its writer, and the reply of each handler share:
//!
//! - The peer opens its streams in order, grants credit for each reply, and cancels a stream.
//! - The handler of each stream admits the debit of its reply, owes its
//!   records, and sends one chunk per poll.
//! - The responder holds the handler of each accepted stream in flight, aborts
//!   the handler of a cancelled stream, and drops the ledger of its reply.
//! - The server answers a renewal, which resets its budget.
//! - The server debits a request of its own, as `MuxHandle::emit_on_stream` does.
//! - The server sends its GoAway, and its reader or its writer ends.
//! - A reply that parks waits for its waker, so a lost wake shows as a stall.
//!
//! # Properties
//!
//! These hold over every state:
//!
//! - No stream that the peer opens after the GoAway of the server is accepted.
//! - Each accepted stream resolves, over the steps that complete work.
//! - Each reply whose ledger ended under it finishes on its own wake, over its own polls alone.
//! - No ledger outlives the reply that owes its records.
//! - The owed chunks of the connection are the sum of the owed chunks of each ledger.
//! - No debit of a request of the server spends the drain reserve.
//!
//! # Scope
//!
//! - The first three properties hold for the decisions of [`MuxShared`], which each step calls.
//! - The abort step calls the set of handlers that the responder holds in
//!   flight, and the cancel and the reply steps call [`MuxShared`] in the order
//!   of the reader and `MuxLink::send_response`, so the fourth holds for that
//!   order. The tests of the responder hold the order of its loop.
//! - The model leaves out the reassembly, the receive credit, and the rekey
//!   exchange, which the reader keeps, and the read deadline of each wait of
//!   a reply.

use core::task::{Poll, Waker};
use std::sync::Arc;

use futures::channel::mpsc;
use futures::future::AbortHandle;

use crate::testing::fdr::{Completion, Graph, Model};
use crate::transport::envelopes::{GoAwayReason, MuxDataPackage, TransportEnvelope};
use crate::transport::handshake::negotiation::MuxSettings;
use crate::transport::multiplex::MuxRole;
use crate::transport::{TransportError, TransportFailure};

use super::fixtures::{FlagWake, Parked};
use super::link::Pulse;
use super::outbound::Outbound;
use super::responder::{InFlight, InFlightSet};
use super::shared::{BudgetStanding, MuxShared, PeerStream};

/// The streams that the peer opens.
const STREAMS: usize = 2;

/// The chunk records of each reply.
const RECORDS: u64 = 2;

/// The credit of each reply ledger before a grant, which the first chunk
/// spends, so the second waits for the grant.
const INITIAL_CREDIT: u64 = 1;

/// The credit that the peer grants each reply: every record of it.
const GRANT: u64 = RECORDS;

/// The most states that the search reaches before it fails, which bounds a
/// model that grows without end.
const MAX_STATES: usize = 50_000;

/// One step that the reader, a handler, the responder, the writer, or the
/// peer takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// The reader registers the peer's open of the stream.
	Open(usize),
	/// The handler of the stream admits the debit of its reply.
	Admit(usize),
	/// The handler registers the ledger of its reply and owes its records,
	/// as one step. The reader can take a cancel between the two calls in the
	/// code, and the reply then ends as a cut.
	Owe(usize),
	/// The handler sends the next chunk of its reply.
	Send(usize),
	/// The reader applies the peer's credit grant for the reply.
	Grant(usize),
	/// The reader takes the peer's cancel of the stream, which drops its
	/// ledger and queues the abort of its handler.
	Cancel(usize),
	/// The responder takes the queued cancel of the stream, which aborts its
	/// handler and drops the ledger of its reply.
	Abort(usize),
	/// The server answers a renewal, which resets its budget at the
	/// `RekeyAck`.
	RenewalAnswer,
	/// The server debits a request of its own without the reserve, as
	/// `MuxHandle::emit_on_stream` does.
	Request,
	/// The server sends its GoAway.
	GoAway,
	/// The reader ends, which fails every ledger and leaves the writer queue
	/// open.
	ReaderEnds,
	/// The writer ends, which fails every ledger and closes the writer queue.
	WriterEnds,
}

impl Step {
	/// Every step of the model.
	fn all() -> Vec<Step> {
		let per_stream = (0..STREAMS).flat_map(|stream| {
			[
				Step::Open(stream),
				Step::Admit(stream),
				Step::Owe(stream),
				Step::Send(stream),
				Step::Grant(stream),
				Step::Cancel(stream),
				Step::Abort(stream),
			]
		});
		let connection = [
			Step::RenewalAnswer,
			Step::Request,
			Step::GoAway,
			Step::ReaderEnds,
			Step::WriterEnds,
		];

		per_stream.chain(connection).collect()
	}

	/// Whether this step completes work that is already under way, as a
	/// cooperative peer and a live connection take it. An open, a cancel, a
	/// renewal, a request, a GoAway, and the end of a driver complete none.
	fn completes_work(self) -> bool {
		matches!(
			self,
			Step::Admit(_) | Step::Owe(_) | Step::Send(_) | Step::Grant(_) | Step::Abort(_)
		)
	}

	/// Whether this step is a reply's own poll, which it takes after its
	/// wake.
	fn is_a_reply_poll(self) -> bool {
		matches!(self, Step::Owe(_) | Step::Send(_))
	}
}

/// How the peer's open of a stream ended at the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Opened {
	/// The server accepted the stream. `after_goaway` marks an open that came
	/// after the GoAway of the server.
	Accepted { after_goaway: bool },
	/// The server refused the stream past its GoAway.
	Refused,
}

/// How the reply of a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
	/// Every chunk went out, and the ledger closed.
	Replied,
	/// The budget could not carry the reply, so a free trailer refused it.
	Trailer,
	/// A poll met the end of the stream or of the connection.
	Cut,
	/// The responder aborted the handler.
	Aborted,
}

/// Where the reply of one stream stands.
enum Reply {
	/// The handler has not begun its reply.
	Idle,
	/// The debit of the reply passed.
	Admitted,
	/// The ledger owes the records, and `sent` of them went out. The handler
	/// waits on `parked` while its last poll parked.
	Owing { sent: u64, parked: Option<Parked> },
	/// The reply ended.
	Done(Ended),
}

impl Reply {
	/// The facts of this reply: its name, the records it sent, and whether
	/// its handler waits.
	fn facts(&self) -> (&'static str, u64, bool) {
		match self {
			Self::Idle => ("idle", 0, false),
			Self::Admitted => ("admitted", 0, false),
			Self::Owing { sent, .. } => ("owing", *sent, self.waits()),
			Self::Done(Ended::Replied) => ("replied", 0, false),
			Self::Done(Ended::Trailer) => ("trailer", 0, false),
			Self::Done(Ended::Cut) => ("cut", 0, false),
			Self::Done(Ended::Aborted) => ("aborted", 0, false),
		}
	}

	/// The waker that the handler of this reply parked on at its last poll.
	fn waker(&self) -> Option<&Waker> {
		match self {
			Self::Owing { parked: Some(parked), .. } => Some(parked.waker()),
			Self::Idle | Self::Admitted | Self::Owing { parked: None, .. } | Self::Done(_) => None,
		}
	}

	/// Whether the handler of this reply waits on a waker that has not fired.
	fn waits(&self) -> bool {
		match self {
			Self::Owing { parked: Some(parked), .. } => !parked.woken(),
			Self::Idle | Self::Admitted | Self::Owing { parked: None, .. } | Self::Done(_) => false,
		}
	}

	/// Whether this reply holds a ledger that owes its records.
	fn owes(&self) -> bool {
		matches!(self, Self::Owing { .. })
	}

	/// Whether this reply began and has not ended.
	fn under_way(&self) -> bool {
		matches!(self, Self::Admitted | Self::Owing { .. })
	}

	/// Whether this reply ended.
	fn ended(&self) -> bool {
		matches!(self, Self::Done(_))
	}
}

/// One peer-initiated stream of the model.
struct Stream {
	opened: Option<Opened>,
	/// Whether the peer cancelled the stream.
	cancelled: bool,
	/// Whether the ledger of the reply ended under it, through the cancel or
	/// the end of a driver, while the reply owed records.
	cut_under_reply: bool,
	/// Whether the handler waited on its waker when its ledger ended under it.
	cut_while_parked: bool,
	reply: Reply,
	/// The abort handle of the handler that the responder holds in flight for
	/// an accepted stream.
	handler: Option<AbortHandle>,
}

impl Stream {
	fn new() -> Self {
		Self {
			opened: None,
			cancelled: false,
			cut_under_reply: false,
			cut_while_parked: false,
			reply: Reply::Idle,
			handler: None,
		}
	}

	/// Whether the server accepted the open of this stream.
	fn accepted(&self) -> bool {
		matches!(self.opened, Some(Opened::Accepted { .. }))
	}

	/// Whether the peer still grants credit for the reply of this stream.
	fn grants(&self) -> bool {
		self.accepted() && !self.cancelled
	}

	/// Whether the handler of this stream can admit its reply.
	fn admits(&self) -> bool {
		self.accepted() && matches!(self.reply, Reply::Idle)
	}

	/// Takes the peer's cancel of an accepted stream, and answers whether it
	/// took.
	fn cancel(&mut self) -> bool {
		if !self.grants() {
			return false;
		}

		self.cancelled = true;
		self.cut_ledger();
		true
	}

	/// Marks that the ledger of the reply ended under it, as a cancel or the
	/// end of a driver ends it.
	fn cut_ledger(&mut self) {
		if self.reply.owes() {
			self.cut_while_parked = self.cut_while_parked || self.reply.waits();
			self.cut_under_reply = true;
		}
	}

	/// Ends a reply that has not ended once the responder aborted its handler,
	/// because an aborted handler never polls again.
	fn stop_if_aborted(&mut self) {
		let aborted = self.handler.as_ref().is_some_and(AbortHandle::is_aborted);
		if aborted && !self.reply.ended() {
			self.reply = Reply::Done(Ended::Aborted);
		}
	}

	/// Whether the stream waits for its reply.
	fn unresolved(&self) -> bool {
		self.accepted() && !self.reply.ended()
	}

	/// Whether the reply still owes records on a ledger that ended under it.
	fn stranded(&self) -> bool {
		self.cut_under_reply && self.reply.owes()
	}

	/// Whether the reply owes records on a ledger that it registered after
	/// the cancel of its stream.
	fn registered_after_cancel(&self) -> bool {
		self.cancelled && self.reply.owes() && !self.cut_under_reply
	}

	/// The facts of this stream.
	fn facts(&self) -> StreamFacts {
		let marks = (self.cancelled, self.cut_under_reply, self.cut_while_parked);
		(self.opened, marks, self.reply.facts())
	}
}

/// One server connection that the search drives through a path of steps.
struct Connection {
	shared: Arc<MuxShared>,
	/// The handlers in flight of the responder, by the stream each answers.
	in_flight: InFlightSet,
	/// The pace of the link, which dates the start of each handler.
	pulse: Pulse,
	outbound: mpsc::Sender<Outbound>,
	/// The writer queue, which the model leaves unread, and which closes when
	/// the writer ends.
	wire: mpsc::Receiver<Outbound>,
	streams: Vec<Stream>,
	/// The credits of each reply, which take the budget to its reserve.
	credits: u64,
	/// The drain reserve of the budget.
	reserve: u64,
	reader_ended: bool,
	writer_ended: bool,
	/// A reply drained the budget into the GoAway of the server.
	drained: bool,
	/// A renewal answer reset the budget while a reply was under way.
	renewed_mid_reply: bool,
	/// The budget refused the debit of a request, whose credits the budget
	/// above the reserve could not carry.
	request_refused: bool,
	/// The debit of a request left the budget below the reserve.
	request_spent_reserve: bool,
}

impl Connection {
	fn new() -> Self {
		let symmetric = MuxSettings::symmetric(STREAMS as u32).with_initial_credit(INITIAL_CREDIT);
		// The first reply takes the budget to its reserve and drains, and a
		// second reply before a renewal finds too little.
		let reserve = symmetric.send_budget_reserve();
		let credits = reserve.saturating_add(1);
		let budget = reserve.saturating_add(credits);
		let settings = symmetric.with_send_budget(Some(budget));
		let shared = Arc::new(MuxShared::new(MuxRole::Server, &settings));
		let in_flight = InFlightSet::new(Arc::clone(&shared));

		let (outbound, wire) = mpsc::channel(64);
		let streams = (0..STREAMS).map(|_| Stream::new()).collect();

		Self {
			shared,
			in_flight,
			pulse: Pulse::fixture(),
			outbound,
			wire,
			streams,
			credits,
			reserve,
			reader_ended: false,
			writer_ended: false,
			drained: false,
			renewed_mid_reply: false,
			request_refused: false,
			request_spent_reserve: false,
		}
	}

	/// The ID of the stream at `index`: the peer allocates odd IDs in order.
	fn id_of(index: usize) -> u32 {
		let index = u32::try_from(index).unwrap_or(u32::MAX);
		index.saturating_mul(2).saturating_add(1)
	}

	/// Calls the code for `step`. A refused call returns its refusal, which
	/// the facts record by staying the same, so the model discards it.
	fn perform(&mut self, step: Step) {
		match step {
			Step::Open(index) => self.open(index),
			Step::Admit(index) => self.admit(index),
			Step::Owe(index) => self.owe(index),
			Step::Send(index) => self.send(index),
			Step::Grant(index) => self.grant(index),
			Step::Cancel(index) => self.cancel(index),
			Step::Abort(index) => self.abort(index),
			Step::RenewalAnswer => self.answer_renewal(),
			Step::Request => self.request(),
			Step::GoAway => self.send_goaway(GoAwayReason::Shutdown),
			Step::ReaderEnds => self.end_reader(),
			Step::WriterEnds => self.end_writer(),
		}

		self.reap();
	}

	/// The responder forgets the handler of each reply that ended. Its loop
	/// polls its handlers before its queue, so it forgets a finished handler
	/// before it takes a later cancel.
	fn reap(&mut self) {
		let ended = self.picked(|stream| stream.reply.ended());
		ended.into_iter().for_each(|index| self.in_flight.finished(Self::id_of(index)));
	}

	/// The reader registers the peer's open of the stream at `index`, once
	/// every earlier stream opened, because the peer allocates its IDs in
	/// order. The responder holds the handler of an accepted stream in flight.
	fn open(&mut self, index: usize) {
		let earlier_opened = self.streams.iter().take(index).all(|stream| stream.opened.is_some());
		let unopened = self.streams.get(index).is_some_and(|stream| stream.opened.is_none());
		if self.reader_ended || !earlier_opened || !unopened {
			return;
		}

		let after_goaway = self.shared.shutdown_begun();
		let opened = match self.shared.register_peer_stream(Self::id_of(index)) {
			Ok(PeerStream::Accept) => Opened::Accepted { after_goaway },
			Ok(PeerStream::RejectDraining) => Opened::Refused,
			Err(_) => return,
		};

		let handler = match opened {
			Opened::Accepted { .. } => Some(self.hold_handler(index)),
			Opened::Refused => None,
		};
		if let Some(stream) = self.streams.get_mut(index) {
			stream.opened = Some(opened);
			stream.handler = handler;
		}
	}

	/// The responder holds a handler for the stream at `index` in flight, as
	/// its loop does for each stream that it takes, and returns the handle that
	/// aborts the handler. Each poll of the handler is a step of the model
	/// rather than a task, so the model drops the registration of the abort.
	fn hold_handler(&mut self, index: usize) -> AbortHandle {
		let (abort, _registration) = AbortHandle::new_pair();
		let handler = InFlight::new(abort.clone(), &self.pulse);
		self.in_flight.insert(Self::id_of(index), handler);

		abort
	}

	/// The handler admits the debit of its reply, as `MuxLink::send_response`
	/// does: a debit into the reserve drains the budget through the GoAway,
	/// and one that the budget cannot carry refuses the stream with a free
	/// trailer.
	fn admit(&mut self, index: usize) {
		if !self.streams.get(index).is_some_and(Stream::admits) {
			return;
		}

		let parked = FlagWake::parked();
		let admitted = self.shared.poll_admit_debit(self.credits, true, &mut parked.cx());
		let (next, drains) = match admitted {
			Poll::Ready(Ok(BudgetStanding::Healthy)) => (Reply::Admitted, false),
			Poll::Ready(Ok(BudgetStanding::Exhausting)) => (Reply::Admitted, true),
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::BudgetExhausted))) => {
				// The free trailer closes the ledger, as
				// `send_end_trailer` does.
				self.shared.finish_send_stream(Self::id_of(index));
				(Reply::Done(Ended::Trailer), false)
			}
			Poll::Ready(Err(_)) => (Reply::Done(Ended::Cut), false),
			Poll::Pending => unreachable!("the server opens no renewal, so its admission never parks"),
		};

		if let Some(stream) = self.streams.get_mut(index) {
			stream.reply = next;
		}
		if drains {
			self.drain();
		}
	}

	/// The reply drains the budget with the GoAway, as `MuxLink::drain_budget`
	/// does: a GoAway that the closed writer queue cannot carry returns the
	/// debit.
	fn drain(&mut self) {
		self.drained = true;
		self.send_goaway(GoAwayReason::BudgetExhausted);

		if self.writer_ended {
			self.shared.refund_budget(self.credits);
		}
	}

	/// Builds the GoAway of the server, once per connection. The package
	/// stays out of the model, because the writer queue is unread.
	fn send_goaway(&mut self, reason: GoAwayReason) {
		let _package = self.shared.goaway_package(reason);
	}

	/// The handler registers the ledger of its reply and owes its records.
	fn owe(&mut self, index: usize) {
		let id = Self::id_of(index);
		let shared = &self.shared;
		let Some(Stream { reply: reply @ Reply::Admitted, .. }) = self.streams.get_mut(index) else {
			return;
		};

		shared.register_send_stream(id);
		let parked = FlagWake::parked();
		*reply = match shared.poll_add_send_records(id, RECORDS, &mut parked.cx()) {
			Poll::Ready(Ok(())) => Reply::Owing { sent: 0, parked: None },
			Poll::Pending => Reply::Owing { sent: 0, parked: Some(parked) },
			Poll::Ready(Err(_)) => Reply::Done(Ended::Cut),
		};
	}

	/// The handler sends the next chunk of its reply once its waker lets it,
	/// and closes the ledger after the last one, or after an error other than
	/// the end of its ledger, as `MuxLink::send_response` does.
	fn send(&mut self, index: usize) {
		let id = Self::id_of(index);
		let shared = &self.shared;
		let outbound = &mut self.outbound;
		let Some(stream) = self.streams.get_mut(index) else {
			return;
		};
		if stream.reply.waits() {
			return;
		}
		let Reply::Owing { sent, parked } = &mut stream.reply else {
			return;
		};

		let last = sent.saturating_add(1) == RECORDS;
		let package = MuxDataPackage::new(id, last, vec![0u8]).expect("a one octet chunk encodes");
		let mut envelope = Some(TransportEnvelope::from(package));
		let waiting = FlagWake::parked();
		match shared.poll_send_enqueue(id, outbound, &mut envelope, &mut waiting.cx()) {
			Poll::Ready(Ok(())) if last => {
				shared.finish_send_stream(id);
				stream.reply = Reply::Done(Ended::Replied);
			}
			Poll::Ready(Ok(())) => {
				*sent = sent.saturating_add(1);
				*parked = None;
			}
			Poll::Pending => *parked = Some(waiting),
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::Cancelled))) => {
				stream.reply = Reply::Done(Ended::Cut);
			}
			Poll::Ready(Err(_)) => {
				shared.finish_send_stream(id);
				stream.reply = Reply::Done(Ended::Cut);
			}
		}
	}

	/// The peer grants credit for each record of the reply, until it cancels
	/// the stream.
	fn grant(&mut self, index: usize) {
		let grants = self.streams.get(index).is_some_and(Stream::grants);
		if grants && !self.reader_ended {
			self.shared.apply_credit_grant(Self::id_of(index), GRANT);
		}
	}

	/// The reader takes the peer's cancel, as its route of a peer cancel
	/// does: it drops the ledger of the reply and queues the abort of the
	/// handler.
	fn cancel(&mut self, index: usize) {
		if self.reader_ended {
			return;
		}

		let took = self.streams.get_mut(index).is_some_and(Stream::cancel);
		if took {
			self.shared.finish_send_stream(Self::id_of(index));
		}
	}

	/// The responder takes the cancel that the reader queued for the stream at
	/// `index`, as its loop does: its set of handlers in flight aborts the
	/// handler and drops the ledger of the reply. The model leaves out the
	/// cancel budget, which the tests of the responder hold, so it reads the
	/// abort alone and not whether the cancel spends the budget.
	fn abort(&mut self, index: usize) {
		let Some(stream) = self.streams.get_mut(index) else {
			return;
		};
		if !stream.cancelled {
			return;
		}

		let _spends_budget = self.in_flight.cancel(Self::id_of(index), &self.pulse);
		stream.stop_if_aborted();
	}

	/// The reader answers a renewal, which resets the budget of the server at
	/// the `RekeyAck`.
	fn answer_renewal(&mut self) {
		if self.reader_ended {
			return;
		}

		let under_way = self.streams.iter().any(|stream| stream.reply.under_way());
		self.renewed_mid_reply = self.renewed_mid_reply || under_way;
		self.shared.reset_send_budget();
	}

	/// The server debits a request of its own without the reserve, as
	/// `MuxHandle::emit_on_stream` does, while the connection admits streams.
	/// The request costs as many credits as the reserve holds, so a debit that
	/// spent the reserve would fit. The request opens no stream in the model.
	fn request(&mut self) {
		if !self.shared.admits_streams() {
			return;
		}

		let parked = FlagWake::parked();
		let reserve = self.reserve;
		match self.shared.poll_admit_debit(reserve, false, &mut parked.cx()) {
			Poll::Ready(Ok(_)) => {
				let left = self.shared.send_budget().unwrap_or(u64::MAX);
				self.request_spent_reserve |= left < reserve;
			}
			Poll::Ready(Err(_)) => self.request_refused = true,
			Poll::Pending => unreachable!("the server opens no renewal, so its admission never parks"),
		}
	}

	/// The reader ends, as its exit does: every ledger fails, and the writer
	/// queue stays open.
	fn end_reader(&mut self) {
		if self.reader_ended {
			return;
		}

		self.reader_ended = true;
		self.fail_ledgers();
	}

	/// The writer ends, as its exit does: every ledger fails, and the writer
	/// queue closes.
	fn end_writer(&mut self) {
		if self.writer_ended {
			return;
		}

		self.writer_ended = true;
		self.fail_ledgers();
		self.wire.close();
	}

	/// Fails every ledger of the connection under the reply that owes it.
	fn fail_ledgers(&mut self) {
		self.streams.iter_mut().for_each(Stream::cut_ledger);
		self.shared.fail_all_pending();
	}

	/// The indices of the streams that `holds` picks.
	fn picked(&self, holds: impl Fn(&Stream) -> bool) -> Vec<usize> {
		let indexed = self.streams.iter().enumerate();
		indexed.filter(|(_, stream)| holds(stream)).map(|(index, _)| index).collect()
	}

	/// The streams whose reply ended while its ledger still owes records.
	fn leaked(&self) -> Vec<usize> {
		let owes = |index: usize| self.shared.owed(Self::id_of(index)) > 0;
		let ended = self.picked(|stream| stream.reply.ended());
		ended.into_iter().filter(|index| owes(*index)).collect()
	}

	/// Whether the handler of some reply waits on its waker for a credit
	/// grant.
	fn awaits_credit(&self) -> bool {
		let parked_for_credit =
			|(index, stream): (usize, &Stream)| stream.reply.waits() && self.shared.awaits_credit(Self::id_of(index));
		self.streams.iter().enumerate().any(parked_for_credit)
	}
}

/// What the search keeps about one state.
struct Reached {
	/// The server accepted a stream that the peer opened after its GoAway.
	accepted_after_goaway: bool,
	/// The server refused a stream that the peer opened after its GoAway.
	refused_after_goaway: bool,
	/// A reply waits on its waker for a credit grant.
	awaits_credit: bool,
	drained: bool,
	trailer: bool,
	renewed_mid_reply: bool,
	unresolved: Vec<usize>,
	stranded: Vec<usize>,
	/// The streams whose ledger ended under a reply that waited on its waker.
	cut_while_parked: Vec<usize>,
	registered_after_cancel: Vec<usize>,
	leaked: Vec<usize>,
	/// The owed chunks of the connection differ from the sum of its ledgers.
	drifts: bool,
	request_refused: bool,
	request_spent_reserve: bool,
}

impl Reached {
	fn of(connection: &Connection) -> Self {
		let opened = |opened: Opened| connection.streams.iter().any(|stream| stream.opened == Some(opened));
		let trailer = |stream: &Stream| matches!(stream.reply, Reply::Done(Ended::Trailer));

		Self {
			accepted_after_goaway: opened(Opened::Accepted { after_goaway: true }),
			refused_after_goaway: opened(Opened::Refused),
			awaits_credit: connection.awaits_credit(),
			drained: connection.drained,
			trailer: connection.streams.iter().any(trailer),
			renewed_mid_reply: connection.renewed_mid_reply,
			unresolved: connection.picked(Stream::unresolved),
			stranded: connection.picked(Stream::stranded),
			cut_while_parked: connection.picked(|stream| stream.cut_while_parked),
			registered_after_cancel: connection.picked(Stream::registered_after_cancel),
			leaked: connection.leaked(),
			drifts: connection.shared.owed_count_drifts(),
			request_refused: connection.request_refused,
			request_spent_reserve: connection.request_spent_reserve,
		}
	}
}

/// The facts of one stream: its open, its marks of a cancel and of a ledger
/// that ended under its reply, and the facts of its reply.
type StreamFacts = (Option<Opened>, (bool, bool, bool), (&'static str, u64, bool));

/// Every fact of a connection that a later step reads, or that the search
/// keeps.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts {
	streams: Vec<StreamFacts>,
	/// Whether the reader ended, and whether the writer ended.
	drivers: (bool, bool),
	drained: bool,
	renewed_mid_reply: bool,
	/// Whether the budget refused a request, and whether a request spent the
	/// reserve.
	requests: (bool, bool),
	/// The facts of the shared state, as [`MuxShared::facts`] reads them, with
	/// the handler of each stream as its party.
	shared: String,
}

impl Model for Connection {
	type Step = Step;
	type Reached = Reached;
	type Facts = Facts;

	fn steps() -> Vec<Step> {
		Step::all()
	}

	fn take(&mut self, step: Step) {
		self.perform(step);
	}

	fn facts(&self) -> Facts {
		let streams = self.streams.iter().map(Stream::facts).collect();
		let ids = (0..STREAMS).map(Connection::id_of);
		let handlers = self.streams.iter().map(|stream| stream.reply.waker());

		Facts {
			streams,
			drivers: (self.reader_ended, self.writer_ended),
			drained: self.drained,
			renewed_mid_reply: self.renewed_mid_reply,
			requests: (self.request_refused, self.request_spent_reserve),
			shared: self.shared.facts(ids, handlers),
		}
	}

	fn reached(&self) -> Reached {
		Reached::of(self)
	}
}

/// The graph of the model connection.
fn graph() -> Graph<Connection> {
	Graph::search(Connection::new, MAX_STATES)
}

/// The search reaches each hazard, so no property holds for want of it:
///
/// - an open refused past the GoAway
/// - a reply parked for credit
/// - a reply that drains the budget, and one that the budget refuses
/// - a renewal answer with a reply under way
/// - a reply that registers its ledger after the cancel of its stream
/// - a request that the budget above the reserve cannot carry
/// - for each stream, a ledger that ends under a parked reply
#[test]
fn the_server_model_reaches_each_hazard() {
	let graph = graph();
	let states = graph.states();
	let each_stream = |picked: fn(&Reached) -> &Vec<usize>| {
		(0..STREAMS).all(|stream| states.iter().any(|state| picked(state).contains(&stream)))
	};

	let refused = states.iter().any(|state| state.refused_after_goaway);
	let parked = states.iter().any(|state| state.awaits_credit);
	let drained = states.iter().any(|state| state.drained);
	let trailer = states.iter().any(|state| state.trailer);
	let renewed = states.iter().any(|state| state.renewed_mid_reply);
	let after_cancel = each_stream(|state| &state.registered_after_cancel);
	let cut_while_parked = each_stream(|state| &state.cut_while_parked);
	let request_refused = states.iter().any(|state| state.request_refused);

	let reached = (
		refused,
		parked,
		drained,
		trailer,
		renewed,
		after_cancel,
		cut_while_parked,
		request_refused,
	);
	assert_eq!(reached, (true, true, true, true, true, true, true, true));
}

/// No stream that the peer opens after the GoAway of the server is accepted.
#[test]
fn the_server_model_refuses_each_open_past_its_goaway() {
	let graph = graph();
	let accepted = graph.states().iter().any(|state| state.accepted_after_goaway);
	assert!(!accepted);
}

/// Each accepted stream resolves, from every state that holds it.
#[test]
fn the_server_model_resolves_each_stream() {
	let graph = graph();
	let resolves = |stream: usize| {
		let holds = |state: &Reached| state.unresolved.contains(&stream);
		let done = |state: &Reached| !state.unresolved.contains(&stream);
		graph.completion(holds, done, Step::completes_work)
	};

	let outcomes: Vec<_> = (0..STREAMS).map(resolves).collect();
	assert_eq!(outcomes, vec![Completion::HOLDS; STREAMS]);
}

/// Each reply whose ledger ended under it finishes on its own wake: from
/// every state that holds one, its own polls alone reach the end.
#[test]
fn the_server_model_wakes_each_reply_at_the_end_of_its_ledger() {
	let graph = graph();
	let finishes = |stream: usize| {
		let holds = |state: &Reached| state.stranded.contains(&stream);
		let done = |state: &Reached| !state.stranded.contains(&stream);
		graph.completion(holds, done, Step::is_a_reply_poll)
	};

	let outcomes: Vec<_> = (0..STREAMS).map(finishes).collect();
	assert_eq!(outcomes, vec![Completion::HOLDS; STREAMS]);
}

/// No ledger outlives the reply that owes its records.
#[test]
fn the_server_model_drops_each_ledger_with_its_reply() {
	let graph = graph();
	let leaked = graph.states().iter().any(|state| !state.leaked.is_empty());
	assert!(!leaked);
}

/// The owed chunks of the connection are the sum of the owed chunks of each
/// ledger, in every state.
#[test]
fn the_server_model_keeps_the_owed_count_of_its_ledgers() {
	let graph = graph();
	let drifted = graph.states().iter().any(|state| state.drifts);
	assert!(!drifted);
}

/// No debit of a request of the server leaves the budget below the drain
/// reserve.
#[test]
fn the_server_model_keeps_the_reserve_from_each_request() {
	let graph = graph();
	let spent = graph.states().iter().any(|state| state.request_spent_reserve);
	assert!(!spent);
}
