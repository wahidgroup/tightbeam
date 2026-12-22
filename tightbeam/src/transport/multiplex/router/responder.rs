//! The responder loop, which dispatches peer-initiated streams to their
//! handlers and sends the terminal record of each stream.

use core::future::{poll_fn, Future};
use core::pin::Pin;
use core::task::Poll;
use std::collections::HashMap;
use std::sync::Arc;

use futures::channel::mpsc;
use futures::future::{AbortHandle, Abortable, Aborted};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, Stream};

use super::body::StreamBody;
use super::flow::cap_as_usize;
use super::link::{MuxLink, Pulse};
use super::reader::InboundEvent;
use super::shared::MuxShared;
use super::sink::ReplySink;
use crate::clock::MonotonicInstant;
use crate::constants::DEFAULT_MUX_CANCEL_BUDGET;
use crate::marker::{MaybeSend, MaybeSendFuture, MaybeSync};
use crate::policy::TransitStatus;
use crate::transport::envelopes::{GoAwayReason, MuxStreamKind, ResponsePackage};
use crate::transport::error::TransportFailure;
use crate::transport::multiplex::{MuxDispatch, StreamRoute};
use crate::transport::{TransportError, TransportResult};
use crate::Frame;

#[cfg(feature = "instrument")]
use crate::instrumentation::events;

/// One event of the responder loop, from [`MuxResponder::next_event`].
enum ResponderEvent {
	/// New work arrived on a peer stream.
	Stream(u32, StreamWork),
	/// The peer cancelled a stream.
	Cancelled(u32),
	/// A handler task finished with its result.
	Finished(u32, TransportResult<()>),
	/// An aborted handler task completed.
	Aborted,
	/// The inbound queue ended.
	Closed,
}

/// The work of a peer stream that the responder hands to the serve dispatcher.
enum StreamWork {
	/// A unary-kind stream, which the reader reassembles into its frame.
	Frame(Arc<Frame>),
	/// An incremental body, with the kind and the route that the initiator
	/// stamped on the stream.
	Body(MuxStreamKind, Box<StreamBody>, StreamRoute),
}

impl MuxResponder {
	/// Waits for the next responder event. Handler completions come before new
	/// inbound work, so a finished stream releases its slot before the loop
	/// admits another.
	async fn next_event<Fut>(
		&mut self,
		tasks: &mut FuturesUnordered<Abortable<Fut>>,
		inbound_open: bool,
	) -> ResponderEvent
	where
		Fut: Future<Output = (u32, TransportResult<()>)>,
	{
		let inbound = &mut self.inbound;
		poll_fn(|cx| {
			if let Poll::Ready(Some(completion)) = Pin::new(&mut *tasks).poll_next(cx) {
				let event = match completion {
					Ok((stream_id, result)) => ResponderEvent::Finished(stream_id, result),
					Err(Aborted) => ResponderEvent::Aborted,
				};

				return Poll::Ready(event);
			}
			if inbound_open {
				match Pin::new(&mut *inbound).poll_next(cx) {
					Poll::Ready(Some(InboundEvent::Request(stream_id, frame))) => {
						return Poll::Ready(ResponderEvent::Stream(stream_id, StreamWork::Frame(frame)));
					}
					Poll::Ready(Some(InboundEvent::StreamOpen(stream_id, kind, body, route))) => {
						return Poll::Ready(ResponderEvent::Stream(stream_id, StreamWork::Body(kind, body, route)));
					}
					Poll::Ready(Some(InboundEvent::Cancel(stream_id))) => {
						return Poll::Ready(ResponderEvent::Cancelled(stream_id));
					}
					Poll::Ready(None) => return Poll::Ready(ResponderEvent::Closed),
					Poll::Pending => {}
				}
			}

			Poll::Pending
		})
		.await
	}
}

/// [`MuxDispatch`] over a unary closure, which serves only unary-kind streams
/// and refuses the rest through the trait defaults.
struct UnaryFn<H>(H);

impl<H, Fut> MuxDispatch for UnaryFn<H>
where
	H: Fn(Arc<Frame>) -> Fut,
	Fut: Future<Output = ResponsePackage> + MaybeSend,
{
	fn unary(&self, frame: Arc<Frame>) -> impl Future<Output = TransportResult<ResponsePackage>> + MaybeSend {
		(self.0)(frame).map(Ok)
	}
}

/// [`MuxDispatch`] over a streaming closure, which serves only streaming-kind
/// streams and refuses the rest through the trait defaults.
struct StreamingFn<H>(H);

impl<H, Fut> MuxDispatch for StreamingFn<H>
where
	H: Fn(StreamBody) -> Fut,
	Fut: Future<Output = ResponsePackage> + MaybeSend,
{
	fn streaming(
		&self,
		body: StreamBody,
		_route: StreamRoute,
	) -> impl Future<Output = TransportResult<ResponsePackage>> + MaybeSend {
		(self.0)(body).map(Ok)
	}
}

/// [`MuxDispatch`] over a duplex closure, which serves only duplex-kind
/// streams and refuses the rest through the trait defaults.
struct DuplexFn<H>(H);

impl<H, Fut> MuxDispatch for DuplexFn<H>
where
	H: Fn(StreamBody, ReplySink) -> Fut,
	Fut: Future<Output = TransitStatus> + MaybeSend,
{
	fn duplex(
		&self,
		body: StreamBody,
		reply: ReplySink,
		_route: StreamRoute,
	) -> impl Future<Output = TransportResult<TransitStatus>> + MaybeSend {
		(self.0)(body, reply).map(Ok)
	}
}

/// Boxes the future of a dispatch method.
///
/// Erasing the `impl Future` opaque type sidesteps the over-strict `Send`
/// proof that rustc applies to a future that borrows from an `Arc` it lives
/// beside.
///
/// # Sources
///
/// - rust-lang/rust#100013, the over-strict `Send` proof: <https://github.com/rust-lang/rust/issues/100013>
fn boxed<'a, T>(future: impl Future<Output = T> + MaybeSend + 'a) -> MaybeSendFuture<'a, T> {
	Box::pin(future)
}

impl MuxLink {
	/// Runs the full lifecycle of one peer stream.
	///
	/// The work goes to the [`MuxDispatch`] method of its kind, a route step
	/// the connection's trail records. Then the stream's terminal record, a
	/// response or a trailer, goes out.
	///
	/// - A failed method answers its own stream through
	///   [`Self::refuse_failed`], so the failure ends that stream alone. A
	///   refused stream kind is one such failure.
	/// - A method's `Ok` answer goes out as it is.
	///
	/// # Errors
	///
	/// - The errors of [`send_response`](Self::send_response) and
	///   [`send_end_trailer`](Self::send_end_trailer).
	/// - The errors of [`refuse_failed`](Self::refuse_failed).
	/// - The injected error, when the runtime fault model injects a fault at the route step.
	async fn dispatch_stream<D: MuxDispatch>(
		self,
		dispatch: Arc<D>,
		stream_id: u32,
		work: StreamWork,
	) -> TransportResult<()> {
		self.shared().note_route_step()?;

		match work {
			StreamWork::Frame(frame) => {
				let response = match boxed(dispatch.unary(frame)).await {
					Ok(response) => response,
					Err(failure) => ResponsePackage::new(self.refuse_failed(&failure)?, None),
				};
				self.send_response(stream_id, response).await
			}
			StreamWork::Body(MuxStreamKind::Streaming, body, route) => {
				let response = match boxed(dispatch.streaming(*body, route)).await {
					Ok(response) => response,
					Err(failure) => ResponsePackage::new(self.refuse_failed(&failure)?, None),
				};
				self.send_response(stream_id, response).await
			}
			StreamWork::Body(MuxStreamKind::Duplex, body, route) => {
				let reply = ReplySink::new(stream_id, self.clone());
				let status = match boxed(dispatch.duplex(*body, reply, route)).await {
					Ok(status) => status,
					Err(failure) => self.refuse_failed(&failure)?,
				};
				self.send_end_trailer(stream_id, status).await
			}
			// The reader reassembles unary-kind streams into frames, so this
			// arm is unreachable. It records the fault and answers `Internal`
			// in place of an assertion.
			StreamWork::Body(MuxStreamKind::Unary, _, _) => {
				self.shared().note_internal_error()?;
				let refusal = ResponsePackage::new(TransitStatus::Internal, None);
				self.send_response(stream_id, refusal).await
			}
		}
	}

	/// The status a stream reads when its dispatch method failed with
	/// `failure`, under the mapping of [`MuxDispatch`], and the record of the
	/// failure on the connection's trail.
	///
	/// - [`TransportError::NotServed`], the dispatch's refusal of the stream
	///   kind, reads `Unimplemented` and records `MUX_STREAM_REFUSED`.
	/// - Any other failure records a fault of this endpoint, so the status the
	///   peer reads has a local trail.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the record.
	fn refuse_failed(&self, failure: &TransportError) -> TransportResult<TransitStatus> {
		let status = failure.failure_status();
		if let TransportError::NotServed = failure {
			self.shared().note_stream_refused(status)?;
		} else {
			self.shared().note_internal_error()?;
		}

		Ok(status)
	}
}

/// Serves peer-initiated streams with a caller-supplied handler.
///
/// Handlers for distinct streams run concurrently, and each stream sends
/// its response from its own task, so a slow handler or a credit-parked
/// response holds up its own stream alone.
///
/// # Caps and cancels
///
/// - Cap exhaustion answers [`TransitStatus::ResourceExhausted`] on the
///   responder's own queue slot, so a peer that floods past its cap buffers
///   at most one refusal. The connection's trail records each refusal as
///   [`MUX_STREAM_REFUSED`].
/// - A peer cancel aborts the in-flight handler, or its response send, and
///   records [`MUX_STREAM_CANCELLED`] on the trail. The cancel is the
///   stream's last record on the wire.
/// - Cancels of in-flight handlers draw on a per-connection budget against
///   CVE-2023-44487 "Rapid Reset". A peer that opens streams only to cancel
///   them exhausts the budget and draws a best-effort GoAway. A cancel past
///   the rapid-cancel window of its handler, a third of the read deadline
///   capped at [`MUX_RAPID_CANCEL_WINDOW`], spends nothing, as the cancel that
///   a reply deadline of the initiator sends does.
///
/// # Sources
///
/// - CVE-2023-44487, HTTP/2 Rapid Reset: <https://nvd.nist.gov/vuln/detail/CVE-2023-44487>
///
/// [`MUX_RAPID_CANCEL_WINDOW`]: crate::constants::MUX_RAPID_CANCEL_WINDOW
/// [`MUX_STREAM_CANCELLED`]: crate::instrumentation::events::MUX_STREAM_CANCELLED
/// [`MUX_STREAM_REFUSED`]: crate::instrumentation::events::MUX_STREAM_REFUSED
pub struct MuxResponder {
	inbound: mpsc::Receiver<InboundEvent>,
	link: MuxLink,
	peer_cap: u32,
	cancel_budget: CancelBudget,
}

/// The rapid cancels that a connection may still send before it draws a
/// GoAway (CVE-2023-44487).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CancelBudget(u32);

impl CancelBudget {
	/// A budget of `budget` rapid cancels with none spent.
	const fn unspent(budget: u32) -> Self {
		Self(budget)
	}

	/// The budget after a cancel, which spends one when it is `rapid`.
	///
	/// # Errors
	///
	/// - [`CancelAbuse`] -- a rapid cancel finds the budget spent.
	fn after(self, rapid: bool) -> Result<Self, CancelAbuse> {
		if !rapid {
			return Ok(self);
		}

		let Self(left) = self;
		left.checked_sub(1).map(Self).ok_or(CancelAbuse)
	}
}

/// The refusal of a rapid cancel past the budget of its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CancelAbuse;

/// A handler in flight, beside the instant it started on the clock of the
/// link.
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
pub(super) struct InFlight {
	abort: AbortHandle,
	started: MonotonicInstant,
}

impl InFlight {
	/// A handler that `abort` aborts, started at the reading of `pulse`.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(super) fn new(abort: AbortHandle, pulse: &Pulse) -> Self {
		Self { abort, started: pulse.now() }
	}

	/// Aborts the handler, and answers whether its cancel spends the cancel
	/// budget.
	///
	/// A cancel within the rapid-cancel window of the start of the handler
	/// counts as a rapid reset (CVE-2023-44487), as [`Pulse::is_rapid_since`]
	/// decides. A later cancel is the one that an
	/// initiator sends when its reply deadline passes.
	fn abort(self, pulse: &Pulse) -> bool {
		self.abort.abort();
		pulse.is_rapid_since(self.started)
	}
}

/// The handlers in flight, by the stream each one answers.
///
/// A handler that the set aborts, or that the set still holds when the
/// responder ends, never polls again, so the set drops the reply ledger of
/// its stream. A handler that finishes drops its own.
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
pub(super) struct InFlightSet {
	shared: Arc<MuxShared>,
	handlers: HashMap<u32, InFlight>,
}

impl InFlightSet {
	/// An empty set over the shared state `shared` of the connection.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(super) fn new(shared: Arc<MuxShared>) -> Self {
		Self { shared, handlers: HashMap::new() }
	}

	/// The count of the handlers in flight.
	fn len(&self) -> usize {
		self.handlers.len()
	}

	/// Holds `handler`, which answers the stream `stream_id`.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(super) fn insert(&mut self, stream_id: u32, handler: InFlight) {
		self.handlers.insert(stream_id, handler);
	}

	/// Forgets the handler of `stream_id`, which finished.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(super) fn finished(&mut self, stream_id: u32) {
		self.handlers.remove(&stream_id);
	}

	/// Aborts the handler of `stream_id` and drops its reply ledger, and
	/// answers whether the cancel spends the cancel budget, or [`None`] when
	/// no handler of the stream is in flight.
	///
	/// The reader drops the reply ledger before it queues the cancel, and the
	/// loop polls its handlers before its queue, so a reply can register a
	/// fresh ledger between the two.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(super) fn cancel(&mut self, stream_id: u32, pulse: &Pulse) -> Option<bool> {
		let handler = self.handlers.remove(&stream_id)?;
		let spends = handler.abort(pulse);
		self.shared.finish_send_stream(stream_id);

		Some(spends)
	}
}

impl Drop for InFlightSet {
	fn drop(&mut self) {
		for stream_id in self.handlers.keys() {
			self.shared.finish_send_stream(*stream_id);
		}
	}
}

impl MuxResponder {
	/// Assembles the responder over the inbound event queue, at the
	/// default cancel budget ([`DEFAULT_MUX_CANCEL_BUDGET`]).
	pub(crate) fn new(inbound: mpsc::Receiver<InboundEvent>, link: MuxLink, peer_cap: u32) -> Self {
		let cancel_budget = CancelBudget::unspent(DEFAULT_MUX_CANCEL_BUDGET);
		Self { inbound, link, peer_cap, cancel_budget }
	}

	/// Overrides the peer cancel budget, which hardens the connection against
	/// CVE-2023-44487 Rapid Reset.
	pub fn set_cancel_budget(&mut self, budget: u32) {
		self.cancel_budget = CancelBudget::unspent(budget);
	}

	/// Runs the responder until the connection ends, and routes each peer
	/// stream to the `dispatch` method of the kind the initiator stamped on it.
	///
	/// - Unary-kind streams arrive reassembled into their frame.
	/// - Streaming and duplex kinds arrive as incremental [`StreamBody`]
	///   chunks, and their consumption replenishes the peer's stream credit.
	///
	/// Flow control, budgets, and cancels are the same for every kind, so the
	/// budgets meter every interaction.
	///
	/// # Errors
	///
	/// - [`TransportError::ConnectionClosed`] -- the writer driver is gone.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::FailedPrecondition`] -- the polling thread has no
	///   timer for the clock of the link, and a reply waits on credit.
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::PolicyRejection`] -- the peer exhausted the cancel
	///   budget, and the responder tried to queue a GoAway with
	///   [`GoAwayReason::EnhanceYourCalm`].
	/// - The encode failure of a response or a trailer that does not serialize.
	/// - The injected error, when the runtime fault model injects a fault at the route step of a stream.
	/// - The injected error, when the runtime fault model injects a fault at the record of a failed stream.
	/// - The injected error, when the runtime fault model injects a fault at the record of a refused stream.
	/// - The injected error, when the runtime fault model injects a fault at the record of a peer cancel.
	/// - The injected error, when the runtime fault model injects a fault at
	///   the cancel-budget event or at the event of the GoAway, in place of the
	///   `PolicyRejection`.
	///
	/// # Examples
	///
	/// ```no_run
	/// use std::sync::Arc;
	///
	/// use tightbeam::policy::TransitStatus;
	/// use tightbeam::transport::multiplex::{MuxDispatch, MuxResponder};
	/// use tightbeam::transport::{ResponsePackage, TransportResult};
	/// use tightbeam::Frame;
	///
	/// /// Echoes each unary frame.
	/// struct Echo;
	///
	/// impl MuxDispatch for Echo {
	///     async fn unary(&self, frame: Arc<Frame>) -> TransportResult<ResponsePackage> {
	///         Ok(ResponsePackage::new(TransitStatus::Ok, Some(Frame::clone(&frame))))
	///     }
	/// }
	///
	/// /// Serve the peer streams of one connection until it ends.
	/// async fn serve(responder: MuxResponder) -> TransportResult<()> {
	///     responder.serve_with(Echo).await
	/// }
	/// ```
	pub async fn serve_with<D>(self, dispatch: D) -> TransportResult<()>
	where
		D: MuxDispatch + MaybeSend + MaybeSync + 'static,
	{
		let link = self.link.clone();
		let dispatch = Arc::new(dispatch);
		self.dispatch_streams(move |stream_id, work| {
			link.clone().dispatch_stream(Arc::clone(&dispatch), stream_id, work)
		})
		.await
	}

	/// Runs the responder until the connection ends, and dispatches each
	/// unary-kind frame to `handler`.
	///
	/// This is sugar on [`serve_with`](Self::serve_with) over a unary-only
	/// service, so streaming and duplex streams answer
	/// [`TransitStatus::Unimplemented`].
	///
	/// # Errors
	///
	/// - The errors of [`serve_with`](Self::serve_with).
	pub async fn serve<H, Fut>(self, handler: H) -> TransportResult<()>
	where
		H: Fn(Arc<Frame>) -> Fut + MaybeSend + MaybeSync + 'static,
		Fut: Future<Output = ResponsePackage> + MaybeSend,
	{
		self.serve_with(UnaryFn(handler)).await
	}

	/// Runs the responder until the connection ends, and dispatches each
	/// streaming-kind stream to `handler` as an incremental [`StreamBody`].
	///
	/// This is sugar on [`serve_with`](Self::serve_with) over a streaming-only
	/// service, so unary and duplex streams answer
	/// [`TransitStatus::Unimplemented`].
	///
	/// # Errors
	///
	/// - The errors of [`serve_with`](Self::serve_with).
	pub async fn serve_streaming<H, Fut>(self, handler: H) -> TransportResult<()>
	where
		H: Fn(StreamBody) -> Fut + MaybeSend + MaybeSync + 'static,
		Fut: Future<Output = ResponsePackage> + MaybeSend,
	{
		self.serve_with(StreamingFn(handler)).await
	}

	/// Runs the responder until the connection ends, and dispatches each
	/// duplex-kind stream to `handler` as an incremental [`StreamBody`], paired
	/// with a [`ReplySink`] that streams the reply.
	///
	/// This is sugar on [`serve_with`](Self::serve_with) over a duplex-only
	/// service, so unary and streaming streams answer
	/// [`TransitStatus::Unimplemented`].
	///
	/// # Stream lifecycle
	///
	/// Request chunks arrive as the initiator pushes them with
	/// [`RequestSink::push`], so a conversational handler may reply per chunk.
	/// The body ends at the initiator's close, so even such a handler consumes
	/// the body to its end. The [`TransitStatus`] the handler returns closes
	/// the stream as its `End` trailer.
	///
	/// # Errors
	///
	/// - The errors of [`serve_with`](Self::serve_with).
	///
	/// [`RequestSink::push`]: crate::transport::multiplex::RequestSink::push
	pub async fn serve_duplex<H, Fut>(self, handler: H) -> TransportResult<()>
	where
		H: Fn(StreamBody, ReplySink) -> Fut + MaybeSend + MaybeSync + 'static,
		Fut: Future<Output = TransitStatus> + MaybeSend,
	{
		self.serve_with(DuplexFn(handler)).await
	}

	/// The shared responder loop, with one dispatcher call per peer stream and
	/// one task per stream outcome.
	///
	/// The future of the dispatcher owns its terminal record, a response or a
	/// trailer. The loop owns concurrency caps, cancels, and the cancel budget.
	async fn dispatch_streams<D, Fut>(mut self, dispatch: D) -> TransportResult<()>
	where
		D: Fn(u32, StreamWork) -> Fut,
		Fut: Future<Output = TransportResult<()>> + MaybeSend,
	{
		let mut in_flight = InFlightSet::new(Arc::clone(self.link.shared()));
		let mut tasks = FuturesUnordered::new();
		let mut inbound_open = true;
		let mut last_stream_id = 0;

		loop {
			if !inbound_open && tasks.is_empty() {
				return Ok(());
			}

			match self.next_event(&mut tasks, inbound_open).await {
				ResponderEvent::Closed => inbound_open = false,
				ResponderEvent::Aborted => {}
				ResponderEvent::Cancelled(stream_id) => {
					if let Some(spends) = in_flight.cancel(stream_id, self.link.pulse()) {
						// The abort ends the handler span short of its exit,
						// so the trail records the cancel in its place.
						#[cfg(feature = "instrument")]
						self.link.shared().emit_event(events::MUX_STREAM_CANCELLED)?;

						let Ok(budget) = self.cancel_budget.after(spends) else {
							return Err(self.refuse_cancel_abuse(last_stream_id));
						};

						self.cancel_budget = budget;
					}
				}
				ResponderEvent::Stream(stream_id, work) => {
					last_stream_id = stream_id;

					// The refusal at the concurrency cap is synchronous, so a
					// full outbound queue leaves the loop free to run, and
					// `refuse_at_cap` bounds the backlog.
					if in_flight.len() >= cap_as_usize(self.peer_cap) {
						self.link.shared().note_stream_refused(TransitStatus::ResourceExhausted)?;
						self.link.refuse_at_cap(stream_id)?;
						continue;
					}

					// Each handler runs as its own task, so a slow one leaves
					// the loop free.
					let (abort, registration) = AbortHandle::new_pair();
					in_flight.insert(stream_id, InFlight::new(abort, self.link.pulse()));

					let work = dispatch(stream_id, work);
					let task = async move { (stream_id, work.await) };
					tasks.push(Abortable::new(task, registration));
				}
				ResponderEvent::Finished(stream_id, result) => {
					in_flight.finished(stream_id);
					result?;
				}
			}
		}
	}

	/// Ends the connection with a best-effort GoAway once the peer's cancels
	/// exhaust the cancel budget (CVE-2023-44487).
	///
	/// The notice goes out through `try_send`, so a full outbound queue drops
	/// it and the responder moves on, since the connection ends either way. A
	/// fault the trace injects at either event is the error that ends it.
	fn refuse_cancel_abuse(&mut self, last_stream_id: u32) -> TransportError {
		#[cfg(feature = "instrument")]
		if let Err(fault) = self.link.shared().emit_event(events::MUX_CANCEL_BUDGET) {
			return fault;
		}

		if let Err(fault) = self.link.goaway_best_effort(last_stream_id, GoAwayReason::EnhanceYourCalm) {
			return fault;
		}

		TransportError::OperationFailed(TransportFailure::PolicyRejection)
	}
}

#[cfg(test)]
mod tests {
	use core::future::{pending, ready};
	use core::time::Duration;

	use super::super::fixtures::{noop_cx, poll_times};
	use super::super::outbound::Outbound;
	use super::*;
	use crate::clock::{Clock, ManualClock};
	use crate::constants::MIN_MUX_CHUNK_SIZE;
	use crate::testing::TestFrame;
	use crate::transport::envelopes::MuxEnvelope;
	use crate::transport::handshake::negotiation::MuxSettings;
	use crate::transport::multiplex::MuxRole;

	/// A responder over a zero-buffer outbound queue whose one free slot is
	/// the responder link's own, which admits `peer_cap` peer streams and
	/// refuses every later one at the cap.
	struct ResponderFixture {
		responder: MuxResponder,
		inbound: mpsc::Sender<InboundEvent>,
		wire: mpsc::Receiver<Outbound>,
		/// The filler sender, whose queued message saturates the buffer.
		_filler: mpsc::Sender<Outbound>,
	}

	fn responder_with_full_queue(peer_cap: u32) -> ResponderFixture {
		let settings = MuxSettings::symmetric(peer_cap);
		let (outbound, wire) = mpsc::channel(0);
		let mut filler = outbound.clone();
		assert!(filler.try_send(Outbound::Close).is_ok());

		let shared = MuxShared::fixture(MuxRole::Server, &settings);
		let (link, _drained) = MuxLink::new(shared, outbound, Pulse::fixture());
		let (inbound, inbound_receiver) = mpsc::channel(16);
		let responder = MuxResponder::new(inbound_receiver, link, peer_cap);

		ResponderFixture { responder, inbound, wire, _filler: filler }
	}

	impl ResponderFixture {
		/// Delivers one unary request per ID in `stream_ids`, as a peer that
		/// floods opens does.
		fn flood(&mut self, stream_ids: &[u32]) {
			let frame = Arc::new(TestFrame::v0(None, None));
			for stream_id in stream_ids {
				self.inbound
					.try_send(InboundEvent::Request(*stream_id, Arc::clone(&frame)))
					.expect("the inbound channel has room for the flood");
			}
		}
	}

	/// Tests of a fault that the trace injects at the gate of a stream, against
	/// the gated service of a connection.
	#[cfg(all(pooled_mux, feature = "testing-fault", feature = "instrument"))]
	mod gate_fault {
		use super::super::super::fixtures::drained;
		use super::*;
		use crate::testing::fixtures::TestTrace;
		use crate::trace::TraceCollector;
		use crate::transport::multiplex::service::fixtures::{echo, gated};
		use crate::transport::multiplex::MuxHandle;

		/// The peer streams of a gate fault case, in the order the gate reads
		/// them.
		const STREAMS: [u32; 3] = [1, 3, 5];

		/// The status that answers each stream on `wire`, by stream ID.
		fn answered(wire: &mut mpsc::Receiver<Outbound>) -> Vec<(u32, TransitStatus)> {
			let commands = drained(wire);
			let ends = commands.iter().filter_map(Outbound::mux).filter_map(|envelope| match envelope {
				MuxEnvelope::End(package) => Some((package.stream_id(), package.status())),
				_ => None,
			});
			ends.collect()
		}

		/// What a gated echo service over a responder whose connection records
		/// into `trace` answers on its wire, once it serves a unary request on
		/// each of `streams` and the inbound queue closes.
		async fn served_through_the_gate(trace: &TraceCollector, streams: &[u32]) -> Vec<(u32, TransitStatus)> {
			let frame = Arc::new(TestFrame::v0(None, None));
			let requests = streams
				.iter()
				.map(|stream_id| InboundEvent::Request(*stream_id, Arc::clone(&frame)));

			let (responder, link, mut wire) = MuxResponder::traced(trace, requests.collect());
			let served = responder.serve_with(gated(echo(), MuxHandle::new(link))).await;
			served.expect("the responder serves until the inbound queue closes");
			answered(&mut wire)
		}

		/// A fault the trace injects at the gate verdict of one stream refuses
		/// that stream alone: it reads `Internal`, and the responder serves the
		/// stream after it. The deterministic strategy injects at 5,000 bps on
		/// the second record of the event, then the fourth.
		#[tokio::test]
		async fn a_fault_at_the_gate_verdict_refuses_its_stream_alone() {
			let trace = TestTrace::faulting(events::GATE_ACCEPT, || TransportError::InvalidAddress, crate::bps!(5000));
			let answers = served_through_the_gate(&trace, &STREAMS).await;
			assert_eq!(
				answers,
				[(1, TransitStatus::Ok), (3, TransitStatus::Internal), (5, TransitStatus::Ok)]
			);
		}

		/// A fault the trace injects at the entry of a handler stops the
		/// handler before it runs, so its stream reads `Internal` and the trail
		/// records no failed handler.
		#[tokio::test]
		async fn a_fault_at_the_entry_of_a_handler_files_no_handler_failure() {
			let model = crate::testing::FaultModel::default().with_event_fault(
				events::HANDLER_ENTER,
				|| TransportError::InvalidAddress,
				crate::bps!(10000),
			);

			let trace = TestTrace::with_detail(true).with_fault_model(model);
			let answers = served_through_the_gate(&trace, &STREAMS[..1]).await;
			assert_eq!(answers, [(1, TransitStatus::Internal)]);
			assert_eq!(trace.recorded(events::HANDLER_FAILED), 0);
		}
	}

	/// Tests of the internal events that a responder records into the trail of
	/// its connection.
	#[cfg(feature = "instrument")]
	mod internal_detail {
		use futures::future::ready;

		use super::*;
		use crate::testing::fixtures::TestTrace;
		use crate::trace::TraceCollector;
		use crate::urn::Urn;

		#[cfg(pooled_mux)]
		use crate::policy::SessionContext;
		#[cfg(pooled_mux)]
		use crate::transport::multiplex::service::fixtures::{echo, gated};
		#[cfg(pooled_mux)]
		use crate::transport::multiplex::MuxHandle;
		#[cfg(pooled_mux)]
		use crate::TightBeamError;

		/// Calls [`MuxResponder::traced`] with one unary request on stream 1.
		pub(super) fn responder_with_one_request(
			trace: &TraceCollector,
		) -> (MuxResponder, MuxLink, mpsc::Receiver<Outbound>) {
			let request = InboundEvent::Request(1, Arc::new(TestFrame::v0(None, None)));
			MuxResponder::traced(trace, vec![request])
		}

		/// The route steps that one served unary request records under the
		/// detail flag `detail`.
		async fn route_trail(detail: bool) -> TransportResult<Vec<Urn<'static>>> {
			let trace = TestTrace::with_detail(detail);
			let (responder, _link, _wire) = responder_with_one_request(&trace);
			let echo = |frame: Arc<Frame>| ready(ResponsePackage::new(TransitStatus::Ok, Some(Frame::clone(&frame))));
			responder.serve(echo).await?;

			Ok(TestTrace::trail(&trace, &[events::ROUTE_STEP]))
		}

		// A responder records the route step of a peer stream when, and only
		// when, the trace config sets the detail flag.
		crate::tb_cases! {
			async fn a_peer_stream_records_its_route_step_under_the_detail_flag_alone(
				(detail, expected): (bool, Vec<Urn<'static>>)
			) -> crate::testing::TestResult {
				let trail = route_trail(detail).await?;

				assert_eq!(trail, expected);
				Ok(())
			}
			cases {
				detailed => (true, vec![events::ROUTE_STEP]),
				plain => (false, vec![]),
			}
		}

		/// The steps of one gated request, with its verdict, in the order the
		/// request takes them.
		#[cfg(pooled_mux)]
		const GATED_STEPS: [Urn<'static>; 5] = [
			events::ROUTE_STEP,
			events::POLICY_EVAL,
			events::GATE_ACCEPT,
			events::HANDLER_ENTER,
			events::HANDLER_EXIT,
		];

		/// The [`GATED_STEPS`] that one gated unary request records, in order,
		/// under the detail flag `detail`.
		#[cfg(pooled_mux)]
		async fn gated_trail(detail: bool) -> TransportResult<Vec<Urn<'static>>> {
			let trace = TestTrace::with_detail(detail);
			let (responder, link, _wire) = responder_with_one_request(&trace);
			responder.serve_with(gated(echo(), MuxHandle::new(link))).await?;

			Ok(TestTrace::trail(&trace, &GATED_STEPS))
		}

		// Under the detail flag, a gated request records its route step, policy
		// step, verdict, and handler span, in that order. With the flag clear,
		// it records its verdict alone.
		#[cfg(pooled_mux)]
		crate::tb_cases! {
			async fn a_gated_request_records_its_steps_in_order_under_the_detail_flag_alone(
				(detail, expected): (bool, Vec<Urn<'static>>)
			) -> crate::testing::TestResult {
				let trail = gated_trail(detail).await?;

				assert_eq!(trail, expected);
				Ok(())
			}
			cases {
				detailed => (true, GATED_STEPS.to_vec()),
				plain => (false, vec![events::GATE_ACCEPT]),
			}
		}

		/// A peer cancel of a stream whose handler runs closes the span of that
		/// handler with the record of the cancel.
		#[cfg(pooled_mux)]
		#[tokio::test]
		async fn a_peer_cancel_closes_the_handler_span_with_its_record() -> crate::testing::TestResult {
			let trace = TestTrace::with_detail(true);
			let request = InboundEvent::Request(1, Arc::new(TestFrame::v0(None, None)));
			let (responder, link, _wire) = MuxResponder::traced(&trace, vec![request, InboundEvent::Cancel(1)]);
			let stalled = |_frame: Frame, _session: SessionContext| pending::<Result<Option<Frame>, TightBeamError>>();
			responder.serve_with(gated(stalled, MuxHandle::new(link))).await?;

			let kept = [events::HANDLER_ENTER, events::HANDLER_EXIT, events::MUX_STREAM_CANCELLED];
			let cancelled = [events::HANDLER_ENTER, events::MUX_STREAM_CANCELLED];
			assert_eq!(TestTrace::trail(&trace, &kept), cancelled);
			Ok(())
		}
	}

	/// Tests of the refusals and the failed handlers that a responder records
	/// into the trail of its connection.
	#[cfg(feature = "instrument")]
	mod outcomes {
		use futures::future::ready;

		use super::internal_detail::responder_with_one_request;
		use super::*;
		use crate::testing::fixtures::TestTrace;
		use crate::trace::TraceCollector;

		#[cfg(pooled_mux)]
		use super::super::super::body::StreamBody;
		#[cfg(pooled_mux)]
		use crate::transport::multiplex::service::fixtures::{echo, gated, Denying};
		#[cfg(pooled_mux)]
		use crate::transport::multiplex::{CallContext, MuxHandle, MuxService};
		#[cfg(pooled_mux)]
		use crate::TightBeamError;

		/// A label that names `status`.
		fn label(status: TransitStatus) -> Option<String> {
			Some(status.as_str().to_owned())
		}

		/// A unary stream that reaches a dispatch with no unary method answers
		/// `Unimplemented`, and the responder records the refused kind.
		#[tokio::test]
		async fn a_stream_of_a_kind_the_dispatch_leaves_out_records_its_refusal() -> crate::testing::TestResult {
			let trace = TraceCollector::new();
			let (responder, _link, _wire) = responder_with_one_request(&trace);
			let streaming = |_body: StreamBody| ready(ResponsePackage::new(TransitStatus::Ok, None));
			responder.serve_streaming(streaming).await?;

			let refused = label(TransitStatus::Unimplemented);
			assert_eq!(TestTrace::labels(&trace, events::MUX_STREAM_REFUSED), [refused]);
			Ok(())
		}

		/// The responder refuses a peer stream that opens past the advertised
		/// cap with `ResourceExhausted`, and records the refusal.
		#[test]
		fn a_stream_past_the_cap_records_its_refusal() {
			let trace = TraceCollector::new();
			let frame = Arc::new(TestFrame::v0(None, None));
			let requests = [1, 3, 5, 7, 9].map(|stream_id| InboundEvent::Request(stream_id, Arc::clone(&frame)));
			let (responder, _link, _wire) = MuxResponder::traced(&trace, requests.into());

			let mut serve = Box::pin(responder.serve(|_frame| pending::<ResponsePackage>()));
			poll_times(&mut serve, 8);

			let refused = label(TransitStatus::ResourceExhausted);
			assert_eq!(TestTrace::labels(&trace, events::MUX_STREAM_REFUSED), [refused]);
		}

		/// A gated unary call whose handler fails records the failure, with
		/// the status that the call answers.
		#[cfg(pooled_mux)]
		#[tokio::test]
		async fn a_unary_call_whose_handler_fails_records_the_failure() -> crate::testing::TestResult {
			let trace = TraceCollector::new();
			let (responder, link, _wire) = responder_with_one_request(&trace);
			responder.serve_with(gated(Denying, MuxHandle::new(link))).await?;

			let failed = label(TransitStatus::PermissionDenied);
			assert_eq!(TestTrace::labels(&trace, events::HANDLER_FAILED), [failed]);
			Ok(())
		}

		/// A streaming open that reaches the default of a service refuses its
		/// kind: the responder records the refusal, and no handler failure.
		#[cfg(pooled_mux)]
		#[tokio::test]
		async fn a_service_default_records_a_refused_kind_and_no_failure() -> crate::testing::TestResult {
			let trace = TraceCollector::new();
			let (body, _forwarder, _notes) = StreamBody::fixture(1, 4);
			let open = InboundEvent::StreamOpen(1, MuxStreamKind::Streaming, Box::new(body), StreamRoute::local());
			let (responder, link, _wire) = MuxResponder::traced(&trace, vec![open]);
			responder.serve_with(gated(echo(), MuxHandle::new(link))).await?;

			let refused = label(TransitStatus::Unimplemented);
			assert_eq!(TestTrace::labels(&trace, events::MUX_STREAM_REFUSED), [refused]);
			assert_eq!(trace.recorded(events::HANDLER_FAILED), 0);
			Ok(())
		}

		/// A service whose unary handler answers `Unimplemented` of its own.
		#[cfg(pooled_mux)]
		struct Unimplementing;

		#[cfg(pooled_mux)]
		impl MuxService for Unimplementing {
			fn unary(
				&self,
				_frame: Frame,
				_cx: CallContext,
			) -> impl Future<Output = Result<Option<Frame>, TightBeamError>> + Send {
				ready(Err(TransportError::from(TransitStatus::Unimplemented).into()))
			}
		}

		/// A handler that runs and fails with `Unimplemented` is a failed
		/// handler of a kind its service serves, so the trail records the
		/// failure and no refused kind.
		#[cfg(pooled_mux)]
		#[tokio::test]
		async fn a_handler_that_answers_unimplemented_records_its_failure() -> crate::testing::TestResult {
			let trace = TraceCollector::new();
			let (responder, link, _wire) = responder_with_one_request(&trace);
			responder.serve_with(gated(Unimplementing, MuxHandle::new(link))).await?;

			let failed = label(TransitStatus::Unimplemented);
			assert_eq!(TestTrace::labels(&trace, events::HANDLER_FAILED), [failed]);
			assert_eq!(trace.recorded(events::MUX_STREAM_REFUSED), 0);
			Ok(())
		}
	}

	/// Whether `command` ends a stream as refused at the cap.
	fn is_cap_refusal(command: &Outbound) -> bool {
		let envelope = command.mux();
		matches!(envelope, Some(MuxEnvelope::End(package)) if package.status() == TransitStatus::ResourceExhausted)
	}

	/// A peer past the cap that this endpoint advertised opens streams at zero
	/// cost to itself, so a refusal that took a fresh queue slot per open would
	/// let a stalled writer hold one trailer per open (CWE-770). Refusals share
	/// the responder link's one slot, and the responder drops the rest.
	#[test]
	fn refusals_at_the_cap_stop_at_the_link_slot() {
		let mut fixture = responder_with_full_queue(1);
		fixture.flood(&[1, 3, 5, 7, 9, 11]);

		let mut serve = Box::pin(fixture.responder.serve(|_frame| pending::<ResponsePackage>()));
		poll_times(&mut serve, 8);

		assert!(matches!(fixture.wire.try_recv(), Ok(Outbound::Close)));
		assert!(fixture.wire.try_recv().is_ok_and(|command| is_cap_refusal(&command)));
		assert!(fixture.wire.try_recv().is_err());
	}

	/// A responder on `clock` under the read deadline `deadline` with no
	/// cancel budget left, which serves unary requests with a handler that
	/// never answers, beside the sender of its inbound queue and the receiver
	/// of its outbound queue.
	fn spent_responder(
		clock: &Arc<ManualClock>,
		deadline: Duration,
	) -> (
		impl Future<Output = TransportResult<()>>,
		mpsc::Sender<InboundEvent>,
		mpsc::Receiver<Outbound>,
	) {
		let settings = MuxSettings::symmetric(4);
		let (outbound, wire) = mpsc::channel(8);
		let shared = MuxShared::fixture(MuxRole::Server, &settings);
		let pulse = Pulse::paced(Arc::clone(clock) as Arc<dyn Clock>, deadline);
		let (link, _drained) = MuxLink::new(shared, outbound, pulse);
		let (inbound, inbound_receiver) = mpsc::channel(4);

		let mut responder = MuxResponder::new(inbound_receiver, link, 4);
		responder.set_cancel_budget(0);
		(responder.serve(|_frame| pending::<ResponsePackage>()), inbound, wire)
	}

	/// A cancel that comes within the rapid-cancel window of the start of its
	/// handler is a rapid reset, so a responder with no budget left ends the
	/// connection.
	#[test]
	fn a_rapid_cancel_spends_the_cancel_budget() {
		let clock = Arc::new(ManualClock::default());
		let (served, mut inbound, _wire) = spent_responder(&clock, Duration::from_secs(9));
		let mut served = Box::pin(served);
		let request = InboundEvent::Request(1, Arc::new(TestFrame::v0(None, None)));
		assert!(inbound.try_send(request).is_ok());
		poll_times(&mut served, 2);
		assert!(inbound.try_send(InboundEvent::Cancel(1)).is_ok());

		let ended = served.as_mut().poll(&mut noop_cx());
		let refused = matches!(
			ended,
			Poll::Ready(Err(TransportError::OperationFailed(TransportFailure::PolicyRejection)))
		);
		assert!(refused);
	}

	// A cancel past the rapid-cancel window of its handler spends no cancel
	// budget, as the cancel of an initiator whose reply deadline passed does,
	// so a responder with no budget left serves on. The window is a third of
	// a short read deadline, and `MUX_RAPID_CANCEL_WINDOW` under a long one.
	// Each case is (read deadline, wait before the cancel).
	crate::tb_cases! {
		fn a_cancel_past_the_rapid_window_spends_no_cancel_budget((deadline, wait): (Duration, Duration)) {
			let clock = Arc::new(ManualClock::default());
			let (served, mut inbound, _wire) = spent_responder(&clock, deadline);
			let mut served = Box::pin(served);
			let request = InboundEvent::Request(1, Arc::new(TestFrame::v0(None, None)));
			assert!(inbound.try_send(request).is_ok());
			poll_times(&mut served, 2);

			clock.advance(wait);
			assert!(inbound.try_send(InboundEvent::Cancel(1)).is_ok());

			let served_on = served.as_mut().poll(&mut noop_cx());
			assert!(served_on.is_pending());
		}
		cases {
			past_a_third_of_a_short_deadline => (Duration::from_millis(900), Duration::from_millis(500)),
			past_the_cap_under_a_long_deadline => (Duration::from_secs(30), Duration::from_secs(2)),
		}
	}

	/// A responder with `cancel_budget` cancels left, whose handler answers
	/// each request with a reply of more chunks than the initial credit of its
	/// stream carries, so each reply parks on credit. The fixture returns the
	/// responder at its serve, the sender of its inbound queue, its shared
	/// state, and the receiver of its outbound queue.
	fn parking_responder(
		cancel_budget: u32,
	) -> (
		impl Future<Output = TransportResult<()>>,
		mpsc::Sender<InboundEvent>,
		Arc<MuxShared>,
		mpsc::Receiver<Outbound>,
	) {
		let settings = MuxSettings::symmetric(4)
			.with_initial_credit(1)
			.with_chunk_size(MIN_MUX_CHUNK_SIZE);

		let (outbound, wire) = mpsc::channel(8);
		let shared = MuxShared::fixture(MuxRole::Server, &settings);
		let (link, _drained) = MuxLink::new(Arc::clone(&shared), outbound, Pulse::fixture());
		let (inbound, inbound_receiver) = mpsc::channel(4);
		let mut responder = MuxResponder::new(inbound_receiver, link, 4);
		responder.set_cancel_budget(cancel_budget);

		// The reply spans more chunks than its initial credit carries.
		let content = "x".repeat(4096);
		let reply = ResponsePackage::new(TransitStatus::Ok, Some(TestFrame::v0(Some(&content), None)));
		let served = responder.serve(move |_frame| ready(reply.clone()));
		(served, inbound, shared, wire)
	}

	/// A reply that parks on credit holds its ledger when the cancel of its
	/// stream reaches the responder, as a reply that registered after the
	/// reader dropped the ledger does. The abort of its handler drops that
	/// ledger, so no owed record outlives the stream.
	#[test]
	fn the_abort_of_a_reply_drops_its_ledger() {
		let (served, mut inbound, shared, _wire) = parking_responder(DEFAULT_MUX_CANCEL_BUDGET);
		let mut served = Box::pin(served);
		let request = InboundEvent::Request(1, Arc::new(TestFrame::v0(None, None)));
		assert!(inbound.try_send(request).is_ok());
		poll_times(&mut served, 4);

		let owed_before_the_abort = shared.unsent_chunks();
		assert!(inbound.try_send(InboundEvent::Cancel(1)).is_ok());
		poll_times(&mut served, 2);
		assert_eq!((owed_before_the_abort > 0, shared.unsent_chunks()), (true, 0));
	}

	/// A responder that the cancel budget ends drops the ledger of each reply
	/// still in flight, so no owed record outlives the responder. The cancel
	/// drops the ledger of its own stream, and the end drops the other.
	#[test]
	fn the_end_of_the_responder_drops_each_ledger_in_flight() {
		let (served, mut inbound, shared, _wire) = parking_responder(0);
		let mut served = Box::pin(served);
		for stream_id in [1, 3] {
			let request = InboundEvent::Request(stream_id, Arc::new(TestFrame::v0(None, None)));
			assert!(inbound.try_send(request).is_ok());
		}

		poll_times(&mut served, 4);

		let owed_before_the_end = shared.unsent_chunks();
		assert!(inbound.try_send(InboundEvent::Cancel(1)).is_ok());

		let ended = served.as_mut().poll(&mut noop_cx());
		assert_eq!(
			(owed_before_the_end > 0, ended.is_ready(), shared.unsent_chunks()),
			(true, true, 0)
		);
	}
}

/// Code proofs of the cancel budget against Rapid Reset (CVE-2023-44487),
/// which `cargo kani` runs over every budget, every count of rapid cancels
/// that passed, and every cancel from there.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// Whether `budget` accounts for each rapid cancel that passed: the budget
	/// that is left and the `passed` rapid cancels add up to `start`, the
	/// budget that the connection begins with.
	fn accounts_for_each_rapid_cancel(start: u32, budget: CancelBudget, passed: u64) -> bool {
		let CancelBudget(left) = budget;
		u128::from(left) + u128::from(passed) == u128::from(start)
	}

	/// The rule of the cancel budget over one cancel from any budget and any
	/// count of rapid cancels that passed, as [`CancelBudget::after`] and its
	/// control decide it:
	///
	/// - A cancel that is not rapid passes and spends nothing.
	/// - A rapid cancel passes and spends one while fewer rapid cancels passed than the budget allows.
	/// - The rapid cancel that finds the count at the budget is refused.
	///
	/// A cancel that passes keeps the budget accounting for each rapid cancel.
	/// So over any run of cancels, the rapid cancels that pass stay at or below
	/// the budget, and the first rapid cancel past it is refused.
	fn no_rapid_cancel_passes_past_the_budget(after: impl Fn(CancelBudget, bool) -> Result<CancelBudget, CancelAbuse>) {
		let start: u32 = kani::any();
		let left: u32 = kani::any();
		let passed: u32 = kani::any();
		let rapid: bool = kani::any();

		kani::assume(accounts_for_each_rapid_cancel(start, CancelBudget(left), u64::from(passed)));

		let refused = rapid && passed == start;
		let passed_after = u64::from(passed) + u64::from(rapid);

		kani::cover!(start == 0, "an empty budget");
		kani::cover!(start == u32::MAX, "the largest budget");
		kani::cover!(!rapid && passed < start, "a cancel that is not rapid inside the budget");
		kani::cover!(!rapid && passed == start, "a cancel that is not rapid at a spent budget");
		kani::cover!(rapid && passed == 0 && start > 0, "the first rapid cancel of a budget");
		kani::cover!(
			rapid && passed_after == u64::from(start),
			"the last rapid cancel inside the budget"
		);
		kani::cover!(refused, "a rapid cancel past the budget");

		let cancel = after(CancelBudget(left), rapid);
		match cancel {
			Ok(budget) => {
				assert!(!refused);
				assert!(accounts_for_each_rapid_cancel(start, budget, passed_after));
				assert!(passed_after <= u64::from(start));
			}
			Err(CancelAbuse) => assert!(refused),
		}
	}

	/// The cancel budget of a responder holds the rule of
	/// [`no_rapid_cancel_passes_past_the_budget`].
	#[kani::proof]
	fn the_budget_refuses_the_first_rapid_cancel_past_it() {
		no_rapid_cancel_passes_past_the_budget(CancelBudget::after);
	}

	/// A responder starts its cancel budget at any budget with no rapid cancel
	/// passed, as [`CancelBudget::unspent`] builds it for
	/// [`MuxResponder::new`] and [`MuxResponder::set_cancel_budget`]. So its
	/// start holds the rule of [`no_rapid_cancel_passes_past_the_budget`].
	#[kani::proof]
	fn a_budget_starts_with_no_rapid_cancel_spent() {
		let start: u32 = kani::any();
		let budget = CancelBudget::unspent(start);

		kani::cover!(start == 0, "a budget of 0");
		kani::cover!(start == u32::MAX, "the largest budget");

		assert!(accounts_for_each_rapid_cancel(start, budget, 0));
	}

	/// The control: a budget that saturates at zero, and so passes each rapid
	/// cancel past it, breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_budget_that_saturates_at_zero_breaks_the_rule() {
		no_rapid_cancel_passes_past_the_budget(|budget: CancelBudget, rapid: bool| {
			let CancelBudget(left) = budget;
			Ok(CancelBudget(left.saturating_sub(u32::from(rapid))))
		});
	}
}
