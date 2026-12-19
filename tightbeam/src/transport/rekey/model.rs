//! The in-band rekey exchange of a multiplexed session, which the house
//! checker reads as a model.
//!
//! The model is the state graph of one client transport and one server
//! transport, each assembled with its half of [`ClientRekey::fixture_pair`],
//! over a wire that carries each record beside the epoch of the cipher that
//! sealed it:
//!
//! - From each state it reaches, a search calls each step that a party can take.
//! - A driver step polls the reader or the writer of one endpoint once its
//!   waker fires, so a lost wake stalls the driver.
//! - A read admits one record and wakes the reader that waits on it.
//! - The client's caller sends pings, whose records spend the send cipher of the client toward its limit.
//! - In [`Case::Drainable`], the server's caller opens one stream, which the
//!   client refuses with a record after the GoAway of its expired renewal.
//! - A record opens only under the receive cipher of the epoch that sealed it, as an AEAD record opens.
//! - The sink yields once after it seals a `RekeyAck` and wakes its writer, so
//!   a read lands inside the write of the ack.
//! - The renewal deadline of the client passes while a renewal is in flight.
//! - The facts name the shared state of each endpoint and the driver of each waker that it holds.
//!
//! Three graphs run, one for each [`Case`] of the records that the client
//! seals in each epoch.
//!
//! # Properties
//!
//! These hold over every state of each graph:
//!
//! - Each record opens under the epoch of the cipher that sealed it.
//! - The client writes at most one renewal request in each send epoch.
//! - The server writes each `RekeyDone` after it reads the `RekeyAck` of its exchange.
//! - No reader ends on a broken protocol.
//! - The hard floor holds only while a renewal is in flight.
//! - A client at its drain floor with no renewal in flight has begun its shutdown.
//!
//! In [`Case::Renewable`], each hard floor lifts over the steps that complete
//! work, and over the steps of the drivers alone, with no deadline. `Renewable`
//! is the one graph that parks a floor, at a write at or below the drain floor
//! while a renewal is in flight: `Unrenewable` opens no renewal, and the client
//! of `Drainable` sends no ping after its request.

use core::future::{poll_fn, Future};
use core::hash::{Hash, Hasher};
use core::mem;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use futures::task::noop_waker_ref;

use crate::clock::{Clock, ManualClock};
use crate::constants::DEFAULT_REKEY_MIN_SPEND_RECORDS;
use crate::crypto::aead::{RecvCipher, SendCipher};
use crate::runtime::rt;
use crate::testing::fdr::{Completion, Graph, Model};
use crate::testing::TestFrame;
use crate::transport::envelopes::{MuxEnvelope, TransportEnvelope};
use crate::transport::handshake::negotiation::MuxSettings;
use crate::transport::handshake::receipt::StoredReceipt;
use crate::transport::multiplex::{
	FlagWake, MuxHandle, MuxRekeyContext, MuxResponder, MuxRole, MuxTransport, Parked, RekeyPhase,
};
use crate::transport::{CheckedLimits, EnvelopeSink, EnvelopeSource, TransportError, TransportResult};

use super::{ClientRekey, RekeyDriver};

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 20_000;

/// The stream cap of each side, which sets the drain floor of the client.
const CAP: u32 = 1;

/// The records that the send cipher of the server seals in each epoch, past
/// every record that a graph writes.
const SERVER_RECORDS: u64 = 1_000;

/// The pings that the client's caller sends in [`Case::Renewable`] and
/// [`Case::Unrenewable`], which spend the records of one epoch and reach the
/// next one.
const PINGS: usize = 5;

/// The time budget of one renewal of the client.
const DEADLINE: Duration = Duration::from_secs(10);

/// The stream that the server's caller opens.
const SERVER_STREAM: u32 = MuxRole::Server.first_local_stream_id();

/// A future that a step polls, as the drivers and the pings are.
type Polled = Pin<Box<dyn Future<Output = TransportResult<()>>>>;

/// The records that the drain of the client keeps: the control reserve and
/// one record for each stream of each side.
fn drain_floor() -> u64 {
	MuxSettings::symmetric(CAP).drain_reserve_records()
}

/// One graph that the properties run over, by the records that the send
/// cipher of the client seals in each epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
	/// The records that reach the spend floor of a request at the drain floor.
	Renewable,
	/// One record fewer, so the client reaches its drain floor short of the
	/// spend floor of a request.
	Unrenewable,
	/// One record more, so the GoAway of an expired renewal leaves the client
	/// a record above its control reserve, which the refusal of a stream that
	/// the server opens spends at the drain floor.
	Drainable,
}

impl Case {
	/// The records that the send cipher of the client seals in each epoch.
	fn limit(self) -> u64 {
		let renewable = drain_floor() + DEFAULT_REKEY_MIN_SPEND_RECORDS - 1;
		match self {
			Case::Renewable => renewable,
			Case::Unrenewable => renewable - 1,
			Case::Drainable => renewable + 1,
		}
	}

	/// The pings that the client's caller sends. In `Drainable`, they are the
	/// pings before the request that meets the spend floor, which counts the
	/// request as one record, so the client opens one renewal.
	fn pings(self) -> usize {
		match self {
			Case::Renewable | Case::Unrenewable => PINGS,
			Case::Drainable => {
				let before_the_request = DEFAULT_REKEY_MIN_SPEND_RECORDS - 1;
				usize::try_from(before_the_request).unwrap_or(PINGS)
			}
		}
	}

	/// Whether the server's caller opens a stream. The client queues no
	/// record of its own after its GoAway and answers no ping then, so the
	/// refusal of a stream is the record that it writes after the GoAway.
	fn opens_a_server_stream(self) -> bool {
		self == Case::Drainable
	}

	/// The state graph of the case, which the tests of its properties share.
	fn graph(self) -> &'static Graph<Session> {
		static GRAPHS: [OnceLock<Graph<Session>>; 3] = [OnceLock::new(), OnceLock::new(), OnceLock::new()];
		let search = || Graph::search(|| Session::fresh(self), MAX_STATES);
		GRAPHS[self as usize].get_or_init(search)
	}
}

/// One step that a party takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// The client's caller sends a ping.
	Ping,
	/// The server's caller opens a stream with one request.
	ServerRequests,
	/// The client's writer runs until it parks.
	ClientWrites,
	/// The client's reader takes one record.
	ClientReads,
	/// The server's reader takes one record.
	ServerReads,
	/// The server's writer runs until it parks.
	ServerWrites,
	/// The renewal deadline of the client passes.
	Expire,
}

impl Step {
	/// Whether the step completes work: a driver of either end, or the
	/// deadline. A caller's ping or request is new work.
	fn completes_work(self) -> bool {
		!matches!(self, Step::Ping | Step::ServerRequests)
	}

	/// Whether the step polls a driver of either end.
	fn drives(self) -> bool {
		self.completes_work() && self != Step::Expire
	}
}

/// What a record carries, as the properties tell records apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
	Ping,
	Request,
	Response,
	Ack,
	Done,
	GoAway,
	Other,
}

impl From<&TransportEnvelope> for Kind {
	fn from(envelope: &TransportEnvelope) -> Self {
		let TransportEnvelope::Mux(mux) = envelope else {
			return Kind::Other;
		};

		match mux {
			MuxEnvelope::Ping(_) => Kind::Ping,
			MuxEnvelope::RekeyRequest(_) => Kind::Request,
			MuxEnvelope::RekeyResponse(_) => Kind::Response,
			MuxEnvelope::RekeyAck(_) => Kind::Ack,
			MuxEnvelope::RekeyDone(_) => Kind::Done,
			MuxEnvelope::GoAway(_) => Kind::GoAway,
			_ => Kind::Other,
		}
	}
}

/// One record that a send cipher sealed.
struct Record {
	kind: Kind,
	/// The epoch of the cipher that sealed it.
	epoch: u32,
	/// The envelope, until a reader opens the record.
	envelope: Option<TransportEnvelope>,
}

/// One direction of the wire, which the sink of one endpoint and the source
/// of the other share.
struct Lane {
	/// The records that the cipher of one epoch seals.
	limit: u64,
	/// Each record sealed, in the order of the wire.
	records: Vec<Record>,
	/// The records that the reader opened, a prefix of [`Lane::records`].
	opened: usize,
	/// The epoch of the send cipher, and the records it sealed.
	send: (u32, u64),
	/// The epoch of the receive cipher, and the records it opened.
	recv: (u32, u64),
	/// Whether the reader may open the next record.
	admits: bool,
	/// The waker of the reader that waits on the next record.
	reader: Option<Waker>,
	/// Whether a record arrived under another epoch than the receive cipher's.
	desync: bool,
}

/// What the properties read of one lane.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct LaneFacts {
	/// The kind and the epoch of each record sealed, in order.
	sealed: Vec<(Kind, u32)>,
	opened: usize,
	send_epoch: u32,
	recv_epoch: u32,
	desync: bool,
	/// Whether a reader waits on the next record.
	reader_waits: bool,
}

impl LaneFacts {
	/// The records of `kind` that the reader opened.
	fn opened_of(&self, kind: Kind) -> usize {
		let opened = self.sealed.iter().take(self.opened);
		opened.filter(|(sealed, _)| *sealed == kind).count()
	}

	/// The records of `kind` that the writer sealed.
	fn sealed_of(&self, kind: Kind) -> usize {
		self.sealed.iter().filter(|(sealed, _)| *sealed == kind).count()
	}

	/// The most records of `kind` that the writer sealed under one epoch.
	fn most_in_one_epoch(&self, kind: Kind) -> usize {
		let in_epoch = |epoch: u32| self.sealed.iter().filter(|sealed| **sealed == (kind, epoch)).count();
		(0..=self.send_epoch).map(in_epoch).max().unwrap_or(0)
	}
}

impl Lane {
	/// An empty lane whose cipher seals `limit` records in each epoch.
	fn shared(limit: u64) -> Arc<Mutex<Self>> {
		let lane = Self {
			limit,
			records: Vec::new(),
			opened: 0,
			send: (0, 0),
			recv: (0, 0),
			admits: false,
			reader: None,
			desync: false,
		};
		Arc::new(Mutex::new(lane))
	}

	/// Seals `envelope` under the current send epoch and returns its kind, or
	/// refuses it past the limit of the epoch, as a send cipher refuses it.
	fn seal(&mut self, envelope: TransportEnvelope) -> TransportResult<Kind> {
		let (epoch, sealed) = self.send;
		if sealed >= self.limit {
			return Err(TransportError::SendFailed);
		}

		let kind = Kind::from(&envelope);
		self.records.push(Record { kind, epoch, envelope: Some(envelope) });
		self.send = (epoch, sealed + 1);
		Ok(kind)
	}

	/// Opens the next record once a step admits it, and holds `reader` as the
	/// waker of the waiting reader until then. A record of another epoch fails
	/// to open, as an AEAD record fails under another key.
	fn open(&mut self, reader: &Waker) -> Poll<TransportResult<TransportEnvelope>> {
		let admitted = self.records.get_mut(self.opened).filter(|_| self.admits);
		let Some(record) = admitted else {
			self.reader = Some(reader.clone());
			return Poll::Pending;
		};

		self.reader = None;
		self.admits = false;
		self.opened += 1;

		let (epoch, opened) = self.recv;
		self.recv = (epoch, opened + 1);
		if record.epoch != epoch {
			self.desync = true;
			return Poll::Ready(Err(TransportError::ConnectionFailed));
		}

		let envelope = record.envelope.take().ok_or(TransportError::ConnectionFailed);
		Poll::Ready(envelope)
	}

	/// The records that the send cipher of the current epoch has left.
	fn send_left(&self) -> u64 {
		self.limit.saturating_sub(self.send.1)
	}

	/// The records that the receive cipher of the current epoch has left.
	fn recv_left(&self) -> u64 {
		self.limit.saturating_sub(self.recv.1)
	}

	/// Moves the send cipher to the next epoch.
	fn install_send(&mut self) {
		self.send = (self.send.0 + 1, 0);
	}

	/// Moves the receive cipher to the next epoch.
	fn install_recv(&mut self) {
		self.recv = (self.recv.0 + 1, 0);
	}

	fn facts(&self) -> LaneFacts {
		LaneFacts {
			sealed: self.records.iter().map(|record| (record.kind, record.epoch)).collect(),
			opened: self.opened,
			send_epoch: self.send.0,
			recv_epoch: self.recv.0,
			desync: self.desync,
			reader_waits: self.reader.is_some(),
		}
	}
}

/// Locks `lane`. No step panics while it holds the lock, so a poisoned lock
/// holds a whole lane.
fn locked(lane: &Mutex<Lane>) -> MutexGuard<'_, Lane> {
	lane.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sink of one endpoint, which seals into its lane. It yields once after
/// it seals a `RekeyAck` and wakes its writer at once, as a sink whose write
/// returns after the record leaves.
struct Sealer {
	lane: Arc<Mutex<Lane>>,
	clock: Arc<ManualClock>,
}

impl EnvelopeSink for Sealer {
	async fn write_envelope(&mut self, envelope: TransportEnvelope) -> TransportResult<()> {
		let kind = locked(&self.lane).seal(envelope)?;
		if kind != Kind::Ack {
			return Ok(());
		}

		let mut yielded = false;
		poll_fn(|cx| match mem::replace(&mut yielded, true) {
			true => Poll::Ready(Ok(())),
			false => {
				cx.waker().wake_by_ref();
				Poll::Pending
			}
		})
		.await
	}

	fn remaining_records(&self) -> u64 {
		locked(&self.lane).send_left()
	}

	fn install_send_cipher(&mut self, _cipher: SendCipher) -> TransportResult<()> {
		locked(&self.lane).install_send();
		Ok(())
	}

	fn clock(&self) -> Arc<dyn Clock> {
		Arc::clone(&self.clock) as Arc<dyn Clock>
	}
}

/// The source of one endpoint, which opens from the lane of its peer.
struct Opener {
	lane: Arc<Mutex<Lane>>,
}

impl EnvelopeSource for Opener {
	async fn read_envelope(&mut self) -> TransportResult<TransportEnvelope> {
		poll_fn(|cx| locked(&self.lane).open(cx.waker())).await
	}

	fn limits(&self) -> CheckedLimits {
		CheckedLimits::default()
	}

	fn remaining_records(&self) -> u64 {
		locked(&self.lane).recv_left()
	}

	fn install_recv_cipher(&mut self, _cipher: RecvCipher) -> TransportResult<()> {
		locked(&self.lane).install_recv();
		Ok(())
	}
}

/// How a driver ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum End {
	/// It returned without an error.
	Done,
	/// The reader found a broken protocol.
	Violation,
	/// It ended on another error.
	Failed,
}

impl From<TransportResult<()>> for End {
	fn from(result: TransportResult<()>) -> Self {
		match result {
			Ok(()) => End::Done,
			Err(TransportError::InvalidMessage) => End::Violation,
			Err(_) => End::Failed,
		}
	}
}

/// One driver future, until it ends.
enum Driven {
	/// The driver runs, and parks on the one waker of its task.
	Running(Polled, Parked),
	/// The driver ended, as this records.
	Ended(End),
}

impl Driven {
	/// A driver whose waker has fired, so its first step polls it.
	fn new(future: impl Future<Output = TransportResult<()>> + 'static) -> Self {
		let task = FlagWake::parked();
		task.waker().wake_by_ref();
		Self::Running(Box::pin(future), task)
	}

	/// Polls the driver until it parks or ends, if its waker fired since its
	/// last poll, as an executor polls a woken task.
	fn run(&mut self) {
		let Self::Running(future, task) = self else {
			return;
		};
		if !task.take_wake() {
			return;
		}

		let polled = future.as_mut().poll(&mut task.cx());
		if let Poll::Ready(result) = polled {
			*self = Self::Ended(End::from(result));
		}
	}

	/// How the driver ended, or `None` while it runs.
	fn ended(&self) -> Option<End> {
		match self {
			Self::Running(..) => None,
			Self::Ended(end) => Some(*end),
		}
	}

	/// Whether the waker of the driver fired since its last poll.
	fn woken(&self) -> bool {
		match self {
			Self::Running(_, task) => task.woken(),
			Self::Ended(_) => false,
		}
	}

	/// The waker of the driver while it runs.
	fn waker(&self) -> Option<&Waker> {
		match self {
			Self::Running(_, task) => Some(task.waker()),
			Self::Ended(_) => None,
		}
	}
}

/// The renewal phase of the client, as a fact that names a state of the
/// graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Phase(RekeyPhase);

impl Hash for Phase {
	fn hash<H: Hasher>(&self, state: &mut H) {
		mem::discriminant(&self.0).hash(state);
	}
}

/// One endpoint: its handle, its two drivers, and the responder it keeps.
struct Endpoint {
	handle: MuxHandle,
	reader: Driven,
	writer: Driven,
	_responder: MuxResponder,
}

impl Endpoint {
	/// The endpoint of `driver` that writes into `sealer` and reads from
	/// `opener`.
	fn over(sealer: Sealer, opener: Opener, driver: RekeyDriver) -> Self {
		let context = MuxRekeyContext { driver, receipt: receipt() };
		let settings = MuxSettings::symmetric(CAP);
		let transport = MuxTransport::with_rekey(opener, sealer, context, settings).with_renewal_deadline(DEADLINE);

		let (handle, reader, writer, responder) = transport.into_parts();
		Self {
			handle,
			reader: Driven::new(reader.drive()),
			writer: Driven::new(writer.drive()),
			_responder: responder,
		}
	}

	/// The facts of the shared state of the endpoint, with its reader and its
	/// writer as the parties of its waker lists.
	fn shared_facts(&self) -> String {
		let drivers = [self.reader.waker(), self.writer.waker()];
		self.handle.shared().facts([SERVER_STREAM], drivers)
	}
}

/// The receipt that each endpoint starts from, which one renewal of the
/// fixture pair settles once for every model.
fn receipt() -> Arc<StoredReceipt> {
	static RECEIPT: OnceLock<Arc<StoredReceipt>> = OnceLock::new();
	let receipt = RECEIPT.get_or_init(|| {
		let (mut client, mut server) = ClientRekey::fixture_pair();
		let (install, _) = rt::block_on(client.exchange_with(&mut server));
		Arc::new(install.receipt)
	});

	Arc::clone(receipt)
}

/// What the properties read of the shared state of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientFacts {
	phase: Phase,
	hard_floor: bool,
	shutdown: bool,
}

/// The facts of one state.
///
/// They leave out the order of the outbound queue of each endpoint, because
/// its writer driver holds the one receiver of the queue, and each read of that
/// receiver takes a record. Each writer drains its queue in order, and a write
/// step can run between the steps of any two enqueues, so each order of the
/// records on the wire stays in reach.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts {
	upstream: LaneFacts,
	downstream: LaneFacts,
	client: ClientFacts,
	/// How the reader and the writer of the client, then of the server, ended.
	ends: [Option<End>; 4],
	/// Whether the waker of the reader and of the writer of the client, then
	/// of the server, fired since the last poll of its driver.
	woken: [bool; 4],
	/// The shared state of the client, then of the server, as
	/// [`Endpoint::shared_facts`] reads it.
	shared: [String; 2],
	/// The pings that the client's caller sent.
	pings: usize,
	/// Whether the server's caller opened its stream.
	server_requested: bool,
	/// The records that the client had read when its renewal deadline passed.
	read_at_expiry: Option<usize>,
}

/// What the properties read of one state.
#[derive(Debug, Clone)]
struct Reached {
	facts: Facts,
	/// The records that the send cipher of the client has left.
	remaining: u64,
}

impl Reached {
	fn in_flight(&self) -> bool {
		self.facts.client.phase.0.in_flight()
	}

	fn hard_floor(&self) -> bool {
		self.facts.client.hard_floor
	}

	fn client_shutdown(&self) -> bool {
		self.facts.client.shutdown
	}

	/// Whether both directions switched to the next epoch.
	fn renewed(&self) -> bool {
		let Facts { upstream, downstream, .. } = &self.facts;
		upstream.recv_epoch > 0 && downstream.recv_epoch > 0
	}

	fn desync(&self) -> bool {
		self.facts.upstream.desync || self.facts.downstream.desync
	}

	fn violation(&self) -> bool {
		self.facts.ends.contains(&Some(End::Violation))
	}

	/// Whether the client read a record of `kind` after its renewal deadline
	/// passed.
	fn late(&self, kind: Kind) -> bool {
		let Facts { downstream, read_at_expiry, .. } = &self.facts;
		let Some(read) = *read_at_expiry else {
			return false;
		};

		let after = downstream.sealed.get(read..downstream.opened).unwrap_or_default();
		after.iter().any(|(read, _)| *read == kind)
	}

	/// Whether the client wrote a record after the GoAway of its expired
	/// renewal. The client writes one GoAway, so the GoAway on the wire is
	/// that of the expiry.
	fn wrote_after_expiry(&self) -> bool {
		let Facts { upstream, read_at_expiry, .. } = &self.facts;
		let goaway = upstream.sealed.iter().position(|(kind, _)| *kind == Kind::GoAway);
		let wrote_after = goaway.is_some_and(|goaway| upstream.sealed.len() > goaway + 1);
		read_at_expiry.is_some() && wrote_after
	}

	/// Whether the client sealed a `RekeyAck` and its send cipher has not yet
	/// switched, so that its next record seals under the fresh cipher.
	fn inside_the_ack_write(&self) -> bool {
		let upstream = &self.facts.upstream;
		let acks = upstream.sealed_of(Kind::Ack);
		let switched = usize::try_from(upstream.send_epoch).unwrap_or(usize::MAX);
		acks > switched
	}

	/// Whether the client read the `RekeyDone` of its last `RekeyAck` before
	/// the write of that ack switched its send cipher.
	fn done_inside_the_ack_write(&self) -> bool {
		let Facts { upstream, downstream, .. } = &self.facts;
		let acks = upstream.sealed_of(Kind::Ack);
		self.inside_the_ack_write() && downstream.opened_of(Kind::Done) == acks
	}

	/// Whether the client sits at `drain_floor` with no renewal in flight and
	/// has not begun its shutdown. The floor applies to the cipher that seals
	/// the next record, which is the fresh cipher inside the write of an ack.
	fn skips_the_drain(&self, drain_floor: u64) -> bool {
		let at_floor = self.remaining <= drain_floor && !self.inside_the_ack_write();
		at_floor && !self.in_flight() && !self.client_shutdown()
	}
}

/// One client and one server transport over the two lanes of the wire.
struct Session {
	case: Case,
	clock: Arc<ManualClock>,
	upstream: Arc<Mutex<Lane>>,
	downstream: Arc<Mutex<Lane>>,
	client: Endpoint,
	server: Endpoint,
	/// Each ping the client's caller sent, which the model keeps so that no
	/// ping withdraws on drop.
	pings: Vec<Polled>,
	/// The request of the server's caller, which the model keeps so that its
	/// stream stays open.
	server_request: Option<Polled>,
	/// The records that the client had read when its renewal deadline passed.
	read_at_expiry: Option<usize>,
}

impl Session {
	/// A fresh session of `case`.
	fn fresh(case: Case) -> Self {
		let clock = Arc::new(ManualClock::default());
		let upstream = Lane::shared(case.limit());
		let downstream = Lane::shared(SERVER_RECORDS);
		let (client_rekey, server_rekey) = ClientRekey::fixture_pair();

		let client_sealer = Sealer { lane: Arc::clone(&upstream), clock: Arc::clone(&clock) };
		let client_opener = Opener { lane: Arc::clone(&downstream) };
		let client = Endpoint::over(client_sealer, client_opener, RekeyDriver::client(client_rekey));

		let server_sealer = Sealer { lane: Arc::clone(&downstream), clock: Arc::clone(&clock) };
		let server_opener = Opener { lane: Arc::clone(&upstream) };
		let server = Endpoint::over(server_sealer, server_opener, RekeyDriver::server(server_rekey));

		Self {
			case,
			clock,
			upstream,
			downstream,
			client,
			server,
			pings: Vec::new(),
			server_request: None,
			read_at_expiry: None,
		}
	}

	/// The client's caller sends one ping, while fewer than the pings of the
	/// case went out. A connection past its GoAway refuses it.
	fn ping(&mut self) {
		if self.pings.len() == self.case.pings() {
			return;
		}

		let handle = self.client.handle.clone();
		let mut ping: Polled = Box::pin(async move { handle.ping().await });
		let mut cx = Context::from_waker(noop_waker_ref());
		if let Poll::Ready(Err(_)) = ping.as_mut().poll(&mut cx) {
			return;
		}

		self.pings.push(ping);
	}

	/// The server's caller opens one stream with a request, where the case
	/// opens one and none went out. A connection past a GoAway refuses it, and
	/// the client's responder never answers it.
	fn server_request(&mut self) {
		if !self.case.opens_a_server_stream() || self.server_request.is_some() {
			return;
		}

		let handle = self.server.handle.clone();
		let frame = TestFrame::v0(None, None);
		let mut request: Polled = Box::pin(async move { handle.emit_on_stream(&frame).await.map(drop) });
		let mut cx = Context::from_waker(noop_waker_ref());
		if let Poll::Ready(Err(_)) = request.as_mut().poll(&mut cx) {
			return;
		}

		self.server_request = Some(request);
	}

	/// The reader of one endpoint takes the next record of `lane`: the step
	/// admits one record and wakes the reader that waits on the lane.
	fn read(lane: &Mutex<Lane>, reader: &mut Driven) {
		let waiting = {
			let mut lane = locked(lane);
			lane.admits = true;
			lane.reader.take()
		};
		waiting.into_iter().for_each(Waker::wake);

		reader.run();
		locked(lane).admits = false;
	}

	/// The deadline of a renewal in flight passes, and the client's writer
	/// reads it.
	fn expire(&mut self) {
		let phase = self.client.handle.shared().rekey_phase();
		if !phase.in_flight() {
			return;
		}

		self.clock.advance(DEADLINE);
		self.read_at_expiry = Some(locked(&self.downstream).opened);
		self.client.writer.run();
	}
}

impl Model for Session {
	type Step = Step;
	type Reached = Reached;
	type Facts = Facts;

	fn steps() -> Vec<Step> {
		Vec::from([
			Step::Ping,
			Step::ServerRequests,
			Step::ClientWrites,
			Step::ClientReads,
			Step::ServerReads,
			Step::ServerWrites,
			Step::Expire,
		])
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Ping => self.ping(),
			Step::ServerRequests => self.server_request(),
			Step::ClientWrites => self.client.writer.run(),
			Step::ClientReads => Self::read(&self.downstream, &mut self.client.reader),
			Step::ServerReads => Self::read(&self.upstream, &mut self.server.reader),
			Step::ServerWrites => self.server.writer.run(),
			Step::Expire => self.expire(),
		}
	}

	fn facts(&self) -> Facts {
		let client = self.client.handle.shared();
		let drivers = [
			&self.client.reader,
			&self.client.writer,
			&self.server.reader,
			&self.server.writer,
		];
		let ends = drivers.map(Driven::ended);
		let woken = drivers.map(Driven::woken);
		let shared = [self.client.shared_facts(), self.server.shared_facts()];

		Facts {
			upstream: locked(&self.upstream).facts(),
			downstream: locked(&self.downstream).facts(),
			client: ClientFacts {
				phase: Phase(client.rekey_phase()),
				hard_floor: client.hard_floor(),
				shutdown: client.shutdown_begun(),
			},
			ends,
			woken,
			shared,
			pings: self.pings.len(),
			server_requested: self.server_request.is_some(),
			read_at_expiry: self.read_at_expiry,
		}
	}

	fn reached(&self) -> Reached {
		let facts = self.facts();
		let remaining = locked(&self.upstream).send_left();
		Reached { facts, remaining }
	}
}

/// The model reaches each hazard that its properties rule on, so no property
/// holds for want of it:
///
/// - a renewal that both directions complete
/// - a hard floor
/// - a response and a `RekeyDone` that reach the client after its deadline passed
/// - a `RekeyDone` that the client reads inside the write of its ack
/// - a drain short of the spend floor
/// - a record that the client writes after the GoAway of its expired renewal, with the late response read
#[test]
fn the_rekey_model_reaches_each_hazard() {
	let renewable = Case::Renewable.graph().states();
	let unrenewable = Case::Unrenewable.graph().states();
	let drainable = Case::Drainable.graph().states();

	let renewed = renewable.iter().any(Reached::renewed);
	let parked = renewable.iter().any(Reached::hard_floor);
	let late_response = renewable.iter().any(|state| state.late(Kind::Response));
	let late_done = renewable.iter().any(|state| state.late(Kind::Done));
	let done_inside_the_ack = renewable.iter().any(Reached::done_inside_the_ack_write);
	let drained = unrenewable.iter().any(Reached::client_shutdown);
	let wrote_late = drainable
		.iter()
		.any(|state| state.wrote_after_expiry() && state.late(Kind::Response));
	assert_eq!(
		(
			renewed,
			parked,
			late_response,
			late_done,
			done_inside_the_ack,
			drained,
			wrote_late
		),
		(true, true, true, true, true, true, true)
	);
}

// Each record opens under the epoch of the cipher that sealed it, so each
// endpoint installs each cipher at the record boundary its peer switched
// at.
crate::tb_cases! {
	fn the_rekey_model_opens_each_record_under_its_epoch(case: Case) {
		let desynced = case.graph().states().iter().any(Reached::desync);
		assert!(!desynced);
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}

// The client writes at most one renewal request in each send epoch. A
// request after its `RekeyAck` falls in the next send epoch, and the
// server refuses it below its spend floor, which
// `the_rekey_model_ends_no_reader_on_a_violation` holds.
crate::tb_cases! {
	fn the_rekey_model_writes_one_request_in_each_epoch(case: Case) {
		let states = case.graph().states();
		let requests = states.iter().map(|state| state.facts.upstream.most_in_one_epoch(Kind::Request));
		let most = requests.max();
		assert!(most <= Some(1));
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}

// The server writes each `RekeyDone` after it reads the `RekeyAck` of its
// exchange.
crate::tb_cases! {
	fn the_rekey_model_writes_each_done_after_its_ack(case: Case) {
		let early = |state: &Reached| {
			let Facts { upstream, downstream, .. } = &state.facts;
			downstream.sealed_of(Kind::Done) > upstream.opened_of(Kind::Ack)
		};
		let wrote_early = case.graph().states().iter().any(early);
		assert!(!wrote_early);
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}

// No reader ends on a broken protocol, so neither end sends a leg that the
// other refuses.
crate::tb_cases! {
	fn the_rekey_model_ends_no_reader_on_a_violation(case: Case) {
		let violated = case.graph().states().iter().any(Reached::violation);
		assert!(!violated);
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}

// The hard floor holds only while a renewal is in flight.
crate::tb_cases! {
	fn the_rekey_model_parks_the_hard_floor_only_in_a_renewal(case: Case) {
		let stray = |state: &Reached| state.hard_floor() && !state.in_flight();
		let strayed = case.graph().states().iter().any(stray);
		assert!(!strayed);
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}

// Each hard floor lifts, from every state that holds one, over the steps that
// complete work, and over the steps of the drivers alone, so the response to
// the renewal lifts it with no deadline. `Case::Renewable` is the one graph
// that parks a floor.
crate::tb_cases! {
	fn the_rekey_model_lifts_each_hard_floor(takes: fn(Step) -> bool) {
		let graph = Case::Renewable.graph();
		let lifted = graph.completion(Reached::hard_floor, |state| !state.hard_floor(), takes);
		assert_eq!(lifted, Completion::HOLDS);
	}
	cases {
		by_any_work => Step::completes_work,
		by_the_drivers => Step::drives,
	}
}

// A client at its drain floor with no renewal in flight has begun its
// shutdown, so it writes its GoAway while the drain reserve holds.
crate::tb_cases! {
	fn the_rekey_model_drains_at_the_drain_floor(case: Case) {
		let drain_floor = drain_floor();
		let skipped = case.graph().states().iter().any(|state| state.skips_the_drain(drain_floor));
		assert!(!skipped);
	}
	cases {
		renewable => Case::Renewable,
		unrenewable => Case::Unrenewable,
		drainable => Case::Drainable,
	}
}
