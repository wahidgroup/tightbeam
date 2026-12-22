//! The outbound command plane.
//!
//! [`MuxWriterDriver`] serializes every envelope. The GoAway and renewal
//! methods of [`MuxShared`] feed its queue.

use core::future::poll_fn;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::HashSet;
use std::sync::Arc;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use core::time::Duration;

use futures::channel::mpsc;
use futures::Stream;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use futures::lock::Mutex as FuturesMutex;

use super::outbound::{Outbound, RecordUse};
use super::shared::MuxShared;
use crate::transport::envelopes::{CancelReason, GoAwayPackage, GoAwayReason, MuxCancelPackage, TransportEnvelope};
use crate::transport::io::EnvelopeSink;
use crate::transport::TransportResult;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use super::flow::{renewal_floor, EpochSpend};
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use super::shared::Expiry;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::clock::{Lapse, MonotonicInstant, Timer};
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::constants::DEFAULT_REKEY_DEADLINE_SECS;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::aead::SendCipher;
#[cfg(feature = "instrument")]
use crate::instrumentation::events;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::rekey::ClientRekeyExchange;

/// One unit of writer work, resolved by [`MuxWriterDriver::poll_step`].
enum WriterStep {
	/// A command from the outbound queue.
	Command(Outbound),
	/// Owed c2s chunks have quiesced, so the held `RekeyAck` may go out.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	WriteAck,
	/// The renewal deadline elapsed, so the connection drains.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	RenewalExpired,
	/// The polling thread has no timer for the renewal deadline, so the driver
	/// ends with `FailedPrecondition`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	Untimed,
	/// Every sender is gone and the outbound queue has ended.
	Closed,
}

/// The writer driver, the single serialization point of the connection.
///
/// The driver drains the outbound queue and writes each envelope through the
/// [`EnvelopeSink`], encrypted or in cleartext. Spawn
/// [`MuxWriterDriver::drive`] on the caller's executor.
pub struct MuxWriterDriver<W>
where
	W: EnvelopeSink,
{
	writer: W,
	commands: mpsc::Receiver<Outbound>,
	shared: Arc<MuxShared>,
	/// The records reserved for the drain before the send cipher halts.
	/// [`MuxSettings::drain_reserve_records`] derives the bound.
	///
	/// [`MuxSettings::drain_reserve_records`]: super::super::MuxSettings::drain_reserve_records
	drain_headroom: u64,
	/// The streams that the writer ended below the control reserve, each with
	/// its one terminal record or with none. Stream IDs never recur, so the
	/// writer drops each later record of these streams in every epoch.
	ended: HashSet<u32>,
	/// Whether the writer wrote a GoAway below the control reserve, which
	/// holds one record for one GoAway.
	goaway_below_reserve: bool,
	/// The client half of the rekey exchange, shared with the reader driver.
	/// The writer only calls `try_lock` on it, for the synchronous
	/// [`ClientRekeyExchange::start_renewal`].
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	exchange: Option<Arc<FuturesMutex<Box<dyn ClientRekeyExchange>>>>,
	/// The `RekeyAck` held back until owed c2s chunks quiesce, with the fresh
	/// send cipher it switches to. The ack must trail every old-epoch data
	/// chunk on the wire.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pending_ack: Option<(TransportEnvelope, Box<SendCipher>)>,
	/// The epoch of the send cipher, from which the spend floor of a renewal
	/// request counts.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	epoch: EpochSpend,
	/// The instant the driver first observed the in-flight renewal, which
	/// starts the deadline that bounds a stalled exchange.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	renewal_started: Option<MonotonicInstant>,
	/// The time budget of one renewal exchange before the connection drains.
	/// The default is [`DEFAULT_REKEY_DEADLINE_SECS`].
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	renewal_deadline: Duration,
	/// The timer the renewal deadline is stamped and waited out on, on the
	/// clock of the link the driver writes to. Where the clock offers
	/// `Clock::resetting_sleep`, it keeps one sleep across the waits of every
	/// renewal.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	timer: Timer,
}

/// The connection fails when its writer goes, however it goes.
///
/// A writer that is gone sends no request, no credit, and no ack, so nothing
/// that waits on the peer can finish. The reader records its own end the same
/// way, and either one ends the connection.
impl<W> Drop for MuxWriterDriver<W>
where
	W: EnvelopeSink,
{
	fn drop(&mut self) {
		self.shared.fail_all_pending();
	}
}

impl<W> MuxWriterDriver<W>
where
	W: EnvelopeSink,
{
	/// Assembles the writer driver over the receiver of the outbound queue.
	///
	/// This is the single construction point, so each field takes its initial
	/// value in one place. The driver adopts the clock of the link it writes
	/// to, so the renewal deadline runs on the clock the endpoint reads.
	///
	/// - `drain_headroom`: the records reserved for the drain before the send cipher halts.
	pub fn new(writer: W, commands: mpsc::Receiver<Outbound>, shared: Arc<MuxShared>, drain_headroom: u64) -> Self {
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		let timer = Timer::new(writer.clock());
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		let epoch = EpochSpend::begin(writer.remaining_records());

		Self {
			writer,
			commands,
			shared,
			drain_headroom,
			ended: HashSet::new(),
			goaway_below_reserve: false,
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			exchange: None,
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			pending_ack: None,
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			epoch,
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			renewal_started: None,
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			renewal_deadline: Duration::from_secs(DEFAULT_REKEY_DEADLINE_SECS),
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			timer,
		}
	}

	/// Attaches the shared handle to the client half of the rekey exchange, the
	/// half [`RekeyDriver::renewal_opener`] yields, or `None` for a server.
	///
	/// [`RekeyDriver::renewal_opener`]: crate::transport::rekey::RekeyDriver::renewal_opener
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn set_exchange(&mut self, exchange: Option<Arc<FuturesMutex<Box<dyn ClientRekeyExchange>>>>) {
		self.exchange = exchange;
	}

	/// Overrides the time budget of one renewal exchange.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn set_renewal_deadline(&mut self, deadline: Duration) {
		self.renewal_deadline = deadline;
	}

	/// Runs the driver until shutdown or a write failure.
	///
	/// # Errors
	///
	/// - The first write or send-cipher install failure from the [`EnvelopeSink`].
	/// - The injected error, when the runtime fault model injects a fault at the
	///   event of a renewal request or a GoAway.
	pub async fn drive(mut self) -> TransportResult<()> {
		loop {
			match self.next_step().await {
				WriterStep::Command(command @ (Outbound::Envelope(_) | Outbound::Refusal(_))) => {
					self.write_queued(command).await?;
				}
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				WriterStep::Command(Outbound::EnvelopeThenInstall(envelope, cipher)) => {
					self.handle_install(envelope, cipher).await?;
				}
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				WriterStep::Command(Outbound::StartRenewal) => self.try_open_renewal().await?,
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				WriterStep::WriteAck => self.write_pending_ack().await?,
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				WriterStep::RenewalExpired => self.fail_renewal().await?,
				#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
				WriterStep::Untimed => return Err(Lapse::NoTimer.into()),
				WriterStep::Command(Outbound::Close) | WriterStep::Closed => break,
			}
		}

		Ok(())
	}

	/// Waits for the next unit of work.
	///
	/// With a renewal in flight, the renewal deadline bounds the wait on the
	/// timer of the driver, so a peer that never answers parks the connection
	/// only until that deadline. A test whose link carries a manual clock
	/// advances that clock to reach the deadline.
	async fn next_step(&mut self) -> WriterStep {
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		if let Some(deadline) = self.renewal_deadline() {
			let clock = Arc::clone(self.timer.clock());
			let budget = deadline.saturating_duration_since(clock.monotonic());

			// The wait borrows the driver, so the timer leaves the driver for
			// the wait and returns after it.
			let mut timer = core::mem::replace(&mut self.timer, Timer::new(clock));
			let step = timer.within(budget, poll_fn(|cx| self.poll_step(cx))).await;
			self.timer = timer;

			return match step {
				Ok(step) => step,
				Err(Lapse::Passed) => WriterStep::RenewalExpired,
				Err(Lapse::NoTimer) => WriterStep::Untimed,
			};
		}

		poll_fn(|cx| self.poll_step(cx)).await
	}

	/// Polls for the next unit of work in a fixed order:
	///
	/// 1. A queued command, or the end of the queue.
	/// 2. When the queue is momentarily empty, a held `RekeyAck` whose owed chunks have quiesced.
	///
	/// The order guarantees that every data envelope enqueued before the
	/// quiesce point precedes the ack on the wire. The quiesce check therefore
	/// reads before the queue: a producer enqueues its chunk under the lock
	/// that the check takes, so the queue read sees it.
	fn poll_step(&mut self, cx: &mut Context<'_>) -> Poll<WriterStep> {
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		let ack_due = self.pending_ack.is_some() && self.shared.poll_ack_due(cx);

		match Pin::new(&mut self.commands).poll_next(cx) {
			Poll::Ready(Some(command)) => return Poll::Ready(WriterStep::Command(command)),
			Poll::Ready(None) => return Poll::Ready(WriterStep::Closed),
			Poll::Pending => {}
		}

		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		if ack_due {
			return Poll::Ready(WriterStep::WriteAck);
		}

		Poll::Pending
	}

	/// The deadline of the in-flight renewal, stamped on first observation from
	/// the driver's clock and cleared when the exchange concludes. A deadline
	/// past every instant the clock can return never arrives, so it is `None`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn renewal_deadline(&mut self) -> Option<MonotonicInstant> {
		if self.exchange.is_none() || !self.shared.rekey_phase().in_flight() {
			self.renewal_started = None;
			return None;
		}

		let started = *self.renewal_started.get_or_insert_with(|| self.timer.clock().monotonic());
		started.checked_add(self.renewal_deadline)
	}

	/// Writes the key-switch marker and installs the fresh send cipher at the
	/// exact wire boundary.
	///
	/// The server's `RekeyDone` writes immediately, while the client's
	/// `RekeyAck` waits out owed c2s chunks first.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	async fn handle_install(&mut self, envelope: TransportEnvelope, cipher: Box<SendCipher>) -> TransportResult<()> {
		if self.shared.role().holds_key_switch() {
			self.pending_ack = Some((envelope, cipher));
			return Ok(());
		}

		self.writer.write_envelope(envelope).await?;
		self.writer.install_send_cipher(*cipher)
	}

	/// Writes the held `RekeyAck` once owed chunks have quiesced, and switches
	/// the send direction to the fresh epoch cipher.
	///
	/// - The shared state records the ack before the write, so the
	///   `RekeyDone` that answers it finds the ack recorded.
	/// - The record counter resets together with the fresh key.
	///
	/// # Sources
	///
	/// - NIST SP 800-38D § 8.2.1, deterministic IV construction:
	///   <https://csrc.nist.gov/publications/detail/sp/800-38d/final>
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	async fn write_pending_ack(&mut self) -> TransportResult<()> {
		let Some((envelope, cipher)) = self.pending_ack.take() else {
			return Ok(());
		};

		self.shared.mark_ack_written();
		self.writer.write_envelope(envelope).await?;
		self.writer.install_send_cipher(*cipher)?;
		self.epoch = EpochSpend::begin(self.writer.remaining_records());
		self.note_epoch_spend();

		Ok(())
	}

	/// Tells the shared state whether a renewal request written next meets
	/// the spend floor of the epoch, by the rule of [`EpochSpend`]. The
	/// request is one record, so the records left after it are one fewer.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn note_epoch_spend(&self) {
		let after_request = self.writer.remaining_records().saturating_sub(1);
		self.shared.note_request_spend(self.epoch.admits_request(after_request));
	}

	/// Opens a renewal on the handle-side budget trigger when none is in
	/// flight. The phase check deduplicates concurrent triggers.
	///
	/// A budget that reaches its reserve before the epoch meets the spend
	/// floor of a request cannot renew, so the session drains with a GoAway,
	/// as a session without rekey materials does.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	async fn try_open_renewal(&mut self) -> TransportResult<()> {
		let Some(exchange) = self.exchange.as_ref() else {
			return Ok(());
		};
		if !self.shared.request_spend_met() {
			return self.write_goaway(GoAwayReason::BudgetExhausted).await;
		}
		let Some(request) = self.shared.open_renewal(exchange)? else {
			return Ok(());
		};

		self.writer.write_envelope(request).await
	}

	/// Writes one queued command past the control reserve of
	/// [`Self::admit_record`], and acts on the records left.
	///
	/// # Errors
	///
	/// - The write failure of the envelope, and each error of [`Self::enforce_rekey_limit`].
	async fn write_queued(&mut self, command: Outbound) -> TransportResult<()> {
		let spend = RecordUse::of(&command);
		let (Outbound::Envelope(envelope) | Outbound::Refusal(envelope)) = command else {
			return Ok(());
		};
		let Some(envelope) = self.admit_record(envelope, spend) else {
			return Ok(());
		};

		self.writer.write_envelope(envelope).await?;

		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		self.note_epoch_spend();

		self.enforce_rekey_limit().await
	}

	/// The envelope that the writer writes for the queued `envelope`, whose
	/// record spends as `spend` reads.
	///
	/// - A record of a stream that the writer ended goes nowhere.
	/// - Above the control reserve of [`MuxShared::control_reserve`], the envelope itself.
	/// - Below it, one GoAway, and a terminal record once for each stream while
	///   a record is left for the GoAway.
	/// - The payload of a stream that the peer knows turns into a `Cancelled`
	///   cancel, and its stream ends on this side.
	/// - An open that never reached the peer ends its stream on this side, with no record.
	/// - A record that no drain owes goes nowhere.
	///
	/// The drain so ends each stream with one record, whatever the queue
	/// holds, and the send cipher keeps a record for each terminal record.
	fn admit_record(&mut self, envelope: TransportEnvelope, spend: RecordUse) -> Option<TransportEnvelope> {
		if spend.stream().is_some_and(|stream_id| self.ended.contains(&stream_id)) {
			return None;
		}

		let remaining = self.writer.remaining_records();
		if remaining > self.shared.control_reserve() {
			return Some(envelope);
		}

		let spare = remaining > 1;
		match spend {
			RecordUse::GoAway => {
				let first = remaining > 0 && !self.goaway_below_reserve;
				self.goaway_below_reserve |= first;
				first.then_some(envelope)
			}
			RecordUse::Terminal(stream_id) => {
				let written = spare.then_some(envelope);
				self.ended.insert(stream_id);
				written
			}
			RecordUse::Open(stream_id) => {
				self.ended.insert(stream_id);
				self.shared.end_on_drain(stream_id);
				None
			}
			RecordUse::Payload(stream_id) => {
				self.ended.insert(stream_id);
				self.shared.end_on_drain(stream_id);

				let cancel = MuxCancelPackage::new(stream_id, CancelReason::Cancelled);
				spare.then(|| TransportEnvelope::from(cancel))
			}
			RecordUse::Auxiliary => None,
		}
	}

	/// Writes the GoAway of `reason` past the command queue, once per
	/// connection, because at a limit the queue may already be full of owed
	/// stream traffic.
	///
	/// # Errors
	///
	/// - The write failure of the GoAway.
	/// - The injected error, when the runtime fault model injects a fault at the event of the GoAway.
	async fn write_goaway(&mut self, reason: GoAwayReason) -> TransportResult<()> {
		let Some(package) = self.shared.goaway_package(reason) else {
			return Ok(());
		};

		self.writer.write_envelope(TransportEnvelope::from(package)).await?;

		#[cfg(feature = "instrument")]
		self.shared.emit_goaway_event(events::MUX_GOAWAY_SENT, reason)?;

		Ok(())
	}

	/// Drains with a GoAway after the renewal deadline elapses, and wakes
	/// parked admissions and chunks so owed traffic can flush. The connection's
	/// trail records the expired renewal as `MUX_REKEY_EXPIRED`, ahead of the
	/// GoAway.
	///
	/// # Errors
	///
	/// - The write failure of the GoAway.
	/// - The injected error, when the runtime fault model injects a fault at
	///   the record of the expired renewal or at the event of the GoAway.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	async fn fail_renewal(&mut self) -> TransportResult<()> {
		self.pending_ack = None;
		self.renewal_started = None;

		// The reader may have concluded the renewal while the timer ran.
		let Expiry::Expired { last_peer } = self.shared.expire_renewal() else {
			return Ok(());
		};

		#[cfg(feature = "instrument")]
		self.shared.emit_event(events::MUX_REKEY_EXPIRED)?;

		if let Some(last_peer) = last_peer {
			let envelope = TransportEnvelope::from(GoAwayPackage::new(last_peer, GoAwayReason::Shutdown));
			self.writer.write_envelope(envelope).await?;

			#[cfg(feature = "instrument")]
			self.shared.emit_goaway_event(events::MUX_GOAWAY_SENT, GoAwayReason::Shutdown)?;
		}

		Ok(())
	}

	/// Acts before the send cipher reaches its record limit.
	///
	/// - A client with rekey materials opens an in-band renewal at a headroom
	///   above the drain threshold, with [`DEFAULT_REKEY_RENEWAL_ALLOWANCE`]
	///   records of slack for the exchange legs. At the drain threshold, with
	///   the renewal in flight, it parks new streams and data chunks at the
	///   hard floor, and the response releases the owed chunks.
	/// - An epoch below the spend floor of a request opens no renewal until
	///   the records it writes reach that floor.
	/// - Records too few for the owed chunks and the `RekeyAck` drain the
	///   session with a GoAway, as without rekey materials.
	/// - A session without rekey materials drains through a GoAway while enough
	///   records remain to answer in-flight peer streams and flush
	///   registered-but-unsent chunks. The caller then reestablishes the
	///   session.
	///
	/// # Sources
	///
	/// - RFC 9846 § 5.5, AEAD limits: <https://datatracker.ietf.org/doc/html/rfc9846#section-5.5>
	///
	/// [`DEFAULT_REKEY_RENEWAL_ALLOWANCE`]: crate::constants::DEFAULT_REKEY_RENEWAL_ALLOWANCE
	async fn enforce_rekey_limit(&mut self) -> TransportResult<()> {
		let drain_floor = self.drain_headroom.saturating_add(self.shared.unsent_chunks());
		let remaining = self.writer.remaining_records();

		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		if let Some(exchange) = self.exchange.as_ref() {
			if remaining > renewal_floor(drain_floor) {
				return Ok(());
			}
			if let Some(request) = self.shared.open_renewal(exchange)? {
				return self.writer.write_envelope(request).await;
			}
			if remaining > drain_floor {
				return Ok(());
			}
			if self.shared.park_hard_floor(remaining) {
				return Ok(());
			}
		}

		if remaining > drain_floor {
			return Ok(());
		}

		self.write_goaway(GoAwayReason::Shutdown).await?;

		// A drain ends any renewal, so a floor that it parked holds no owed
		// chunk back from the drain.
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		{
			self.pending_ack = None;
			self.shared.finish_renewal();
		}

		Ok(())
	}
}

impl MuxShared {
	/// Halts the allocator and builds the GoAway, once per connection.
	///
	/// Returns `None` when shutdown already began. The caller records
	/// `MUX_GOAWAY_SENT` once it queued or wrote the package, so a fault the
	/// trace injects at the record leaves the GoAway on its way.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(crate) fn goaway_package(&self, reason: GoAwayReason) -> Option<GoAwayPackage> {
		let last_peer = self.begin_shutdown()?;

		Some(GoAwayPackage::new(last_peer, reason))
	}

	/// Opens a renewal exactly once and returns its `RekeyRequest` envelope.
	///
	/// - The readiness check and the phase transition happen while this call holds the exchange.
	/// - Concurrent triggers collapse to a single `RekeyRequest`, and a contended exchange returns `None`.
	/// - Every trigger opens through this call, so none opens a request below the spend floor of the epoch.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at the event of the request.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn open_renewal(
		&self,
		exchange: &FuturesMutex<Box<dyn ClientRekeyExchange>>,
	) -> TransportResult<Option<TransportEnvelope>> {
		if !self.request_spend_met() {
			return Ok(None);
		}
		let Some(mut guard) = exchange.try_lock() else {
			return Ok(None);
		};
		let Some(request) = self.enter_renewal(|| guard.start_renewal().ok()) else {
			return Ok(None);
		};

		#[cfg(feature = "instrument")]
		self.emit_event(events::MUX_REKEY_REQUESTED)?;

		let envelope = TransportEnvelope::from(request);
		Ok(Some(envelope))
	}
}

#[cfg(all(
	test,
	feature = "tokio",
	any(feature = "transport-cms", feature = "transport-hpke")
))]
mod tests {
	use core::future::Future;
	use core::task::Poll;
	use std::sync::Arc;

	use futures::channel::{mpsc, oneshot};
	use futures::lock::Mutex as FuturesMutex;
	use tokio::time;

	use super::super::fixtures::{noop_cx, FIXTURE_PEER_CAP};
	use super::super::transport::MuxTransport;
	use super::*;
	use crate::clock::{Clock, ManualClock, SystemClock};
	use crate::marker::MaybeSendFuture;
	use crate::policy::TransitStatus;
	use crate::transport::envelopes::{
		MuxDataPackage, MuxEndPackage, MuxEnvelope, MuxOpenPackage, MuxPingPackage, MuxRekeyAckPackage,
		MuxRekeyRequestPackage, MuxRekeyResponsePackage, MuxStreamKind,
	};
	use crate::transport::handshake::HandshakeError;
	use crate::transport::multiplex::{MuxRekeyContext, MuxRole, MuxSettings};
	use crate::transport::rekey::{ClientRekey, EpochInstall, RekeyDriver};
	use crate::transport::CheckedLimits;
	use crate::transport::{EnvelopeSource, TransportError};

	/// A sink that accepts every envelope and every send cipher, reports
	/// unlimited records, and reads the system clock.
	///
	/// The writer driver under test reads its deadlines on the clock of its
	/// sink and writes no byte that a test reads, so the double stands in for
	/// the write half of a connection.
	struct OpenSink;

	impl EnvelopeSink for OpenSink {
		async fn write_envelope(&mut self, _envelope: TransportEnvelope) -> TransportResult<()> {
			Ok(())
		}

		fn remaining_records(&self) -> u64 {
			u64::MAX
		}

		fn install_send_cipher(&mut self, _cipher: SendCipher) -> TransportResult<()> {
			Ok(())
		}

		fn clock(&self) -> Arc<dyn Clock> {
			Arc::new(SystemClock)
		}
	}

	/// The [`OpenSink`] on the manual clock it holds.
	///
	/// The deadline cases move the clock of the link by hand, which the
	/// system clock of [`OpenSink`] leaves to the host.
	struct ClockedSink(Arc<ManualClock>);

	impl EnvelopeSink for ClockedSink {
		async fn write_envelope(&mut self, envelope: TransportEnvelope) -> TransportResult<()> {
			OpenSink.write_envelope(envelope).await
		}

		fn remaining_records(&self) -> u64 {
			OpenSink.remaining_records()
		}

		fn install_send_cipher(&mut self, cipher: SendCipher) -> TransportResult<()> {
			OpenSink.install_send_cipher(cipher)
		}

		fn clock(&self) -> Arc<dyn Clock> {
			Arc::clone(&self.0) as Arc<dyn Clock>
		}
	}

	/// A client exchange that refuses every leg, in place of the handle whose
	/// presence the deadline checks.
	///
	/// The deadline under test reads that an exchange is present and never
	/// drives it, so a real exchange would add keys that no case reads.
	struct StalledExchange;

	impl ClientRekeyExchange for StalledExchange {
		fn start_renewal(&mut self) -> Result<MuxRekeyRequestPackage, HandshakeError> {
			Err(HandshakeError::InvalidState)
		}

		fn process_response<'a>(
			&'a mut self,
			_response: MuxRekeyResponsePackage,
		) -> MaybeSendFuture<'a, Result<(MuxRekeyAckPackage, EpochInstall), HandshakeError>> {
			Box::pin(async { Err(HandshakeError::InvalidState) })
		}
	}

	/// A source for a transport whose reader stays undriven in every test. A
	/// read on it reports a closed connection.
	///
	/// No case drives the reader, so the double stands in for the read half
	/// of a connection that no case opens.
	struct IdleSource;

	impl EnvelopeSource for IdleSource {
		async fn read_envelope(&mut self) -> TransportResult<TransportEnvelope> {
			Err(TransportError::ConnectionClosed)
		}

		fn limits(&self) -> CheckedLimits {
			CheckedLimits::default()
		}
	}

	/// A driver over `sink` with a renewal in flight, an empty queue, and a
	/// renewal budget of `deadline`, beside the queue's sender, which keeps the
	/// queue open. The driver reads the clock its sink carries.
	fn stalled_driver<W: EnvelopeSink>(sink: W, deadline: Duration) -> (MuxWriterDriver<W>, mpsc::Sender<Outbound>) {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		shared.enter_renewal(|| Some(())).expect("an idle connection enters renewal");

		let (sender, commands) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(sink, commands, shared, 0);
		driver.set_exchange(Some(Arc::new(FuturesMutex::new(Box::new(StalledExchange)))));
		driver.set_renewal_deadline(deadline);
		(driver, sender)
	}

	/// A writer that is gone can send nothing, so the connection it served
	/// has failed, however the writer went.
	#[test]
	fn a_dropped_writer_fails_the_connection() {
		let (driver, _queue) = stalled_driver(OpenSink, Duration::from_secs(30));
		let shared = Arc::clone(&driver.shared);

		drop(driver);

		let (sender, _ack) = oneshot::channel();
		let pinged = shared.allocate_ping(sender);
		assert!(matches!(pinged, Err(TransportError::ConnectionClosed)));
	}

	/// A driver assembled over a link adopts the clock that link carries, so
	/// the renewal deadline runs on the endpoint's clock with no call that a
	/// construction site could leave out.
	#[test]
	fn a_driver_adopts_the_clock_of_its_link() {
		let clock = Arc::new(ManualClock::default());
		let sink = ClockedSink(Arc::clone(&clock));
		let (mut driver, _queue) = stalled_driver(sink, Duration::from_secs(30));
		let mut step = Box::pin(driver.next_step());
		let mut cx = noop_cx();
		let before = step.as_mut().poll(&mut cx);

		clock.advance(Duration::from_secs(30));

		let after = step.as_mut().poll(&mut cx);
		assert!(before.is_pending());
		assert!(matches!(after, Poll::Ready(WriterStep::RenewalExpired)));
	}

	/// A transport assembled by hand runs its renewal deadline on the clock
	/// of the link its writer writes to.
	#[test]
	fn a_transport_runs_the_clock_of_its_link() {
		let link_clock = Arc::new(ManualClock::default());
		link_clock.advance(Duration::from_secs(3600));

		let settings = MuxSettings::symmetric(4);
		let sink = ClockedSink(Arc::clone(&link_clock));
		let mux = MuxTransport::new(IdleSource, sink, MuxRole::Client, settings);

		let (_handle, _reader, writer, _responder) = mux.into_parts();
		assert_eq!(writer.timer.clock().monotonic(), link_clock.monotonic());
	}

	/// A transport over a link that names no clock of its own runs the
	/// system clock, the default of every link. `Clock` has no `PartialEq`, so
	/// the case reads the `Debug` of the clock, which names its type.
	#[test]
	fn a_transport_over_a_link_of_no_clock_runs_the_system_clock() {
		let mux = MuxTransport::new(IdleSource, OpenSink, MuxRole::Client, MuxSettings::symmetric(4));
		let (_handle, _reader, writer, _responder) = mux.into_parts();
		assert_eq!(format!("{:?}", writer.timer.clock()), format!("{SystemClock:?}"));
	}

	/// Whether the writer of a transport that `with_rekey` assembles from
	/// `driver` holds its key-switch marker after `install`, the install of
	/// the half `driver` holds at the end of one exchange.
	async fn holds_key_switch(driver: RekeyDriver, install: EpochInstall) -> bool {
		let EpochInstall { send_cipher, receipt, .. } = install;
		let context = MuxRekeyContext { driver, receipt: Arc::new(receipt) };
		let mux = MuxTransport::with_rekey(IdleSource, OpenSink, context, MuxSettings::symmetric(4));
		let (_handle, _reader, mut writer, _responder) = mux.into_parts();
		let envelope = TransportEnvelope::from(MuxPingPackage::new(false, 0));

		let installed = writer.handle_install(envelope, Box::new(send_cipher)).await;
		installed.expect("the writer takes the install");
		writer.pending_ack.is_some()
	}

	// A transport that `with_rekey` assembles takes its role from the rekey
	// context alone: a client transport holds its key-switch marker until its
	// owed chunks quiesce, and a server transport writes its marker at once.
	// Each case is (the driver of one half after one exchange, the install of
	// that half, whether the writer holds the marker).
	crate::tb_cases! {
		async fn a_rekey_context_assembles_a_transport_of_its_role(
			(driver, install, holds): (RekeyDriver, EpochInstall, bool)
		) {
			assert_eq!(holds_key_switch(driver, install).await, holds);
		}
		cases {
			client => {
				let (mut client, mut server) = ClientRekey::fixture_pair();
				let (install, _) = client.exchange_with(&mut server).await;
				(RekeyDriver::client(client), install, true)
			},
			server => {
				let (mut client, mut server) = ClientRekey::fixture_pair();
				let (_, outcome) = client.exchange_with(&mut server).await;
				(RekeyDriver::server(server), outcome.install, false)
			},
		}
	}

	/// A stalled exchange waits while the clock of the link stays short of
	/// the renewal deadline, though the timer of the runtime has passed it.
	#[tokio::test(start_paused = true)]
	async fn a_stalled_renewal_waits_short_of_its_deadline() {
		let clock = Arc::new(ManualClock::default());
		let sink = ClockedSink(Arc::clone(&clock));
		let (mut driver, _queue) = stalled_driver(sink, Duration::from_secs(30));
		let mut step = Box::pin(driver.next_step());
		let mut cx = noop_cx();
		let started = step.as_mut().poll(&mut cx);

		clock.advance(Duration::from_secs(29));
		time::advance(Duration::from_secs(30)).await;

		let polled = step.as_mut().poll(&mut cx);
		assert!(started.is_pending());
		assert!(polled.is_pending());
	}

	/// A stalled exchange on a thread with no timer for the clock of its link
	/// ends the driver at once, though no time has passed.
	#[test]
	fn a_stalled_renewal_with_no_timer_ends_the_driver() {
		let (mut driver, _queue) = stalled_driver(OpenSink, Duration::from_secs(30));
		let mut step = Box::pin(driver.next_step());

		let polled = step.as_mut().poll(&mut noop_cx());
		assert!(matches!(polled, Poll::Ready(WriterStep::Untimed)));
	}

	/// A renewal that concluded while the writer's timer still ran leaves the
	/// connection open when the timer fires.
	#[tokio::test]
	async fn a_renewal_that_concluded_does_not_expire() -> TransportResult<()> {
		let (mut driver, _queue) = stalled_driver(OpenSink, Duration::from_secs(30));
		let shared = Arc::clone(&driver.shared);

		// The reader concludes the renewal while the writer still waits.
		shared.finish_renewal();
		driver.fail_renewal().await?;

		assert!(!shared.shutdown_begun());
		Ok(())
	}

	/// A sink that reports the records it holds as left.
	struct BoundedSink(u64);

	impl EnvelopeSink for BoundedSink {
		async fn write_envelope(&mut self, envelope: TransportEnvelope) -> TransportResult<()> {
			OpenSink.write_envelope(envelope).await
		}

		fn remaining_records(&self) -> u64 {
			self.0
		}

		fn install_send_cipher(&mut self, cipher: SendCipher) -> TransportResult<()> {
			OpenSink.install_send_cipher(cipher)
		}

		fn clock(&self) -> Arc<dyn Clock> {
			OpenSink.clock()
		}
	}

	/// The chunks that the limit cases owe.
	const OWED: u64 = 5;

	/// Whether a writer with `records` left, a renewal in flight, and [`OWED`]
	/// chunks owed began a GoAway drain, parked the next chunk, and kept the
	/// renewal, after one look at its record limit under a drain headroom of 3.
	async fn at_the_record_limit(records: u64) -> TransportResult<(bool, bool, bool)> {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		shared.enter_renewal(|| Some(())).expect("an idle connection enters renewal");
		shared.register_send_stream(1);
		shared.add_send_records(1, OWED).await?;

		let (_queue, commands) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(BoundedSink(records), commands, Arc::clone(&shared), 3);
		driver.set_exchange(Some(Arc::new(FuturesMutex::new(Box::new(StalledExchange)))));
		driver.enforce_rekey_limit().await?;

		let (mut outbound, _wire) = mpsc::channel(1);
		let mut envelope = Some(TransportEnvelope::from(MuxPingPackage::new(false, 0)));
		let chunk = shared.poll_send_enqueue(1, &mut outbound, &mut envelope, &mut noop_cx());
		let in_flight = shared.rekey_phase().in_flight();
		Ok((shared.shutdown_begun(), chunk.is_pending(), in_flight))
	}

	/// At the drain floor the writer parks the floor while the records left
	/// carry each owed chunk and the `RekeyAck`.
	#[tokio::test]
	async fn the_writer_parks_the_floor_while_the_owed_chunks_and_ack_fit() -> TransportResult<()> {
		let outcome = at_the_record_limit(OWED + 1).await?;
		assert_eq!(outcome, (false, true, true));
		Ok(())
	}

	/// Records that cannot carry each owed chunk and the `RekeyAck` drain the
	/// session with a GoAway in place of a park.
	#[tokio::test]
	async fn the_writer_drains_when_the_owed_chunks_and_ack_cannot_fit() -> TransportResult<()> {
		let outcome = at_the_record_limit(OWED).await?;
		assert_eq!(outcome, (true, false, false));
		Ok(())
	}

	/// A sink that spends one record for each envelope it writes.
	struct CountingSink(u64);

	impl EnvelopeSink for CountingSink {
		async fn write_envelope(&mut self, envelope: TransportEnvelope) -> TransportResult<()> {
			self.0 = self.0.saturating_sub(1);
			OpenSink.write_envelope(envelope).await
		}

		fn remaining_records(&self) -> u64 {
			self.0
		}

		fn install_send_cipher(&mut self, cipher: SendCipher) -> TransportResult<()> {
			OpenSink.install_send_cipher(cipher)
		}

		fn clock(&self) -> Arc<dyn Clock> {
			OpenSink.clock()
		}
	}

	/// A client at its record watermark opens no renewal while the records of
	/// its epoch miss the spend floor of a request, and the third record meets
	/// it, so the server reads a fourth record with the request.
	#[tokio::test]
	async fn a_renewal_waits_for_the_spend_floor_of_its_epoch() -> TransportResult<()> {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		let (_queue, commands) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(CountingSink(30), commands, Arc::clone(&shared), 3);
		let (client, _server) = ClientRekey::fixture_pair();
		let rekey = RekeyDriver::client(client);

		driver.set_exchange(rekey.renewal_opener().map(Arc::clone));

		let mut opened = Vec::new();
		for _ in 0..3 {
			let ping = Outbound::Envelope(MuxPingPackage::new(false, 0).into());
			driver.write_queued(ping).await?;
			opened.push(shared.rekey_phase().in_flight());
		}

		assert_eq!(opened, [false, false, true]);
		Ok(())
	}

	/// What the writer writes for each queued command below its control
	/// reserve, as the use of its record.
	fn admitted_below_the_reserve(records: u64, commands: Vec<Outbound>) -> Vec<Option<RecordUse>> {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		let (_queue, receiver) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(BoundedSink(records), receiver, shared, 3);

		let admit = |command: Outbound| {
			let spend = RecordUse::of(&command);
			let (Outbound::Envelope(envelope) | Outbound::Refusal(envelope)) = command else {
				return None;
			};
			driver.admit_record(envelope, spend).map(|written| RecordUse::from(&written))
		};

		commands.into_iter().map(admit).collect()
	}

	/// A queued command of the mux envelope `envelope`.
	fn queued(envelope: impl Into<MuxEnvelope>) -> Outbound {
		Outbound::Envelope(TransportEnvelope::Mux(envelope.into()))
	}

	/// Below the control reserve, the writer turns the payload of a known
	/// stream into one terminal record and drops each later record of that
	/// stream. It writes one trailer for each stream, nothing for an open, a
	/// refusal, or a ping, and one GoAway.
	#[test]
	fn below_the_control_reserve_the_writer_writes_terminal_records_alone() -> TransportResult<()> {
		let data = |stream_id| MuxDataPackage::new(stream_id, false, [1]);
		let trailer = MuxEndPackage::new(2, TransitStatus::Ok, [1])?;
		let refusal = Outbound::Refusal(TransportEnvelope::from(MuxCancelPackage::new(4, CancelReason::Rejected)));
		let open = MuxOpenPackage::new(5, false, MuxStreamKind::default(), [1])?;
		let goaway = || queued(GoAwayPackage::new(0, GoAwayReason::Shutdown));

		let commands = vec![
			queued(data(1)?),
			queued(data(1)?),
			queued(MuxCancelPackage::new(1, CancelReason::Cancelled)),
			queued(trailer),
			refusal,
			queued(open),
			queued(data(5)?),
			queued(MuxPingPackage::new(false, 0)),
			goaway(),
			goaway(),
		];
		let written = admitted_below_the_reserve(2, commands);

		let expected = [
			Some(RecordUse::Terminal(1)),
			None,
			None,
			Some(RecordUse::Terminal(2)),
			None,
			None,
			None,
			None,
			Some(RecordUse::GoAway),
			None,
		];
		assert_eq!(written, expected);
		Ok(())
	}

	/// The last record waits for the GoAway, so a terminal record finds no
	/// record left for it.
	#[test]
	fn the_last_record_waits_for_the_goaway() -> TransportResult<()> {
		let commands = vec![
			queued(MuxDataPackage::new(1, false, [1])?),
			queued(GoAwayPackage::new(0, GoAwayReason::Shutdown)),
		];

		let written = admitted_below_the_reserve(1, commands);
		assert_eq!(written, [None, Some(RecordUse::GoAway)]);
		Ok(())
	}

	/// A stream that the writer ended below the control reserve stays ended
	/// once an install restores the records, so its later chunks go nowhere
	/// and the peer meets no chunk of a stream that never opened.
	#[test]
	fn a_stream_ended_below_the_reserve_stays_ended_after_an_install() -> TransportResult<()> {
		let shared = MuxShared::fixture(MuxRole::Server, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		let (_queue, receiver) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(CountingSink(2), receiver, shared, 3);
		let open = TransportEnvelope::from(MuxOpenPackage::new(2, false, MuxStreamKind::Unary, [1])?);
		let dropped = driver.admit_record(open, RecordUse::Open(2));

		driver.writer.0 = 100;

		let ended = TransportEnvelope::from(MuxDataPackage::new(2, false, [1])?);
		let other = TransportEnvelope::from(MuxDataPackage::new(4, false, [1])?);
		let written = [
			driver.admit_record(ended, RecordUse::Payload(2)),
			driver.admit_record(other, RecordUse::Payload(4)),
		];

		let other = TransportEnvelope::from(MuxDataPackage::new(4, false, [1])?);
		assert_eq!((dropped, written), (None, [None, Some(other)]));
		Ok(())
	}

	/// The payload of a known stream turns into a `Cancelled` cancel of that
	/// stream.
	#[test]
	fn the_payload_of_a_known_stream_turns_into_a_cancel() -> TransportResult<()> {
		let shared = MuxShared::fixture(MuxRole::Client, &MuxSettings::symmetric(FIXTURE_PEER_CAP));
		let (_queue, receiver) = mpsc::channel(1);
		let mut driver = MuxWriterDriver::new(BoundedSink(2), receiver, shared, 3);

		let data = TransportEnvelope::from(MuxDataPackage::new(1, false, [1])?);
		let written = driver.admit_record(data, RecordUse::Payload(1));

		let cancel = TransportEnvelope::from(MuxCancelPackage::new(1, CancelReason::Cancelled));
		assert_eq!(written, Some(cancel));
		Ok(())
	}
}
