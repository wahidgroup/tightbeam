//! The freshness admission of signed gateway control frames.
//!
//! - [`FreshnessWindow`] is the one rule for whether a stated instant is
//!   fresh. The rumor seen window, the control window, the hive's replay
//!   window, and the gossip journal's retention all judge through it, each
//!   on the instant its frame or rumor states.
//! - [`PruneClock`] is the one rule for the clock that a ledger of stated instants prunes at.
//! - [`GatewayReplayGuard`] is the one home for how a gateway spends and
//!   frees the replay slot of a control frame or a relay frame.
//!
//! # Sources
//!
//! - CWE-294, authentication bypass by capture-replay: <https://cwe.mitre.org/data/definitions/294.html>

use core::time::Duration;
use std::sync::Arc;

use crate::clock::{Clock, UnixMillis};
use crate::colony::hive::ReplayGuard;
use crate::colony::protocol::IssuedAt;
use crate::constants::MAX_GOSSIP_LOG;
use crate::crypto::sign::VerifiedSignature;
use crate::policy::TransitStatus;
use crate::Frame;

/// A span of time on each side of a clock reading, inside which a stated
/// instant is fresh.
///
/// The window holds in both directions, so a peer whose clock runs ahead of
/// or behind this one by at most the window still answers. The bound is
/// inclusive.
///
/// # Examples
///
/// ```
/// use core::time::Duration;
///
/// use tightbeam::clock::UnixMillis;
/// use tightbeam::colony::cluster::FreshnessWindow;
///
/// let window = FreshnessWindow::new(Duration::from_secs(30));
/// let now = UnixMillis::new(100_000);
///
/// assert!(window.admits(UnixMillis::new(70_000), now));
/// assert!(window.admits(UnixMillis::new(130_000), now));
/// assert!(!window.admits(UnixMillis::new(69_999), now));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessWindow {
	window: Duration,
}

impl FreshnessWindow {
	/// A window that reaches `window` to each side of the clock.
	///
	/// # Examples
	///
	/// ```
	/// use core::time::Duration;
	///
	/// use tightbeam::clock::UnixMillis;
	/// use tightbeam::colony::cluster::FreshnessWindow;
	///
	/// let window = FreshnessWindow::new(Duration::ZERO);
	/// let now = UnixMillis::new(5_000);
	///
	/// assert!(window.admits(now, now));
	/// ```
	#[must_use]
	pub const fn new(window: Duration) -> Self {
		Self { window }
	}

	/// Whether `order`, a stated issue time, lies inside this window of `now`.
	///
	/// Both are instants, and the comparison reads the magnitude of their
	/// difference, so an exchange of the two changes no answer, and two plain
	/// parameters carry them.
	///
	/// # Examples
	///
	/// ```
	/// use core::time::Duration;
	///
	/// use tightbeam::clock::UnixMillis;
	/// use tightbeam::colony::cluster::FreshnessWindow;
	///
	/// let window = FreshnessWindow::new(Duration::from_millis(1_000));
	///
	/// assert!(window.admits(UnixMillis::new(11_000), UnixMillis::new(10_000)));
	/// assert!(!window.admits(UnixMillis::new(11_001), UnixMillis::new(10_000)));
	/// ```
	#[must_use]
	pub fn admits(&self, order: UnixMillis, now: UnixMillis) -> bool {
		let distance = now.abs_diff(order);
		distance <= self.window
	}
}

impl From<Duration> for FreshnessWindow {
	/// The window that reaches `window` to each side of the clock, as
	/// [`FreshnessWindow::new`] builds it.
	///
	/// # Examples
	///
	/// ```
	/// use core::time::Duration;
	///
	/// use tightbeam::colony::cluster::FreshnessWindow;
	///
	/// let window = FreshnessWindow::from(Duration::from_secs(30));
	/// assert_eq!(window, FreshnessWindow::new(Duration::from_secs(30)));
	/// ```
	fn from(window: Duration) -> Self {
		Self::new(window)
	}
}

/// The clock at which a ledger of stated instants prunes its records, with
/// the window that the ledger keeps them for.
///
/// - It holds the latest clock that a prune read, so a call that read an
///   earlier clock drops no record that a later call holds fresh.
/// - A ledger keeps a record while its instant lies inside the window of the
///   reading, and refuses an instant that a prune may have dropped (CWE-294).
/// - Two calls read the clock far less than the window apart, so a reading more
///   than the window behind this clock comes from a clock that stepped back.
///   This clock then moves back to that reading, as a restart starts it there,
///   and a replay across that step reads as new once.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
pub(crate) struct PruneClock {
	window: FreshnessWindow,
	at: UnixMillis,
}

impl PruneClock {
	/// A clock that no prune read yet, for a ledger that keeps its records for
	/// `window`.
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	pub(crate) fn new(window: FreshnessWindow) -> Self {
		Self { window, at: UnixMillis::default() }
	}

	/// The window that the ledger keeps its records for.
	pub(crate) fn window(self) -> FreshnessWindow {
		self.window
	}

	/// The clock that a prune at `now` reads: the later of `now` and this
	/// clock, or `now` once it lies more than the window behind this clock.
	pub(crate) fn reading(self, now: UnixMillis) -> UnixMillis {
		let stepped_back = now < self.at && !self.window.admits(now, self.at);
		match stepped_back {
			true => now,
			false => self.at.max(now),
		}
	}

	/// Moves this clock to its [`reading`](Self::reading) at `now`, and
	/// returns that reading.
	pub(crate) fn advance(&mut self, now: UnixMillis) -> UnixMillis {
		self.at = self.reading(now);
		self.at
	}

	/// Whether the ledger keeps a record of the instant `stated` at `at`, a
	/// reading of this clock: `stated` lies inside the window of `at`.
	pub(crate) fn keeps(self, stated: UnixMillis, at: UnixMillis) -> bool {
		self.window.admits(stated, at)
	}

	/// Whether a prune may have dropped the record of the instant `stated`:
	/// the reading at `now` keeps no record of it.
	pub(crate) fn may_have_dropped(self, stated: UnixMillis, now: UnixMillis) -> bool {
		!self.keeps(stated, self.reading(now))
	}

	/// The clock that the last advance moved this one to.
	#[cfg(feature = "testing-fdr")]
	pub fn latest(self) -> UnixMillis {
		self.at
	}
}

/// The ledgers that admit each signed control frame and each relay frame
/// once.
pub(crate) struct GatewayReplayGuard {
	/// The ledger of control frames, whose orders come from the issue clock of
	/// their sender.
	ledger: Arc<ReplayGuard>,
	/// The ledger of relay frames, whose orders come from the relay clock of
	/// their sender.
	///
	/// - The two clocks are apart, so the order spaces of one signer are apart
	///   too, and a relay frame takes no slot of the control frames of its
	///   relay.
	/// - A partition holds [`MAX_GOSSIP_LOG`] records, so one repair round of a
	///   full journal fits in one window.
	relays: Arc<ReplayGuard>,
	/// The gateway's clock, against which the guard judges freshness.
	clock: Arc<dyn Clock>,
}

impl GatewayReplayGuard {
	/// A guard that admits each frame once inside `window` of its stated issue
	/// time, as `clock` reads it.
	pub(crate) fn new(window: Duration, clock: Arc<dyn Clock>) -> Self {
		let ledger = Arc::new(ReplayGuard::new(window));
		let relays = Arc::new(ReplayGuard::with_capacity(window, MAX_GOSSIP_LOG));
		Self { ledger, relays, clock }
	}

	/// Whether `frame`, whose signature verified as `signature`, is a fresh,
	/// first-seen signed control frame.
	///
	/// The checks apply in order:
	///
	/// 1. Require a signer identifier on the frame.
	/// 2. Insert the verified signature in the ledger under its
	///    `metadata.order`, by the rule of [`ReplayGuard::admits`].
	///
	/// The ledger refuses an order outside the freshness window, a full
	/// partition, and a duplicate of either kind:
	///
	/// - A signature it holds. It keys on the canonical form, so a capture
	///   with `s` flipped to `n - s` finds the slot its original spent.
	/// - A second frame of the signer at an order it holds, whatever its signature.
	pub(crate) fn admits(&self, frame: &Frame, signature: &VerifiedSignature) -> TransitStatus {
		self.spend(&self.ledger, frame, signature)
	}

	/// Whether `frame`, a relay frame whose signature verified as
	/// `signature`, is fresh and first seen, by the checks of [`Self::admits`]
	/// on the ledger of relay frames.
	pub(crate) fn admits_relay(&self, frame: &Frame, signature: &VerifiedSignature) -> TransitStatus {
		self.spend(&self.relays, frame, signature)
	}

	/// Spends the slot of `frame` in `ledger`, by the checks of
	/// [`Self::admits`].
	fn spend(&self, ledger: &ReplayGuard, frame: &Frame, signature: &VerifiedSignature) -> TransitStatus {
		let Some(signer_id) = frame.signer_id() else {
			return TransitStatus::PermissionDenied;
		};

		let now = self.clock.unix();
		if !ledger.check_and_insert(&signer_id, signature, frame.issued_at(), now) {
			return TransitStatus::PermissionDenied;
		}

		TransitStatus::Ok
	}

	/// Frees the slot that `signature` spent in the ledger of control frames,
	/// so a refused frame stays admissible.
	///
	/// A gateway that refuses after admission would otherwise consume the
	/// peer's one chance to send that frame (CWE-645).
	pub(crate) fn release(&self, signature: &VerifiedSignature) {
		self.ledger.forget(signature);
	}
}

impl Clone for GatewayReplayGuard {
	fn clone(&self) -> Self {
		let (ledger, relays) = (Arc::clone(&self.ledger), Arc::clone(&self.relays));
		Self { ledger, relays, clock: Arc::clone(&self.clock) }
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::clock::ManualClock;
	use crate::colony::hive::gates::REPLAY_GUARD_CAPACITY;
	use crate::tb_cases;
	use crate::testing::fixtures::{TestClock, TestIdentity, TestRumor};

	/// The window every case judges against.
	const WINDOW: FreshnessWindow = FreshnessWindow::new(Duration::from_millis(30_000));

	/// The clock reading every case judges at.
	const NOW: UnixMillis = UnixMillis::new(31_000);

	// An issue time inside the window is fresh on either side of the clock,
	// and the window's edge counts as inside.
	tb_cases! {
		fn an_issue_time_inside_the_window_is_fresh(order: UnixMillis) {
			assert!(WINDOW.admits(order, NOW));
		}
		cases {
			at_the_clock => NOW,
			at_the_past_edge => UnixMillis::new(1_000),
			at_the_future_edge => UnixMillis::new(61_000),
		}
	}

	// One millisecond past either edge is stale.
	tb_cases! {
		fn an_issue_time_past_the_window_is_stale(order: UnixMillis) {
			assert!(!WINDOW.admits(order, NOW));
		}
		cases {
			past_the_past_edge => UnixMillis::new(999),
			past_the_future_edge => UnixMillis::new(61_001),
		}
	}

	/// A signed frame that states `order`, beside the signature that verified
	/// over it.
	fn signed_at(order: UnixMillis) -> (Frame, VerifiedSignature) {
		signed_carrying(order, [1])
	}

	/// A signed frame that states `order` and carries `payload`, beside the
	/// signature that verified over it. Two payloads give two signatures at
	/// one order.
	fn signed_carrying(order: UnixMillis, payload: impl Into<Vec<u8>>) -> (Frame, VerifiedSignature) {
		let frame = TestRumor::application(order.get(), payload);
		let identity = TestIdentity::insecure_fixed();
		let signature = frame.verify_under(identity.signing_certificate(), identity.policy());

		(frame, signature.expect("the fixed test key signed the frame"))
	}

	/// A replay guard of a 60 s window on `clock`.
	fn guard_on(clock: &Arc<ManualClock>) -> GatewayReplayGuard {
		GatewayReplayGuard::new(Duration::from_millis(60_000), TestClock::erased(clock))
	}

	/// A control frame whose order leads the gateway clock by 59 s, inside a
	/// 60 s window, is still fresh 61 s after its admission, so the ledger
	/// refuses its replay (CWE-294).
	#[test]
	fn a_future_dated_control_frame_is_a_replay_while_it_is_fresh() {
		let clock = TestClock::manual();
		let guard = guard_on(&clock);
		let (frame, signature) = signed_at(clock.unix().saturating_add(Duration::from_millis(59_000)));
		let first = guard.admits(&frame, &signature);

		clock.advance(Duration::from_millis(61_000));

		let replayed = guard.admits(&frame, &signature);
		assert_eq!((first, replayed), (TransitStatus::Ok, TransitStatus::PermissionDenied));
	}

	/// A control frame whose order lies past the window is stale, so the
	/// ledger refuses it (CWE-294).
	#[test]
	fn a_control_frame_past_the_window_is_refused() {
		let clock = TestClock::manual();
		let guard = guard_on(&clock);
		let (frame, signature) = signed_at(clock.unix());

		clock.advance(Duration::from_millis(60_001));

		assert_eq!(guard.admits(&frame, &signature), TransitStatus::PermissionDenied);
	}

	/// A second control frame of one signer at the order of an admitted one
	/// is a duplicate, though its signature is new.
	#[test]
	fn a_second_control_frame_at_an_admitted_order_is_refused() {
		let clock = TestClock::manual();
		let guard = guard_on(&clock);
		let (first, first_signature) = signed_carrying(clock.unix(), [1]);
		let (second, second_signature) = signed_carrying(clock.unix(), [2]);

		let admitted = guard.admits(&first, &first_signature);
		let duplicate = guard.admits(&second, &second_signature);
		assert_eq!((admitted, duplicate), (TransitStatus::Ok, TransitStatus::PermissionDenied));
	}

	/// The ledger of relay frames holds more relay frames of one signer than
	/// a partition of control frames holds, so a repair round of a full
	/// journal fits in one window.
	#[test]
	fn a_relay_ledger_holds_past_a_partition_of_control_frames() {
		let clock = TestClock::manual();
		let guard = guard_on(&clock);
		let first = clock.unix();
		let relayed = |step: u64| {
			let (frame, signature) = signed_at(first.saturating_add(Duration::from_millis(step)));
			guard.admits_relay(&frame, &signature)
		};

		let admitted = (0..=REPLAY_GUARD_CAPACITY as u64).all(|step| relayed(step) == TransitStatus::Ok);
		assert!(admitted);
	}
}

#[cfg(kani)]
mod proofs {
	use super::*;

	/// A prune clock of any window at any instant, and a reading of the wall
	/// clock at any instant.
	fn any_reading() -> (PruneClock, UnixMillis) {
		let window = FreshnessWindow::new(Duration::from_millis(kani::any()));
		let clock = PruneClock { window, at: UnixMillis::new(kani::any()) };
		let now = UnixMillis::new(kani::any());
		(clock, now)
	}

	/// A prune reads no clock earlier than the wall clock.
	#[kani::proof]
	fn a_prune_reads_no_earlier_than_the_wall_clock() {
		let (clock, now) = any_reading();
		let reading = clock.reading(now);

		kani::cover!(reading > now, "a prune reads its own clock ahead of the wall clock");
		kani::cover!(reading < clock.at, "a prune clock past its window moves back to the wall clock");
		kani::cover!(
			reading == now && reading >= clock.at,
			"a prune reads a wall clock at or past its own clock"
		);

		assert!(reading >= now);
	}

	/// A prune clock moves back only when the wall clock lies more than the
	/// window behind it, so a short step back keeps refusing each instant that
	/// a prune at the latest clock may have dropped.
	#[kani::proof]
	#[kani::solver(kissat)]
	fn a_prune_clock_moves_back_only_past_its_window() {
		let (clock, now) = any_reading();
		let reading = clock.reading(now);

		kani::cover!(reading < clock.at, "a prune clock moves back past its window");
		kani::cover!(reading == clock.at, "a prune clock holds its instant");
		kani::cover!(reading > clock.at, "a prune clock moves forward to the wall clock");

		assert!(reading >= clock.at || !clock.window.admits(now, clock.at));
	}

	/// A prune reads a clock inside the window of the wall clock, so a clock
	/// that stepped back past the window moves back with it.
	#[kani::proof]
	#[kani::solver(kissat)]
	fn a_prune_reads_a_clock_inside_the_window_of_the_wall_clock() {
		let (clock, now) = any_reading();
		let reading = clock.reading(now);

		kani::cover!(reading > now, "a prune keeps its own clock ahead of the wall clock");
		kani::cover!(
			reading < clock.at,
			"a prune clock past the window moves back with the wall clock"
		);
		kani::cover!(
			reading == now && reading >= clock.at,
			"a prune reads a wall clock at or past its own clock"
		);

		assert!(clock.window.admits(now, reading));
	}

	/// A window of whole milliseconds admits an instant exactly when the
	/// instant lies at most the span of the window from the clock on either
	/// side, so the one freshness rule is symmetric and inclusive at its edge.
	#[kani::proof]
	#[kani::solver(kissat)]
	fn a_window_admits_each_instant_at_most_its_span_away() {
		let span: u64 = kani::any();
		let window = FreshnessWindow::new(Duration::from_millis(span));
		let order: u64 = kani::any();
		let now: u64 = kani::any();

		let admitted = window.admits(UnixMillis::new(order), UnixMillis::new(now));

		kani::cover!(admitted, "an instant inside the window is admitted");
		kani::cover!(!admitted, "an instant past the window is refused");

		assert!(admitted == (order.abs_diff(now) <= span));
	}
}
