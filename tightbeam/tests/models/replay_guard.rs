//! The replay guard of a hive, which the house checker reads as a model.
//!
//! The model is the state graph of one [`ReplayGuard`] that one signer spends
//! on, on a wall clock that steps both ways:
//!
//! - From each state it reaches, a search calls each step.
//! - A spend offers one of three signed frames. A signature covers the order
//!   its frame states, so each frame states one order, and two of the frames
//!   state the same order.
//! - The wall clock moves one tick forward or one tick back. A tick is half the
//!   window, so a run of steps back passes the window.
//! - A release frees the slot of one frame, as a refused command does.
//!
//! The properties hold over every state:
//!
//! - The guard admits a frame again only after its release, or after a spend
//!   reads a clock that stepped back past the window, as a restart does.
//! - The guard admits one frame at each order under the same terms.
//!
//! The control forgets the latest clock before each spend, as a guard without
//! a prune clock does, and the check finds the state that admits a capture
//! twice.
//!
//! [`ReplayGuard`]: tightbeam::colony::hive::gates::ReplayGuard

use core::time::Duration;

use tightbeam::clock::UnixMillis;
use tightbeam::colony::cluster::{FreshnessWindow, PruneClock};
use tightbeam::colony::hive::gates::ReplayGuard;
use tightbeam::crypto::sign::VerifiedSignature;
use tightbeam::testing::fdr::{Graph, Model};
use tightbeam::testing::fixtures::gates::accepted;

/// The span of one tick of the wall clock.
const TICK: u64 = 1_000;

/// The window of the guard in milliseconds: two ticks to each side of the
/// clock.
const WINDOW_MS: u64 = 2 * TICK;

/// The window of the guard.
const WINDOW: Duration = Duration::from_millis(WINDOW_MS);

/// The last tick that the wall clock reaches.
const LAST_TICK: u64 = 5;

/// The tick that the wall clock starts at.
const START_TICK: u64 = 1;

/// The tick that the order of each frame states. The first and the last
/// frame state the same order.
const ORDERS: [u64; FRAMES] = [1, 2, 1];

/// The count of the signed frames of the model.
const FRAMES: usize = 3;

/// The signer of every spend.
const SIGNER: &[u8] = b"signer";

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 20_000;

/// The signature of the frame `index`, from the fixtures of the guard.
fn signed(index: usize) -> VerifiedSignature {
	accepted(index + 1)
}

/// One step of the signer or the wall clock.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The signer spends a frame.
	Spend(usize),
	/// The signer releases the slot of a frame.
	Release(usize),
	/// The wall clock moves one tick forward.
	Forward,
	/// The wall clock moves one tick back.
	Back,
}

/// The rules of one model, which the control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// Whether the guard keeps its latest clock between spends.
	prune_clock: bool,
}

impl Rules {
	/// The rules of the code alone.
	const HOUSE: Self = Self { prune_clock: true };
}

/// What the properties read of the admissions so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Admissions {
	/// Whether each frame holds an admission since its release or the last
	/// restart.
	held: [bool; FRAMES],
	/// Whether the guard admitted a frame that holds an admission.
	frame_twice: bool,
	/// Whether the guard admitted a frame at the order of another frame that
	/// holds an admission.
	order_twice: bool,
	/// The latest tick that a spend read since the last restart.
	latest_tick: u64,
}

impl Admissions {
	/// Reads the wall clock at `tick` for a spend. A tick more than the window
	/// behind the latest tick is a clock that stepped back past the window, so
	/// it clears the admissions, as a restart does.
	fn read_clock(&mut self, tick: u64) {
		let stepped_back = (tick * TICK).saturating_add(WINDOW_MS) < self.latest_tick * TICK;
		if stepped_back {
			self.held = [false; FRAMES];
			self.latest_tick = tick;
		}

		self.latest_tick = self.latest_tick.max(tick);
	}

	/// Counts the admission of the frame `index`.
	fn admit(&mut self, index: usize) {
		let order = ORDERS[index];
		let shares_order = |other: usize| other != index && self.held[other] && ORDERS[other] == order;

		self.frame_twice |= self.held[index];
		self.order_twice |= (0..FRAMES).any(shares_order);
		self.held[index] = true;
	}
}

/// What one state holds: the wall clock, the latest clock of the guard, the
/// records of the guard by frame, and the admissions so far.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	tick: u64,
	latest: UnixMillis,
	records: Vec<usize>,
	admissions: Admissions,
}

impl Snapshot {
	/// The reading of the wall clock.
	fn now(&self) -> UnixMillis {
		UnixMillis::new(self.tick * TICK)
	}

	/// Whether a spend of the frame `index` here meets the hazard that only the
	/// prune clock refuses: a held frame at its order has no record left, the
	/// wall clock stepped back inside the window, and the order is fresh at
	/// the wall clock. The held frame is `index` for a replay, and another
	/// frame for a second frame at one order.
	fn exposes(&self, index: usize, replay: bool) -> bool {
		let window = FreshnessWindow::new(WINDOW);
		let now = self.now();
		let stepped_back = now < self.latest && window.admits(now, self.latest);
		let fresh = window.admits(UnixMillis::new(ORDERS[index] * TICK), now);
		let exposed_by = |other: usize| {
			let same = other == index;
			let unrecorded = self.admissions.held[other] && !self.records.contains(&other);
			same == replay && ORDERS[other] == ORDERS[index] && unrecorded
		};

		stepped_back && fresh && (0..FRAMES).any(exposed_by)
	}
}

/// One guard, its wall clock, and the admissions it made under one set of
/// rules.
struct GuardModel {
	rules: Rules,
	guard: ReplayGuard,
	tick: u64,
	admissions: Admissions,
}

impl GuardModel {
	/// An empty guard at the start of the wall clock under `rules`.
	fn fresh(rules: Rules) -> Self {
		let guard = ReplayGuard::new(WINDOW);
		Self { rules, guard, tick: START_TICK, admissions: Admissions::default() }
	}

	/// The reading of the wall clock.
	fn now(&self) -> UnixMillis {
		UnixMillis::new(self.tick * TICK)
	}

	/// Spends the frame `index`. A spend whose clock steps back past the
	/// window clears the admissions, as a restart does.
	fn spend(&mut self, index: usize) {
		let now = self.now();
		if !self.rules.prune_clock {
			let mut seen = self.guard.seen().lock().expect("the model never poisons the guard");
			seen.clock = PruneClock::new(FreshnessWindow::new(WINDOW));
		}

		self.admissions.read_clock(self.tick);

		let order = UnixMillis::new(ORDERS[index] * TICK);
		if self.guard.check_and_insert(SIGNER, &signed(index), order, now) {
			self.admissions.admit(index);
		}
	}

	/// The frames whose records the guard holds.
	fn records(&self) -> Vec<usize> {
		let seen = self.guard.seen().lock().expect("the model never poisons the guard");
		let partition = seen.partition(SIGNER);
		let frame = |held: &VerifiedSignature| (0..FRAMES).find(|&index| signed(index) == *held);

		let mut records: Vec<usize> = partition
			.into_iter()
			.flat_map(|sigs| sigs.keys())
			.map(|held| &**held)
			.filter_map(frame)
			.collect();
		records.sort_unstable();
		records
	}
}

impl Model for GuardModel {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let spends = (0..FRAMES).map(Step::Spend);
		let releases = (0..FRAMES).map(Step::Release);
		spends.chain(releases).chain([Step::Forward, Step::Back]).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Spend(index) => self.spend(index),
			Step::Release(index) => {
				self.guard.forget(&signed(index));
				self.admissions.held[index] = false;
			}
			Step::Forward => self.tick = self.tick.saturating_add(1).min(LAST_TICK),
			Step::Back => self.tick = self.tick.saturating_sub(1),
		}
	}

	fn facts(&self) -> Snapshot {
		let latest = self
			.guard
			.seen()
			.lock()
			.expect("the model never poisons the guard")
			.clock
			.latest();
		Snapshot {
			tick: self.tick,
			latest,
			records: self.records(),
			admissions: self.admissions.clone(),
		}
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The graph of the guard under `rules`.
fn graph(rules: Rules) -> Graph<GuardModel> {
	Graph::search(|| GuardModel::fresh(rules), MAX_STATES)
}

/// The search reaches the hazard of each property: a state where a spend
/// meets a held frame whose record a prune dropped, after a short step back
/// of the wall clock, at an order the wall clock holds fresh. The replay of
/// the frame itself is the hazard of the first property, and a second frame
/// at its order is the hazard of the second.
#[test]
fn the_guard_model_reaches_each_hazard_after_a_short_step_back() {
	let graph = graph(Rules::HOUSE);
	let reaches = |replay: bool| {
		graph
			.states()
			.iter()
			.any(|state| (0..FRAMES).any(|index| state.exposes(index, replay)))
	};
	assert_eq!((reaches(true), reaches(false)), (true, true));
}

/// The guard admits a frame again only after its release or a restart.
#[test]
fn the_guard_model_admits_each_frame_once() {
	let graph = graph(Rules::HOUSE);
	let twice = graph.states_where(|state| state.admissions.frame_twice);
	assert!(twice.is_empty(), "{twice:?}");
}

/// The guard admits one frame at each order until a release or a restart.
#[test]
fn the_guard_model_admits_one_frame_at_each_order() {
	let graph = graph(Rules::HOUSE);
	let twice = graph.states_where(|state| state.admissions.order_twice);
	assert!(twice.is_empty(), "{twice:?}");
}

/// A guard that forgets its latest clock admits a capture twice, and a second
/// frame at one order, after a short step back of the wall clock.
#[test]
fn a_guard_without_a_prune_clock_admits_a_capture_twice() {
	let graph = graph(Rules { prune_clock: false });
	let frame_twice = graph.states().iter().any(|state| state.admissions.frame_twice);
	let order_twice = graph.states().iter().any(|state| state.admissions.order_twice);
	assert_eq!((frame_twice, order_twice), (true, true));
}
