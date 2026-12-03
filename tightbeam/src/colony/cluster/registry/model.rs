//! The leases of a gateway's hives, which the house checker reads as a model.
//!
//! The model is the state graph of the [`ColonyMembership`] of two hives, each
//! with one route, on a manual clock:
//!
//! - From each state it reaches, a search calls each step of a hive, the clock, and the sweep.
//! - A lease ends after two ticks of silence, or at two failed beats in a row.
//! - A state reads each lease by its age, so the clock moves the graph through finitely many states.
//!
//! The properties hold over every state and every edge:
//!
//! - A hive holds a route exactly while the registry holds its entry.
//! - No hive stays registered at its failure bound.
//! - From each state that holds an expired hive, one sweep leaves none.
//! - Silence alone retires every hive, and failures alone retire every hive.
//!
//! Each control removes the rule that guards one property, and the check
//! finds the state or the trace that breaks it.

use core::time::Duration;
use std::collections::HashMap;

use super::tests::{admit, Colony, REFUSED};
use super::SharedId;
use crate::basis_points::BasisPoints;
use crate::clock::Clock;
use crate::colony::urn::ServletTypeKey;
use crate::policy::TransitStatus;
use crate::testing::fdr::{Completion, Graph, Model, RefinementOutcome};

/// The control addresses of the hives of the model.
const HIVES: [&[u8]; 2] = [b"hive-a", b"hive-b"];

/// The span of one step of the clock.
const TICK: Duration = Duration::from_secs(1);

/// The ticks of silence that a lease outlives.
const TTL_TICKS: u32 = 2;

/// The failed beats in a row that end a lease of the house rules.
const MAX_FAILURES: u32 = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 1_000;

/// One step that a hive, the clock, or the sweep takes.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The hive registers with its one route, or registers again.
	Register(usize),
	/// The hive answers a heartbeat alive.
	Answer(usize),
	/// A heartbeat of the hive fails.
	Fail(usize),
	/// The clock moves one tick.
	Tick,
	/// The sweep judges every lease.
	Sweep,
}

impl Step {
	/// Whether this step is part of silence: the clock and the sweep, with no
	/// answer and no failure.
	fn is_silent(self) -> bool {
		matches!(self, Step::Tick | Step::Sweep)
	}

	/// Whether this step is a failed beat.
	fn is_a_failure(self) -> bool {
		matches!(self, Step::Fail(_))
	}
}

/// How the sweep step of one model retires a hive.
#[derive(Debug, Clone, Copy)]
enum Sweep {
	/// Through the membership, which drops the routes of each hive it retires.
	Membership,
	/// Through the hive registry alone, which leaves the routes.
	RegistryAlone,
	/// Not at all.
	Off,
}

/// The rules of one model, which a control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// The failed beats in a row that end a lease.
	max_failures: u32,
	/// How the sweep step retires a hive.
	sweep: Sweep,
}

impl Rules {
	/// The rules of the code.
	const HOUSE: Self = Self { max_failures: MAX_FAILURES, sweep: Sweep::Membership };
}

/// What one state holds of one hive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HiveState {
	/// The lease, as its age in ticks and its count of failures, while the
	/// registry holds an entry for the hive.
	lease: Option<(u32, u32)>,
	/// The routes that the hive owns.
	routes: usize,
}

/// What one state holds of each hive, in the order of [`HIVES`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot(Vec<HiveState>);

impl Snapshot {
	/// The count of the leases that `holds` admits.
	fn leases(&self, holds: impl Fn(u32, u32) -> bool) -> usize {
		let leases = self.0.iter().filter_map(|hive| hive.lease);
		leases.filter(|(ticks, failures)| holds(*ticks, *failures)).count()
	}

	/// The hives that the registry holds.
	fn registered(&self) -> usize {
		self.leases(|_, _| true)
	}

	/// The hives that the registry holds past the timeout.
	fn expired(&self) -> usize {
		self.leases(|ticks, _| ticks > TTL_TICKS)
	}

	/// The hives that the registry holds one failure short of the bound.
	fn one_short(&self) -> usize {
		self.leases(|_, failures| failures == MAX_FAILURES - 1)
	}

	/// The hives that the registry holds at the bound or past it.
	fn at_bound(&self) -> usize {
		self.leases(|_, failures| failures >= MAX_FAILURES)
	}

	/// The hives that hold a route with no entry, or an entry with no route.
	fn unmatched(&self) -> usize {
		let unmatched = self.0.iter().filter(|hive| hive.lease.is_some() != (hive.routes > 0));
		unmatched.count()
	}
}

/// The two registries of one model gateway, under one set of rules.
struct Gateway {
	colony: Colony,
	rules: Rules,
}

impl Gateway {
	fn new(rules: Rules) -> Self {
		let ttl = TICK.saturating_mul(TTL_TICKS);
		Self { colony: Colony::with_lease(ttl, rules.max_failures), rules }
	}

	/// What this state holds of the hive at `addr`.
	///
	/// The age stops one tick past the timeout, and the count stops at the
	/// house bound. An age past the timeout, and a count at or past the house
	/// bound, each lead to the same next state for every count that the search
	/// reaches, which stays far below the bound of each rule set.
	fn hive(&self, addr: &[u8]) -> HiveState {
		let entry = self.colony.hives.entry(addr).expect("the model never poisons the registry");
		let now = self.colony.clock.monotonic();
		let lease = entry.map(|entry| {
			let silence = now.saturating_duration_since(entry.lease.renewed());
			let ticks = u32::try_from(silence.as_secs()).unwrap_or(u32::MAX);
			(ticks.min(TTL_TICKS + 1), entry.lease.failures().min(MAX_FAILURES))
		});

		HiveState { lease, routes: self.routes_of(addr) }
	}

	/// The count of the local routes that the hive at `addr` owns.
	fn routes_of(&self, addr: &[u8]) -> usize {
		let servlets = &self.colony.servlets;
		let types = servlets.local_servlets().expect("the model never poisons the routes");
		let key_of = |servlet_type: &SharedId| ServletTypeKey::from_route_bytes(servlet_type.to_vec());

		let entries_of = |key: ServletTypeKey| servlets.local_entries_for_type(&key).expect("the routes stay readable");
		let entries = types.iter().map(key_of).flat_map(entries_of);
		entries.filter(|entry| entry.owner_id().as_ref() == addr).count()
	}

	/// The sweep of the rules.
	fn sweep(&self) {
		match self.rules.sweep {
			Sweep::Membership => {
				let retired = self.colony.membership().retire_stale();
				retired.expect("the model never poisons a registry");
			}
			Sweep::RegistryAlone => {
				self.colony.hives.evict_stale().expect("the model never poisons the registry");
			}
			Sweep::Off => {}
		}
	}

	/// Settles one heartbeat answer of the hive at `index`, against the
	/// registration that the registry holds. A hive with no registration has
	/// no heartbeat.
	fn beat(&self, index: usize, answer: Result<BasisPoints, TransitStatus>) {
		let Some(addr) = HIVES.get(index) else {
			return;
		};

		let entry = self.colony.hives.entry(addr).expect("the model never poisons the registry");
		let Some(dialed) = entry else {
			return;
		};

		let settled = self.colony.membership().settle_beat(&dialed, answer);
		settled.expect("the model never poisons a registry");
	}
}

impl Model for Gateway {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let of_hive = |index: usize| [Step::Register(index), Step::Answer(index), Step::Fail(index)];
		let per_hive = (0..HIVES.len()).flat_map(of_hive);
		per_hive.chain([Step::Tick, Step::Sweep]).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Register(index) => {
				let Some(addr) = HIVES.get(index) else {
					return;
				};

				admit(&self.colony, addr, "ping").expect("the model admits each hive under its own signer");
			}
			Step::Answer(index) => self.beat(index, Ok(BasisPoints::default())),
			Step::Fail(index) => self.beat(index, Err(REFUSED)),
			Step::Tick => self.colony.clock.advance(TICK),
			Step::Sweep => self.sweep(),
		}
	}

	fn facts(&self) -> Snapshot {
		let hives = HIVES.iter().map(|addr| self.hive(addr));
		Snapshot(hives.collect())
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The graph of a model gateway under `rules`.
fn graph(rules: Rules) -> Graph<Gateway> {
	Graph::search(|| Gateway::new(rules), MAX_STATES)
}

/// Whether each state that holds a hive retires every hive over the steps
/// that `takes` admits.
fn retires_every_hive(graph: &Graph<Gateway>, takes: impl Fn(Step) -> bool) -> Completion {
	graph.completion(|state| state.registered() > 0, |state| state.registered() == 0, takes)
}

/// The states that hold an expired hive and that no sweep leaves with none.
fn missed_by_the_sweep(graph: &Graph<Gateway>) -> Vec<&Snapshot> {
	let states = graph.states();
	let sweeps = graph.edges().filter(|(_, step, _)| matches!(step, Step::Sweep));
	let swept: HashMap<usize, usize> = sweeps.map(|(from, _, to)| (from, to)).collect();
	let clears = |index: usize| {
		let after = swept.get(&index).and_then(|to| states.get(*to));
		after.is_some_and(|after| after.expired() == 0)
	};

	let expired = states.iter().enumerate().filter(|(_, state)| state.expired() > 0);
	expired.filter(|(index, _)| !clears(*index)).map(|(_, state)| state).collect()
}

/// The search reaches both hives past the timeout at once, before their
/// sweep, and a hive one failure short of its bound, so no property holds for
/// want of its hazard.
#[test]
fn the_lease_model_reaches_each_hazard() {
	let graph = graph(Rules::HOUSE);
	let states = graph.states();

	let both_expired = states.iter().any(|state| state.expired() == HIVES.len());
	let one_short = states.iter().any(|state| state.one_short() > 0);
	assert_eq!((both_expired, one_short), (true, true));
}

/// Each hive holds a route exactly while the registry holds its entry.
#[test]
fn the_lease_model_keeps_each_route_with_its_hive() {
	let graph = graph(Rules::HOUSE);
	let unmatched: Vec<&Snapshot> = graph.states().iter().filter(|state| state.unmatched() > 0).collect();
	assert!(unmatched.is_empty(), "{unmatched:?}");
}

/// No hive stays registered at its failure bound.
#[test]
fn the_lease_model_keeps_no_hive_at_its_bound() {
	let graph = graph(Rules::HOUSE);
	let at_bound: Vec<&Snapshot> = graph.states().iter().filter(|state| state.at_bound() > 0).collect();
	assert!(at_bound.is_empty(), "{at_bound:?}");
}

/// From each state that holds an expired hive, one sweep leaves none.
#[test]
fn the_lease_model_sweeps_each_expired_hive_at_once() {
	let graph = graph(Rules::HOUSE);
	let missed = missed_by_the_sweep(&graph);
	assert!(missed.is_empty(), "{missed:?}");
}

/// Silence alone retires every hive, and failures alone retire every hive,
/// from every state that holds one.
#[test]
fn the_lease_model_retires_each_silent_and_each_failing_hive() {
	let graph = graph(Rules::HOUSE);

	let silent = retires_every_hive(&graph, Step::is_silent);
	let failing = retires_every_hive(&graph, Step::is_a_failure);
	assert_eq!((silent, failing), (Completion::HOLDS, Completion::HOLDS));
}

/// A bound past every count that the model reaches keeps a failing hive
/// registered at the house bound, and failures alone then leave it
/// registered.
#[test]
fn the_control_with_no_failure_bound_keeps_a_failing_hive() {
	let graph = graph(Rules { max_failures: u32::MAX, ..Rules::HOUSE });

	let at_bound = graph.states().iter().any(|state| state.at_bound() > 0);
	let failing = retires_every_hive(&graph, Step::is_a_failure);
	assert!(at_bound);
	assert!(matches!(failing.failures, RefinementOutcome::Violated(_)), "{failing:?}");
}

/// A sweep through the registry alone leaves the routes of each hive it
/// retires.
#[test]
fn the_control_that_sweeps_the_registry_alone_leaves_routes() {
	let graph = graph(Rules { sweep: Sweep::RegistryAlone, ..Rules::HOUSE });
	let stranded = graph.states().iter().any(|state| state.unmatched() > 0);
	assert!(stranded);
}

/// With no sweep, an expired hive stays past every sweep step, and silence
/// leaves it registered.
#[test]
fn the_control_with_no_sweep_keeps_a_silent_hive() {
	let graph = graph(Rules { sweep: Sweep::Off, ..Rules::HOUSE });

	let missed = missed_by_the_sweep(&graph);
	let silent = retires_every_hive(&graph, Step::is_silent);
	assert!(!missed.is_empty());
	assert!(matches!(silent.failures, RefinementOutcome::Violated(_)), "{silent:?}");
}
