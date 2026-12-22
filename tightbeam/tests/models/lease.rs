//! The leases of a gateway's hives, which the house checker reads as a model.
//!
//! The model is the state graph of the [`ColonyMembership`] of two hives, each
//! with one route, on a manual clock:
//!
//! - From each state it reaches, a search calls each step of each hive and of the clock.
//! - A hive registers, answers a heartbeat alive, or fails one, and the clock moves one tick.
//! - A failed beat ends a lease at two failures in a row, or past two ticks since the last renewal.
//! - A state reads each lease by its age, so the clock moves the graph through finitely many states.
//!
//! The properties hold over every state and every edge:
//!
//! - A hive holds a route exactly while the registry holds its entry.
//! - No hive stays registered at its failure bound.
//! - A failed beat of a hive past the timeout retires it at once.
//! - Failures alone retire every hive.
//! - A registration of a held hive keeps its lease.
//!
//! Each control removes the rule that guards one property, and the check
//! finds the state or the trace that breaks it.
//!
//! [`ColonyMembership`]: tightbeam::colony::cluster::registry::ColonyMembership

use core::time::Duration;
use std::collections::HashMap;

use tightbeam::basis_points::BasisPoints;
use tightbeam::clock::Clock;
use tightbeam::colony::cluster::{HiveEntry, SharedId};
use tightbeam::colony::urn::ServletTypeKey;
use tightbeam::testing::fdr::{Completion, Graph, Model, RefinementOutcome};
use tightbeam::testing::fixtures::registry::{admit, Colony, REFUSED};

/// The control addresses of the hives of the model.
const HIVES: [&[u8]; 2] = [b"hive-a", b"hive-b"];

/// The span of one step of the clock.
const TICK: Duration = Duration::from_secs(1);

/// The ticks of silence after which a failed beat ends a lease of the house
/// rules.
const TTL_TICKS: u32 = 2;

/// The failed beats in a row that end a lease of the house rules.
const MAX_FAILURES: u32 = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 1_000;

/// One step that a hive or the clock takes.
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
}

impl Step {
	/// Whether this step is a failed beat.
	fn is_a_failure(self) -> bool {
		matches!(self, Step::Fail(_))
	}
}

/// How the failed beat of one model settles.
#[derive(Debug, Clone, Copy)]
enum Settle {
	/// Through the membership, which drops the routes of each hive it retires.
	Membership,
	/// Through the hive registry alone, which leaves the routes.
	RegistryAlone,
}

/// How a registration of a held hive settles in one model.
#[derive(Debug, Clone, Copy)]
enum Again {
	/// Through the membership, which keeps the lease of the held hive.
	Keeps,
	/// As a first registration, which grants a fresh lease.
	Renews,
}

/// The rules of one model, which a control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// The silence after which a failed beat ends a lease.
	timeout: Duration,
	/// The failed beats in a row that end a lease.
	max_failures: u32,
	/// How a failed beat settles.
	settle: Settle,
	/// How a registration of a held hive settles.
	again: Again,
}

impl Rules {
	/// The rules of the code.
	const HOUSE: Self = Self {
		timeout: TICK.saturating_mul(TTL_TICKS),
		max_failures: MAX_FAILURES,
		settle: Settle::Membership,
		again: Again::Keeps,
	};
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

impl HiveState {
	/// Whether the registry holds a lease of this hive past the house
	/// timeout.
	fn expired(&self) -> bool {
		self.lease.is_some_and(|(ticks, _)| ticks > TTL_TICKS)
	}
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
		self.0.iter().filter(|hive| hive.expired()).count()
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
		Self { colony: Colony::with_lease(rules.timeout, rules.max_failures), rules }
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

	/// The registration of the hive at `index` that the registry holds, which
	/// a heartbeat dials. A hive with no registration has no heartbeat.
	fn dialed(&self, index: usize) -> Option<HiveEntry> {
		let addr = HIVES.get(index)?;
		self.colony.hives.entry(addr).expect("the model never poisons the registry")
	}

	/// Settles a live answer of the hive at `index`.
	fn answer(&self, index: usize) {
		let Some(dialed) = self.dialed(index) else {
			return;
		};

		let settled = self.colony.membership().settle_beat(&dialed, Ok(BasisPoints::default()));
		settled.expect("the model never poisons a registry");
	}

	/// Settles a failed beat of the hive at `index`, as the rules settle it.
	fn fail(&self, index: usize) {
		let Some(dialed) = self.dialed(index) else {
			return;
		};

		match self.rules.settle {
			Settle::Membership => {
				let settled = self.colony.membership().settle_beat(&dialed, Err(REFUSED));
				settled.expect("the model never poisons a registry");
			}
			Settle::RegistryAlone => {
				let settled = self.colony.hives.settle(&dialed, Err(REFUSED));
				settled.expect("the model never poisons the registry");
			}
		}
	}
}

impl Model for Gateway {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let of_hive = |index: usize| [Step::Register(index), Step::Answer(index), Step::Fail(index)];
		let per_hive = (0..HIVES.len()).flat_map(of_hive);
		per_hive.chain([Step::Tick]).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Register(index) => {
				let Some(addr) = HIVES.get(index) else {
					return;
				};

				if matches!(self.rules.again, Again::Renews) {
					let removed = self.colony.hives.unregister(addr);
					removed.expect("the model never poisons the registry");
				}

				admit(&self.colony, addr, "ping").expect("the model admits each hive under its own signer");
			}
			Step::Answer(index) => self.answer(index),
			Step::Fail(index) => self.fail(index),
			Step::Tick => self.colony.clock.advance(TICK),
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

/// Each state that holds a hive past the timeout whose failed beat leaves it
/// registered, beside the index of that hive.
fn kept_past_the_timeout(graph: &Graph<Gateway>) -> Vec<(&Snapshot, usize)> {
	let states = graph.states();
	let failures = graph.edges().filter_map(|(from, step, to)| match step {
		Step::Fail(index) => Some(((from, index), to)),
		_ => None,
	});
	let failed: HashMap<(usize, usize), usize> = failures.collect();
	let retires = |from: usize, index: usize| {
		let after = failed.get(&(from, index)).and_then(|to| states.get(*to));
		after.is_some_and(|after| after.0.get(index).is_some_and(|hive| hive.lease.is_none()))
	};

	let mut kept = Vec::new();
	for (from, state) in states.iter().enumerate() {
		let expired = state.0.iter().enumerate().filter(|(_, hive)| hive.expired());
		kept.extend(
			expired
				.filter(|(index, _)| !retires(from, *index))
				.map(|(index, _)| (state, index)),
		);
	}

	kept
}

/// Each registration edge that leaves a state that holds its hive, as that
/// state beside the index of the hive. A registration that keeps the facts
/// makes no edge.
fn renewals(graph: &Graph<Gateway>) -> Vec<(&Snapshot, usize)> {
	let states = graph.states();
	let registrations = graph.edges().filter_map(|(from, step, _)| match step {
		Step::Register(index) => Some((states.get(from)?, index)),
		_ => None,
	});

	let held = |(state, index): &(&Snapshot, usize)| state.0.get(*index).is_some_and(|hive| hive.lease.is_some());
	registrations.filter(held).collect()
}

/// The search reaches both hives past the timeout at once, and a hive one
/// failure short of its bound, so no property holds for want of its hazard.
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
	let unmatched = graph.states_where(|state| state.unmatched() > 0);
	assert!(unmatched.is_empty(), "{unmatched:?}");
}

/// No hive stays registered at its failure bound.
#[test]
fn the_lease_model_keeps_no_hive_at_its_bound() {
	let graph = graph(Rules::HOUSE);
	let at_bound = graph.states_where(|state| state.at_bound() > 0);
	assert!(at_bound.is_empty(), "{at_bound:?}");
}

/// From each state that holds a hive past the timeout, its failed beat
/// retires it at once.
#[test]
fn the_lease_model_retires_a_failing_hive_past_the_timeout_at_once() {
	let graph = graph(Rules::HOUSE);
	let kept = kept_past_the_timeout(&graph);
	assert!(kept.is_empty(), "{kept:?}");
}

/// Failures alone retire every hive, from every state that holds one.
#[test]
fn the_lease_model_retires_each_failing_hive() {
	let graph = graph(Rules::HOUSE);
	let failing = retires_every_hive(&graph, Step::is_a_failure);
	assert_eq!(failing, Completion::HOLDS);
}

/// A registration of a held hive keeps its lease, so only a live answer
/// renews it.
#[test]
fn the_lease_model_keeps_the_lease_of_a_hive_that_registers_again() {
	let graph = graph(Rules::HOUSE);
	let renewed = renewals(&graph);
	assert!(renewed.is_empty(), "{renewed:?}");
}

/// A control that takes the registration of a held hive as a first
/// registration renews its lease.
#[test]
fn the_control_that_registers_a_held_hive_as_new_renews_its_lease() {
	let graph = graph(Rules { again: Again::Renews, ..Rules::HOUSE });
	assert!(!renewals(&graph).is_empty());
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

/// A timeout past every age that the model reaches keeps a failing hive past
/// the house timeout registered.
#[test]
fn the_control_with_no_timeout_keeps_a_failing_hive_past_the_timeout() {
	let graph = graph(Rules { timeout: Duration::MAX, ..Rules::HOUSE });
	let kept = kept_past_the_timeout(&graph);
	assert!(!kept.is_empty());
}

/// A failed beat settled through the registry alone leaves the routes of
/// each hive it retires.
#[test]
fn the_control_that_settles_in_the_registry_alone_leaves_routes() {
	let graph = graph(Rules { settle: Settle::RegistryAlone, ..Rules::HOUSE });
	let stranded = graph.states().iter().any(|state| state.unmatched() > 0);
	assert!(stranded);
}
