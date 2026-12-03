//! The leases of a gateway's hives, which the house checker reads as a model.
//!
//! The model is the state graph of the [`ColonyMembership`] of two hives, each
//! with one route:
//!
//! - From each state it reaches, a search calls each step of each hive.
//! - A hive registers, answers a heartbeat alive, fails one, or leaves one unanswered for the timeout.
//! - A lease ends at two failed beats in a row, or at one silent beat.
//!
//! The properties hold over every state and every edge:
//!
//! - A hive holds a route exactly while the registry holds its entry.
//! - No hive stays registered at its failure bound.
//! - A silent beat retires its hive at once.
//! - Silent beats alone retire every hive, and failures alone retire every hive.
//!
//! Each control removes the rule that guards one property, and the check
//! finds the state or the trace that breaks it.
//!
//! [`ColonyMembership`]: super::ColonyMembership

use std::collections::HashMap;

use super::tests::{admit, Colony, REFUSED};
use super::{Beat, HiveEntry, SharedId};
use crate::basis_points::BasisPoints;
use crate::colony::urn::ServletTypeKey;
use crate::testing::fdr::{Completion, Graph, Model, RefinementOutcome};

/// The control addresses of the hives of the model.
const HIVES: [&[u8]; 2] = [b"hive-a", b"hive-b"];

/// The failed beats in a row that end a lease of the house rules.
const MAX_FAILURES: u32 = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 1_000;

/// One step that a hive takes.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The hive registers with its one route, or registers again.
	Register(usize),
	/// The hive answers a heartbeat alive.
	Answer(usize),
	/// A heartbeat of the hive fails.
	Fail(usize),
	/// The hive leaves a heartbeat unanswered for the timeout.
	Silent(usize),
}

impl Step {
	/// Whether this step is a silent beat.
	fn is_silent(self) -> bool {
		matches!(self, Step::Silent(_))
	}

	/// Whether this step is a failed beat.
	fn is_a_failure(self) -> bool {
		matches!(self, Step::Fail(_))
	}
}

/// How the silent step of one model settles.
#[derive(Debug, Clone, Copy)]
enum Silence {
	/// Through the membership, which drops the routes of each hive it retires.
	Membership,
	/// Through the hive registry alone, which leaves the routes.
	RegistryAlone,
	/// As a failed beat, which counts toward the bound.
	Counted,
}

/// The rules of one model, which a control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// The failed beats in a row that end a lease.
	max_failures: u32,
	/// How the silent step settles.
	silence: Silence,
}

impl Rules {
	/// The rules of the code.
	const HOUSE: Self = Self { max_failures: MAX_FAILURES, silence: Silence::Membership };
}

/// What one state holds of one hive.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HiveState {
	/// The count of failures of the lease, while the registry holds an entry
	/// for the hive.
	lease: Option<u32>,
	/// The routes that the hive owns.
	routes: usize,
}

/// What one state holds of each hive, in the order of [`HIVES`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot(Vec<HiveState>);

impl Snapshot {
	/// The count of the leases that `holds` admits.
	fn leases(&self, holds: impl Fn(u32) -> bool) -> usize {
		let leases = self.0.iter().filter_map(|hive| hive.lease);
		leases.filter(|failures| holds(*failures)).count()
	}

	/// The hives that the registry holds.
	fn registered(&self) -> usize {
		self.leases(|_| true)
	}

	/// Whether the registry holds the hive at `index`.
	fn holds(&self, index: usize) -> bool {
		self.0.get(index).is_some_and(|hive| hive.lease.is_some())
	}

	/// The hives that the registry holds one failure short of the bound.
	fn one_short(&self) -> usize {
		self.leases(|failures| failures == MAX_FAILURES - 1)
	}

	/// The hives that the registry holds at the bound or past it.
	fn at_bound(&self) -> usize {
		self.leases(|failures| failures >= MAX_FAILURES)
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
		Self { colony: Colony::failing_at(rules.max_failures), rules }
	}

	/// What this state holds of the hive at `addr`.
	///
	/// The count stops at the house bound. A count at or past the house bound
	/// leads to the same next state for every count that the search reaches,
	/// which stays far below the bound of each rule set.
	fn hive(&self, addr: &[u8]) -> HiveState {
		let entry = self.colony.hives.entry(addr).expect("the model never poisons the registry");
		let lease = entry.map(|entry| entry.lease.failures().min(MAX_FAILURES));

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

	/// Settles one heartbeat of the hive at `index` that ended as `beat`.
	fn beat(&self, index: usize, beat: Beat) {
		let Some(dialed) = self.dialed(index) else {
			return;
		};

		let settled = self.colony.membership().settle_beat(&dialed, beat);
		settled.expect("the model never poisons a registry");
	}

	/// The silent beat of the hive at `index`, as the rules settle it.
	fn silent(&self, index: usize) {
		match self.rules.silence {
			Silence::Membership => self.beat(index, Beat::Silent),
			Silence::RegistryAlone => {
				let Some(dialed) = self.dialed(index) else {
					return;
				};

				let settled = self.colony.hives.settle(&dialed, Beat::Silent);
				settled.expect("the model never poisons the registry");
			}
			Silence::Counted => self.beat(index, Beat::Failed(REFUSED)),
		}
	}
}

impl Model for Gateway {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let of_hive = |index: usize| {
			[
				Step::Register(index),
				Step::Answer(index),
				Step::Fail(index),
				Step::Silent(index),
			]
		};
		(0..HIVES.len()).flat_map(of_hive).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Register(index) => {
				let Some(addr) = HIVES.get(index) else {
					return;
				};

				admit(&self.colony, addr, "ping").expect("the model admits each hive under its own signer");
			}
			Step::Answer(index) => self.beat(index, Beat::Live(BasisPoints::default())),
			Step::Fail(index) => self.beat(index, Beat::Failed(REFUSED)),
			Step::Silent(index) => self.silent(index),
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

/// Each state that holds a hive whose silent beat leaves it registered,
/// beside the index of that hive.
fn kept_by_silence(graph: &Graph<Gateway>) -> Vec<(&Snapshot, usize)> {
	let states = graph.states();
	let silent = graph.edges().filter_map(|(from, step, to)| match step {
		Step::Silent(index) => Some(((from, index), to)),
		_ => None,
	});
	let silenced: HashMap<(usize, usize), usize> = silent.collect();
	let retires = |from: usize, index: usize| {
		let after = silenced.get(&(from, index)).and_then(|to| states.get(*to));
		after.is_some_and(|after| !after.holds(index))
	};

	let mut kept = Vec::new();
	for (from, state) in states.iter().enumerate() {
		let held = (0..HIVES.len()).filter(|index| state.holds(*index));
		kept.extend(held.filter(|index| !retires(from, *index)).map(|index| (state, index)));
	}

	kept
}

/// The search reaches both hives registered at once, and a hive one failure
/// short of its bound, so no property holds for want of its hazard.
#[test]
fn the_lease_model_reaches_each_hazard() {
	let graph = graph(Rules::HOUSE);
	let states = graph.states();

	let both_registered = states.iter().any(|state| state.registered() == HIVES.len());
	let one_short = states.iter().any(|state| state.one_short() > 0);
	assert_eq!((both_registered, one_short), (true, true));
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

/// From each state that holds a hive, its silent beat retires it at once.
#[test]
fn the_lease_model_retires_each_silent_hive_at_once() {
	let graph = graph(Rules::HOUSE);
	let kept = kept_by_silence(&graph);
	assert!(kept.is_empty(), "{kept:?}");
}

/// Silent beats alone retire every hive, and failures alone retire every
/// hive, from every state that holds one.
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

/// A silent beat settled through the registry alone leaves the routes of
/// each hive it retires.
#[test]
fn the_control_that_settles_silence_in_the_registry_alone_leaves_routes() {
	let graph = graph(Rules { silence: Silence::RegistryAlone, ..Rules::HOUSE });
	let stranded = graph.states().iter().any(|state| state.unmatched() > 0);
	assert!(stranded);
}

/// A silent beat that counts as a failure leaves its hive registered below
/// the bound.
#[test]
fn the_control_that_counts_silence_keeps_a_silent_hive() {
	let graph = graph(Rules { silence: Silence::Counted, ..Rules::HOUSE });
	let kept = kept_by_silence(&graph);
	assert!(!kept.is_empty());
}
