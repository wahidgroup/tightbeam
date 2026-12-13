//! The state graph of a model that calls real code, and the completion checks
//! that the house checker runs over it.
//!
//! A [`Model`] is a value of the code under test that a search drives with
//! steps. [`Graph::search`] replays each path from a fresh model, so every edge
//! of the graph is one call into the code. [`Graph::completion`] reads a
//! property over the graph as a CSP process, and [`Completion`] judges it in
//! the failures and the divergences models.

use core::hash::Hash;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;

use super::{DefaultCache, DefaultRefinementChecker, Failure, FdrConfig, RefinementChecker, RefinementOutcome, Trace};
use crate::testing::specs::csp::{intern, Event, Process, State};

/// A value of the code under test that a search drives one step at a time.
pub trait Model {
	/// One step that a party of the model takes.
	type Step: Copy;
	/// What the search keeps about one state.
	type Reached;
	/// The facts of one state, which name it in the graph.
	type Facts: Eq + Hash;

	/// Every step of the model, in the order the search tries them.
	fn steps() -> Vec<Self::Step>;

	/// Takes `step` as its party takes it. A step the code refuses leaves
	/// [`Model::facts`] as they were, so the search discards it.
	fn take(&mut self, step: Self::Step);

	/// Every fact of this state that a later step reads. Two states with the
	/// same facts are one state of the graph.
	fn facts(&self) -> Self::Facts;

	/// What the search keeps about this state.
	fn reached(&self) -> Self::Reached;
}

/// Every state that the steps of a [`Model`] reach, with the edges between
/// them.
pub struct Graph<M: Model> {
	states: Vec<M::Reached>,
	edges: Vec<Vec<(M::Step, usize)>>,
}

impl<M: Model> Graph<M> {
	/// Searches breadth-first from the model that `fresh` builds. Each state
	/// replays its path of steps, so each edge is one call into the code.
	///
	/// # Panics
	///
	/// When the search finds more than `max_states` states, which bounds a
	/// model that grows without end.
	pub fn search(fresh: impl Fn() -> M, max_states: usize) -> Self {
		let replay = |path: &[M::Step]| {
			let mut model = fresh();
			for step in path {
				model.take(*step);
			}

			model
		};

		let initial = replay(&[]);
		let mut index = HashMap::from([(initial.facts(), 0usize)]);
		let mut states = Vec::from([initial.reached()]);
		let mut edges = Vec::from([Vec::new()]);
		let mut queue = VecDeque::from([(0usize, Vec::<M::Step>::new())]);

		while let Some((from, path)) = queue.pop_front() {
			for step in M::steps() {
				let mut model = replay(&path);
				let before = model.facts();
				model.take(step);

				let after = model.facts();
				if after == before {
					continue;
				}

				let next = states.len();
				let to = *index.entry(after).or_insert(next);
				if to == next {
					assert!(next < max_states, "the model has more than {max_states} states");
					states.push(model.reached());
					edges.push(Vec::new());

					let mut longer = path.clone();
					longer.push(step);
					queue.push_back((to, longer));
				}

				if let Some(from_edges) = edges.get_mut(from) {
					from_edges.push((step, to));
				}
			}
		}

		Self { states, edges }
	}

	/// What the search kept about each state, the first one fresh.
	pub fn states(&self) -> &[M::Reached] {
		&self.states
	}

	/// The states in which `holds` is true, in the order of [`Graph::states`].
	pub fn states_where(&self, holds: impl Fn(&M::Reached) -> bool) -> Vec<&M::Reached> {
		self.states.iter().filter(|state| holds(state)).collect()
	}

	/// Every edge of the graph, as the index in [`Graph::states`] of the
	/// state it leaves, its step, and the index of the state it reaches. A
	/// step that leaves the facts as they were is no edge.
	pub fn edges(&self) -> impl Iterator<Item = (usize, M::Step, usize)> + '_ {
		let leaving = self.edges.iter().enumerate();
		leaving.flat_map(|(from, edges)| edges.iter().map(move |(step, to)| (from, *step, *to)))
	}

	/// Whether each state in which `holds` is true reaches one in which `done`
	/// is true over the steps that `takes` admits, with no path that stops or
	/// spins short of it.
	pub fn completion(
		&self,
		holds: impl Fn(&M::Reached) -> bool,
		done: impl Fn(&M::Reached) -> bool,
		takes: impl Fn(M::Step) -> bool,
	) -> Completion {
		let process = self.completion_process(holds, done, takes);
		Completion::of(&process)
	}

	/// The process that starts in any state of `holds` and takes the steps
	/// that `takes` admits, which performs `goal` on the step that meets
	/// `done`.
	fn completion_process(
		&self,
		holds: impl Fn(&M::Reached) -> bool,
		done: impl Fn(&M::Reached) -> bool,
		takes: impl Fn(M::Step) -> bool,
	) -> Process {
		let name = |index: usize| State(intern(format!("s{index}")));
		let (goal, pick, work) = (Event("goal"), Event("pick"), Event("work"));
		let (start, end) = (State("start"), State("end"));
		let mut builder = Process::builder("Completion")
			.initial_state(start)
			.add_observable(goal)
			.add_hidden(pick)
			.add_hidden(work)
			.add_terminal(end);

		for (index, state) in self.states.iter().enumerate() {
			if holds(state) {
				builder = builder.add_transition(start, pick, name(index));
			}

			for (step, to) in self.edges.get(index).into_iter().flatten() {
				if !takes(*step) {
					continue;
				}

				let met = self.states.get(*to).is_some_and(&done);
				builder = match met {
					true => builder.add_transition(name(index), goal, end),
					false => builder.add_transition(name(index), work, name(*to)),
				};
			}
		}

		builder.build().expect("the completion process builds")
	}
}

/// The verdicts of one completion check, in the failures and the divergences
/// models.
#[derive(Debug, Clone, PartialEq)]
pub struct Completion {
	/// Whether no path stops short of the goal.
	pub failures: RefinementOutcome<Failure>,
	/// Whether no path spins short of the goal.
	pub divergences: RefinementOutcome<Trace>,
}

impl Completion {
	/// The verdicts of a completion that holds in both models, over every
	/// state.
	pub const HOLDS: Self = Self {
		failures: RefinementOutcome::Holds { complete: true },
		divergences: RefinementOutcome::Holds { complete: true },
	};

	/// Judges `process` against the spec of completion: `goal` happens, and
	/// no state can refuse it first.
	fn of(process: &Process) -> Self {
		let spec = Process::builder("ReachesGoal")
			.initial_state(State("waiting"))
			.add_observable(Event("goal"))
			.add_transition(State("waiting"), Event("goal"), State("met"))
			.add_terminal(State("met"))
			.build()
			.expect("the completion spec builds");

		let config = FdrConfig { timeout_ms: u64::MAX, ..FdrConfig::default() };
		let cache = Rc::new(RefCell::new(DefaultCache::new()));
		let mut checker = DefaultRefinementChecker::new(process, Arc::new(config), cache);

		let failures = checker.check_failures_refinement(&spec, process);
		let divergences = checker.check_divergence_refinement(&spec, process);
		Self { failures, divergences }
	}
}
