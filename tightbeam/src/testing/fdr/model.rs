//! The state graph of a model that calls real code, and the completion checks
//! that the house checker runs over it.
//!
//! A [`Model`] is a value of the code under test that a search drives with
//! steps. [`Graph::search`] replays each path from a fresh model, so every edge
//! of the graph is one call into the code. [`Graph::completion`] reads a
//! property over the graph as a CSP process, and [`Completion`] judges it in
//! the failures and the divergences models.

use core::fmt::Debug;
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
	/// [`Model::facts`] as they were, so the search discards it. Each call
	/// reads the model and `step` alone, so each replay of a path reaches the
	/// same facts.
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
	/// - When the search finds more than `max_states` states, which bounds a model that grows without end.
	/// - When a replay of the path of a state reaches other facts than the
	///   state holds. A step of the model then depends on more than the path,
	///   so the graph would join states that differ.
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
				let replayed = index.get(&before) == Some(&from);
				assert!(replayed, "the replay of the path to state {from} reaches other facts");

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
	/// spins short of it. A violated check names the state that it strands, by
	/// the `Debug` form of each step that reaches it.
	pub fn completion(
		&self,
		holds: impl Fn(&M::Reached) -> bool,
		done: impl Fn(&M::Reached) -> bool,
		takes: impl Fn(M::Step) -> bool,
	) -> Completion
	where
		M::Step: Debug,
	{
		let process = self.completion_process(&holds, &done, &takes);
		Completion::of(&process, || self.stranded(holds, done, takes))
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

	/// The first state at which the steps that `takes` admits stop or spin
	/// short of `done`, from a state of `holds`. The walk runs depth-first from
	/// each state of `holds` over the edges of the completion process, so a
	/// state with no admitted step stops, and a state on a loop spins.
	fn stranded(
		&self,
		holds: impl Fn(&M::Reached) -> bool,
		done: impl Fn(&M::Reached) -> bool,
		takes: impl Fn(M::Step) -> bool,
	) -> Option<Stranded>
	where
		M::Step: Debug,
	{
		// The admitted steps of a state, last first, so each pop takes them in
		// the order of the search.
		let admitted = |index: usize| {
			let leaving = self.edges.get(index).into_iter().flatten();
			let mut untried: Vec<(M::Step, usize)> = leaving.filter(|(step, _)| takes(*step)).copied().collect();
			untried.reverse();
			untried
		};

		let mut marks = HashMap::new();
		for (root, reached) in self.states.iter().enumerate() {
			let picked = holds(reached);
			if !picked || marks.contains_key(&root) {
				continue;
			}

			// Each step of `trail` reaches the next state on `stack`.
			let mut stack = Vec::new();
			let mut trail = Vec::new();
			let mut entering = Some(root);
			loop {
				if let Some(to) = entering.take() {
					let untried = admitted(to);
					if untried.is_empty() {
						return Some(self.strand(root, &trail, to));
					}

					marks.insert(to, Mark::Open);
					stack.push((to, untried));
				}

				let Some((state, untried)) = stack.last_mut() else {
					break;
				};

				let state = *state;
				let Some((step, to)) = untried.pop() else {
					marks.insert(state, Mark::Shut);
					stack.pop();
					trail.pop();
					continue;
				};

				let met = self.states.get(to).is_some_and(&done);
				if met {
					continue;
				}

				match marks.get(&to).copied() {
					Some(Mark::Shut) => {}
					Some(Mark::Open) => {
						let depth = stack.iter().position(|(on, _)| *on == to).unwrap_or_default();
						let steps = trail.get(..depth).unwrap_or_default();
						return Some(self.strand(root, steps, to));
					}
					None => {
						trail.push(step);
						entering = Some(to);
					}
				}
			}
		}

		None
	}

	/// The stranded `state`, named by the steps of a shortest path from the
	/// fresh model to `root` and then by `steps`.
	fn strand(&self, root: usize, steps: &[M::Step], state: usize) -> Stranded
	where
		M::Step: Debug,
	{
		let reaching = self.path_to(root);
		let path = reaching.iter().chain(steps).map(|step| format!("{step:?}")).collect();
		Stranded { state, path }
	}

	/// The steps of a shortest path from the fresh model to `target`.
	fn path_to(&self, target: usize) -> Vec<M::Step> {
		let mut parents = HashMap::from([(0usize, None)]);
		let mut queue = VecDeque::from([0usize]);
		while let Some(from) = queue.pop_front() {
			for (step, to) in self.edges.get(from).into_iter().flatten() {
				if !parents.contains_key(to) {
					parents.insert(*to, Some((from, *step)));
					queue.push_back(*to);
				}
			}
		}

		let mut path = Vec::new();
		let mut at = target;
		while let Some(Some((from, step))) = parents.get(&at) {
			path.push(*step);
			at = *from;
		}

		path.reverse();
		path
	}
}

/// How far the walk of [`Graph::stranded`] has gone from one state.
#[derive(Clone, Copy)]
enum Mark {
	/// The state is on the walk.
	Open,
	/// Each walk from the state meets the goal.
	Shut,
}

/// The verdicts of one completion check, in the failures and the divergences
/// models.
#[derive(Debug, Clone, PartialEq)]
pub struct Completion {
	/// Whether no path stops short of the goal.
	pub failures: RefinementOutcome<Failure>,
	/// Whether no path spins short of the goal.
	pub divergences: RefinementOutcome<Trace>,
	/// The state at fault when a verdict is violated, which the witness of
	/// the verdict leaves out because each step of the process is hidden. It
	/// is `None` when no verdict is violated, or when no state holds the
	/// property.
	pub stranded: Option<Stranded>,
}

impl Completion {
	/// The verdicts of a completion that holds in both models, over every
	/// state.
	pub const HOLDS: Self = Self {
		failures: RefinementOutcome::Holds { complete: true },
		divergences: RefinementOutcome::Holds { complete: true },
		stranded: None,
	};

	/// Judges `process` against the spec of completion: `goal` happens, and
	/// no state can refuse it first. A violated verdict takes the state that
	/// `stranded` names.
	fn of(process: &Process, stranded: impl FnOnce() -> Option<Stranded>) -> Self {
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
		let verdicts = Self { failures, divergences, stranded: None };
		match verdicts.violated() {
			true => Self { stranded: stranded(), ..verdicts },
			false => verdicts,
		}
	}

	/// Whether a verdict is violated.
	fn violated(&self) -> bool {
		let failed = matches!(self.failures, RefinementOutcome::Violated(_));
		let diverged = matches!(self.divergences, RefinementOutcome::Violated(_));
		failed || diverged
	}
}

/// The state at which a violated completion stops or spins short of its goal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stranded {
	/// The index of the state in [`Graph::states`].
	pub state: usize,
	/// The `Debug` form of each step from the fresh model to the state. The
	/// first steps reach a state that holds the property, and the rest are
	/// steps that the check admits.
	pub path: Vec<String>,
}

#[cfg(test)]
mod tests {
	use core::sync::atomic::{AtomicUsize, Ordering};

	use super::*;

	/// The count of the steps that every drifting model takes across replays.
	static DRIFTING_STEPS: AtomicUsize = AtomicUsize::new(0);

	/// A step of [`Stepper`].
	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
	enum Turn {
		Up,
		Down,
	}

	/// A model whose each step moves its value to the value that `next` gives.
	struct Stepper {
		at: usize,
		next: fn(usize, Turn) -> usize,
	}

	impl Model for Stepper {
		type Step = Turn;
		type Reached = usize;
		type Facts = usize;

		fn steps() -> Vec<Turn> {
			Vec::from([Turn::Up, Turn::Down])
		}

		fn take(&mut self, turn: Turn) {
			self.at = (self.next)(self.at, turn);
		}

		fn facts(&self) -> usize {
			self.at
		}

		fn reached(&self) -> usize {
			self.at
		}
	}

	/// The count of the steps of every drifting model, this step included, so a
	/// replay of a path reaches other facts than the first run of the path.
	fn drift(_at: usize, _turn: Turn) -> usize {
		DRIFTING_STEPS.fetch_add(1, Ordering::Relaxed).saturating_add(1)
	}

	/// One more than `at` on each turn, up to three, so each replay of a path
	/// reaches the facts of its first run.
	fn count(at: usize, _turn: Turn) -> usize {
		at.saturating_add(1).min(3)
	}

	/// One more than `at` up to three, or one less down to zero.
	fn dial(at: usize, turn: Turn) -> usize {
		match turn {
			Turn::Up => at.saturating_add(1).min(3),
			Turn::Down => at.saturating_sub(1),
		}
	}

	/// The stranded state of the dial at `state`, after `path`.
	fn stranded(state: usize, path: &[Turn]) -> Option<Stranded> {
		let path = path.iter().map(|turn| format!("{turn:?}")).collect();
		Some(Stranded { state, path })
	}

	/// The search refuses a model whose replay of a path drifts.
	#[test]
	#[should_panic(expected = "the replay of the path to state 1 reaches other facts")]
	fn a_search_refuses_a_model_whose_replay_drifts() {
		Graph::search(|| Stepper { at: 0, next: drift }, 16);
	}

	/// The search reaches each state of a model whose replay holds.
	#[test]
	fn a_search_reaches_each_state_of_a_model_whose_replay_holds() {
		let graph = Graph::search(|| Stepper { at: 0, next: count }, 16);
		assert_eq!(graph.states(), [0, 1, 2, 3]);
	}

	/// A completion that stops short of its goal names the state at which it
	/// stops, after the steps that reach the state of the property.
	#[test]
	fn a_completion_that_stops_names_the_state_it_strands() {
		let graph = Graph::search(|| Stepper { at: 0, next: dial }, 16);
		let completion = graph.completion(|at| *at == 2, |_| false, |turn| turn == Turn::Down);
		let path = [Turn::Up, Turn::Up, Turn::Down, Turn::Down];
		assert_eq!(completion.stranded, stranded(0, &path));
	}

	/// A completion that spins short of its goal names the first state of the
	/// loop.
	#[test]
	fn a_completion_that_spins_names_the_state_it_strands() {
		let graph = Graph::search(|| Stepper { at: 0, next: dial }, 16);
		let completion = graph.completion(|at| *at == 0, |_| false, |_| true);
		let path = [Turn::Up, Turn::Up];
		assert_eq!(completion.stranded, stranded(2, &path));
	}
}
