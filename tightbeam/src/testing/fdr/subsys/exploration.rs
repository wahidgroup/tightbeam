//! The exploration subsystem of FDR.
//!
//! It holds the exploration engine and the functions of the FDR exploration
//! loop. They walk the state space of a process once per seed and check each
//! state they visit for divergence and deadlock. The module also adds to
//! [`Process`] the divergence of a state on a branch of the walk, and the
//! search of every reached state that decides its freedoms.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};

#[cfg(feature = "rayon")]
use core::ops::Range;

use crate::testing::fdr::config::FdrConfig;
use crate::testing::fdr::explorer::{ExplorationCore, ExplorationState, SeedResult, SeededRng};
use crate::testing::fdr::verdict::Trace;
use crate::testing::specs::csp::{Action, DivergentStates, Event, Process, State};

#[cfg(feature = "testing-fault")]
use crate::testing::fdr::config::{InjectedFaultRecord, WalkFaults};
#[cfg(feature = "testing-timing")]
use crate::testing::timing::TimingConstraints;

/// The most states that one walk takes from its queue.
///
/// A walk keeps each target of a nondeterministic event, so a cycle through
/// such events doubles the branches of the walk up to the depth bound. The
/// budget bounds the work and the memory of a walk at any depth.
const MAX_WALK_STATES: usize = 1 << 14;

/// The default exploration engine, which walks one process once per seed and
/// keeps the result of each seed.
pub struct DefaultExplorationEngine<'a> {
	/// The process under exploration.
	process: &'a Process,
	/// The FDR configuration of the exploration.
	config: Arc<FdrConfig>,
	/// The result of each seed.
	seed_results: Vec<(u64, SeedResult)>,
	/// The states that exploration visited, for statistics.
	visited_states: HashSet<State>,
	/// The count of branches pruned for timing violations across all seeds.
	timing_pruned: usize,
	/// The divergent states of the process, which the first walk computes and
	/// each later walk reads.
	divergent: OnceLock<DivergentStates>,
}

/// What the walk of one seed found.
struct SeedWalk {
	/// The result of the seed.
	result: SeedResult,
	/// The states that the walk visited.
	visited: HashSet<State>,
	/// The count of the branches that the walk pruned for timing violations.
	timing_pruned: usize,
}

impl<'a> DefaultExplorationEngine<'a> {
	/// Creates the engine of `process` under `config`, with an empty list of
	/// seed results and an empty set of visited states.
	pub fn new(process: &'a Process, config: Arc<FdrConfig>) -> Self {
		Self {
			process,
			config,
			seed_results: Vec::new(),
			visited_states: HashSet::new(),
			timing_pruned: 0,
			divergent: OnceLock::new(),
		}
	}

	/// A mutable view of the result of each seed that the engine recorded.
	pub fn seed_results_mut(&mut self) -> &mut Vec<(u64, SeedResult)> {
		&mut self.seed_results
	}

	/// A mutable view of the states that exploration visited.
	pub fn visited_states_mut(&mut self) -> &mut HashSet<State> {
		&mut self.visited_states
	}

	/// The divergent states of the process, which the first call computes.
	fn divergent(&self) -> &DivergentStates {
		self.divergent.get_or_init(|| self.process.divergent_states())
	}

	/// Adds the visited states and the timing prunes of `walk` to the engine,
	/// and returns the result of its seed.
	fn absorb(&mut self, walk: SeedWalk) -> SeedResult {
		self.visited_states.extend(walk.visited);
		self.timing_pruned += walk.timing_pruned;

		walk.result
	}

	/// Walks the schedule of `seed` through the process.
	fn walk(&self, seed: u64) -> SeedWalk {
		let mut visited = HashSet::new();
		let mut timing_pruned = 0usize;
		let result = self.walk_into(seed, &mut visited, &mut timing_pruned);

		SeedWalk { result, visited, timing_pruned }
	}

	/// The walk of `seed` under its own RNG schedule.
	///
	/// `visited` receives each state the seed visits. `timing_pruned` counts
	/// the branches dropped for deadline or path WCET violations, so the
	/// verdict reports the model-level timing violations exploration pruned.
	fn walk_into(&self, seed: u64, visited: &mut HashSet<State>, timing_pruned: &mut usize) -> SeedResult {
		let process = self.process;
		let config = &self.config;
		let mut rng = SeededRng::new(seed);
		let mut queue = VecDeque::new();

		queue.push_back(process.branch_at(process.initial));

		// The seed reports the longest trace that it reaches.
		let mut longest_trace = Vec::new();
		let mut failures = Vec::new();
		#[cfg(feature = "testing-fault")]
		let mut injected_faults: Vec<InjectedFaultRecord> = Vec::new();
		#[cfg(feature = "testing-fault")]
		let mut walk_faults = config.fault_model.as_ref().map(|model| WalkFaults::new(model, seed));

		let mut taken = 0usize;
		while let Some(state) = queue.pop_front() {
			taken += 1;
			if taken > MAX_WALK_STATES {
				#[cfg(feature = "testing-fault")]
				return SeedResult::CutShort(longest_trace, failures, injected_faults);
				#[cfg(not(feature = "testing-fault"))]
				return SeedResult::CutShort(longest_trace, failures);
			}

			visited.insert(state.process_state());

			// A state from which a run of hidden events reaches a cycle of
			// hidden events diverges, so the seed ends with a divergence.
			if let Some(run) = process.divergence_at(self.divergent(), &state) {
				#[cfg(feature = "testing-fault")]
				return SeedResult::Divergence(state.trace().to_vec(), state.process_state(), run, injected_faults);
				#[cfg(not(feature = "testing-fault"))]
				return SeedResult::Divergence(state.trace().to_vec(), state.process_state(), run);
			}

			// Exploration cuts a trace off at the maximum depth. An unstable
			// state at the bound takes its hidden steps, so the walk reaches
			// the failure behind them.
			if state.trace().len() >= config.max_depth {
				if state.trace().len() > longest_trace.len() {
					longest_trace = state.trace().to_vec();
				}

				// A stable or accepting cut-off state records its refusals as a
				// failure, and the walk ends there.
				if let Some(refusals) = self.compute_refusals(process, state.process_state()) {
					failures.push((state.trace().to_vec(), refusals));
					continue;
				}
			}

			// A run of hidden events past the limit is a divergence.
			if state.current_run().len() > config.max_internal_run {
				let run = state.current_run().to_vec();
				#[cfg(feature = "testing-fault")]
				return SeedResult::Divergence(state.trace().to_vec(), state.process_state(), run, injected_faults);
				#[cfg(not(feature = "testing-fault"))]
				return SeedResult::Divergence(state.trace().to_vec(), state.process_state(), run);
			}

			// An accepting state can end the trace successfully, and the walk
			// goes on through each action it enables.
			let accepting = process.is_terminal(state.process_state());
			if accepting && state.trace().len() > longest_trace.len() {
				longest_trace = state.trace().to_vec();
			}

			let mut actions = process.actions_at(&state);
			if actions.is_empty() && !accepting {
				// A state that can neither terminate nor act is a deadlock.
				#[cfg(feature = "testing-fault")]
				return SeedResult::Deadlock(state.trace().to_vec(), state.process_state(), injected_faults);
				#[cfg(not(feature = "testing-fault"))]
				return SeedResult::Deadlock(state.trace().to_vec(), state.process_state());
			}

			// A stable or accepting state records its refusals before it takes
			// an action.
			if let Some(refusals) = self.compute_refusals(process, state.process_state()) {
				failures.push((state.trace().to_vec(), refusals));
			}

			// A state at the bound takes its hidden steps alone, as
			// `Action::keeps_within` decides, and a state left with no step
			// ends the walk.
			actions.retain(|action| action.keeps_within(state.trace(), config.max_depth));
			if actions.is_empty() {
				continue;
			}

			// An injected fault fails the chosen event, and the walk selects
			// again from the enabled actions that remain. When the faults leave
			// no usable action, an accepting state ends the walk there, as it
			// can terminate, and any other state is a fault-induced deadlock
			// (recovery failure).
			#[cfg(feature = "testing-fault")]
			let action = {
				let mut candidates: Vec<&Action> = actions.iter().collect();
				loop {
					let candidate =
						Self::select_action_helper_from(&mut rng, process, state.process_state(), &candidates);
					let faults = walk_faults.as_mut();
					let fault = faults.and_then(|faults| faults.draw(process, state.process_state(), &candidate.event));

					let Some(fault_record) = fault else {
						break Some(candidate);
					};

					injected_faults.push(fault_record);
					candidates.retain(|a| a.event != candidate.event);

					let stuck = candidates.is_empty();
					if stuck && accepting {
						break None;
					}
					if stuck {
						return SeedResult::Deadlock(state.trace().to_vec(), state.process_state(), injected_faults);
					}
				}
			};
			#[cfg(feature = "testing-fault")]
			let action = match action {
				Some(action) => action,
				None => continue,
			};
			#[cfg(not(feature = "testing-fault"))]
			let action = Self::select_action_helper(&mut rng, process, state.process_state(), &actions);

			Self::execute_transition_helper(process, &state, action, &mut queue, timing_pruned);
		}

		// The seed succeeds with its longest trace and its collected failures.
		#[cfg(feature = "testing-fault")]
		{
			SeedResult::Success(longest_trace, failures, injected_faults)
		}
		#[cfg(not(feature = "testing-fault"))]
		{
			SeedResult::Success(longest_trace, failures)
		}
	}
}

impl<'a> ExplorationCore for DefaultExplorationEngine<'a> {
	type ForProcess<'p> = DefaultExplorationEngine<'p>;

	fn for_process<'p>(&self, process: &'p Process) -> DefaultExplorationEngine<'p> {
		let config = Arc::clone(&self.config);
		DefaultExplorationEngine::new(process, config)
	}

	fn process(&self) -> &Process {
		self.process
	}

	fn config(&self) -> &FdrConfig {
		&self.config
	}

	fn explore_seed(&mut self, seed: u64) -> SeedResult {
		let walk = self.walk(seed);
		self.absorb(walk)
	}

	/// Walks the seeds in parallel on the `rayon` pool, then adds what each
	/// walk found to the engine and records its result, in seed order.
	#[cfg(feature = "rayon")]
	fn explore_seeds(&mut self, seeds: Range<u64>) -> &[(u64, SeedResult)] {
		use rayon::prelude::*;

		let engine = &*self;
		let walks: Vec<(u64, SeedWalk)> = seeds.into_par_iter().map(|seed| (seed, engine.walk(seed))).collect();
		let start = self.seed_results.len();
		for (seed, walk) in walks {
			let result = self.absorb(walk);
			self.seed_results.push((seed, result));
		}

		self.seed_results.get(start..).unwrap_or_default()
	}

	fn traces(&self) -> Vec<Trace> {
		self.seed_results
			.iter()
			.filter_map(|(_, result)| match result {
				#[cfg(feature = "testing-fault")]
				SeedResult::Success(trace, _failures, _faults) => Some(trace.clone()),
				#[cfg(not(feature = "testing-fault"))]
				SeedResult::Success(trace, _failures) => Some(trace.clone()),
				_ => None,
			})
			.collect()
	}

	fn visited_states(&self) -> &HashSet<State> {
		&self.visited_states
	}

	fn timing_pruned(&self) -> usize {
		self.timing_pruned
	}

	fn add_seed_result(&mut self, seed: u64, result: SeedResult) {
		self.seed_results.push((seed, result));
	}

	fn seed_results(&self) -> &[(u64, SeedResult)] {
		&self.seed_results
	}
}

impl<'a> DefaultExplorationEngine<'a> {
	/// Selects the action that exploration takes from `actions`, with the RNG
	/// wherever more than one action is enabled.
	#[cfg(not(feature = "testing-fault"))]
	fn select_action_helper<'b>(
		rng: &mut SeededRng,
		process: &'b Process,
		process_state: State,
		actions: &'b (impl AsRef<[Action]> + ?Sized),
	) -> &'b Action {
		let actions = actions.as_ref();
		if process.choice.contains(&process_state) {
			// A nondeterministic choice point selects with the RNG.
			rng.choose(actions).unwrap_or(&actions[0])
		} else if actions.len() == 1 {
			// A state with one action takes it.
			&actions[0]
		} else {
			// An unmarked state with more than one action uses the RNG too.
			rng.choose(actions).unwrap_or(&actions[0])
		}
	}

	/// Selects the action that exploration takes from `actions`, under
	/// `testing-fault`.
	///
	/// It applies the policy of `select_action_helper` to the candidates left
	/// after each injected fault removes the event it fails.
	#[cfg(feature = "testing-fault")]
	fn select_action_helper_from<'b>(
		rng: &mut SeededRng,
		process: &Process,
		process_state: State,
		actions: &[&'b Action],
	) -> &'b Action {
		if actions.len() > 1 || process.choice.contains(&process_state) {
			rng.choose(actions).copied().unwrap_or(actions[0])
		} else {
			actions[0]
		}
	}

	/// Executes a transition and queues the next states.
	///
	/// It drops each branch that violates a deadline or path WCET constraint
	/// and counts the drop in `timing_pruned`, so the verdict records that a
	/// path violated timing.
	fn execute_transition_helper(
		process: &Process,
		state: &ExplorationState,
		action: &Action,
		queue: &mut VecDeque<ExplorationState>,
		#[cfg_attr(
			not(feature = "testing-timing"),
			expect(unused_variables, reason = "only the timing checks prune a branch")
		)]
		timing_pruned: &mut usize,
	) {
		for (mut next_exploration, next_state) in process.branches(state, &action.event) {
			if action.is_hidden() {
				// A hidden (τ) transition extends the run of hidden events.
				next_exploration.record_hidden(action.event, next_state);
			} else {
				// An observable transition extends the trace and ends the run
				// of hidden events.
				next_exploration.record_observable(action.event, next_state);

				// The timing constraints charge the WCET of the event to the
				// elapsed time and the clocks of the branch.
				#[cfg(feature = "testing-timing")]
				{
					if let Some(ref constraints) = process.timing_constraints {
						let wcet = constraints.wcet_of(&action.event);
						next_exploration.update_timing(&action.event, wcet);
						next_exploration.update_clocks(wcet);

						// The deadline and path WCET checks run before the
						// branch joins the queue.
						if Self::check_timing_violations(&next_exploration, constraints) {
							// A timing violation prunes this branch.
							*timing_pruned += 1;
							continue;
						}
					}
				}
			}

			queue.push_back(next_exploration);
		}
	}

	/// Whether `state` violates the timing constraints.
	#[cfg(feature = "testing-timing")]
	fn check_timing_violations(state: &ExplorationState, constraints: &TimingConstraints) -> bool {
		constraints.violated_by(state.trace(), state.elapsed_time(), state.event_times())
	}
}

/// What a search of every state that a process reaches finds against its
/// freedoms.
pub(crate) struct ReachedFreedom {
	/// A trace to a state that can neither terminate nor act, with that state.
	pub(crate) deadlock: Option<(Trace, State)>,
	/// The hidden events of a run by which a reached state diverges.
	pub(crate) divergence: Option<Vec<Event>>,
}

impl Process {
	/// Searches every state that this process reaches for a deadlock and a
	/// hidden cycle, or returns `None` when its timing constraints make the
	/// reached states depend on the history of each run.
	///
	/// - Without timing constraints no event takes time, so every clock stays at zero, one visit of
	///   each state covers every run, and the answer is exact.
	/// - The search holds one parent per state and no trace, so its memory follows the states.
	pub(crate) fn reached_freedom(&self) -> Option<ReachedFreedom> {
		#[cfg(feature = "testing-timing")]
		if self.timing_constraints.is_some() {
			return None;
		}

		let divergent = self.divergent_states();
		let mut parents: HashMap<State, Option<(State, Action)>> = HashMap::from([(self.initial, None)]);
		let mut queue = VecDeque::from([self.initial]);
		let mut found = ReachedFreedom { deadlock: None, divergence: None };

		while let Some(state) = queue.pop_front() {
			let branch = self.branch_at(state);
			found.divergence = found.divergence.or_else(|| self.divergence_at(&divergent, &branch));

			let actions = self.actions_at(&branch);
			if actions.is_empty() && !self.is_terminal(state) {
				found.deadlock = found.deadlock.or_else(|| Some((Self::trace_to(&parents, state), state)));
			}

			for action in actions {
				for (_, to) in self.branches(&branch, &action.event) {
					if let Entry::Vacant(unseen) = parents.entry(to) {
						unseen.insert(Some((state, action.clone())));
						queue.push_back(to);
					}
				}
			}
		}

		Some(found)
	}

	/// The observable events of the path that `parents` records to `state`.
	fn trace_to(parents: &HashMap<State, Option<(State, Action)>>, state: State) -> Trace {
		let parent = |state: &State| parents.get(state).and_then(Option::as_ref);
		let steps = core::iter::successors(parent(&state), |(before, _)| parent(before));
		let observable = steps.filter(|(_, action)| action.is_observable());
		let mut trace: Trace = observable.map(|(_, action)| action.event).collect();
		trace.reverse();
		trace
	}

	/// The branch at `state`, with each clock that this process names at
	/// zero.
	fn branch_at(&self, state: State) -> ExplorationState {
		#[cfg_attr(
			not(feature = "testing-timing"),
			expect(unused_mut, reason = "only a timed run starts clocks")
		)]
		let mut branch = ExplorationState::initial(state);
		#[cfg(feature = "testing-timing")]
		{
			let clocks: Vec<String> = self.initial_clocks().into_keys().collect();
			branch.reset_clocks(clocks);
		}

		branch
	}

	/// The actions that `branch` enables. A timed action is enabled when one
	/// of its edges has no guard or a guard that the clocks of the branch
	/// satisfy.
	fn actions_at(&self, branch: &ExplorationState) -> Vec<Action> {
		#[cfg(feature = "testing-timing")]
		{
			self.enabled_under(branch.process_state(), branch.clock_values())
		}
		#[cfg(not(feature = "testing-timing"))]
		{
			self.enabled(branch.process_state())
		}
	}

	/// The branches that `event` takes from `branch`, one per edge that its
	/// clocks allow, each with the clocks that the edge resets, beside the
	/// target state. The caller records the event.
	fn branches(&self, branch: &ExplorationState, event: &Event) -> Vec<(ExplorationState, State)> {
		#[cfg(feature = "testing-timing")]
		{
			let successors = self.successors(branch.process_state(), event, branch.clock_values());
			let branches = successors.map(|successor| {
				let mut next = branch.branch();
				next.reset_clocks(successor.resets);
				(next, successor.to)
			});
			branches.collect()
		}
		#[cfg(not(feature = "testing-timing"))]
		{
			let targets = self.step(branch.process_state(), event);
			targets.into_iter().map(|to| (branch.branch(), to)).collect()
		}
	}

	/// The hidden events of a run by which `branch` can diverge from its
	/// state, or `None` when it cannot, where `divergent` holds the divergent
	/// states of this process.
	///
	/// [`Process::divergent_states`] decides a process with no timed
	/// transition. A guard can block a hidden edge, so the clocks of `branch`
	/// decide a timed process, through `Process::divergence_under`.
	fn divergence_at(&self, divergent: &DivergentStates, branch: &ExplorationState) -> Option<Vec<Event>> {
		if !divergent.contains(branch.process_state()) {
			return None;
		}

		#[cfg(feature = "testing-timing")]
		if self.has_timed_transitions() {
			return self.divergence_under(branch.process_state(), branch.clock_values());
		}

		divergent.witness(branch.process_state())
	}
}

#[cfg(test)]
mod tests {
	use std::collections::HashSet;
	use std::sync::Arc;

	use super::DefaultExplorationEngine;
	use crate::testing::fdr::config::FdrConfig;
	use crate::testing::fdr::explorer::{ExplorationCore, SeedResult};
	use crate::testing::fdr::verdict::Failure;
	use crate::testing::fixtures::TestProcess;
	use crate::testing::specs::csp::{Event, Process, State};

	/// A fixture that builds the process of a row.
	type Fixture = fn() -> Process;

	/// A check of how a seed ended.
	type Ending = fn(&SeedResult) -> bool;

	/// A process whose hidden `t` sits between `a` and `c`, so `S1` enables a
	/// hidden event and `S2` is stable though a hidden event reached it.
	fn hiding() -> Process {
		TestProcess {
			observable: &["a", "c"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S1", "t", "S2"), ("S2", "c", "S3")],
			terminal: &["S3"],
			..TestProcess::of("Hiding", "S0")
		}
		.build()
	}

	/// The process of `hiding` with `c` at `S1` as well, so `S1` enables a
	/// hidden and an observable event, and `t` leads to the accepting `S2`.
	fn hiding_beside_c() -> Process {
		TestProcess {
			observable: &["a", "c"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S1", "t", "S2"), ("S1", "c", "S3")],
			terminal: &["S2", "S3"],
			..TestProcess::of("HidingBesideC", "S0")
		}
		.build()
	}

	/// A process whose `a` leads from `S0` to `S1`, which can neither terminate
	/// nor act.
	fn stuck_after_a() -> Process {
		TestProcess {
			observable: &["a"],
			transitions: &[("S0", "a", "S1")],
			..TestProcess::of("StuckAfterA", "S0")
		}
		.build()
	}

	/// The result of seed 0 of `process` under `config`.
	fn result_of(process: &Process, config: FdrConfig) -> SeedResult {
		let mut engine = DefaultExplorationEngine::new(process, Arc::new(config));
		engine.explore_seed(0)
	}

	/// The failures that seed 0 of `process` under `config` records, a seed
	/// that runs to its end.
	fn failures_of(process: &Process, config: FdrConfig) -> Vec<Failure> {
		match result_of(process, config) {
			#[cfg(feature = "testing-fault")]
			SeedResult::Success(_trace, failures, _faults) => failures,
			#[cfg(not(feature = "testing-fault"))]
			SeedResult::Success(_trace, failures) => failures,
			ended => panic!("seed 0 ended in {ended:?}"),
		}
	}

	// The walk records a failure at each stable state it reaches, within
	// `max_depth` observable events.
	crate::tb_cases! {
		fn the_walk_records_the_failures((process, config, failures): (Fixture, FdrConfig, Vec<Failure>)) {
			let recorded = failures_of(&process(), config);
			assert_eq!(recorded, failures);
		}

		cases {
			/// `S1` enables `t`, and `S2` is stable.
			at_each_stable_state => (
				hiding,
				FdrConfig::default(),
				vec![
					(vec![], HashSet::from([Event("c")])),
					(vec![Event("a")], HashSet::from([Event("a")])),
					(vec![Event("a"), Event("c")], HashSet::from([Event("a"), Event("c")])),
				],
			),
			/// `S1` takes the hidden `t` at the bound to the stable `S2`.
			behind_a_hidden_step_at_max_depth => (
				hiding,
				FdrConfig { max_depth: 1, ..Default::default() },
				vec![(vec![], HashSet::from([Event("c")])), (vec![Event("a")], HashSet::from([Event("a")]))],
			),
			/// `S1` lies at the bound, so it takes `t` and leaves `c`.
			with_no_observable_step_past_max_depth => (
				hiding_beside_c,
				FdrConfig { max_depth: 1, ..Default::default() },
				vec![
					(vec![], HashSet::from([Event("c")])),
					(vec![Event("a")], HashSet::from([Event("a"), Event("c")])),
				],
			),
			/// Seed 0 takes the observable action of `e`.
			along_the_alphabet_of_its_action => (
				TestProcess::e_in_both_alphabets,
				FdrConfig::default(),
				vec![(vec![Event("e")], HashSet::from([Event("e")]))],
			),
		}
	}

	// A seed ends in a deadlock at a state that can neither terminate nor act,
	// in a divergence on a hidden cycle, and in success at an accepting state.
	crate::tb_cases! {
		fn a_seed_ends((process, ended): (Fixture, Ending)) {
			let result = result_of(&process(), FdrConfig::default());
			assert!(ended(&result));
		}

		cases {
			in_a_deadlock_at_a_stuck_state => (
				stuck_after_a,
				|result| matches!(result, SeedResult::Deadlock(_, State("S1"), ..)),
			),
			in_a_divergence_on_a_hidden_cycle => (
				TestProcess::spinning_after_a,
				|result| matches!(result, SeedResult::Divergence(_, State("S1"), ..)),
			),
			in_success_at_an_accepting_state => (
				hiding,
				|result| matches!(result, SeedResult::Success(trace, ..) if *trace == [Event("a"), Event("c")]),
			),
		}
	}

	// These tests cover the faults that a walk injects.
	#[cfg(feature = "testing-fault")]
	mod faults {
		use super::{result_of, FdrConfig, SeedResult};
		use crate::basis_points::BasisPoints;
		use crate::testing::fault::{ProcessEvent, ProcessState};
		use crate::testing::fdr::verdict::Trace;
		use crate::testing::fdr::{FaultModel, InjectionStrategy};
		use crate::testing::specs::csp::{Event, Process};
		use crate::testing::TestResult;
		use crate::urn::Urn;
		use crate::TightBeamError;

		const PING: Urn<'static> = crate::urn!("test", "event:exploration-faults/ping");
		const PONG: Urn<'static> = crate::urn!("test", "event:exploration-faults/pong");

		// A beacon that pings and takes a pong, over and over, so a walk
		// visits `Idle` once per round.
		crate::tb_process_spec! {
			pub Beacon,
			events { observable { PING, PONG } hidden { } }
			states {
				Idle => { PING => Busy },
				Busy => { PONG => Idle }
			}
		}

		// The beacon, which can also stop while it is idle.
		crate::tb_process_spec! {
			pub DockedBeacon,
			events { observable { PING, PONG } hidden { } }
			states {
				Idle => { PING => Busy },
				Busy => { PONG => Idle }
			}
			terminal { Idle }
		}

		crate::tb_gen_process_types!(Beacon, Idle);
		crate::tb_gen_process_types!(DockedBeacon, Idle);

		/// The result of seed 0 of `process` under `model`, with a fault on
		/// `event` in `state` at `probability`.
		fn walk_of<S, E>(process: &Process, point: (S, E), model: FaultModel, probability: BasisPoints) -> SeedResult
		where
			S: ProcessState,
			E: ProcessEvent,
		{
			let closed = || TightBeamError::ChannelClosed;
			let (state, event) = point;
			let model = model.with_fault(state, event, closed, probability);
			let config = FdrConfig { fault_model: Some(model), ..FdrConfig::default() };

			result_of(process, config)
		}

		/// The result of seed 0 of `Beacon` under `model`, with a fault on
		/// `PING` in `Idle` at `probability`.
		fn walk_under(model: FaultModel, probability: BasisPoints) -> SeedResult {
			let process = Beacon::process().expect("the beacon builds");
			let point = (beacon::States::Idle, beacon::Event(PING));
			walk_of(&process, point, model, probability)
		}

		/// The trace of a walk that a fault ended in a deadlock, or `None`.
		fn deadlock_trace(result: SeedResult) -> Option<Trace> {
			match result {
				SeedResult::Deadlock(trace, _state, _faults) => Some(trace),
				_ => None,
			}
		}

		/// The deterministic strategy at 30% injects at visit 4 of `Idle`, so
		/// the walk deadlocks after three rounds.
		#[test]
		fn the_deterministic_strategy_injects_at_the_counted_visits_of_a_walk() {
			let model = FaultModel::from(InjectionStrategy::Deterministic);

			let trace = deadlock_trace(walk_under(model, crate::bps!(3000)));
			let rounds = [Event::from(PING), Event::from(PONG)].repeat(3);
			assert_eq!(trace, Some(rounds));
		}

		// The seed of the model decides the random injections of a walk at 50%:
		// seed 1 deadlocks after four rounds, and seed 2 at once.
		crate::tb_cases! {
			fn the_seed_of_the_model_decides_the_random_injections_of_a_walk((seed, rounds): (u64, usize)) {
				let model = FaultModel::from(InjectionStrategy::Random).with_seed(seed);

				let trace = deadlock_trace(walk_under(model, crate::bps!(5000)));
				let round = [Event::from(PING), Event::from(PONG)];
				assert_eq!(trace, Some(round.repeat(rounds)));
			}

			cases {
				seed_1 => (1, 4),
				seed_2 => (2, 0),
			}
		}

		/// A fault on every action of an accepting state ends the walk there in
		/// success.
		#[test]
		fn a_fault_on_every_action_of_an_accepting_state_ends_the_walk_there() -> TestResult {
			let process = DockedBeacon::process()?;

			let point = (docked_beacon::States::Idle, docked_beacon::Event(PING));
			let result = walk_of(&process, point, FaultModel::default(), crate::bps!(10000));
			assert!(matches!(result, SeedResult::Success(trace, ..) if trace.is_empty()));
			Ok(())
		}
	}

	/// A subject with timing constraints takes no search of its reached
	/// states, because they depend on the history of each run.
	#[cfg(feature = "testing-timing")]
	#[test]
	fn a_subject_with_timing_constraints_takes_no_reached_state_search() {
		let process = TestProcess::timed("Bounded", &[("a", 1)]);
		assert!(process.reached_freedom().is_none());
	}
}
