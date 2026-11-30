//! The FDR refinement checking subsystem.
//!
//! [`DefaultRefinementChecker`] implements [`RefinementChecker`] for trace,
//! failures, and divergence refinement.

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use crate::clock::{Clock, MonotonicInstant, SystemClock};
use crate::testing::fdr::config::FdrConfig;
use crate::testing::fdr::explorer::{CacheKey, MemoizationCache, RefinementChecker, RefinementOutcome};
use crate::testing::fdr::verdict::{Failure, Trace};
use crate::testing::specs::csp::{Action, Event, Process, State};

/// What a check makes of one pair that the product search reaches.
enum PairVerdict<V> {
	/// The pair satisfies the relation, and the search goes on from it.
	Continue,
	/// The spec allows every behaviour past this pair.
	Prune,
	/// The pair breaks the relation, with what its witness holds beside the
	/// trace.
	Violated(V),
}

/// The traces of a product search, each as its last event and the trace before
/// it, so the search holds one entry per step and no copy of a trace.
#[derive(Default)]
struct TraceArena {
	/// The trace before and the last event of each trace after the empty one.
	nodes: Vec<(TraceId, Event)>,
}

/// A trace of a [`TraceArena`]: the empty one, or the node at an index.
#[derive(Clone, Copy, Default)]
struct TraceId(Option<usize>);

impl TraceArena {
	/// The trace that `event` extends `before` to.
	fn extend(&mut self, before: TraceId, event: Event) -> TraceId {
		self.nodes.push((before, event));
		TraceId(self.nodes.len().checked_sub(1))
	}

	/// The events of `trace`, first event first.
	fn events(&self, trace: TraceId) -> Trace {
		let node = |id: TraceId| id.0.and_then(|index| self.nodes.get(index));
		let mut events: Trace = core::iter::successors(node(trace), |(before, _)| node(*before))
			.map(|(_, event)| *event)
			.collect();
		events.reverse();
		events
	}
}

/// What the product search makes of an implementation event that the spec does
/// not observe.
#[derive(Clone, Copy)]
enum Unmodelled {
	/// The event hides, as the projection of the traces model does.
	Hidden,
	/// The spec cannot take the event, so no spec state follows it.
	Refused,
}

/// A spec under normalization, which pairs a trace with every spec state that
/// the trace can reach (Roscoe 2010, §16.1).
struct Normalized<'s> {
	spec: &'s Process,
}

impl Normalized<'_> {
	/// Whether the spec observes `event`.
	fn observes(&self, event: Event) -> bool {
		self.spec.observable.contains(&event)
	}

	/// The spec states before the first event.
	fn initial(&self) -> Vec<State> {
		self.closed(vec![self.spec.initial])
	}

	/// The spec states after `event`, from the states `before` it. An event
	/// that the spec does not observe reaches none.
	fn after(&self, before: &[State], event: Event) -> Vec<State> {
		if !self.observes(event) {
			return Vec::new();
		}

		let stepped = before.iter().flat_map(|state| self.spec.step(*state, &event));
		self.closed(stepped.collect())
	}

	/// `states` with every state that hidden steps reach from them, sorted and
	/// without repeats, so one set has one form.
	fn closed(&self, states: Vec<State>) -> Vec<State> {
		let mut closed = self.spec.tau_closure(states);
		closed.sort_unstable();
		closed.dedup();
		closed
	}
}

/// The time budget of one search, measured from its start instant.
struct TimeoutChecker {
	start: MonotonicInstant,
	timeout: Duration,
}

impl TimeoutChecker {
	fn new(timeout_ms: u64) -> Self {
		Self { start: SystemClock.monotonic(), timeout: Duration::from_millis(timeout_ms) }
	}

	fn is_expired(&self) -> bool {
		let elapsed = SystemClock.monotonic().saturating_duration_since(self.start);
		elapsed >= self.timeout
	}
}

/// The default [`RefinementChecker`], which explores a [`Process`]
/// breadth-first.
///
/// - Each refinement check searches the product of the implementation and the normalized spec, so it
///   decides the relation on finite processes with no depth bound.
/// - A check reads the untimed processes: a timed transition is a step whatever the clocks read, as
///   [`Process::step`] takes it.
/// - Each computation of a set reads the traces up to its depth bound.
/// - A check or a computation that meets its time budget or a resource limit answers as incomplete.
pub struct DefaultRefinementChecker<'a, M>
where
	M: MemoizationCache,
{
	/// The search configuration, which sets the timeout.
	config: Arc<FdrConfig>,
	/// The process under verification.
	process: &'a Process,
	/// The shared memoization cache for computed traces, failures, and
	/// divergences.
	cache: Rc<RefCell<M>>,
}

impl<'a, M> DefaultRefinementChecker<'a, M>
where
	M: MemoizationCache,
{
	/// Creates a refinement checker over `process` that shares `cache`.
	pub fn new(process: &'a Process, config: Arc<FdrConfig>, cache: Rc<RefCell<M>>) -> Self {
		Self { config, process, cache }
	}

	/// Returns the search configuration.
	pub fn config(&self) -> &FdrConfig {
		&self.config
	}

	/// Returns the process under verification.
	pub fn process(&self) -> &Process {
		self.process
	}

	/// Returns [`RefinementChecker::MAX_TRACES`] for this checker type.
	fn max_traces() -> usize {
		<Self as RefinementChecker>::MAX_TRACES
	}

	fn max_queue_size() -> usize {
		<Self as RefinementChecker>::MAX_QUEUE_SIZE
	}

	fn max_visited() -> usize {
		<Self as RefinementChecker>::MAX_VISITED
	}

	/// Returns whether the queue or the visited set has reached its bound.
	fn at_a_limit(queue_len: usize, visited_len: usize) -> bool {
		queue_len >= Self::max_queue_size() || visited_len >= Self::max_visited()
	}

	/// Returns whether the queue, the visited set, or the trace set has reached
	/// its bound.
	fn check_limits(queue_len: usize, visited_len: usize, traces_count: usize) -> bool {
		Self::at_a_limit(queue_len, visited_len) || traces_count >= Self::max_traces()
	}

	/// Applies one step to a trace. A hidden step leaves the trace as it is,
	/// and an observable step extends it by its event.
	fn process_transition(trace: Trace, action: &Action) -> Trace {
		if action.is_hidden() {
			trace
		} else {
			let mut new_trace = trace;
			new_trace.push(action.event);
			new_trace
		}
	}

	/// A breadth-first traversal with a per-state callback, which the failure
	/// and divergence computations run on.
	///
	/// - `on_state` runs once at each pair of state and trace that the traversal reaches.
	/// - A state takes each step that [`Action::keeps_within`] admits, so the
	///   traversal visits a state whose trace holds `max_depth` events, and
	///   that state takes its hidden steps alone. The traversal therefore
	///   covers each trace of at most `max_depth` events.
	/// - The returned `bool` is `true` when the traversal ran to exhaustion,
	///   and `false` when the queue limit, the visited limit, or the timeout
	///   cut it.
	fn bfs_with_callbacks<T, FState>(
		&self,
		process: &Process,
		max_depth: usize,
		mut data: T,
		mut on_state: FState,
	) -> (T, bool)
	where
		FState: FnMut(&mut T, State, &Trace),
	{
		let timeout_checker = TimeoutChecker::new(self.config.timeout_ms);
		let mut queue = VecDeque::new();
		let mut visited = HashSet::new();
		let mut complete = true;
		queue.push_back((process.initial, Vec::new()));

		while let Some((state, trace)) = queue.pop_front() {
			if Self::at_a_limit(queue.len(), visited.len()) || timeout_checker.is_expired() {
				complete = false;
				break;
			}

			let visit_key = (state, trace.clone());
			if visited.contains(&visit_key) {
				continue;
			}
			visited.insert(visit_key);

			on_state(&mut data, state, &trace);

			// A hidden step keeps the trace's length, so a state at the bound
			// takes it.
			for action in process.enabled(state) {
				if !action.keeps_within(&trace, max_depth) {
					continue;
				}

				for next_state in process.step(state, &action.event) {
					let next_trace = Self::process_transition(trace.clone(), &action);
					queue.push_back((next_state, next_trace));
				}
			}
		}

		(data, complete)
	}

	/// Searches the product of `impl_process` with the normalized `spec`, and
	/// asks `judge` about each pair of an implementation state with every spec
	/// state that its trace can reach.
	///
	/// - The search visits each pair once, so it ends on finite processes whatever their trace lengths.
	/// - A hidden step goes to the front of the queue, so the search finds each pair by a shortest trace.
	/// - A violation comes with that trace, and the search holds when it reaches every pair.
	/// - A timeout or the visited limit leaves it inconclusive. The queue holds at most the steps of the
	///   visited pairs.
	fn search_product<V>(
		&self,
		spec: &Normalized<'_>,
		impl_process: &Process,
		unmodelled: Unmodelled,
		mut judge: impl FnMut(State, &[State]) -> PairVerdict<V>,
	) -> RefinementOutcome<(Trace, V)> {
		let timeout_checker = TimeoutChecker::new(self.config.timeout_ms);
		let mut traces = TraceArena::default();
		let mut queue = VecDeque::new();
		let mut visited = HashSet::new();

		queue.push_back((impl_process.initial, spec.initial(), TraceId::default()));

		while let Some((state, allowed, trace)) = queue.pop_front() {
			if !visited.insert((state, allowed.clone())) {
				continue;
			}
			if visited.len() >= Self::max_visited() || timeout_checker.is_expired() {
				return RefinementOutcome::Inconclusive;
			}

			match judge(state, &allowed) {
				PairVerdict::Continue => {}
				PairVerdict::Prune => continue,
				PairVerdict::Violated(witness) => return RefinementOutcome::Violated((traces.events(trace), witness)),
			}

			for action in impl_process.enabled(state) {
				let unobserved = matches!(unmodelled, Unmodelled::Hidden) && !spec.observes(action.event);
				let hidden = action.is_hidden() || unobserved;
				let next_allowed = match hidden {
					true => allowed.clone(),
					false => spec.after(&allowed, action.event),
				};
				for next_state in impl_process.step(state, &action.event) {
					if visited.contains(&(next_state, next_allowed.clone())) {
						continue;
					}

					match hidden {
						true => queue.push_front((next_state, next_allowed.clone(), trace)),
						false => {
							let next_trace = traces.extend(trace, action.event);
							queue.push_back((next_state, next_allowed.clone(), next_trace));
						}
					}
				}
			}
		}

		RefinementOutcome::Holds { complete: true }
	}
}

impl<'a, M> RefinementChecker for DefaultRefinementChecker<'a, M>
where
	M: MemoizationCache,
{
	/// Checks trace refinement, where spec ⊑ impl means traces(impl) ⊆
	/// traces(spec).
	///
	/// - An event outside the observable alphabet of the spec hides, as [`Process::project`] explains.
	/// - The witness is a shortest projected trace that the spec cannot perform.
	///
	/// Reference: Roscoe (1998, 2010)
	fn check_trace_refinement(&mut self, spec: &Process, impl_process: &Process) -> RefinementOutcome<Trace> {
		let normalized = Normalized { spec };
		let outcome = self.search_product(&normalized, impl_process, Unmodelled::Hidden, |_, allowed| {
			match allowed.is_empty() {
				true => PairVerdict::Violated(()),
				false => PairVerdict::Continue,
			}
		});

		outcome.map(|(trace, ())| trace)
	}

	/// Checks failures refinement, where spec ⊑ impl means failures(impl) ⊆
	/// failures(spec), in the stable failures model.
	///
	/// - Each trace of the implementation is a trace of the spec, so a trace that the spec lacks is a
	///   violation with an empty refusal set.
	/// - For each impl failure (trace, refusal), a spec state after that trace refuses that set. Both
	///   refusals are over the observable events of both processes.
	///
	/// Reference: Roscoe (1998, 2010)
	fn check_failures_refinement(&mut self, spec: &Process, impl_process: &Process) -> RefinementOutcome<Failure> {
		let normalized = Normalized { spec };
		let alphabet: HashSet<Event> = spec.observable.union(&impl_process.observable).copied().collect();
		self.search_product(&normalized, impl_process, Unmodelled::Refused, |state, allowed| {
			if allowed.is_empty() {
				return PairVerdict::Violated(HashSet::new());
			}

			let Some(refused) = impl_process.failure_refusals_over(state, &alphabet) else {
				return PairVerdict::Continue;
			};

			let mut spec_refusals = allowed.iter().filter_map(|state| spec.failure_refusals_over(*state, &alphabet));
			match spec_refusals.any(|spec_refusal| refused.is_subset(&spec_refusal)) {
				true => PairVerdict::Continue,
				false => PairVerdict::Violated(refused),
			}
		})
	}

	/// Checks divergence refinement, where spec ⊑ impl means
	/// divergences(impl) ⊆ divergences(spec).
	///
	/// A divergence after a trace makes each extension of that trace a
	/// divergence (axiom D1), so the search stops where the spec can diverge.
	///
	/// Reference: Roscoe (1998, 2010)
	fn check_divergence_refinement(&mut self, spec: &Process, impl_process: &Process) -> RefinementOutcome<Trace> {
		let normalized = Normalized { spec };
		let spec_divergent = spec.divergent_states();
		let impl_divergent = impl_process.divergent_states();
		let outcome = self.search_product(&normalized, impl_process, Unmodelled::Refused, |state, allowed| {
			if allowed.iter().any(|state| spec_divergent.contains(*state)) {
				return PairVerdict::Prune;
			}

			match impl_divergent.contains(state) {
				true => PairVerdict::Violated(()),
				false => PairVerdict::Continue,
			}
		});

		outcome.map(|(trace, ())| trace)
	}

	fn compute_traces(&mut self, process: &Process, max_depth: usize) -> (HashSet<Trace>, bool) {
		let key = CacheKey::new(process, max_depth);
		if let Some((cached, complete)) = self.cache.borrow().get_cached_traces(&key) {
			return (cached.into_iter().collect(), complete);
		}

		let timeout_checker = TimeoutChecker::new(self.config.timeout_ms);
		let mut traces = HashSet::new();
		traces.insert(Vec::new());

		let mut complete = true;
		let mut queue = VecDeque::new();
		let mut visited = HashSet::new();

		queue.push_back((process.initial, Vec::new()));

		while let Some((state, trace)) = queue.pop_front() {
			if timeout_checker.is_expired() {
				complete = false;
				break;
			}

			if Self::check_limits(queue.len(), visited.len(), traces.len()) {
				complete = false;
				break;
			}

			let visit_key = (state, trace.clone());
			if visited.contains(&visit_key) {
				continue;
			}

			visited.insert(visit_key);

			let enabled_actions = process.enabled(state);
			for action in enabled_actions {
				if !action.keeps_within(&trace, max_depth) {
					continue;
				}

				let next_states = process.step(state, &action.event);
				for next_state in next_states {
					if Self::check_limits(queue.len(), visited.len(), traces.len()) {
						complete = false;
						break;
					}

					let new_trace = Self::process_transition(trace.clone(), &action);
					if action.is_observable() {
						traces.insert(new_trace.clone());
					}

					queue.push_back((next_state, new_trace));
				}
			}
		}

		let traces_vec: Vec<Trace> = traces.iter().cloned().collect();
		self.cache.borrow_mut().cache_traces(key, traces_vec, complete);

		(traces, complete)
	}

	fn compute_failures(&mut self, process: &Process, max_depth: usize) -> (Vec<Failure>, bool) {
		let key = CacheKey::new(process, max_depth);
		if let Some((cached, complete)) = self.cache.borrow().get_cached_failures(&key) {
			return (cached, complete);
		}

		// The search records a failure at a stable or accepting state alone,
		// as `Process::failure_refusals` decides.
		let failures = Vec::new();
		let (failures, complete) = self.bfs_with_callbacks(process, max_depth, failures, |failures, state, trace| {
			if let Some(refusals) = self.compute_refusals(process, state) {
				let failure = (trace.clone(), refusals);
				if !failures.contains(&failure) {
					failures.push(failure);
				}
			}
		});

		self.cache.borrow_mut().cache_failures(key, failures.clone(), complete);

		(failures, complete)
	}

	/// Computes the divergences of `process`, each trace after which a state
	/// that the process reaches can diverge.
	///
	/// [`Process::divergent_states`] decides each state once, and the search
	/// reads that answer at each state and trace it reaches. The `bool` is
	/// `true` when the set covers each trace of at most `max_depth` events, and
	/// `false` when a timeout or a resource limit cut the search short.
	fn compute_divergences(&mut self, process: &Process, max_depth: usize) -> (HashSet<Trace>, bool) {
		let key = CacheKey::new(process, max_depth);
		if let Some((cached, complete)) = self.cache.borrow().get_cached_divergences(&key) {
			return (cached.into_iter().collect(), complete);
		}

		let divergent = process.divergent_states();
		let found = HashSet::new();
		let (divergences, complete) = self.bfs_with_callbacks(process, max_depth, found, |found, state, trace| {
			if divergent.contains(state) {
				found.insert(trace.clone());
			}
		});

		let divergences_vec: Vec<Trace> = divergences.iter().cloned().collect();
		self.cache.borrow_mut().cache_divergences(key, divergences_vec, complete);

		(divergences, complete)
	}
}

#[cfg(test)]
mod tests {
	use std::cell::RefCell;
	use std::collections::HashSet;
	use std::rc::Rc;
	use std::sync::Arc;

	use super::DefaultRefinementChecker;
	use crate::testing::fdr::verdict::{Failure, Trace};
	use crate::testing::fdr::{DefaultCache, FdrConfig, RefinementChecker, RefinementOutcome};
	use crate::testing::fixtures::TestProcess;
	use crate::testing::specs::csp::{intern, Event, Process, State};

	/// A fixture that builds the process of a row.
	type Fixture = fn() -> Process;

	/// The process of [`TestProcess::accepting`] with `Done` its one accepting
	/// state, so `Idle` refuses `b` alone.
	fn idling() -> Process {
		TestProcess {
			observable: &["a", "b"],
			transitions: &[("Idle", "a", "Done")],
			terminal: &["Done"],
			..TestProcess::of("Idling", "Idle")
		}
		.build()
	}

	/// A process that takes `a`, then `b`, then spins on the hidden `t` at
	/// `S2`, so it can diverge after two events.
	fn spinning_after_a_b() -> Process {
		TestProcess {
			observable: &["a", "b"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S1", "b", "S2"), ("S2", "t", "S2")],
			..TestProcess::of("SpinningAfterAB", "S0")
		}
		.build()
	}

	/// A process that takes `a`, then the hidden `t` to the accepting `S2`.
	fn settling_after_a() -> Process {
		TestProcess {
			observable: &["a"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S1", "t", "S2")],
			terminal: &["S2"],
			..TestProcess::of("SettlingAfterA", "S0")
		}
		.build()
	}

	/// A process that takes `a` or `b` at `S0` and comes back, so its traces
	/// of at most 14 events number 32,767, past `MAX_VISITED`.
	fn looping_on_a_and_b() -> Process {
		TestProcess {
			observable: &["a", "b"],
			transitions: &[("S0", "a", "S0"), ("S0", "b", "S0")],
			..TestProcess::of("LoopingOnAAndB", "S0")
		}
		.build()
	}

	/// A process over `a` and `b` that stops at its accepting initial state.
	fn stopped() -> Process {
		TestProcess { observable: &["a", "b"], terminal: &["S0"], ..TestProcess::of("Stopped", "S0") }.build()
	}

	/// A process over `a` and `b` that takes `event` once, then stops at the
	/// accepting `S1`. The event varies, so the process takes the builder that
	/// [`TestProcess`] wraps.
	fn once(event: &'static str) -> Process {
		Process::builder("Once")
			.initial_state(State("S0"))
			.add_observable(Event("a"))
			.add_observable(Event("b"))
			.add_transition(State("S0"), Event(event), State("S1"))
			.add_terminal(State("S1"))
			.build()
			.expect("a process with an initial state builds")
	}

	/// A process whose `S0` offers `a` beside the hidden `t`, which leads to
	/// `b`.
	fn hidden_beside_a() -> Process {
		TestProcess {
			observable: &["a", "b"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S0", "t", "S2"), ("S2", "b", "S3")],
			terminal: &["S1", "S3"],
			..TestProcess::of("HiddenBesideA", "S0")
		}
		.build()
	}

	/// A process whose hidden `t` and `u` branch at `S0`, to `a` and to `b`.
	fn two_hidden_branches() -> Process {
		TestProcess {
			observable: &["a", "b"],
			hidden: &["t", "u"],
			transitions: &[("S0", "t", "S1"), ("S0", "u", "S2"), ("S1", "a", "S3"), ("S2", "b", "S4")],
			terminal: &["S3", "S4"],
			..TestProcess::of("TwoHiddenBranches", "S0")
		}
		.build()
	}

	/// The checker of `process` under the default configuration.
	fn checker_of(process: &Process) -> DefaultRefinementChecker<'_, DefaultCache> {
		checker_under(process, FdrConfig::default())
	}

	/// The checker of `process` under `config`.
	fn checker_under(process: &Process, config: FdrConfig) -> DefaultRefinementChecker<'_, DefaultCache> {
		let cache = Rc::new(RefCell::new(DefaultCache::new()));
		DefaultRefinementChecker::new(process, Arc::new(config), cache)
	}

	/// The divergences of `process` within `depth` observable events.
	fn divergences_of(process: &Process, depth: usize) -> HashSet<Trace> {
		let (divergences, _complete) = checker_of(process).compute_divergences(process, depth);
		divergences
	}

	/// The failures of `process` within `depth` observable events.
	fn failures_of(process: &Process, depth: usize) -> Vec<Failure> {
		let (failures, _complete) = checker_of(process).compute_failures(process, depth);
		failures
	}

	/// The traces of `process` within `depth` observable events.
	fn traces_of(process: &Process, depth: usize) -> HashSet<Trace> {
		let (traces, _complete) = checker_of(process).compute_traces(process, depth);
		traces
	}

	// The divergences of a process are the traces after which it can spin on
	// hidden events, within the depth bound.
	crate::tb_cases! {
		fn the_divergence_search_finds((process, depth, divergences): (Fixture, usize, HashSet<Trace>)) {
			let found = divergences_of(&process(), depth);
			assert_eq!(found, divergences);
		}

		cases {
			/// `S1` and `S2` can spin after `a`.
			the_trace_of_a_reachable_hidden_cycle => (TestProcess::spinning, 8, HashSet::from([vec![Event("a")]])),
			/// `S1` spins after one event, the bound.
			a_divergence_after_max_depth_events => (
				TestProcess::spinning_after_a,
				1,
				HashSet::from([vec![Event("a")]]),
			),
			/// `S2` lies two events deep, past the bound of one.
			no_divergence_past_max_depth => (spinning_after_a_b, 1, HashSet::new()),
		}
	}

	// The failures of a process hold the refusal of each stable state it
	// reaches, within the depth bound.
	crate::tb_cases! {
		fn the_failures_include((process, depth, failure): (Fixture, usize, Failure)) {
			let found = failures_of(&process(), depth);
			assert!(found.contains(&failure));
		}

		cases {
			every_observable_event_at_an_accepting_state => (
				TestProcess::accepting,
				8,
				(vec![], HashSet::from([Event("a"), Event("b")])),
			),
			a_failure_after_max_depth_events => (
				TestProcess::spinning,
				2,
				(vec![Event("a"), Event("b")], HashSet::from([Event("a"), Event("b")])),
			),
			a_failure_behind_a_hidden_step_at_max_depth => (
				settling_after_a,
				1,
				(vec![Event("a")], HashSet::from([Event("a")])),
			),
		}
	}

	// A divergence search that runs out of time or past `MAX_VISITED` claims no
	// completeness.
	crate::tb_cases! {
		fn a_divergence_search_is_incomplete((process, config, depth): (Fixture, FdrConfig, usize)) {
			let process = process();
			let mut checker = checker_under(&process, config);

			let (_divergences, complete) = checker.compute_divergences(&process, depth);
			assert!(!complete);
		}

		cases {
			past_its_timeout => (TestProcess::spinning, FdrConfig { timeout_ms: 0, ..Default::default() }, 8),
			/// 32,767 pairs of state and trace pass the visited limit.
			past_the_visited_limit => (looping_on_a_and_b, FdrConfig::default(), 14),
		}
	}

	// Trace refinement refutes the first event of the subject that the spec
	// cannot follow, and names it as the witness.
	crate::tb_cases! {
		fn trace_refinement_refutes((spec, subject, witness): (Fixture, Fixture, Trace)) {
			let (spec, subject) = (spec(), subject());
			let mut checker = checker_of(&subject);

			let outcome = checker.check_trace_refinement(&spec, &subject);
			assert_eq!(outcome, RefinementOutcome::Violated(witness));
		}

		cases {
			an_event_after_an_accepting_state => (stopped, TestProcess::accepting, vec![Event("a")]),
			an_event_beside_a_hidden_step => (|| once("b"), hidden_beside_a, vec![Event("a")]),
			an_event_after_a_second_hidden_branch => (|| once("a"), two_hidden_branches, vec![Event("b")]),
		}
	}

	/// A trace search stops at the depth bound, so `b`, two events deep, lies
	/// past the bound of one.
	#[test]
	fn the_trace_search_takes_no_observable_step_past_max_depth() {
		let traces = traces_of(&spinning_after_a_b(), 1);
		assert_eq!(traces, HashSet::from([vec![], vec![Event("a")]]));
	}

	/// The cache keeps the incompleteness of a divergence search that ran out
	/// of time, so its second answer claims no completeness either.
	#[test]
	fn a_divergence_search_past_its_timeout_caches_its_incompleteness() {
		let process = TestProcess::spinning();
		let mut checker = checker_under(&process, FdrConfig { timeout_ms: 0, ..Default::default() });
		let (_divergences, _complete) = checker.compute_divergences(&process, 8);

		let (_cached, complete) = checker.compute_divergences(&process, 8);
		assert!(!complete);
	}

	/// Divergence refinement holds for a subject whose divergences extend a
	/// divergence of the spec.
	#[test]
	fn divergence_refinement_holds_for_an_extension_of_a_spec_divergence() {
		let (spec, subject) = (TestProcess::spinning_after_a(), spinning_after_a_b());
		let mut checker = checker_of(&spec);

		let outcome = checker.check_divergence_refinement(&spec, &subject);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// The observable action of an event in both alphabets extends the trace.
	#[test]
	fn the_observable_action_of_an_event_in_both_alphabets_extends_the_trace() {
		let traces = traces_of(&TestProcess::e_in_both_alphabets(), 8);
		assert!(traces.contains(&vec![Event("e")]));
	}

	/// The product search matches the observable action of an event in both
	/// alphabets, so the process refines itself.
	#[test]
	fn the_spec_search_matches_the_observable_action_of_an_event_in_both_alphabets() {
		let process = TestProcess::e_in_both_alphabets();
		let mut checker = checker_of(&process);

		let outcome = checker.check_trace_refinement(&process, &process);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// Failures refinement refutes the refusal of `a` and `b` at the accepting
	/// `Idle`, which the spec lacks.
	#[test]
	fn failures_refinement_refutes_a_refusal_that_the_spec_lacks() {
		let (spec, subject) = (idling(), TestProcess::accepting());
		let mut checker = checker_of(&subject);

		let outcome = checker.check_failures_refinement(&spec, &subject);
		let refused_at_idle = (vec![], HashSet::from([Event("a"), Event("b")]));
		assert_eq!(outcome, RefinementOutcome::Violated(refused_at_idle));
	}

	/// A process over `a` and `b` that performs `a` without end and never
	/// stops.
	fn endless_a() -> Process {
		TestProcess {
			observable: &["a", "b"],
			transitions: &[("S0", "a", "S0")],
			..TestProcess::of("EndlessA", "S0")
		}
		.build()
	}

	/// A process that performs `a` three times and then `b`.
	fn b_after_three_a() -> Process {
		TestProcess::chain("BAfterThreeA", &["S0", "S1", "S2", "S3", "S4"], &["a", "a", "a", "b"])
	}

	/// A process that performs `a` three times and then stops, short of
	/// termination.
	fn stuck_after_three_a() -> Process {
		TestProcess {
			observable: &["a", "b"],
			transitions: &[("S0", "a", "S1"), ("S1", "a", "S2"), ("S2", "a", "S3")],
			..TestProcess::of("StuckAfterThreeA", "S0")
		}
		.build()
	}

	/// A process that performs `a` three times and then spins on the hidden
	/// `t`.
	fn spinning_after_three_a() -> Process {
		TestProcess {
			observable: &["a", "b"],
			hidden: &["t"],
			transitions: &[("S0", "a", "S1"), ("S1", "a", "S2"), ("S2", "a", "S3"), ("S3", "t", "S3")],
			..TestProcess::of("SpinningAfterThreeA", "S0")
		}
		.build()
	}

	/// The configuration whose depth bound stops one event deep.
	fn one_event_deep() -> FdrConfig {
		FdrConfig { max_depth: 1, ..Default::default() }
	}

	/// Each refinement check decides past the depth bound, because it reads the
	/// product of the processes and not their sets of traces.
	#[test]
	fn each_refinement_check_refutes_past_the_depth_bound() {
		let spec = endless_a();
		let (forbidden, stuck, spinning) = (b_after_three_a(), stuck_after_three_a(), spinning_after_three_a());
		let mut checker = checker_under(&spec, one_event_deep());

		let traces = checker.check_trace_refinement(&spec, &forbidden);
		let failures = checker.check_failures_refinement(&spec, &stuck);
		let divergences = checker.check_divergence_refinement(&spec, &spinning);

		let three_a = vec![Event("a"); 3];
		let then_b: Trace = three_a.iter().copied().chain([Event("b")]).collect();
		let every_event = HashSet::from([Event("a"), Event("b")]);
		assert_eq!(traces, RefinementOutcome::Violated(then_b));
		assert_eq!(failures, RefinementOutcome::Violated((three_a.clone(), every_event)));
		assert_eq!(divergences, RefinementOutcome::Violated(three_a));
	}

	/// A process whose traces pass the visited limit refines itself, because
	/// the product of one state and one spec set is one pair.
	#[test]
	fn a_loop_refines_itself_whatever_the_length_of_its_traces() {
		let process = looping_on_a_and_b();
		let mut checker = checker_of(&process);

		let outcome = checker.check_trace_refinement(&process, &process);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// A chain of `a` longer than the visited limit of a search.
	fn long_chain() -> Process {
		let length = <DefaultRefinementChecker<'static, DefaultCache> as RefinementChecker>::MAX_VISITED + 1;
		let name = |index: usize| State(intern(format!("chain{index}")));
		let mut builder = Process::builder("LongChain")
			.initial_state(name(0))
			.add_observable(Event("a"))
			.add_terminal(name(length));
		for index in 0..length {
			builder = builder.add_transition(name(index), Event("a"), name(index + 1));
		}

		builder.build().expect("a chain with an initial state builds")
	}

	// A check that its time budget or its visited limit cuts decides nothing.
	crate::tb_cases! {
		fn a_cut_check_is_inconclusive((process, config): (Fixture, FdrConfig)) {
			let process = process();
			let mut checker = checker_under(&process, config);

			let outcome = checker.check_trace_refinement(&process, &process);
			assert_eq!(outcome, RefinementOutcome::Inconclusive);
		}

		cases {
			past_its_timeout => (TestProcess::accepting, FdrConfig { timeout_ms: 0, ..Default::default() }),
			past_the_visited_limit => (long_chain, FdrConfig { timeout_ms: u64::MAX, ..Default::default() }),
		}
	}

	/// A spec whose hidden `t` and `u` choose between a state that offers `a`
	/// and a state that offers `b`.
	fn hidden_choice_of_a_or_b() -> Process {
		TestProcess {
			observable: &["a", "b"],
			hidden: &["t", "u"],
			transitions: &[("S0", "t", "A"), ("S0", "u", "B"), ("A", "a", "End"), ("B", "b", "End")],
			terminal: &["End"],
			..TestProcess::of("HiddenChoice", "S0")
		}
		.build()
	}

	/// The check reads the spec as every state that a trace can reach: `b`
	/// lies behind a hidden step, and the refusal of `a` there is one of two
	/// that the spec allows.
	#[test]
	fn a_check_reads_every_spec_state_that_a_trace_reaches() {
		let (spec, subject) = (hidden_choice_of_a_or_b(), once("b"));
		let mut checker = checker_of(&subject);

		let traces = checker.check_trace_refinement(&spec, &subject);
		let failures = checker.check_failures_refinement(&spec, &subject);

		assert_eq!(traces, RefinementOutcome::Holds { complete: true });
		assert_eq!(failures, RefinementOutcome::Holds { complete: true });
	}

	/// A spec over `a` and `b` that offers both, against a subject over `a`
	/// alone, which refuses `b` though it never declares it.
	#[test]
	fn failures_refinement_reads_one_alphabet_for_both_processes() {
		let spec = TestProcess {
			observable: &["a", "b"],
			transitions: &[("S0", "a", "S1"), ("S0", "b", "S1")],
			terminal: &["S1"],
			..TestProcess::of("OffersBoth", "S0")
		}
		.build();

		let subject = TestProcess::chain("OffersA", &["S0", "S1"], &["a"]);
		let mut checker = checker_of(&subject);

		let outcome = checker.check_failures_refinement(&spec, &subject);
		assert!(
			matches!(outcome, RefinementOutcome::Violated((trace, refused)) if trace.is_empty() && refused.contains(&Event("b")))
		);
	}

	/// A subject over `a` and `x` that never performs `x` refines a spec over
	/// `a` alone, because both refusals read `x`.
	#[test]
	fn failures_refinement_reads_the_events_of_the_subject_on_both_sides() {
		let spec = TestProcess::chain("OffersA", &["S0", "S1"], &["a"]);
		let subject = TestProcess {
			observable: &["a", "x"],
			transitions: &[("S0", "a", "S1")],
			terminal: &["S1"],
			..TestProcess::of("DeclaresX", "S0")
		}
		.build();

		let mut checker = checker_of(&subject);
		let outcome = checker.check_failures_refinement(&spec, &subject);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// A process that steps to each of its states from each of its states
	/// queues more entries than the queue limit, and visits fewer pairs than
	/// the visited limit, so a check decides it.
	#[test]
	fn a_dense_process_within_the_visited_limit_is_decided() {
		let name = |index: usize| State(intern(format!("dense{index}")));
		let mut builder = Process::builder("Dense").initial_state(name(0)).add_observable(Event("a"));
		for from in 0..256 {
			for to in 0..256 {
				builder = builder.add_transition(name(from), Event("a"), name(to));
			}
		}

		let process = builder.build().expect("a dense process builds");
		let mut checker = checker_of(&process);

		let outcome = checker.check_trace_refinement(&endless_a(), &process);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// A subject that leaves the traces of the spec and only spins after it
	/// still fails failures refinement.
	#[test]
	fn failures_refinement_refutes_a_trace_that_the_spec_lacks() {
		let (spec, subject) = (stopped(), TestProcess::spinning_after_a());
		let mut checker = checker_of(&subject);

		let outcome = checker.check_failures_refinement(&spec, &subject);
		assert_eq!(outcome, RefinementOutcome::Violated((vec![Event("a")], HashSet::new())));
	}

	/// Failures refinement holds for a refusal that the spec allows.
	#[test]
	fn failures_refinement_holds_for_a_refusal_that_the_spec_allows() {
		let (spec, subject) = (TestProcess::accepting(), idling());
		let mut checker = checker_of(&subject);

		let outcome = checker.check_failures_refinement(&spec, &subject);
		assert_eq!(outcome, RefinementOutcome::Holds { complete: true });
	}

	/// A set cached at one depth answers no search at another, so `S2`, two
	/// events deep, lies within a bound of eight.
	#[test]
	fn a_set_cached_at_one_depth_answers_no_search_at_another() {
		let process = spinning_after_a_b();
		let mut checker = checker_of(&process);
		let (_within_one, _complete) = checker.compute_divergences(&process, 1);

		let (within_eight, _complete) = checker.compute_divergences(&process, 8);
		assert_eq!(within_eight, HashSet::from([vec![Event("a"), Event("b")]]));
	}

	/// A cache serves each process its own set, though the two processes share
	/// their name.
	#[test]
	fn a_cache_serves_each_process_its_own_set() {
		let (first, second) = (once("a"), once("b"));
		let mut checker = checker_of(&first);
		let (_first_traces, _complete) = checker.compute_traces(&first, 8);

		let (traces, _complete) = checker.compute_traces(&second, 8);
		assert_eq!(traces, HashSet::from([vec![], vec![Event("b")]]));
	}
}
