//! The circuit breaker of a hive, which the house checker reads as a model.
//!
//! The model is the state graph of one [`ClusterSecurityGate`] that two peers
//! send commands to, on a manual clock:
//!
//! - From each state it reaches, a search calls each step of each peer, of the breaker, and of the clock.
//! - The first peer holds the identity that the gate trusts, and it signed two
//!   commands at two orders. Each peer sends a command whose signature
//!   verifies under no key, or one of the two signed commands, and each peer
//!   asks for a verdict on each command.
//! - A circuit opens at two failures in a row, and its cooldown lasts two
//!   ticks. The clock moves one tick, four times at most.
//! - A prune runs over the rows of the breaker.
//! - The model keeps the circuit of each peer by its own rule, apart from the
//!   breaker. A signature that verifies under no key counts a failure while
//!   the circuit admits, the threshold opens the circuit from that tick, and
//!   an admission closes it.
//!
//! The properties hold over every state and every step from it:
//!
//! - The breaker holds the count and the open circuit of each peer that the rule gives.
//! - An open circuit refuses its peer until its cooldown passes, and admits it after.
//! - Only a signature that verifies under no key counts against a peer, and a reopen is a count.
//! - A verdict changes nothing.
//! - A step of one peer leaves the circuit of the other peer as it was.
//! - An admitted command closes the circuit of its peer and clears its count.
//! - A failure on a cooled circuit opens it for another cooldown.
//! - The breaker admits a fresh command of the first peer exactly when it said it would.
//! - A prune changes no verdict.
//!
//! The control asks each verdict through the admission, and the check finds
//! the verdict that counts a failure.
//!
//! [`ClusterSecurityGate`]: tightbeam::colony::hive::gates::ClusterSecurityGate

use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};

use tightbeam::clock::{Clock, ManualClock};
use tightbeam::colony::hive::gates::{ClusterSecurityGate, GateLimits, Position};
use tightbeam::policy::{GatePolicy, SessionContext};
use tightbeam::testing::fdr::{Graph, Model};
use tightbeam::testing::fixtures::gates::{
	forged, heartbeat_named, session_of, unlisted_peer, verified_gate_with, VerifiedGate,
};
use tightbeam::testing::fixtures::TestClock;
use tightbeam::Frame;

/// The span of one tick of the clock.
const TICK: Duration = Duration::from_secs(1);

/// The ticks that the cooldown of an open circuit lasts.
const COOLDOWN_TICKS: u8 = 2;

/// The failures in a row that open a circuit.
const THRESHOLD: u8 = 2;

/// The last tick that the clock reaches.
const LAST_TICK: u8 = 4;

/// The window in which a command is fresh, which holds past the last tick.
const WINDOW: Duration = Duration::from_secs(60);

/// The count of the peers. The first holds the identity that the gate
/// trusts, and the second holds another key.
const PEERS: usize = 2;

/// The peer that signed each signed command.
const SIGNER: usize = 0;

/// The count of the commands that the first peer signed.
const SIGNED: usize = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 20_000;

/// The commands of the model: two that the first peer signed, at the start of
/// a manual clock and 1 ms after it, and a forgery of the first.
struct Commands {
	signed: [Frame; SIGNED],
	forged: Frame,
}

/// The commands, which each replay of a path clones.
static COMMANDS: LazyLock<Commands> = LazyLock::new(|| {
	let start = TestClock::manual().unix();
	let next = start.saturating_add(Duration::from_millis(1));
	let signed = [heartbeat_named(b"command-0", start), heartbeat_named(b"command-1", next)];
	let forged = forged(&signed[0]);

	Commands { signed, forged }
});

/// One command that a peer sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Command {
	/// A command whose signature verifies under no key.
	Forged,
	/// The signed command at this place.
	Signed(usize),
}

impl Command {
	/// The frame of this command.
	fn frame(self) -> Frame {
		match self {
			Self::Forged => COMMANDS.forged.clone(),
			Self::Signed(index) => COMMANDS.signed[index].clone(),
		}
	}
}

/// One step of a peer, of the breaker, or of the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Step {
	/// The peer sends the command for admission.
	Send(usize, Command),
	/// The peer asks for a verdict on the command.
	Verdict(usize, Command),
	/// The breaker drops the rows that it may drop.
	Prune,
	/// The clock moves one tick.
	Tick,
}

impl Step {
	/// The peer that takes this step, if a peer takes it.
	fn peer(self) -> Option<usize> {
		match self {
			Self::Send(peer, _) | Self::Verdict(peer, _) => Some(peer),
			Self::Prune | Self::Tick => None,
		}
	}
}

/// How a verdict step reaches the gate.
#[derive(Debug, Clone, Copy)]
enum Verdict {
	/// Through the verdict of the gate.
	Evaluate,
	/// Through the admission, which records what it judges.
	Admit,
}

/// The rules of one model, which the control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	verdict: Verdict,
}

impl Rules {
	/// The rules of the code alone.
	const HOUSE: Self = Self { verdict: Verdict::Evaluate };
}

/// What one state holds of the circuit of one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Circuit {
	/// The failures that the circuit counted, which stop at the threshold.
	failures: u8,
	/// The ticks since the circuit opened, which stop at the cooldown, while
	/// it is open.
	open: Option<u8>,
	/// Whether the breaker would admit the next command of the peer.
	allows: bool,
}

impl Circuit {
	/// Whether this circuit is open and its cooldown has passed.
	fn cooled(self) -> bool {
		self.open.is_some_and(|ticks| ticks >= COOLDOWN_TICKS)
	}

	/// Whether this circuit is closed with no failure counted.
	fn clear(self) -> bool {
		self.open.is_none() && self.failures == 0
	}
}

/// The circuit of one peer by the rule of the model, apart from the breaker
/// under check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Expected {
	/// The failures in a row since the last admission, which stop at the
	/// threshold.
	failures: u8,
	/// The tick at which the circuit last opened, while it is open.
	opened: Option<u8>,
}

impl Expected {
	/// A closed circuit with no failure counted.
	const CLEAR: Self = Self { failures: 0, opened: None };

	/// Whether the circuit admits a command at `tick`: it is closed, or its
	/// cooldown has passed.
	fn allows(self, tick: u8) -> bool {
		self.opened.is_none_or(|at| tick - at >= COOLDOWN_TICKS)
	}

	/// The ticks at `tick` since the circuit opened, which stop at the
	/// cooldown, while it is open.
	fn open_at(self, tick: u8) -> Option<u8> {
		self.opened.map(|at| (tick - at).min(COOLDOWN_TICKS))
	}

	/// The circuit once it takes `command` at `tick`.
	///
	/// - A forged command counts a failure while the circuit admits, and the threshold opens the circuit.
	/// - A command that `admissible` names closes the circuit while it admits.
	/// - Any other command leaves the circuit as it was.
	fn after(self, command: Command, admissible: bool, tick: u8) -> Self {
		let admits = self.allows(tick);
		match command {
			Command::Forged if admits => {
				let failures = (self.failures + 1).min(THRESHOLD);
				let opened = match failures >= THRESHOLD {
					true => Some(tick),
					false => self.opened,
				};

				Self { failures, opened }
			}
			Command::Signed(_) if admits && admissible => Self::CLEAR,
			Command::Forged | Command::Signed(_) => self,
		}
	}
}

/// What one state holds: the clock, the circuit of each peer in the breaker
/// and by the rule, and the signed commands that the gate admitted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	tick: u8,
	circuits: [Circuit; PEERS],
	expected: [Expected; PEERS],
	spent: [bool; SIGNED],
}

impl Snapshot {
	/// Whether the breaker holds the count and the open circuit of each peer
	/// that the rule gives.
	fn holds_the_rule(&self) -> bool {
		let holds = |(circuit, expected): (&Circuit, &Expected)| {
			circuit.failures == expected.failures && circuit.open == expected.open_at(self.tick)
		};
		self.circuits.iter().zip(&self.expected).all(holds)
	}

	/// Whether the breaker admits each peer exactly when the rule does.
	fn allows_by_the_rule(&self) -> bool {
		let allows = |(circuit, expected): (&Circuit, &Expected)| circuit.allows == expected.allows(self.tick);
		self.circuits.iter().zip(&self.expected).all(allows)
	}

	/// Whether the breaker counts a failure against `peer` from this state to
	/// `after`: its count rises, or its circuit opens again.
	fn counts_against(&self, after: &Snapshot, peer: usize) -> bool {
		let (before, after) = (self.circuits[peer], after.circuits[peer]);
		let reopened = after.open == Some(0) && before.open != Some(0);
		after.failures > before.failures || reopened
	}
}

/// One gate, its clock, and the session of each peer, under one set of
/// rules.
struct Hive {
	gate: ClusterSecurityGate,
	clock: Arc<ManualClock>,
	sessions: [SessionContext; PEERS],
	rules: Rules,
	tick: u8,
	expected: [Expected; PEERS],
	spent: [bool; SIGNED],
}

impl Hive {
	/// A gate that trusts the first peer, with every circuit closed, under
	/// `rules`.
	fn new(rules: Rules) -> Self {
		let cooldown = TICK.saturating_mul(u32::from(COOLDOWN_TICKS));
		let limits = GateLimits { failure_threshold: THRESHOLD, cooldown, freshness_window: WINDOW };
		let VerifiedGate { gate, sender, clock, .. } = verified_gate_with(limits);
		let sessions = [sender, session_of(unlisted_peer())];

		Self {
			gate,
			clock,
			sessions,
			rules,
			tick: 0,
			expected: [Expected::CLEAR; PEERS],
			spent: [false; SIGNED],
		}
	}

	/// Whether `command` is a fresh command that `peer` signed, which the gate
	/// admits while the circuit of the peer admits.
	fn admissible(&self, peer: usize, command: Command) -> bool {
		match command {
			Command::Signed(index) => peer == SIGNER && !self.spent[index],
			Command::Forged => false,
		}
	}

	/// The peer sends `command` for admission.
	fn send(&mut self, peer: usize, command: Command) {
		let admissible = self.admissible(peer, command);
		self.expected[peer] = self.expected[peer].after(command, admissible, self.tick);

		let admitted = self.gate.admit(command.frame(), &self.sessions[peer]).is_ok();
		if let (true, Command::Signed(index)) = (admitted, command) {
			self.spent[index] = true;
		}
	}

	/// The peer asks for a verdict on `command`, as the rules ask it.
	fn verdict(&mut self, peer: usize, command: Command) {
		match self.rules.verdict {
			Verdict::Evaluate => {
				// The properties read what a verdict changes, and the
				// admission steps read what the breaker answers, so the step
				// leaves the answer unread.
				let _answer = self.gate.evaluate(Some(&command.frame()), &self.sessions[peer]);
			}
			Verdict::Admit => self.send(peer, command),
		}
	}

	/// What this state holds of the circuit of `peer`.
	fn circuit(&self, peer: usize) -> Circuit {
		let breaker = self.gate.circuit_breaker();
		let key = self.sessions[peer].proven_peer().expect("each session proves its peer");
		let allows = breaker.would_allow(key);

		let row = breaker.read_signers(|signers| signers.get(key.as_key()).copied());
		let row = row.expect("the model never poisons the breaker");
		let now = self.clock.monotonic();
		let ticks_since = |since| {
			let ticks = now.saturating_duration_since(since).as_secs() / TICK.as_secs();
			u8::try_from(ticks).unwrap_or(u8::MAX).min(COOLDOWN_TICKS)
		};
		let open = row.and_then(|circuit| match circuit.position {
			Position::Open(since) => Some(ticks_since(since)),
			Position::Closed => None,
		});
		let failures = row.map_or(0, |circuit| circuit.failures.min(THRESHOLD));

		Circuit { failures, open, allows }
	}
}

impl Model for Hive {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let commands = [Command::Forged].into_iter().chain((0..SIGNED).map(Command::Signed));
		let commands: Vec<Command> = commands.collect();
		let of_peer = |peer: usize| {
			let sends = commands.iter().map(move |command| Step::Send(peer, *command));
			let verdicts = commands.iter().map(move |command| Step::Verdict(peer, *command));
			sends.chain(verdicts).collect::<Vec<Step>>()
		};

		let per_peer = (0..PEERS).flat_map(of_peer);
		per_peer.chain([Step::Prune, Step::Tick]).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Send(peer, command) => self.send(peer, command),
			Step::Verdict(peer, command) => self.verdict(peer, command),
			Step::Prune => self.gate.circuit_breaker().prune(),
			Step::Tick if self.tick < LAST_TICK => {
				self.clock.advance(TICK);
				self.tick += 1;
			}
			Step::Tick => {}
		}
	}

	fn facts(&self) -> Snapshot {
		Snapshot {
			tick: self.tick,
			circuits: [self.circuit(0), self.circuit(1)],
			expected: self.expected,
			spent: self.spent,
		}
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The graph of a model under `rules`.
fn graph(rules: Rules) -> Graph<Hive> {
	Graph::search(|| Hive::new(rules), MAX_STATES)
}

/// The graph of the house rules, which the property tests share.
fn house() -> &'static Graph<Hive> {
	static HOUSE: OnceLock<Graph<Hive>> = OnceLock::new();
	HOUSE.get_or_init(|| graph(Rules::HOUSE))
}

/// Each step from each state of `graph` that `breaks` holds of, with the
/// states at its two ends.
///
/// The graph keeps no edge for a step that leaves the facts as they were, so
/// that step ends at the state it leaves. A property then reads each step,
/// and a step that the code refuses to take breaks a property that needs it.
fn moves_where(
	graph: &Graph<Hive>,
	breaks: impl Fn(&Snapshot, Step, &Snapshot) -> bool,
) -> Vec<(&Snapshot, Step, &Snapshot)> {
	let states = graph.states();
	let next: HashMap<(usize, Step), usize> = graph.edges().map(|(from, step, to)| ((from, step), to)).collect();
	let ends = |from: usize, step: Step| {
		let to = next.get(&(from, step)).copied().unwrap_or(from);
		(&states[from], step, &states[to])
	};

	let moves = (0..states.len()).flat_map(|from| Hive::steps().into_iter().map(move |step| ends(from, step)));
	moves.filter(|(from, step, to)| breaks(from, *step, to)).collect()
}

/// The search reaches a circuit of each peer one tick short of its cooldown,
/// both circuits open at once, and a cooled circuit of the first peer with a
/// signed command that the gate has yet to admit, so no property holds for
/// want of its hazard.
#[test]
fn the_breaker_model_reaches_each_hazard() {
	let states = house().states();
	let short_of = |peer: usize| {
		let short = |state: &Snapshot| state.circuits[peer].open == Some(COOLDOWN_TICKS - 1);
		states.iter().any(short)
	};

	let open = |state: &Snapshot| state.circuits.iter().all(|circuit| circuit.open.is_some());

	let both_open = states.iter().any(open);
	let cooled_with_a_command = states.iter().any(|state| {
		let unspent = state.spent.iter().any(|spent| !spent);
		state.circuits[SIGNER].cooled() && unspent
	});

	let reached = (short_of(0), short_of(1), both_open, cooled_with_a_command);
	assert_eq!(reached, (true, true, true, true));
}

/// The breaker holds the count of each peer that the rule gives, opens its
/// circuit at the threshold, and runs its cooldown from the last failure.
#[test]
fn the_breaker_model_opens_each_circuit_by_its_rule() {
	let apart = house().states_where(|state| !state.holds_the_rule());
	assert!(apart.is_empty(), "{apart:?}");
}

/// An open circuit refuses its peer until its cooldown passes, and admits it
/// after.
#[test]
fn the_breaker_model_refuses_an_open_circuit_until_it_cools() {
	let wrong = house().states_where(|state| !state.allows_by_the_rule());
	assert!(wrong.is_empty(), "{wrong:?}");
}

/// Only a signature that verifies under no key counts against a peer, and a
/// reopen is a count.
#[test]
fn the_breaker_model_counts_a_bad_signature_alone() {
	let counted = moves_where(house(), |from, step, to| {
		let counts = |peer: usize| from.counts_against(to, peer) && step != Step::Send(peer, Command::Forged);
		(0..PEERS).any(counts)
	});
	assert!(counted.is_empty(), "{counted:?}");
}

/// A verdict changes nothing.
#[test]
fn the_breaker_model_keeps_each_verdict_unrecorded() {
	let changed = moves_where(house(), |from, step, to| matches!(step, Step::Verdict(..)) && from != to);
	assert!(changed.is_empty(), "{changed:?}");
}

/// A step of one peer leaves the circuit of the other peer as it was.
#[test]
fn the_breaker_model_keeps_each_circuit_to_its_peer() {
	let crossed = moves_where(house(), |from, step, to| {
		let other_peer = |other: &usize| step.peer().is_some_and(|peer| peer != *other);
		let mut others = (0..PEERS).filter(other_peer);
		others.any(|other| from.circuits[other] != to.circuits[other])
	});
	assert!(crossed.is_empty(), "{crossed:?}");
}

/// An admitted command closes the circuit of its peer and clears its count.
#[test]
fn the_breaker_model_closes_a_circuit_at_an_admission() {
	let kept = moves_where(house(), |from, step, to| match step {
		Step::Send(peer, Command::Signed(index)) => !from.spent[index] && to.spent[index] && !to.circuits[peer].clear(),
		_ => false,
	});
	assert!(kept.is_empty(), "{kept:?}");
}

/// A failure on a cooled circuit opens it for another cooldown.
#[test]
fn the_breaker_model_restarts_the_cooldown_at_a_failure() {
	let kept = moves_where(house(), |from, step, to| match step {
		Step::Send(peer, Command::Forged) => from.circuits[peer].cooled() && to.circuits[peer].open != Some(0),
		_ => false,
	});
	assert!(kept.is_empty(), "{kept:?}");
}

/// The breaker admits a fresh command of the first peer exactly when it said
/// it would.
#[test]
fn the_breaker_model_admits_as_its_verdict_says() {
	let apart = moves_where(house(), |from, step, to| match step {
		Step::Send(SIGNER, Command::Signed(index)) if !from.spent[index] => {
			to.spent[index] != from.circuits[SIGNER].allows
		}
		_ => false,
	});
	assert!(apart.is_empty(), "{apart:?}");
}

/// A prune changes no verdict and no open circuit.
#[test]
fn the_breaker_model_keeps_each_verdict_through_a_prune() {
	let changed = moves_where(house(), |from, step, to| {
		let verdict = |state: &Snapshot| state.circuits.map(|circuit| (circuit.allows, circuit.open));
		step == Step::Prune && verdict(from) != verdict(to)
	});
	assert!(changed.is_empty(), "{changed:?}");
}

/// A verdict asked through the admission counts a bad signature.
#[test]
fn the_control_that_admits_at_a_verdict_counts_a_failure() {
	let graph = graph(Rules { verdict: Verdict::Admit });
	let counted = moves_where(&graph, |from, step, to| match step {
		Step::Verdict(peer, _) => from.counts_against(to, peer),
		_ => false,
	});
	assert!(!counted.is_empty());
}
