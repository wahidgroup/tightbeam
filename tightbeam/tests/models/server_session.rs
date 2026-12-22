//! The handshake rounds of a server session, which the house checker reads as
//! a model.
//!
//! The model is the state graph of one [`SessionState`] whose handshake
//! rounds a server serves on a manual clock:
//!
//! - A round runs `perform_server_handshake` on an endpoint with no stream and no timer.
//! - A double in the slot of the endpoint answers each round that the caller admits.
//! - The clock moves one tick forward, and the handshake allowance is two ticks.
//! - A completed handshake installs its session, the circuit breaker resets
//!   the session, and a broken exchange fails it.
//!
//! The property holds over every state: no round runs at or past the deadline
//! that the first round of its handshake set, so a slow peer cannot stretch
//! the handshake by one allowance per round.
//!
//! [`SessionState`]: tightbeam::transport::state::SessionState

use core::time::Duration;
use std::sync::Arc;

use tightbeam::clock::{Clock, MonotonicInstant};
use tightbeam::constants::DEFAULT_MAX_ENCRYPTED_ENVELOPE;
use tightbeam::runtime::rt;
use tightbeam::testing::fdr::{Graph, Model};
use tightbeam::testing::fixtures::io::{handshake_round, CountingServer, StreamProbe};
use tightbeam::testing::TestKey;
use tightbeam::transport::handshake::{BoxedServerHandshake, EstablishedSession, HandshakeMessage};
use tightbeam::transport::state::{ServerHandshakeSlot, SessionPhase};
use tightbeam::transport::{EncryptedMessageIO, TransportError, TransportLimits};

/// The span of one tick of the clock.
const TICK: Duration = Duration::from_secs(5);

/// The ticks of the handshake allowance.
const ALLOWANCE_TICKS: u64 = 2;

/// The last tick that the clock reaches: past the deadline of a handshake
/// whose first round runs at the last tick of its allowance.
const LAST_TICK: u64 = 2 * ALLOWANCE_TICKS;

/// The rounds of one handshake that the facts count: the first round and a
/// later one.
const COUNTED_ROUNDS: u8 = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 2_000;

/// One step of the server, its peer, or the clock.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The peer sends a handshake message, and the server serves its round.
	Round,
	/// The clock moves one tick forward.
	Tick,
	/// The handshake completes, and the server installs its session.
	Install,
	/// The circuit breaker resets the session.
	Reset,
	/// An exchange breaks after its write.
	Fail,
}

/// What one state holds: the tick, the phase and the instant its handshake
/// began at, the tick of the first round of the handshake in flight, the
/// rounds of that handshake, and whether a round ran past its deadline.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts {
	tick: u64,
	phase: &'static str,
	initiated_at: Option<Duration>,
	first_round: Option<u64>,
	rounds: u8,
	late: bool,
}

/// One server session on a manual clock, and the handshake message of its
/// peer.
struct Rounds {
	endpoint: StreamProbe,
	/// The message that the peer sends in each round, and that the double
	/// answers with.
	message: HandshakeMessage,
	origin: MonotonicInstant,
	tick: u64,
	/// The tick of the first round of the handshake in flight.
	first_round: Option<u64>,
	/// The rounds of the handshake in flight, up to [`COUNTED_ROUNDS`].
	rounds: u8,
	/// A round ran at or past the deadline of the first round of its
	/// handshake.
	late: bool,
}

impl Rounds {
	/// A provisioned session at the first tick of its clock, whose peer sends
	/// `message` in each round.
	fn fresh(message: &HandshakeMessage) -> Self {
		let handshake_timeout = Duration::from_secs(TICK.as_secs() * ALLOWANCE_TICKS);
		let limits = TransportLimits { handshake_timeout, ..TransportLimits::default() };
		let mut endpoint = StreamProbe::at(SessionPhase::Provisioned);
		endpoint.limits = limits.checked().expect("the limits of the model pass their checks");
		endpoint.bounds_rounds = false;
		let origin = endpoint.clock.monotonic();

		Self {
			endpoint,
			message: message.clone(),
			origin,
			tick: 0,
			first_round: None,
			rounds: 0,
			late: false,
		}
	}

	/// Serves one round as the server does, through
	/// `perform_server_handshake`. The double takes an empty slot, and it
	/// answers each round that the caller admits, so an admitted round
	/// returns `Ok`.
	fn round(&mut self) {
		let reply = Some(self.message.clone());
		let answering: BoxedServerHandshake = Box::new(CountingServer { rounds: Arc::default(), reply });
		let occupied = self.endpoint.handshake_slot().occupy(|| Ok(answering));
		occupied.expect("the double builds without fail");

		let request = self.message.clone();
		let serving = self.endpoint.perform_server_handshake(request);
		let served = rt::block_on(serving);
		if served.is_err() {
			return;
		}

		let first = *self.first_round.get_or_insert(self.tick);
		self.rounds = self.rounds.saturating_add(1).min(COUNTED_ROUNDS);
		self.late |= self.tick >= first.saturating_add(ALLOWANCE_TICKS);
	}

	/// The name of the phase of the session.
	fn phase_name(&self) -> &'static str {
		match self.endpoint.state.phase() {
			SessionPhase::Cleartext => "cleartext",
			SessionPhase::Provisioned => "provisioned",
			SessionPhase::Handshaking { .. } => "handshaking",
			SessionPhase::Encrypted(_) => "encrypted",
			SessionPhase::Failed => "failed",
		}
	}
}

impl Model for Rounds {
	type Step = Step;
	type Reached = Facts;
	type Facts = Facts;

	fn steps() -> Vec<Step> {
		Vec::from([Step::Round, Step::Tick, Step::Install, Step::Reset, Step::Fail])
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Round => self.round(),
			Step::Tick if self.tick < LAST_TICK => {
				self.endpoint.clock.advance(TICK);
				self.tick += 1;
			}
			Step::Tick => {}
			Step::Install => {
				let session = EstablishedSession::forged(TestKey::insecure_client_keys(), None, None);
				let installed = self.endpoint.state.install_session(session, DEFAULT_MAX_ENCRYPTED_ENVELOPE);
				// A phase that refuses the install keeps every fact.
				if !installed {
					return;
				}
			}
			Step::Reset => self.endpoint.state.reset(),
			Step::Fail => {
				let broken: Result<(), TransportError> = Err(TransportError::ConnectionClosed);
				let settled = self.endpoint.state.settle_exchange(broken);
				assert!(settled.is_err(), "a broken exchange settles as its error");
			}
		}

		// A handshake that left its phase has no first round.
		if self.endpoint.state.phase().initiated_at().is_none() {
			self.first_round = None;
			self.rounds = 0;
		}
	}

	fn facts(&self) -> Facts {
		let initiated_at = self.endpoint.state.phase().initiated_at();
		Facts {
			tick: self.tick,
			phase: self.phase_name(),
			initiated_at: initiated_at.map(|at| at.saturating_duration_since(self.origin)),
			first_round: self.first_round,
			rounds: self.rounds,
			late: self.late,
		}
	}

	fn reached(&self) -> Facts {
		self.facts()
	}
}

/// The graph of the rounds of one server session, whose peer sends a signed
/// container in each round.
fn graph() -> Graph<Rounds> {
	let message = handshake_round();
	Graph::search(|| Rounds::fresh(&message), MAX_STATES)
}

/// The search reaches a handshake whose clock stands at the deadline of its
/// first round after a later round, so the property holds with its hazard.
#[test]
fn the_rounds_model_reaches_the_deadline_after_a_later_round() {
	let graph = graph();
	let at_deadline = |state: &Facts| {
		let first = state.first_round.unwrap_or(u64::MAX);
		state.rounds == COUNTED_ROUNDS && state.tick >= first.saturating_add(ALLOWANCE_TICKS)
	};

	let reached = graph.states().iter().any(at_deadline);
	assert!(reached);
}

/// No round runs at or past the deadline that the first round of its
/// handshake set.
#[test]
fn the_rounds_model_runs_no_round_past_the_deadline_of_the_first() {
	let graph = graph();
	let late: Vec<&Facts> = graph.states().iter().filter(|state| state.late).collect();
	assert!(late.is_empty(), "{late:?}");
}
