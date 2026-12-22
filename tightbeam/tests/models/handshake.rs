//! The step order of a handshake, which the house checker reads as a model.
//!
//! The model is the state graph of one client and one server [`Handshake`] of
//! one flow, over the fixture identities of the handshake tests:
//!
//! - From each state it reaches, a search calls each step of each role.
//! - A step of a leg reads one message: the opening, the reply, or the
//!   closing as its sender sent it, or the reply of another handshake.
//! - The model pairs each step that reads a message with each message, so a
//!   step meets the message of another leg and the stray reply, in its order
//!   and out of it.
//!
//! # Properties
//!
//! These hold over every state, for each flow:
//!
//! - A step that the phase does not refuse begins only from the phase that
//!   admits it, whether it moves the phase or not.
//! - A step that the phase refuses leaves the phase as it was.
//! - A step that began and failed leaves its role spent.
//! - A role that completed or failed takes no later step, so one handshake
//!   derives at most one session for each role.
//! - The sessions of the two roles hold one pair of keys: a record that one role seals, the other role opens.
//!
//! [`Handshake`]: tightbeam::transport::handshake::Handshake

use core::hash::{Hash, Hasher};
use core::mem;

use tightbeam::der::Encode;
use tightbeam::over_each_flow;
use tightbeam::runtime::rt;
use tightbeam::testing::fdr::{Graph, Model};
use tightbeam::testing::fixtures::handshake::{pair, FlowEndpoints, TestClient, TestServer};
use tightbeam::transport::handshake::{
	EstablishedSession, HandshakeError, HandshakeMessage, HandshakePhase, PeerAuthentication,
};

use crate::common::result::TestResult;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 2_000;

/// The payload of the record that each role seals for the other.
const RECORD: &[u8] = b"one handshake, one pair of keys";

/// The message that a step of a leg reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leg {
	/// The opening, as the client sent it.
	Opening,
	/// The reply, as the server sent it.
	Reply,
	/// The closing, as the client sent it.
	Closing,
	/// The reply of another handshake.
	Stray,
}

/// Every message that a step of a leg reads.
const LEGS: [Leg; 4] = [Leg::Opening, Leg::Reply, Leg::Closing, Leg::Stray];

/// The two roles of the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
	Client,
	Server,
}

impl Side {
	/// The element of `pair` that belongs to this side.
	fn of<T>(self, (client, server): (T, T)) -> T {
		match self {
			Side::Client => client,
			Side::Server => server,
		}
	}
}

/// One step that a role takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// The client builds its opening.
	Start,
	/// The client reads the message of the leg as the reply.
	Respond(Leg),
	/// The client completes.
	ClientComplete,
	/// The server reads the message of the leg as the opening.
	Reply(Leg),
	/// The server reads the message of the leg as the closing.
	Finish(Leg),
	/// The server completes.
	ServerComplete,
}

impl Step {
	/// Every step of the model.
	fn all() -> Vec<Step> {
		let reads = LEGS
			.into_iter()
			.flat_map(|leg| [Step::Respond(leg), Step::Reply(leg), Step::Finish(leg)]);
		let others = [Step::Start, Step::ClientComplete, Step::ServerComplete];

		reads.chain(others).collect()
	}

	/// The role that takes this step.
	fn side(self) -> Side {
		match self {
			Step::Start | Step::Respond(_) | Step::ClientComplete => Side::Client,
			Step::Reply(_) | Step::Finish(_) | Step::ServerComplete => Side::Server,
		}
	}

	/// Whether this step completes its role.
	fn completes(self) -> bool {
		matches!(self, Step::ClientComplete | Step::ServerComplete)
	}

	/// The phase that admits this step, as the phase diagram of the
	/// orchestrator draws it.
	fn admitted_from(self) -> HandshakePhase {
		match self {
			Step::Start | Step::Reply(_) => HandshakePhase::Idle,
			Step::Respond(_) | Step::Finish(_) => HandshakePhase::Exchanging,
			Step::ClientComplete | Step::ServerComplete => HandshakePhase::Agreed,
		}
	}
}

/// The phase of one role, as a fact that names a state of the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Phase(HandshakePhase);

impl Hash for Phase {
	fn hash<H: Hasher>(&self, state: &mut H) {
		mem::discriminant(&self.0).hash(state);
	}
}

/// What the properties read of the steps of one role so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Ledger {
	/// The role completed, or a step of it began and failed.
	ended: bool,
	/// A completion returned its session after the role ended.
	completed_after_end: bool,
	/// A step that the phase refused moved the phase.
	refusal_moved: bool,
	/// A step that began and failed left the role outside `Spent`.
	failure_live: bool,
	/// A step that the phase did not refuse began from another phase than the
	/// one that admits it, whether it moved the phase or not.
	out_of_order: bool,
}

impl Ledger {
	/// Counts the outcome of `step` of the role, which moved the role from
	/// `before` to `after`. A completion that returns its session ends the
	/// role, whatever phase it leaves.
	fn settle(
		&mut self,
		step: Step,
		before: HandshakePhase,
		after: HandshakePhase,
		outcome: Result<(), HandshakeError>,
	) {
		let began = !matches!(outcome, Err(HandshakeError::InvalidState));
		self.out_of_order |= began && before != step.admitted_from();

		match outcome {
			Ok(()) => {
				self.completed_after_end |= self.ended && step.completes();
				self.ended |= step.completes();
			}
			Err(HandshakeError::InvalidState) => self.refusal_moved |= after != before,
			Err(_) => {
				self.failure_live |= after != HandshakePhase::Spent;
				self.ended = true;
			}
		}
	}
}

/// The facts of one state: the phase and the ledger of each role, the legs
/// that were sent, whether each role holds its session, and whether the two
/// sessions hold one pair of keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Facts {
	phases: (Phase, Phase),
	ledgers: (Ledger, Ledger),
	/// Whether the opening, the reply, and the closing were sent.
	sent: (bool, bool, bool),
	sessions: (bool, bool),
	keys_agree: Option<bool>,
}

impl Facts {
	/// The phase of the role `side`.
	fn phase(&self, side: Side) -> HandshakePhase {
		side.of(self.phases).0
	}

	/// The ledger of the role `side`.
	fn ledger(&self, side: Side) -> Ledger {
		side.of(self.ledgers)
	}
}

/// One client and one server of flow `F`, the messages they sent, and the
/// sessions they completed.
struct Exchange<F: FlowEndpoints> {
	client: TestClient<F>,
	server: TestServer<F>,
	opening: Option<HandshakeMessage>,
	reply: Option<HandshakeMessage>,
	closing: Option<HandshakeMessage>,
	/// The reply of another handshake of the flow.
	stray: HandshakeMessage,
	client_session: Option<EstablishedSession>,
	server_session: Option<EstablishedSession>,
	ledgers: (Ledger, Ledger),
	keys_agree: Option<bool>,
}

impl<F: FlowEndpoints> Exchange<F> {
	/// A fresh client and a fresh server under mutual authentication, beside
	/// the stray reply `stray`.
	fn fresh(stray: &HandshakeMessage) -> Self {
		let (client, server) = pair::<F>(PeerAuthentication::mutual_by_expiry());
		Self {
			client,
			server,
			opening: None,
			reply: None,
			closing: None,
			stray: stray.clone(),
			client_session: None,
			server_session: None,
			ledgers: (Ledger::default(), Ledger::default()),
			keys_agree: None,
		}
	}

	/// The message of `leg`, once its sender sent it.
	fn message(&self, leg: Leg) -> Option<HandshakeMessage> {
		match leg {
			Leg::Opening => self.opening.clone(),
			Leg::Reply => self.reply.clone(),
			Leg::Closing => self.closing.clone(),
			Leg::Stray => Some(self.stray.clone()),
		}
	}

	/// Calls the code for `step`, and answers `None` when the message that
	/// the step reads was never sent.
	fn call(&mut self, step: Step) -> Option<Result<(), HandshakeError>> {
		let outcome = match step {
			Step::Start => self.client.start().map(|opening| self.opening = Some(opening)),
			Step::Respond(leg) => {
				let message = self.message(leg)?;
				let closing = rt::block_on(self.client.respond(message));
				closing.map(|closing| self.closing = Some(closing))
			}
			Step::ClientComplete => self.client.complete().map(|session| self.client_session = Some(session)),
			Step::Reply(leg) => {
				let message = self.message(leg)?;
				let reply = rt::block_on(self.server.reply(message));
				reply.map(|reply| self.reply = Some(reply))
			}
			Step::Finish(leg) => {
				let message = self.message(leg)?;
				rt::block_on(self.server.finish(message))
			}
			Step::ServerComplete => self.server.complete().map(|session| self.server_session = Some(session)),
		};

		Some(outcome)
	}

	/// The phase of the role `side`.
	fn phase(&self, side: Side) -> HandshakePhase {
		side.of((self.client.phase(), self.server.phase()))
	}

	/// Once both roles hold their session, records whether a record that each
	/// role seals opens under the session of the other.
	fn compare_keys(&mut self) {
		if self.keys_agree.is_some() {
			return;
		}
		let (Some(client), Some(server)) = (self.client_session.as_mut(), self.server_session.as_mut()) else {
			return;
		};

		let upstream = Self::carries(client, server);
		let downstream = Self::carries(server, client);
		self.keys_agree = Some(upstream && downstream);
	}

	/// Whether a record that `sender` seals opens under `receiver` to the
	/// payload it sealed.
	fn carries(sender: &EstablishedSession, receiver: &mut EstablishedSession) -> bool {
		let sealed = sender.keys().send().encrypt_next(RECORD);
		let Ok(mut record) = sealed.and_then(|envelope| Ok(envelope.to_der()?)) else {
			return false;
		};

		let opened = receiver.keys_mut().recv_mut().open(&mut record);
		opened.is_ok_and(|payload| payload == RECORD)
	}
}

impl<F: FlowEndpoints> Model for Exchange<F> {
	type Step = Step;
	type Reached = Facts;
	type Facts = Facts;

	fn steps() -> Vec<Step> {
		Step::all()
	}

	fn take(&mut self, step: Step) {
		let side = step.side();
		let before = self.phase(side);
		let Some(outcome) = self.call(step) else {
			return;
		};

		let after = self.phase(side);
		let ledger = side.of((&mut self.ledgers.0, &mut self.ledgers.1));
		ledger.settle(step, before, after, outcome);

		self.compare_keys();
	}

	fn facts(&self) -> Facts {
		Facts {
			phases: (Phase(self.client.phase()), Phase(self.server.phase())),
			ledgers: self.ledgers,
			sent: (self.opening.is_some(), self.reply.is_some(), self.closing.is_some()),
			sessions: (self.client_session.is_some(), self.server_session.is_some()),
			keys_agree: self.keys_agree,
		}
	}

	fn reached(&self) -> Facts {
		self.facts()
	}
}

/// The reply that a fresh handshake of flow `F` sends, which the handshake
/// of the model never asked for.
fn stray_reply<F: FlowEndpoints>() -> HandshakeMessage {
	let (mut client, mut server) = pair::<F>(PeerAuthentication::mutual_by_expiry());
	let opening = client.start().expect("a fresh client builds its opening");
	rt::block_on(server.reply(opening)).expect("a fresh server answers an opening")
}

/// The graph of the handshake of flow `F`.
fn graph<F: FlowEndpoints>() -> Graph<Exchange<F>> {
	let stray = stray_reply::<F>();
	Graph::search(|| Exchange::<F>::fresh(&stray), MAX_STATES)
}

/// The search reaches two completed roles, a spent role of each side, and a
/// step on which the stray reply spends each role from its exchanging phase,
/// so no property holds for want of its hazard.
async fn the_handshake_model_reaches_each_hazard<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let states = graph.states();
	let completed = states.iter().any(|state| state.keys_agree.is_some());
	let spent = |side: Side| states.iter().any(|state| state.phase(side) == HandshakePhase::Spent);
	let stray_spends = |stray: Step| {
		let phase = |index: usize| states.get(index).map(|state| state.phase(stray.side()));
		let spends = |(from, step, to): (usize, Step, usize)| {
			let exchanging = phase(from) == Some(HandshakePhase::Exchanging);
			step == stray && exchanging && phase(to) == Some(HandshakePhase::Spent)
		};

		graph.edges().any(spends)
	};

	let strays = (stray_spends(Step::Respond(Leg::Stray)), stray_spends(Step::Finish(Leg::Stray)));
	assert_eq!((completed, spent(Side::Client), spent(Side::Server)), (true, true, true));
	assert_eq!(strays, (true, true));
	Ok(())
}

/// A step that the phase does not refuse begins only from the phase that
/// admits it. The ledger reads each step, so a step that keeps every other
/// fact counts too.
async fn the_handshake_model_begins_each_step_from_the_phase_that_admits_it<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let out_of_order = |state: &Facts| state.ledgers.0.out_of_order || state.ledgers.1.out_of_order;

	let began = graph.states_where(out_of_order);
	assert!(began.is_empty(), "{began:?}");
	Ok(())
}

/// A step that the phase refuses leaves the phase as it was.
async fn the_handshake_model_keeps_the_phase_of_a_refused_step<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let moved = |state: &Facts| state.ledgers.0.refusal_moved || state.ledgers.1.refusal_moved;

	let refused = graph.states_where(moved);
	assert!(refused.is_empty(), "{refused:?}");
	Ok(())
}

/// A step that began and failed leaves its role spent.
async fn the_handshake_model_spends_a_role_whose_step_failed<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let live = |state: &&Facts| state.ledgers.0.failure_live || state.ledgers.1.failure_live;

	let failed: Vec<&Facts> = graph.states().iter().filter(live).collect();
	assert!(failed.is_empty(), "{failed:?}");
	Ok(())
}

/// A role that completed or failed takes no later step, so a handshake
/// derives at most one session for each role.
async fn the_handshake_model_ends_each_role_once<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let states = graph.states();
	let twice = |state: &&Facts| state.ledgers.0.completed_after_end || state.ledgers.1.completed_after_end;
	let after_end = |(from, step, _): &(usize, Step, usize)| {
		let ledger = states.get(*from).map(|state| state.ledger(step.side()));
		ledger.is_some_and(|ledger| ledger.ended)
	};

	let completed: Vec<&Facts> = states.iter().filter(twice).collect();
	let later: Vec<(usize, Step, usize)> = graph.edges().filter(after_end).collect();
	assert!(completed.is_empty(), "{completed:?}");
	assert!(later.is_empty(), "{later:?}");
	Ok(())
}

/// The sessions of the two roles hold one pair of keys.
async fn the_handshake_model_agrees_one_pair_of_keys<F: FlowEndpoints>() -> TestResult {
	let graph = graph::<F>();
	let disagree = graph.states().iter().any(|state| state.keys_agree == Some(false));
	assert!(!disagree);
	Ok(())
}

over_each_flow! {
	the_handshake_model_reaches_each_hazard,
	the_handshake_model_begins_each_step_from_the_phase_that_admits_it,
	the_handshake_model_keeps_the_phase_of_a_refused_step,
	the_handshake_model_spends_a_role_whose_step_failed,
	the_handshake_model_ends_each_role_once,
	the_handshake_model_agrees_one_pair_of_keys,
}
