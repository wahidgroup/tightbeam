//! The flood of one rumor across a ring of gateways, which the house checker
//! reads as a model.
//!
//! # Steps
//!
//! - Each gateway holds a journal of its own.
//! - A delivery runs the journal of the rumor's kind, and the intake of a
//!   rumor that floods, as [`AdmittedGossip::admit`] admits it.
//! - A gateway that refloods sends one copy to each neighbor.
//! - A step delivers one copy in flight, so the search reaches every order of delivery.
//! - The model counts the copies in flight to each gateway up to two, so a
//!   second copy to one gateway arrives on a step of its own.
//!
//! # Properties
//!
//! The ring has four gateways and one chord, and gateway 2 lies two hops from
//! the origin. These properties hold over every state:
//!
//! - Each gateway applies the rumor at most once. A reflood follows only a
//!   rumor that the intake consumes, so each gateway also refloods it at most
//!   once.
//! - Every path ends with nothing in flight, and each gateway applied the rumor where a path ends.
//!
//! The trust base of each property is a journal that holds the rumor's digest.
//! Each control breaks that trust base, and the check finds the state or the
//! trace that breaks a property.

use core::time::Duration;
use std::collections::HashSet;
use std::sync::OnceLock;

use tightbeam::clock::UnixMillis;
use tightbeam::colony::cluster::{
	Admission, AdmittedGossip, ClusterError, GossipDigest, GossipJournal, Intake, LocalClaim, MemoryGossipJournal,
	VerifiedRumor,
};
use tightbeam::crypto::hash::Sha3_256;
use tightbeam::testing::fdr::{
	Completion, DefaultCache, DefaultRefinementChecker, Graph, Model, RefinementChecker, RefinementOutcome,
};
use tightbeam::testing::TestRumor;
use tightbeam::Frame;

/// The links of the model: a ring from 0 through 3 and back to 0, and a chord
/// from 1 to 3.
const RING: [(usize, usize); 5] = [(0, 1), (1, 2), (2, 3), (0, 3), (1, 3)];

/// The count of the gateways of the ring.
const GATEWAYS: usize = 4;

/// The gateway that publishes the rumor.
const ORIGIN: usize = 0;

/// The gateways whose journals forget each digest under a control: two
/// neighbors that pass a copy between them.
const FORGETFUL: [usize; 2] = [2, 3];

/// The gateway that restarts under a control.
const RESTARTING: usize = 1;

/// The window that the rumor's issue time lies inside, which each journal
/// retains to.
const WINDOW: Duration = Duration::from_secs(30);

/// The instant of each step: the issue time of the rumor.
const NOW: UnixMillis = UnixMillis::new(1_000);

/// The signer whose budget the rumor charges.
const SIGNER: &[u8] = b"origin";

/// The most states that the search finds before it fails: the most that the
/// refinement checker visits, so a completion check covers each state.
const MAX_STATES: usize = <DefaultRefinementChecker<'static, DefaultCache> as RefinementChecker>::MAX_VISITED;

/// The count at which the count of applies of a gateway stops. A property
/// reads two as a break, and two and more lead to the same next states.
const COUNT_STOP: u8 = 2;

/// The count at which the count of copies in flight to one gateway stops. A
/// second copy is a state of its own, so its delivery is a step of its own,
/// and a third copy leaves the count at two.
const COPIES_STOP: u8 = 2;

/// The rumor of the model, which floods, and its admission.
///
/// Each copy carries the one rumor frame that the origin signed, so the
/// fixture admits the rumor once.
struct Rumor {
	verified: VerifiedRumor,
	admitted: AdmittedGossip,
}

impl Rumor {
	/// The fixed test rumor, which floods, admitted at its issue time.
	fn fixed() -> Self {
		let verified = TestRumor::verified(TestRumor::fixed());
		let admitted = AdmittedGossip::admit::<Sha3_256>(&verified, WINDOW, NOW);
		let admitted = admitted.expect("the rumor is fresh at its issue time");
		Self { verified, admitted }
	}
}

/// The neighbors of the gateway at `at` in the ring.
fn neighbors(at: usize) -> impl Iterator<Item = usize> {
	let other = move |&(a, b): &(usize, usize)| match (a == at, b == at) {
		(true, _) => Some(b),
		(_, true) => Some(a),
		_ => None,
	};

	RING.iter().filter_map(other)
}

/// One step of the model.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// One copy in flight to this gateway arrives.
	Deliver(usize),
	/// Gateway [`RESTARTING`] restarts with an empty journal.
	Restart,
}

/// The rules of one model, which a control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// Whether the journals of [`FORGETFUL`] forget each digest.
	forget: bool,
	/// Whether [`RESTARTING`] restarts once, while its journal holds the
	/// digest and a copy to it is in flight.
	restart: bool,
}

impl Rules {
	/// The rules of the code alone.
	const HOUSE: Self = Self { forget: false, restart: false };

	/// An empty journal of the gateway at `index` under these rules.
	fn journal(self, index: usize) -> Box<dyn GossipJournal> {
		match self.forget && FORGETFUL.contains(&index) {
			true => Box::new(Forgetful),
			false => Box::new(MemoryGossipJournal::new(WINDOW)),
		}
	}
}

/// A journal that forgets each digest, so it records each rumor as new.
struct Forgetful;

impl GossipJournal for Forgetful {
	fn record(
		&self,
		_signer: &[u8],
		_digest: GossipDigest,
		_rumor: &Frame,
		_issued_at: UnixMillis,
		_now: UnixMillis,
	) -> Result<Admission, ClusterError> {
		Ok(Admission::New)
	}

	fn witness(
		&self,
		_signer: &[u8],
		_digest: GossipDigest,
		_issued_at: UnixMillis,
		_now: UnixMillis,
	) -> Result<Admission, ClusterError> {
		Ok(Admission::New)
	}

	fn seen(&self, _digest: &GossipDigest, _now: UnixMillis) -> Result<bool, ClusterError> {
		Ok(false)
	}

	fn held_digests(&self, _now: UnixMillis) -> Result<Vec<GossipDigest>, ClusterError> {
		Ok(Vec::new())
	}

	fn fetch(&self, _wanted: &[GossipDigest], _now: UnixMillis) -> Result<Vec<Frame>, ClusterError> {
		Ok(Vec::new())
	}

	fn pending_local(&self, _now: UnixMillis) -> Result<Vec<(GossipDigest, Frame)>, ClusterError> {
		Ok(Vec::new())
	}

	fn claim_local(&self, _digest: &GossipDigest, _now: UnixMillis) -> Result<LocalClaim, ClusterError> {
		Ok(LocalClaim::Untracked)
	}

	fn release_local(&self, _digest: &GossipDigest) -> Result<(), ClusterError> {
		Ok(())
	}

	fn ack_local(&self, _digest: &GossipDigest) -> Result<(), ClusterError> {
		Ok(())
	}

	fn retention(&self) -> Duration {
		WINDOW
	}
}

/// One gateway of the model: its journal and the times it applied the rumor.
struct Gateway {
	journal: Box<dyn GossipJournal>,
	applied: u8,
}

impl Gateway {
	/// Whether the journal holds `digest`.
	fn holds(&self, digest: &GossipDigest) -> bool {
		self.journal.seen(digest, NOW).expect("the model never poisons a journal")
	}

	/// Counts one apply of the rumor.
	fn apply(&mut self) {
		self.applied = self.applied.saturating_add(1).min(COUNT_STOP);
	}
}

/// What one state holds of one gateway. The count of applies stops at
/// [`COUNT_STOP`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GatewayState {
	/// Whether the journal holds the rumor's digest.
	held: bool,
	/// The times the gateway applied the rumor.
	applied: u8,
}

/// The count of copies in flight to each gateway, in the order of the gateways.
/// Each count stops at [`COPIES_STOP`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct InFlight([u8; GATEWAYS]);

impl InFlight {
	/// Sends one copy to each gateway of `to`.
	fn send(&mut self, to: impl Iterator<Item = usize>) {
		for at in to {
			if let Some(copies) = self.0.get_mut(at) {
				*copies = copies.saturating_add(1).min(COPIES_STOP);
			}
		}
	}

	/// Takes one copy in flight to the gateway at `to`, and answers whether
	/// one was in flight.
	fn take(&mut self, to: usize) -> bool {
		let Some(copies) = self.0.get_mut(to).filter(|copies| **copies > 0) else {
			return false;
		};

		*copies -= 1;
		true
	}

	/// Whether a copy is in flight to the gateway at `to`.
	fn holds(&self, to: usize) -> bool {
		self.0.get(to).is_some_and(|copies| *copies > 0)
	}

	/// Whether no copy is in flight.
	fn is_empty(&self) -> bool {
		self.0.iter().all(|copies| *copies == 0)
	}

	/// Whether two copies are in flight to one gateway.
	fn holds_two_to_one(&self) -> bool {
		self.0.contains(&COPIES_STOP)
	}
}

/// What one state holds: each gateway in order, the copies in flight to each
/// gateway, and whether a gateway restarted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	gateways: Vec<GatewayState>,
	in_flight: InFlight,
	restarted: bool,
}

impl Snapshot {
	/// Whether any gateway applied the rumor twice.
	fn applied_twice(&self) -> bool {
		self.gateways.iter().any(|gateway| gateway.applied > 1)
	}

	/// Whether no copy is in flight, so a path ends here.
	fn settled(&self) -> bool {
		self.in_flight.is_empty()
	}

	/// Whether a path ends here while a gateway has not applied the rumor.
	fn ends_short(&self) -> bool {
		let unapplied = self.gateways.iter().any(|gateway| gateway.applied == 0);
		self.settled() && unapplied
	}

	/// Whether the gateway at `index` holds the digest.
	fn holds(&self, index: usize) -> bool {
		self.gateways.get(index).is_some_and(|gateway| gateway.held)
	}
}

/// The flood of one rumor through the ring under one set of rules.
struct FloodModel {
	rumor: &'static Rumor,
	rules: Rules,
	gateways: Vec<Gateway>,
	in_flight: InFlight,
	restarted: bool,
}

impl FloodModel {
	/// The flood once [`ORIGIN`] published the shared rumor under `rules`.
	fn published(rules: Rules) -> Self {
		let gateway = |index| Gateway { journal: rules.journal(index), applied: 0 };
		let gateways = (0..GATEWAYS).map(gateway).collect();

		let rumor = shared_rumor();
		let mut flood = Self { rumor, rules, gateways, in_flight: InFlight::default(), restarted: false };
		flood.take_in(ORIGIN);
		flood
	}

	/// Journals the rumor at the gateway at `at`, and applies and refloods it
	/// as the intake decides.
	fn take_in(&mut self, at: usize) {
		let rumor = self.rumor;
		let Some(gateway) = self.gateways.get_mut(at) else {
			return;
		};

		let frame = rumor.verified.frame();
		let journaled = rumor.admitted.journal(gateway.journal.as_ref(), SIGNER, frame, NOW);
		let journaled = journaled.expect("the model journal has room for its rumor");
		let Intake::Consume { reflood } = rumor.admitted.intake(journaled, Some(())) else {
			return;
		};

		gateway.apply();

		if reflood.is_some() {
			self.in_flight.send(neighbors(at));
		}
	}

	/// Restarts [`RESTARTING`] with an empty journal, once in a model whose
	/// rules allow it, while its journal holds the digest and a copy to it is
	/// in flight.
	fn restart(&mut self) {
		let (rumor, rules) = (self.rumor, self.rules);
		let inbound = self.in_flight.holds(RESTARTING);
		let Some(gateway) = self.gateways.get_mut(RESTARTING) else {
			return;
		};

		let holds = gateway.holds(rumor.admitted.digest());
		if !rules.restart || self.restarted || !inbound || !holds {
			return;
		}

		gateway.journal = rules.journal(RESTARTING);
		self.restarted = true;
	}
}

impl Model for FloodModel {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let deliveries = (0..GATEWAYS).map(Step::Deliver);
		deliveries.chain([Step::Restart]).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Deliver(to) => {
				if self.in_flight.take(to) {
					self.take_in(to);
				}
			}
			Step::Restart => self.restart(),
		}
	}

	fn facts(&self) -> Snapshot {
		let digest = self.rumor.admitted.digest();
		let state = |gateway: &Gateway| GatewayState { held: gateway.holds(digest), applied: gateway.applied };

		Snapshot {
			gateways: self.gateways.iter().map(state).collect(),
			in_flight: self.in_flight.clone(),
			restarted: self.restarted,
		}
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The rumor of the model, which each search shares.
fn shared_rumor() -> &'static Rumor {
	static RUMOR: OnceLock<Rumor> = OnceLock::new();
	RUMOR.get_or_init(Rumor::fixed)
}

/// The graph of the flood under `rules`.
fn graph(rules: Rules) -> Graph<FloodModel> {
	Graph::search(|| FloodModel::published(rules), MAX_STATES)
}

/// The graph of the flood under the house rules, which the tests of its
/// properties share.
fn house() -> &'static Graph<FloodModel> {
	static HOUSE: OnceLock<Graph<FloodModel>> = OnceLock::new();
	HOUSE.get_or_init(|| graph(Rules::HOUSE))
}

/// Whether each state with a copy in flight reaches one with none, over every
/// step.
fn ends(graph: &Graph<FloodModel>) -> Completion {
	let busy = |state: &Snapshot| !state.settled();
	graph.completion(busy, Snapshot::settled, |_| true)
}

/// The gateways at which a copy of `graph` lands while the journal holds the
/// digest.
fn duplicates(graph: &Graph<FloodModel>) -> HashSet<usize> {
	let states = graph.states();
	let duplicate = |(from, step, _): (usize, Step, usize)| match step {
		Step::Deliver(to) => states.get(from).filter(|state| state.holds(to)).map(|_| to),
		Step::Restart => None,
	};

	graph.edges().filter_map(duplicate).collect()
}

/// At each gateway, the search reaches a copy that lands while the journal
/// holds the digest, which is the hazard of the property of one apply.
#[test]
fn the_flood_model_reaches_a_duplicate_at_each_gateway() {
	let duplicates = duplicates(house());
	assert_eq!(duplicates.len(), GATEWAYS, "{duplicates:?}");
}

/// The search reaches two copies in flight to one gateway at once, so the
/// property of one apply reads the second delivery too.
#[test]
fn the_flood_model_reaches_two_copies_in_flight_to_one_gateway() {
	let two = house().states().iter().any(|state| state.in_flight.holds_two_to_one());
	assert!(two);
}

/// Each gateway applies the rumor at most once.
#[test]
fn the_flood_model_applies_the_rumor_at_most_once_at_each_gateway() {
	let twice = house().states_where(Snapshot::applied_twice);
	assert!(twice.is_empty(), "{twice:?}");
}

/// Every path ends with nothing in flight, and each gateway applied the rumor
/// where a path ends, gateway 2 two hops from the origin included.
#[test]
fn the_flood_model_ends_with_the_rumor_at_each_gateway() {
	let short = house().states_where(Snapshot::ends_short);
	assert_eq!(ends(house()), Completion::HOLDS);
	assert!(short.is_empty(), "{short:?}");
}

/// Journals that forget each digest apply a rumor twice at one gateway, and
/// pass a copy between them with no end, because the journal alone ends a
/// flood.
#[test]
fn the_control_whose_journals_forget_applies_twice_and_never_ends() {
	let flood = graph(Rules { forget: true, ..Rules::HOUSE });

	let twice = flood.states().iter().any(Snapshot::applied_twice);
	let ended = ends(&flood);
	assert!(twice);
	assert!(matches!(ended.divergences, RefinementOutcome::Violated(_)), "{ended:?}");
}

/// A gateway that restarts with an empty journal, while a copy to it is in
/// flight, applies the rumor twice.
#[test]
fn the_control_that_restarts_a_gateway_with_a_copy_in_flight_applies_twice() {
	let flood = graph(Rules { restart: true, ..Rules::HOUSE });
	let twice = flood.states().iter().any(Snapshot::applied_twice);
	assert!(twice);
}
