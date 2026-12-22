//! The order of the control frames of a hive, which the house checker reads
//! as a model.
//!
//! The model is the state graph of the [`ColonyMembership`] of one gateway,
//! one hive with two routes, and the control frames of the hive in flight:
//!
//! - From each state it reaches, a search calls each step of the hive, of the gateway, and of the network.
//! - The hive installs or removes one route and sends an update that names that
//!   route, sends its slate of both routes in a beat, or drains.
//! - Each frame takes the next order of the hive, and the network delivers any frame in flight.
//! - The hive answers the refusal of a frame with its slate, and a drained hive still beats.
//! - The lease of a drained hive ends at the gateway, which keeps its order as a tombstone.
//!
//! The properties hold over every state:
//!
//! - The gateway applies exactly the frames that the rule of the model applies, and holds their routes.
//! - With no frame in flight, the gateway holds the routes that the hive holds,
//!   so a drained hive holds no route.
//! - Each answer to a refusal lands below the order bound of the model.
//!
//! [`ColonyMembership`]: super::ColonyMembership

use core::time::Duration;
use std::sync::OnceLock;

use crate::clock::{Clock, UnixMillis};
use crate::colony::cluster::ClusterError;
use crate::colony::urn::ColonyNamespace;
use crate::testing::fdr::{Graph, Model};

use super::tests::{applied, register_at, retire, update_at, Colony, HIVE};
use super::SharedId;

/// The servlet types of the two routes of the hive.
const ROUTES: [&str; 2] = ["ping", "echo"];

/// The frames that the hive sends of its own, its updates and its beats.
const BUDGET: u8 = 3;

/// The most frames in flight at once: each frame of the budget and the drain.
/// The answer to a refusal takes the place of the frame that refused.
const MAX_FLIGHT: usize = BUDGET as usize + 1;

/// The order of the registration that the model starts from.
const FIRST_ORDER: u8 = 1;

/// The highest order that the hive issues. The hive answers no refusal past
/// it, so the graph is finite under any rule of the gateway. Under the house
/// rule each answer is newer than every frame in flight and lands, so the
/// house model stays below it.
const MAX_ORDER: u8 = 16;

/// The most states that the search finds before it fails, a small multiple of
/// the states of the house model, so a rule whose answers never land fails
/// early.
const MAX_STATES: usize = 10_000;

/// The routes that one side holds, one flag for each of [`ROUTES`].
type Routes = [bool; 2];

/// The servlet types of the routes that `routes` holds.
fn servlets(routes: Routes) -> Vec<&'static str> {
	let pairs = ROUTES.into_iter().zip(routes);
	pairs.filter_map(|(servlet, held)| held.then_some(servlet)).collect()
}

/// The servlet type key of the routes of `servlet`, as the gateway lists it.
fn type_of(servlet: &str) -> SharedId {
	let servlet_type = ColonyNamespace::servlet_fixture(servlet);
	SharedId::from(servlet_type.type_canonical_bytes())
}

/// What one control frame of the hive states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Body {
	/// A registration of the slate, which states both routes.
	Slate(Routes),
	/// An address update that installs the route at `route` of [`ROUTES`], or
	/// removes it.
	Update { route: usize, install: bool },
}

impl Body {
	/// Whether this frame is an address update.
	fn is_an_update(self) -> bool {
		matches!(self, Self::Update { .. })
	}

	/// Whether this frame is a registration that states a route.
	fn registers_a_route(self) -> bool {
		matches!(self, Self::Slate(routes) if routes.contains(&true))
	}

	/// Whether this frame states a route that the hive holds.
	fn states_a_route(self) -> bool {
		match self {
			Self::Slate(routes) => routes.contains(&true),
			Self::Update { install, .. } => install,
		}
	}
}

/// One control frame in flight, at the order the hive stamped on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Sent {
	order: u8,
	body: Body,
}

/// One step of the hive, of the gateway, or of the network.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The hive installs the route at this place of [`ROUTES`], or removes it
	/// when it holds it, and sends an update.
	Toggle(usize),
	/// The hive sends its slate.
	Beat,
	/// The hive removes its routes and sends its empty slate.
	Drain,
	/// The lease of the drained hive ends at the gateway.
	Retire,
	/// The network delivers the frame in flight at this place.
	Deliver(usize),
}

/// The rules of one model, which a control weakens.
#[derive(Debug, Clone, Copy)]
struct Rules {
	/// Whether the gateway reads the order of each frame, or applies each
	/// frame at a fresh order in the order that the frames arrive.
	stated_order: bool,
	/// Whether the hive sends its slate again at a refused slate.
	resends_a_refused_slate: bool,
}

impl Rules {
	/// The rules of the code alone.
	const HOUSE: Self = Self { stated_order: true, resends_a_refused_slate: true };
}

/// The gateway by the rule of the model, apart from the code under check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Rule {
	/// Whether the gateway holds the hive.
	held: bool,
	/// The order of the newest frame that the gateway applied, which the
	/// tombstone of a retired hive keeps.
	newest: u8,
	/// The routes that the gateway holds.
	routes: Routes,
}

impl Rule {
	/// Whether the gateway applies `frame`: its order passes the newest order
	/// of the hive, and an update names a hive that the gateway holds and
	/// removes only a route that the gateway holds.
	fn admits(self, frame: Sent) -> bool {
		let fresh = frame.order > self.newest;
		match frame.body {
			Body::Slate(_) => fresh,
			Body::Update { route, install } => fresh && self.held && (install || self.routes[route]),
		}
	}

	/// The gateway once it takes `frame`.
	fn take(self, frame: Sent) -> Self {
		if !self.admits(frame) {
			return self;
		}

		let mut routes = self.routes;
		match frame.body {
			Body::Slate(stated) => routes = stated,
			Body::Update { route, install } => routes[route] = install,
		}

		Self { held: true, newest: frame.order, routes }
	}

	/// The gateway once the lease of the hive ends: it holds no hive and no
	/// route, and keeps the order.
	fn retired(self) -> Self {
		Self { held: false, routes: [false; 2], ..self }
	}

	/// The order that the registry records for the hive, while it holds the
	/// hive.
	fn recorded(self) -> Option<u64> {
		self.held.then_some(u64::from(self.newest))
	}
}

/// What one state holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	/// The routes that the hive holds.
	hive: Routes,
	/// Whether the hive drained.
	drained: bool,
	/// The frames that the hive sent of its budget.
	sent: u8,
	/// The order of the next frame of the hive.
	next: u8,
	/// The frames in flight, in the order that the hive sent them.
	flight: Vec<Sent>,
	/// The gateway by the rule of the model.
	rule: Rule,
	/// The frames that the gateway took under the arrival control, which the
	/// control orders them by.
	arrivals: u8,
	/// The routes that the gateway holds.
	gateway: Routes,
	/// The order of the newest frame that the registry records for the hive,
	/// past the clock reading at the start, while it holds the hive.
	applied: Option<u64>,
}

impl Snapshot {
	/// Whether the gateway holds the routes and the order that the rule of the
	/// model gives.
	fn follows_the_rule(&self) -> bool {
		self.gateway == self.rule.routes && self.applied == self.rule.recorded()
	}

	/// Whether no frame is in flight, and the gateway holds other routes than
	/// the hive does.
	fn settles_apart(&self) -> bool {
		self.flight.is_empty() && self.gateway != self.hive
	}

	/// Whether a frame in flight is older than the newest frame that the
	/// gateway applied.
	fn holds_an_older_frame(&self) -> bool {
		self.flight.iter().any(|frame| frame.order < self.rule.newest)
	}

	/// Whether the hive drained with a frame in flight that states a route.
	fn drained_with_a_route_in_flight(&self) -> bool {
		self.drained && self.flight.iter().any(|frame| frame.body.states_a_route())
	}

	/// Whether the gateway retired the hive with a registration in flight that
	/// states a route at an order that the tombstone outdates.
	fn retired_with_an_older_route_in_flight(&self) -> bool {
		let outdated = |frame: &Sent| frame.order <= self.rule.newest && frame.body.registers_a_route();
		!self.rule.held && self.flight.iter().any(outdated)
	}
}

/// One gateway and one hive, under one set of rules.
struct Network {
	colony: Colony,
	rules: Rules,
	/// The reading of the gateway clock at the start. Each order lies past it,
	/// as the orders of a hive lie at the clock, so a tombstone stays inside
	/// the window that the registry keeps it for.
	base: UnixMillis,
	hive: Routes,
	drained: bool,
	sent: u8,
	next: u8,
	flight: Vec<Sent>,
	rule: Rule,
	arrivals: u8,
}

impl Network {
	/// A gateway that applied the registration of the hive with no route.
	fn new(rules: Rules) -> Self {
		let colony = Colony::new();
		let base = colony.clock.unix();
		let first = base.saturating_add(Duration::from_millis(u64::from(FIRST_ORDER)));
		let registered = register_at(&colony, HIVE, &[], first);
		registered.expect("a fresh colony admits the hive");

		Self {
			colony,
			rules,
			base,
			hive: [false; 2],
			drained: false,
			sent: 0,
			next: FIRST_ORDER + 1,
			flight: Vec::new(),
			rule: Rule { held: true, newest: FIRST_ORDER, routes: [false; 2] },
			arrivals: FIRST_ORDER,
		}
	}

	/// Whether the hive may send a frame of its budget.
	fn may_send(&self) -> bool {
		self.sent < BUDGET
	}

	/// Whether the hive may change a route: it has not drained, and it may
	/// send.
	fn runs(&self) -> bool {
		!self.drained && self.may_send()
	}

	/// Puts `body` in flight at the next order of the hive.
	///
	/// A step of the hive issues its order and reads its slate as one step.
	/// [`IssueClock::stamped`] issues the order before the read, and
	/// `notify_scaling` issues it after the change lands, so a change that a
	/// read misses takes a later order.
	///
	/// [`IssueClock::stamped`]: crate::colony::protocol::IssueClock::stamped
	fn send(&mut self, body: Body) {
		self.flight.push(Sent { order: self.next, body });
		self.next += 1;
	}

	/// Sends `body` as a frame of the budget.
	fn spend(&mut self, body: Body) {
		self.sent += 1;
		self.send(body);
	}

	/// The order at which the gateway applies `frame`: its own order or, under
	/// the arrival control, the next order of arrival.
	fn order_of(&mut self, frame: Sent) -> UnixMillis {
		let offset = match self.rules.stated_order {
			true => frame.order,
			false => {
				self.arrivals += 1;
				self.arrivals
			}
		};

		self.base.saturating_add(Duration::from_millis(u64::from(offset)))
	}

	/// The gateway applies `frame`.
	fn apply(&mut self, frame: Sent) -> Result<(), ClusterError> {
		let order = self.order_of(frame);
		match frame.body {
			Body::Slate(stated) => register_at(&self.colony, HIVE, &servlets(stated), order),
			Body::Update { route, install: true } => update_at(&self.colony, HIVE, &[ROUTES[route]], &[], order),
			Body::Update { route, install: false } => update_at(&self.colony, HIVE, &[], &[ROUTES[route]], order),
		}
	}

	/// The network delivers the frame in flight at `place`, and the hive
	/// answers its refusal with its slate up to [`MAX_ORDER`].
	///
	/// A refused update falls back to the slate. A gateway that refuses a slate
	/// answers `Aborted`, which the hive retries with a fresh slate.
	fn deliver(&mut self, place: usize) {
		if place >= self.flight.len() {
			return;
		}

		let frame = self.flight.remove(place);
		self.rule = self.rule.take(frame);

		let refused = match self.apply(frame) {
			Ok(()) => false,
			Err(ClusterError::LockPoisoned) => panic!("the model never poisons a registry"),
			Err(_refused) => true,
		};
		let answers = frame.body.is_an_update() || self.rules.resends_a_refused_slate;
		if refused && answers && self.next <= MAX_ORDER {
			self.send(Body::Slate(self.hive));
		}
	}

	/// Whether the registry holds the hive.
	fn holds_the_hive(&self) -> bool {
		self.applied().is_some()
	}

	/// The order that the registry records for the hive, past the clock
	/// reading at the start.
	fn applied(&self) -> Option<u64> {
		let applied = applied(&self.colony, HIVE).expect("the model never poisons the registry");
		applied.map(|order| order.get().saturating_sub(self.base.get()))
	}

	/// The routes that the gateway holds.
	fn gateway(&self) -> Routes {
		let routes = &self.colony.servlets;
		let types = routes.local_servlets().expect("the model never poisons the routes");
		ROUTES.map(|servlet| types.contains(&type_of(servlet)))
	}
}

impl Model for Network {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let toggles = (0..ROUTES.len()).map(Step::Toggle);
		let hive = [Step::Beat, Step::Drain, Step::Retire];
		let network = (0..MAX_FLIGHT).map(Step::Deliver);
		toggles.chain(hive).chain(network).collect()
	}

	fn take(&mut self, step: Step) {
		match step {
			Step::Toggle(route) if self.runs() => {
				let install = !self.hive[route];
				self.hive[route] = install;
				self.spend(Body::Update { route, install });
			}
			Step::Beat if self.may_send() => self.spend(Body::Slate(self.hive)),
			Step::Drain if !self.drained => {
				self.hive = [false; 2];
				self.drained = true;
				self.send(Body::Slate(self.hive));
			}
			Step::Retire if self.drained && self.holds_the_hive() => {
				retire(&self.colony, HIVE).expect("the model never poisons the registry");
				self.rule = self.rule.retired();
			}
			Step::Deliver(place) => self.deliver(place),
			Step::Toggle(_) | Step::Beat | Step::Drain | Step::Retire => {}
		}
	}

	fn facts(&self) -> Snapshot {
		Snapshot {
			hive: self.hive,
			drained: self.drained,
			sent: self.sent,
			next: self.next,
			flight: self.flight.clone(),
			rule: self.rule,
			arrivals: self.arrivals,
			gateway: self.gateway(),
			applied: self.applied(),
		}
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The graph of a model under `rules`.
fn graph(rules: Rules) -> Graph<Network> {
	Graph::search(|| Network::new(rules), MAX_STATES)
}

/// The graph of the house rules, which the property tests share.
fn house() -> &'static Graph<Network> {
	static HOUSE: OnceLock<Graph<Network>> = OnceLock::new();
	HOUSE.get_or_init(|| graph(Rules::HOUSE))
}

/// The search reaches a frame in flight that is older than the newest frame
/// applied, a drained hive with a route in flight, and a retired hive with an
/// outdated registration in flight, so no property holds for want of its
/// hazard.
#[test]
fn the_order_model_reaches_each_hazard() {
	let states = house().states();

	let older = states.iter().any(Snapshot::holds_an_older_frame);
	let drained = states.iter().any(Snapshot::drained_with_a_route_in_flight);
	let retired = states.iter().any(Snapshot::retired_with_an_older_route_in_flight);
	assert_eq!((older, drained, retired), (true, true, true));
}

/// The gateway applies exactly the frames that the rule of the model applies,
/// and holds the routes and the order that those frames state.
#[test]
fn the_order_model_applies_each_frame_by_its_order() {
	let apart = house().states_where(|state| !state.follows_the_rule());
	assert!(apart.is_empty(), "{apart:?}");
}

/// Under the house rule each answer to a refusal lands below the order bound,
/// so the bound cuts no path of the house model short.
#[test]
fn the_order_model_answers_each_refusal_below_its_bound() {
	let reached = house().states().iter().map(|state| state.next).max();
	assert!(reached.is_some_and(|next| next <= MAX_ORDER), "{reached:?}");
}

/// With no frame in flight, the gateway holds the routes that the hive holds,
/// so a drained hive holds no route.
#[test]
fn the_order_model_settles_at_the_slate_of_the_hive() {
	let apart = house().states_where(Snapshot::settles_apart);
	assert!(apart.is_empty(), "{apart:?}");
}

/// A gateway that applies each frame in the order of its arrival settles with
/// a route that a drained hive removed.
#[test]
fn the_control_that_applies_frames_by_arrival_keeps_a_removed_route() {
	let graph = graph(Rules { stated_order: false, ..Rules::HOUSE });
	let kept = graph.states().iter().any(|state| state.drained && state.settles_apart());
	assert!(kept);
}

/// A hive that sends a refused slate once settles apart from the gateway, once
/// one update overtakes another.
#[test]
fn the_control_that_sends_a_refused_slate_once_keeps_a_removed_route() {
	let graph = graph(Rules { resends_a_refused_slate: false, ..Rules::HOUSE });
	let kept = graph.states().iter().any(|state| !state.drained && state.settles_apart());
	assert!(kept);
}
