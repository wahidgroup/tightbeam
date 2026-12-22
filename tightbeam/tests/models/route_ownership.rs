//! The route ownership of a gateway, which the house checker reads as a model.
//!
//! The model is the state graph of one [`ServletRegistry`] that two hives and
//! two peers write to:
//!
//! - From each state it reaches, a search calls each step of each party.
//! - A hive registers a slate, updates its routes, or retires. A peer
//!   advertises a slate at the first order or the second, or relays the slate
//!   of the other peer at the first order, and the gateway evicts the socket of
//!   a peer.
//! - The routes collide between owners of one plane and of two planes. A route
//!   of the first hive spells the key of a route of the first peer, and another
//!   names the socket that the first peer dials. The second hive registers that
//!   socket too. The second peer shares the bytes of the first hive, so its
//!   bucket is the hive's.
//! - The peer kind holds at most one gateway and two routes, and the first peer
//!   advertises three types. The relay kind holds at most one bucket and one
//!   route.
//!
//! The properties hold over every state and every edge:
//!
//! - No step moves a key from one owner to another.
//! - A step removes only the routes of its own party, and an eviction only the
//!   peer routes that dial its socket.
//! - No two owners dial one endpoint, unless both are peers.
//! - Each index row names each route of its type or its bucket once, and no other.
//! - A refused step leaves every route and the order ledger as they were.
//! - The registry refuses an advertisement as stale exactly when it is older
//!   than the last advertisement that it admitted from that peer.
//! - The peer kind and the relay kind each stay within their caps.
//!
//! The two peers dial different sockets, and the sockets of the model name no
//! wildcard, so two routes dial one endpoint exactly when their dial targets
//! render as the same bytes.
//!
//! [`ServletRegistry`]: tightbeam::colony::cluster::ServletRegistry

use core::mem::{discriminant, Discriminant};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use tightbeam::clock::UnixMillis;
use tightbeam::colony::cluster::servlet_registry::{HiveSlate, Routes};
use tightbeam::colony::cluster::{
	AdmittedDial, AdmittedPeerAd, ClusterError, PeerCaps, PheromoneConfig, RelayTrail, RouteKind, ServletEntry,
	ServletRegistry, SharedId,
};
use tightbeam::testing::fdr::{Graph, Model};

/// The hives of the model. A route of the first spells the key of the first
/// route of the first peer, and another names the socket that the first peer
/// dials. The second hive registers that socket too.
const HIVES: [Hive; 2] = [
	Hive { id: b"h", routes: &[(b"x\0a", b"a"), (b"127.0.0.1:9000", b"b")] },
	Hive { id: b"g", routes: &[(b"127.0.0.1:9000", b"b")] },
];

/// The peers of the model. The first peer advertises one type more than the
/// peer kind holds routes, and the second shares the bytes of the first hive.
const PEERS: [Peer; 2] = [
	Peer { identity: b"x", socket: "127.0.0.1:9000", types: &[b"a", b"b", b"c"] },
	Peer { identity: b"h", socket: "127.0.0.1:9001", types: &[b"a"] },
];

/// The caps of the peer kind, at most one gateway and two routes, and of the
/// relay kind, at most one bucket and one route.
const CAPS: PeerCaps = PeerCaps { max_gateways: 1, max_routes: 2, max_relay_buckets: 1, max_relay_routes: 1 };

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 10_000;

/// The count at which a row stops counting the times that it names one route
/// key. Two tells a key named once from a key named again, so the search stays
/// finite when a row names a key once more on each step.
const MAX_NAMINGS: u8 = 2;

/// The orders that a peer states on an advertisement. The registry clock reads
/// the epoch, and its window admits both, so only the order ledger refuses the
/// first after the second.
const ORDERS: [u64; 2] = [0, 1];

/// The members of a list that one step names, one bit for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mask(u8);

impl Mask {
	/// Each mask over a list of `len` members, the empty one first.
	fn each(len: usize) -> impl Iterator<Item = Self> + Clone {
		(0..1u8 << len).map(Mask)
	}

	/// The members of `members` that the mask names.
	fn pick<T: Copy>(self, members: &[T]) -> impl Iterator<Item = T> + '_ {
		let named = members.iter().enumerate().filter(move |(bit, _)| self.0 & (1 << bit) != 0);
		named.map(|(_, member)| *member)
	}
}

/// One hive of the model.
struct Hive {
	/// The identity of the hive, which is also the bucket of its routes.
	id: &'static [u8],
	/// The routes of the hive, each as its address and its type.
	routes: &'static [(&'static [u8], &'static [u8])],
}

impl Hive {
	/// The slate of the routes that `mask` names.
	fn slate(&self, mask: Mask) -> HiveSlate {
		let route = |(address, servlet_type)| ServletEntry::local_fixture(address, servlet_type, self.id);
		HiveSlate::of(self.id, mask.pick(self.routes).map(route))
	}

	/// The addresses of the routes that `mask` names.
	fn addresses(&self, mask: Mask) -> Vec<&'static [u8]> {
		mask.pick(self.routes).map(|(address, _)| address).collect()
	}
}

/// One peer of the model.
struct Peer {
	/// The identity of the peer, which is also the bucket of its routes.
	identity: &'static [u8],
	/// The socket that the peer dials.
	socket: &'static str,
	/// The types that the peer advertises.
	types: &'static [&'static [u8]],
}

impl Peer {
	/// The advertisement of the types that `mask` names, at `order`.
	fn advertisement(&self, mask: Mask, order: u64) -> AdmittedPeerAd {
		let route = |servlet_type| ServletEntry::peer_fixture(servlet_type, self.identity, self.socket);
		AdmittedPeerAd::fixture(self.identity, self.socket, mask.pick(self.types).map(route), order)
	}

	/// The trail of the types that `mask` names, which `relay` carries at the
	/// first order.
	fn trail(&self, relay: &Peer, mask: Mask) -> RelayTrail {
		let relay_id = SharedId::from(relay.identity);
		let relay_dial = AdmittedDial::fixture(relay.socket);
		let trail = self
			.advertisement(mask, ORDERS[0])
			.relay_trail(&relay_id, relay_dial, &PheromoneConfig::default());
		trail.expect("another peer relays each slate of one type or more")
	}
}

/// One step that a hive, a peer, or the gateway takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// The hive at the index of [`HIVES`] registers the slate of the routes
	/// that the mask names.
	Register(usize, Mask),
	/// The hive at the index of [`HIVES`] adds the routes that the first mask
	/// names and removes the routes that the second names, in one update.
	Update(usize, Mask, Mask),
	/// The hive at the index of [`HIVES`] retires.
	Retire(usize),
	/// The peer at the index of [`PEERS`] advertises the slate of its types
	/// that the mask names, at the order.
	Advertise(usize, Mask, u64),
	/// The other peer relays the slate of the types of the peer at the index
	/// of [`PEERS`] that the mask names.
	Relay(usize, Mask),
	/// The gateway evicts the socket of the peer at the index of [`PEERS`].
	Evict(usize),
}

impl Step {
	/// Whether the step may remove `route`. A hive removes its own routes, a
	/// peer its own routes, and an eviction the peer routes that dial the
	/// socket it evicts.
	fn may_remove(self, route: &Route) -> bool {
		match self {
			Step::Register(hive, ..) | Step::Update(hive, ..) | Step::Retire(hive) => {
				route.kind == Kind::Local && route.owner.as_ref() == HIVES[hive].id
			}
			Step::Advertise(peer, ..) | Step::Relay(peer, _) => {
				route.kind.is_peer() && route.owner.as_ref() == PEERS[peer].identity
			}
			Step::Evict(peer) => route.kind.is_peer() && route.dial.as_ref() == PEERS[peer].socket.as_bytes(),
		}
	}
}

/// The kind of one route as a state records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Kind {
	/// A route of a hive.
	Local,
	/// A direct route of a peer.
	Peer,
	/// A relay trail of a peer.
	Relay,
}

impl Kind {
	/// The kind that `kind` names.
	fn of(kind: RouteKind) -> Self {
		match kind {
			RouteKind::Local => Kind::Local,
			RouteKind::Peer => Kind::Peer,
			RouteKind::PeerRelay => Kind::Relay,
		}
	}

	/// Whether the route lives on the peer plane.
	fn is_peer(self) -> bool {
		self != Kind::Local
	}
}

/// One route as a state records it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Route {
	/// The key of the route.
	key: SharedId,
	/// The identity that owns the route.
	owner: SharedId,
	/// The kind of the route.
	kind: Kind,
	/// The type that the route serves.
	servlet_type: SharedId,
	/// The bucket of the route.
	bucket: SharedId,
	/// The bytes of the endpoint that the route dials.
	dial: SharedId,
}

impl Route {
	/// The route that `entry` records.
	fn of(entry: &ServletEntry) -> Self {
		Self {
			key: Arc::clone(entry.route_key()),
			owner: Arc::clone(entry.owner_id()),
			kind: Kind::of(entry.route_kind()),
			servlet_type: Arc::clone(entry.servlet_type()),
			bucket: Arc::clone(entry.bucket()),
			dial: SharedId::from(entry.dial_target().as_bytes()),
		}
	}

	/// Whether `other` belongs to the owner of this route.
	fn same_owner(&self, other: &Route) -> bool {
		self.owner == other.owner && self.kind.is_peer() == other.kind.is_peer()
	}
}

/// One row of an index, which counts the times that it names each route key,
/// up to [`MAX_NAMINGS`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Row(BTreeMap<SharedId, u8>);

impl Row {
	/// Counts one more time that the row names `key`.
	fn name(&mut self, key: &SharedId) {
		let count = self.0.entry(Arc::clone(key)).or_default();
		*count = count.saturating_add(1).min(MAX_NAMINGS);
	}
}

/// The rows of one index by their key.
type Rows = BTreeMap<SharedId, Row>;

/// The routes, the index rows, and the order ledger of one registry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Held {
	/// Each route, in the order of its key.
	routes: Vec<Route>,
	/// The rows of the type index.
	by_type: Rows,
	/// The rows of the bucket index.
	by_bucket: Rows,
	/// The order that each bucket of the ledger last applied at.
	orders: BTreeMap<SharedId, UnixMillis>,
}

impl Held {
	/// The routes, the index rows, and the order ledger of `routes`.
	fn of(routes: &Routes) -> Self {
		let mut held: Vec<Route> = routes.values().map(|entry| Route::of(entry)).collect();
		held.sort();

		let rows = |index: &HashMap<SharedId, Vec<SharedId>>| {
			let mut rows = Rows::new();
			for (key, keys) in index {
				let row = rows.entry(Arc::clone(key)).or_default();
				keys.iter().for_each(|named| row.name(named));
			}

			rows
		};

		let orders = routes.ad_orders().iter().map(|(bucket, order)| (Arc::clone(bucket), *order));
		Self {
			routes: held,
			by_type: rows(routes.by_type()),
			by_bucket: rows(routes.by_bucket()),
			orders: orders.collect(),
		}
	}

	/// The rows that each index holds when it names each route of its key
	/// once, and no other.
	fn derived_rows(&self) -> (Rows, Rows) {
		let (mut by_type, mut by_bucket) = (Rows::new(), Rows::new());
		for route in &self.routes {
			by_type.entry(Arc::clone(&route.servlet_type)).or_default().name(&route.key);
			by_bucket.entry(Arc::clone(&route.bucket)).or_default().name(&route.key);
		}

		(by_type, by_bucket)
	}

	/// Whether each index names each route of its key once, and no other.
	fn indexes_each_route_once(&self) -> bool {
		let (by_type, by_bucket) = self.derived_rows();
		self.by_type == by_type && self.by_bucket == by_bucket
	}

	/// Whether two owners dial one endpoint, and not both of them are peers.
	fn shares_an_endpoint(&self) -> bool {
		let mut pairs = self
			.routes
			.iter()
			.flat_map(|route| self.routes.iter().map(move |other| (route, other)));
		pairs.any(|(route, other)| {
			let both_peers = route.kind.is_peer() && other.kind.is_peer();
			!both_peers && !route.same_owner(other) && route.dial == other.dial
		})
	}

	/// The routes of `kind`, and the buckets that hold them.
	fn load(&self, kind: Kind) -> (usize, usize) {
		let of_kind = self.routes.iter().filter(|route| route.kind == kind);
		let buckets: HashSet<&SharedId> = of_kind.clone().map(|route| &route.bucket).collect();
		(of_kind.count(), buckets.len())
	}

	/// Whether the peer kind and the relay kind each stay within their caps.
	fn within_caps(&self) -> bool {
		let (routes, gateways) = self.load(Kind::Peer);
		let (trails, relays) = self.load(Kind::Relay);
		let direct = routes <= CAPS.max_routes && gateways <= CAPS.max_gateways;
		let relayed = trails <= CAPS.max_relay_routes && relays <= CAPS.max_relay_buckets;
		direct && relayed
	}

	/// The route at `key`.
	fn route(&self, key: &[u8]) -> Option<&Route> {
		self.routes.iter().find(|route| route.key.as_ref() == key)
	}

	/// Whether a route of `kind` sits at `key`.
	fn holds(&self, key: &[u8], kind: Kind) -> bool {
		self.route(key).is_some_and(|route| route.kind == kind)
	}
}

/// What one state holds, and the outcome of its last step.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	/// The routes, the index rows, and the order ledger.
	held: Held,
	/// The refusal of the last step, or none when it applied.
	refused: Option<Discriminant<ClusterError>>,
	/// Whether a refused step moved a route or the order ledger.
	refusal_moved: bool,
	/// The order of the last advertisement that the registry admitted from
	/// each peer of [`PEERS`].
	admitted: [Option<u64>; PEERS.len()],
}

/// One gateway's route registry.
struct Gateway {
	registry: ServletRegistry,
	refused: Option<Discriminant<ClusterError>>,
	refusal_moved: bool,
	admitted: [Option<u64>; PEERS.len()],
}

impl Gateway {
	/// A registry that holds no route.
	fn new() -> Self {
		let admitted = [None; PEERS.len()];
		Self {
			registry: ServletRegistry::fixture(),
			refused: None,
			refusal_moved: false,
			admitted,
		}
	}

	/// The routes, the index rows, and the order ledger of the registry.
	fn held(&self) -> Held {
		let held = self.registry.read_routes(Held::of);
		held.expect("the model never poisons the routes")
	}

	/// Takes `step` as its party does, and returns how the registry answered.
	fn apply(&self, step: Step) -> Result<(), ClusterError> {
		match step {
			Step::Register(hive, mask) => self.registry.reconcile_by_hive(HIVES[hive].slate(mask)),
			Step::Update(hive, added, removed) => {
				let hive = &HIVES[hive];
				let removed = hive.addresses(removed);
				self.registry.apply_address_update(hive.slate(added), &removed)
			}
			Step::Retire(hive) => self.registry.remove_by_hive(HIVES[hive].id).map(drop),
			Step::Advertise(peer, mask, order) => {
				let ad = PEERS[peer].advertisement(mask, order);
				self.registry.reconcile_peer_slate(ad, CAPS).map(drop)
			}
			Step::Relay(origin, mask) => {
				let relay = &PEERS[(origin + 1) % PEERS.len()];
				let trail = PEERS[origin].trail(relay, mask);
				self.registry.reconcile_relay_trail(trail, CAPS).map(drop)
			}
			Step::Evict(peer) => {
				let socket = AdmittedDial::fixture(PEERS[peer].socket).address();
				self.registry.withdraw_peer_by_dial(socket).map(drop)
			}
		}
	}
}

impl Model for Gateway {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let mut steps = Vec::new();
		for (hive, Hive { routes, .. }) in HIVES.iter().enumerate() {
			let masks = Mask::each(routes.len());

			steps.extend(masks.clone().map(|mask| Step::Register(hive, mask)));

			for added in masks.clone() {
				let updates = masks.clone().map(|removed| Step::Update(hive, added, removed));
				steps.extend(updates.filter(|step| *step != Step::Update(hive, Mask(0), Mask(0))));
			}

			steps.push(Step::Retire(hive));
		}

		for (peer, Peer { types, .. }) in PEERS.iter().enumerate() {
			let masks = Mask::each(types.len());
			let advertisements = masks
				.clone()
				.flat_map(|mask| ORDERS.map(|order| Step::Advertise(peer, mask, order)));

			steps.extend(advertisements);
			steps.extend(masks.filter(|mask| *mask != Mask(0)).map(|mask| Step::Relay(peer, mask)));
			steps.push(Step::Evict(peer));
		}

		steps
	}

	fn take(&mut self, step: Step) {
		let before = self.held();
		let outcome = self.apply(step);

		if let (Step::Advertise(peer, _, order), Ok(())) = (step, &outcome) {
			self.admitted[peer] = Some(order);
		}

		self.refused = outcome.err().map(|refusal| discriminant(&refusal));
		if self.refused.is_some() {
			let moved = self.held() != before;
			self.refusal_moved |= moved;
		}
	}

	fn facts(&self) -> Snapshot {
		let (refused, refusal_moved, admitted) = (self.refused, self.refusal_moved, self.admitted);
		Snapshot { held: self.held(), refused, refusal_moved, admitted }
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The graph of the model, which the tests of its properties share.
fn house() -> &'static Graph<Gateway> {
	static HOUSE: OnceLock<Graph<Gateway>> = OnceLock::new();
	HOUSE.get_or_init(|| Graph::search(Gateway::new, MAX_STATES))
}

/// Whether the house graph holds an edge that `leaves` admits, from its state
/// and its step, into a state that `refusal` refused.
fn refused_on(refusal: ClusterError, leaves: impl Fn(&Snapshot, Step) -> bool) -> bool {
	let states = house().states();
	let refusal = Some(discriminant(&refusal));
	let mut refused = house().edges().filter(|(_, _, to)| states[*to].refused == refusal);
	refused.any(|(from, step, _)| leaves(&states[from], step))
}

/// The search reaches the following hazards, so no property holds for want of
/// its hazard:
///
/// - A route of the first hive and a route of the second peer under the bytes of one bucket.
/// - A route of the first hive whose address spells a key of the first peer, beside a route of that peer.
/// - A route of the first peer at the key that a hive address spells.
/// - A route of the first hive at the socket that the first peer dials.
/// - The peer kind at its route cap, and a slate past that cap that the cap alone refuses.
/// - A relay trail, and a trail past the route cap of the relay kind that the cap alone refuses.
/// - A slate of the second hive that the key of the first hive refuses.
/// - A stale advertisement for a bucket that holds no route, which the ledger row of a withdrawal refuses.
/// - A refusal of each of `ServletNotOwned`, `ServletNotFound`,
///   `PeerSlateConflict`, `PeerCapExceeded`, and `StalePeerAd`.
#[test]
fn the_route_model_reaches_each_hazard() {
	let states = house().states();
	let reaches = |hazard: &dyn Fn(&Held) -> bool| states.iter().any(|state| hazard(&state.held));
	let refused = |refusal: ClusterError| {
		let refusal = Some(discriminant(&refusal));
		states.iter().any(|state| state.refused == refusal)
	};

	let shared_bucket = |held: &Held| {
		let mut hive = held.routes.iter().filter(|route| route.kind == Kind::Local);
		hive.any(|route| route.owner.as_ref() == HIVES[0].id) && held.holds(b"h\0a", Kind::Peer)
	};
	let spelled_key = |held: &Held| held.holds(HIVES[0].routes[0].0, Kind::Local) && held.holds(b"x\0b", Kind::Peer);
	let peer_at_spelled_key = |held: &Held| held.holds(HIVES[0].routes[0].0, Kind::Peer);
	let hive_at_socket = |held: &Held| held.holds(HIVES[0].routes[1].0, Kind::Local);
	let full_kind = |held: &Held| held.load(Kind::Peer).0 == CAPS.max_routes;
	let trail = |held: &Held| held.load(Kind::Relay).0 > 0;

	let past_cap = |kind: Kind, cap: usize| {
		refused_on(ClusterError::PeerCapExceeded, |before, step| {
			let slate = match (kind, step) {
				(Kind::Peer, Step::Advertise(peer, mask, _)) | (Kind::Relay, Step::Relay(peer, mask)) => {
					mask.pick(PEERS[peer].types).count()
				}
				_ => 0,
			};

			before.held.load(kind) == (0, 0) && slate > cap
		})
	};
	let contested_key = refused_on(ClusterError::ServletNotOwned, |before, step| {
		let second_hive = matches!(step, Step::Register(1, mask) if mask != Mask(0));
		second_hive && before.held.holds(HIVES[1].routes[0].0, Kind::Local)
	});
	let withdrawn_bucket = refused_on(ClusterError::StalePeerAd, |before, step| {
		let Step::Advertise(peer, ..) = step else {
			return false;
		};

		let mut direct = before.held.routes.iter().filter(|route| route.kind == Kind::Peer);
		!direct.any(|route| route.bucket.as_ref() == PEERS[peer].identity)
	});

	let hazards = [
		reaches(&shared_bucket),
		reaches(&spelled_key),
		reaches(&peer_at_spelled_key),
		reaches(&hive_at_socket),
		reaches(&full_kind),
		past_cap(Kind::Peer, CAPS.max_routes),
		reaches(&trail),
		past_cap(Kind::Relay, CAPS.max_relay_routes),
		contested_key,
		withdrawn_bucket,
		refused(ClusterError::ServletNotOwned),
		refused(ClusterError::ServletNotFound),
		refused(ClusterError::PeerSlateConflict),
		refused(ClusterError::PeerCapExceeded),
		refused(ClusterError::StalePeerAd),
	];
	assert_eq!(hazards, [true; 15]);
}

/// No step moves a key from one owner to another.
#[test]
fn the_route_model_moves_no_key_between_owners() {
	let states = house().states();
	let moved = house().edges().filter(|(from, _, to)| {
		let (before, after) = (&states[*from].held, &states[*to].held);
		let mut kept = after
			.routes
			.iter()
			.filter_map(|route| before.route(&route.key).map(|held| (held, route)));
		kept.any(|(held, route)| !held.same_owner(route))
	});

	let moved: Vec<(usize, Step, usize)> = moved.collect();
	assert!(moved.is_empty(), "{moved:?}");
}

/// A step removes only the routes of its own party, and an eviction only the
/// peer routes that dial its socket.
#[test]
fn the_route_model_removes_no_route_of_another_party() {
	let states = house().states();
	let taken = house().edges().filter(|(from, step, to)| {
		let (before, after) = (&states[*from].held, &states[*to].held);
		let mut left = before.routes.iter().filter(|route| after.route(&route.key).is_none());
		left.any(|route| !step.may_remove(route))
	});

	let taken: Vec<(usize, Step, usize)> = taken.collect();
	assert!(taken.is_empty(), "{taken:?}");
}

/// No two owners dial one endpoint, unless both are peers.
#[test]
fn the_route_model_shares_no_endpoint_across_owners() {
	let shared = house().states_where(|state| state.held.shares_an_endpoint());
	assert!(shared.is_empty(), "{shared:?}");
}

/// Each index row names each route of its type or its bucket once, and no
/// other.
#[test]
fn the_route_model_indexes_each_route_once() {
	let drifted = house().states_where(|state| !state.held.indexes_each_route_once());
	assert!(drifted.is_empty(), "{drifted:?}");
}

/// A refused step leaves every route and the order ledger as they were, so a
/// refused swap leaves no half of a bucket.
#[test]
fn the_route_model_leaves_a_refused_step_whole() {
	let moved = house().states_where(|state| state.refusal_moved);
	assert!(moved.is_empty(), "{moved:?}");
}

/// The registry refuses an advertisement as stale exactly when it is older
/// than the last advertisement that it admitted from that peer, whether the
/// bucket of the peer holds routes or only the ledger row of a withdrawal.
#[test]
fn the_route_model_refuses_exactly_each_stale_advertisement() {
	let states = house().states();
	let stale = Some(discriminant(&ClusterError::StalePeerAd));
	let misjudged = house().edges().filter(|(from, step, to)| {
		let Step::Advertise(peer, _, order) = *step else {
			return false;
		};

		let older = states[*from].admitted[peer].is_some_and(|admitted| order < admitted);
		older != (states[*to].refused == stale)
	});

	let misjudged: Vec<(usize, Step, usize)> = misjudged.collect();
	assert!(misjudged.is_empty(), "{misjudged:?}");
}

/// The peer kind and the relay kind each hold no more routes and no more
/// buckets than their caps.
#[test]
fn the_route_model_holds_each_peer_kind_to_its_caps() {
	let past = house().states_where(|state| !state.held.within_caps());
	assert!(past.is_empty(), "{past:?}");
}
