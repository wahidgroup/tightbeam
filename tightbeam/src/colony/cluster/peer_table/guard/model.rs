//! The peer table, which the house checker reads as a model.
//!
//! The model is the state graph of one [`PeerTable`] with small caps, on a
//! clock that stays still:
//!
//! - From each state it reaches, a search calls each step on each address.
//! - Each learned table holds at most two entries, each prefix bucket of a
//!   table holds at most one, and each signer holds at most one tried entry.
//! - Four learnable addresses span three prefixes, and the anchor shares the prefix of the first two.
//! - A step learns a hint, verifies a probe under one of two signers or under
//!   none, fails a probe, discards a candidate, fails a beat, or expels an
//!   address. One step excludes the gateway's own address, which is the last
//!   learnable address.
//! - A candidate fails at most two probes, so two failed candidates can rank apart.
//!
//! The properties hold over every state and every edge:
//!
//! - No learned table and no prefix bucket passes its cap.
//! - No address sits in both learned tables.
//! - Neither learned table holds the anchor, or the own address once the gateway excludes it.
//! - No signer holds more tried entries than its cap.
//! - No tried peer stays at its failure bound.
//! - No step drops a candidate that never failed a probe, other than the candidate at its own address.
//! - A candidate that yields its slot to an admission has the most failed
//!   probes in the reach of the admitted address.
//! - A hint past a cap lands in the slot of a failed candidate that the cap lets it displace.
//!
//! [`PeerTable`]: crate::colony::cluster::PeerTable

use core::num::NonZeroUsize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use crate::clock::UnixMillis;
use crate::colony::cluster::{AddressGroup, AdmittedDial, MemoryPeerStore, PeerHint, PeerTable};
use crate::constants::MAX_PEER_TRIED_FAILURES;
use crate::testing::fdr::{Graph, Model};

use super::{Bounds, GuardedTable, TableState};

/// The addresses of the model. The first two and the anchor share a prefix.
const ADDRESSES: [&str; 5] = [
	"10.0.0.1:9000",
	"10.0.0.2:9000",
	"10.1.0.1:9000",
	"10.2.0.1:9000",
	"10.0.0.9:9000",
];

/// The index of the anchor in [`ADDRESSES`].
const ANCHOR: usize = 4;

/// The index in [`ADDRESSES`] of the learnable address that the gateway
/// excludes as its own.
const OWN: usize = 3;

/// The signers that a verified probe names.
const SIGNERS: [&[u8]; 2] = [b"signer-a", b"signer-b"];

/// The most entries that each learned table holds.
const MAX_ENTRIES: usize = 2;

/// The most entries of one table that share one prefix bucket.
const MAX_PER_BUCKET: usize = 1;

/// The most tried entries that one signer holds.
const TRIED_PER_SIGNER: usize = 1;

/// The failed probes that a candidate of the model reaches.
const PROBE_FAILURES: usize = 2;

/// The one reading of the clock.
const NOW: UnixMillis = UnixMillis::new(0);

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 100_000;

/// One step that a party of the gateway takes on one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
	/// A peer shares a hint of the address.
	Learn(usize),
	/// A probe of the address verifies the peer, under the signer at the
	/// index of [`SIGNERS`], or under none.
	Verify(usize, Option<usize>),
	/// A feeler probe of the address fails.
	FailProbe(usize),
	/// The gateway drops the candidate at the address.
	Discard(usize),
	/// A beat dial of the address fails.
	FailBeat(usize),
	/// A dial of the address answers from outside the flood.
	Expel(usize),
	/// The gateway excludes its own address.
	ExcludeOwn,
}

impl Step {
	/// The index in [`ADDRESSES`] of the address that the step names.
	fn address(self) -> usize {
		match self {
			Step::Learn(index)
			| Step::Verify(index, _)
			| Step::FailProbe(index)
			| Step::Discard(index)
			| Step::FailBeat(index)
			| Step::Expel(index) => index,
			Step::ExcludeOwn => OWN,
		}
	}
}

/// Where the table holds one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Place {
	/// The failed probes of the candidate, while the new table holds it.
	new: Option<usize>,
	/// The failed beats and the index of the signer of the peer, while the
	/// tried table holds it. The count stops at the failure bound.
	tried: Option<(usize, Option<usize>)>,
}

impl Place {
	/// Where `state` holds the address at `index`.
	fn of(state: &TableState, index: usize) -> Self {
		let dial = dial(index);
		let new = state.new.get(&dial).map(|entry| entry.failures);
		let tried = state.tried.get(&dial).map(|entry| {
			let failures = entry.failures.min(MAX_PEER_TRIED_FAILURES);
			let peer_id = entry.peer_id.as_deref();
			let signer = SIGNERS.iter().position(|signer| Some(*signer) == peer_id);
			(failures, signer)
		});

		Self { new, tried }
	}

	/// Whether a learned table holds the address.
	fn learned(self) -> bool {
		self.new.is_some() || self.tried.is_some()
	}
}

/// What one state holds of each address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	/// Each address, in the order of [`ADDRESSES`].
	places: Vec<Place>,
	/// Whether a probe verified the anchor.
	anchor_verified: bool,
	/// Whether the gateway excluded its own address.
	own_excluded: bool,
}

impl Snapshot {
	/// The place of the address at `index`.
	fn place(&self, index: usize) -> Place {
		self.places[index]
	}

	/// The indexes of the addresses that the new table holds, with the failed
	/// probes of each.
	fn candidates(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
		let places = self.places.iter().enumerate();
		places.filter_map(|(index, place)| place.new.map(|failures| (index, failures)))
	}

	/// The failed beats of each tried peer.
	fn tried_failures(&self) -> impl Iterator<Item = usize> + '_ {
		self.places.iter().filter_map(|place| place.tried.map(|(failures, _)| failures))
	}

	/// The entries of the new table and of the tried table.
	fn table_lengths(&self) -> (usize, usize) {
		let new = self.places.iter().filter(|place| place.new.is_some()).count();
		let tried = self.places.iter().filter(|place| place.tried.is_some()).count();
		(new, tried)
	}

	/// The entries of the new table and of the tried table in the prefix of
	/// the address at `index`.
	fn bucket_lengths(&self, index: usize) -> (usize, usize) {
		let prefix = group(index);
		let shared = self.places.iter().enumerate().filter(|(other, _)| group(*other) == prefix);
		let (mut new, mut tried) = (0, 0);
		for (_, place) in shared {
			new += usize::from(place.new.is_some());
			tried += usize::from(place.tried.is_some());
		}

		(new, tried)
	}

	/// The most entries that one table holds in one prefix.
	fn fullest_bucket(&self) -> usize {
		let lengths = (0..ADDRESSES.len()).map(|index| self.bucket_lengths(index));
		lengths.map(|(new, tried)| new.max(tried)).max().unwrap_or(0)
	}

	/// Whether an address sits in both learned tables.
	fn holds_one_address_twice(&self) -> bool {
		self.places.iter().any(|place| place.new.is_some() && place.tried.is_some())
	}

	/// Whether a learned table holds the anchor, or the own address once the
	/// gateway excluded it.
	fn holds_an_excluded_address(&self) -> bool {
		let own = self.own_excluded && self.place(OWN).learned();
		self.place(ANCHOR).learned() || own
	}

	/// The most tried entries that one signer holds.
	fn fullest_signer(&self) -> usize {
		let signers = self
			.places
			.iter()
			.filter_map(|place| place.tried.and_then(|(_, signer)| signer));
		let mut held: HashMap<usize, usize> = HashMap::new();
		for signer in signers {
			*held.entry(signer).or_default() += 1;
		}

		held.into_values().max().unwrap_or(0)
	}

	/// Whether a tried peer sits at its failure bound.
	fn keeps_a_dead_peer(&self) -> bool {
		self.tried_failures().any(|failures| failures >= MAX_PEER_TRIED_FAILURES)
	}

	/// The failed candidates whose slot a candidate at `index` may take, with
	/// the failed probes of each. At a full bucket they are those of its own
	/// prefix, and otherwise those of every prefix.
	fn failed_in_reach(&self, index: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
		let full_bucket = self.bucket_lengths(index).0 >= MAX_PER_BUCKET;
		let in_reach = move |other: usize| !full_bucket || group(other) == group(index);
		let failed = self.candidates().filter(|(_, failures)| *failures > 0);
		failed.filter(move |(other, _)| in_reach(*other))
	}

	/// Whether a hint of the address at `index` passes a cap, and a failed
	/// candidate in its reach holds a slot.
	///
	/// A learned or excluded address takes no slot.
	fn owes_a_slot_to(&self, index: usize) -> bool {
		let excluded = index == ANCHOR || (index == OWN && self.own_excluded);
		if excluded || self.place(index).learned() {
			return false;
		}

		let full_bucket = self.bucket_lengths(index).0 >= MAX_PER_BUCKET;
		let full_table = self.table_lengths().0 >= MAX_ENTRIES;
		let mut failed = self.failed_in_reach(index);
		(full_bucket || full_table) && failed.next().is_some()
	}

	/// Whether a hint of the address at `index` is owed a slot, and the failed
	/// candidates in its reach hold different counts of failed probes.
	fn owes_a_ranked_slot_to(&self, index: usize) -> bool {
		let counts: HashSet<usize> = self.failed_in_reach(index).map(|(_, failures)| failures).collect();
		self.owes_a_slot_to(index) && counts.len() > 1
	}
}

/// The admitted dial of the address at `index` of [`ADDRESSES`].
fn dial(index: usize) -> AdmittedDial {
	AdmittedDial::fixture(ADDRESSES[index])
}

/// The prefix of the address at `index` of [`ADDRESSES`].
fn group(index: usize) -> AddressGroup {
	dial(index).address().group()
}

/// One gateway's peer table under the caps of the model.
struct Gateway {
	table: PeerTable,
}

impl Gateway {
	/// A table with no entry, which holds the anchor of the model.
	fn new() -> Self {
		let anchor = dial(ANCHOR);
		let bounds = Bounds {
			anchors: HashSet::from([anchor]),
			tried_per_signer: NonZeroUsize::new(TRIED_PER_SIGNER),
			max_new: MAX_ENTRIES,
			max_tried: MAX_ENTRIES,
			max_per_bucket: MAX_PER_BUCKET,
		};

		let state = GuardedTable::new(bounds, []);
		Self {
			table: PeerTable::assemble(Vec::from([anchor]), state, Arc::new(MemoryPeerStore)),
		}
	}

	/// Whether the candidate at `index` failed each probe that the model lets
	/// it fail.
	fn failed_each_probe(&self, index: usize) -> bool {
		let place = self.table.state.read(|state| Place::of(state, index));
		let new = place.expect("the model never poisons the table").new;
		new.is_some_and(|failures| failures >= PROBE_FAILURES)
	}
}

impl Model for Gateway {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let signers: Vec<Option<usize>> = [None].into_iter().chain((0..SIGNERS.len()).map(Some)).collect();
		let of_address = |index: usize| {
			let verify = signers.iter().map(move |signer| Step::Verify(index, *signer));
			let others = [Step::Learn(index), Step::FailProbe(index), Step::Discard(index)];
			let ends = [Step::FailBeat(index), Step::Expel(index)];
			others.into_iter().chain(verify).chain(ends)
		};

		let per_address = (0..ADDRESSES.len()).flat_map(of_address);
		per_address.chain([Step::ExcludeOwn]).collect()
	}

	fn take(&mut self, step: Step) {
		let outcome = match step {
			Step::Learn(index) => {
				let hint = PeerHint::fixture(ADDRESSES[index]);
				self.table.learn([hint], NOW).map(drop)
			}
			Step::Verify(index, signer) => {
				let peer_id = signer.map(|signer| SIGNERS[signer]);
				self.table.promote(dial(index), peer_id, NOW).map(drop)
			}
			Step::FailProbe(index) => {
				if self.failed_each_probe(index) {
					return;
				}

				self.table.record_probe_failure(dial(index), NOW)
			}
			Step::Discard(index) => self.table.discard(dial(index)),
			Step::FailBeat(index) => self.table.record_failure(dial(index)).map(drop),
			Step::Expel(index) => self.table.expel(dial(index)),
			Step::ExcludeOwn => self.table.exclude_self(dial(OWN).address()),
		};

		outcome.expect("the model never poisons the table");
	}

	fn facts(&self) -> Snapshot {
		let read = self.table.state.read(|state| {
			let places = (0..ADDRESSES.len()).map(|index| Place::of(state, index)).collect();
			let anchor_verified = state.anchors_verified.contains_key(&dial(ANCHOR));
			let own_excluded = state.local == Some(dial(OWN).address());

			Snapshot { places, anchor_verified, own_excluded }
		});

		read.expect("the model never poisons the table")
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

/// Each edge of the house graph on which a candidate at another address than
/// that of the step leaves the new table, with the index of that candidate.
fn displacements() -> impl Iterator<Item = (usize, Step, usize, usize)> {
	let states = house().states();
	house().edges().flat_map(move |(from, step, to)| {
		let (before, after) = (&states[from], &states[to]);
		let left = before.candidates().filter(move |(index, _)| after.place(*index).new.is_none());
		let displaced = left.filter(move |(index, _)| *index != step.address());
		displaced.map(move |(index, _)| (from, step, to, index))
	})
}

/// The search reaches the following hazards, so no property holds for want of
/// its hazard:
///
/// - Each table at its cap, and a bucket of the new table at its cap while the table has room.
/// - A resident under one signer beside an untested candidate of its prefix,
///   while the other signer holds its cap.
/// - A signer at its cap, and a tried peer one failure short of its bound.
/// - A hint that a failed candidate owes its slot, and two failed candidates in
///   the reach of one hint that rank apart.
/// - A verified anchor, and an excluded own address.
#[test]
fn the_peer_table_model_reaches_each_hazard() {
	let states = house().states();
	let reaches = |hazard: &dyn Fn(&Snapshot) -> bool| states.iter().any(hazard);
	let owed = |state: &Snapshot| (0..ADDRESSES.len()).any(|index| state.owes_a_slot_to(index));
	let ranked = |state: &Snapshot| (0..ADDRESSES.len()).any(|index| state.owes_a_ranked_slot_to(index));
	let fallback = |state: &Snapshot| {
		let resident = state.place(0).tried.is_some_and(|(_, signer)| signer == Some(0));
		let other = state.place(2).tried.is_some_and(|(_, signer)| signer == Some(1));
		resident && other && state.place(1).new == Some(0)
	};

	let hazards = [
		reaches(&|state| state.table_lengths() == (MAX_ENTRIES, MAX_ENTRIES)),
		reaches(&|state| state.table_lengths().0 < MAX_ENTRIES && state.bucket_lengths(0).0 == MAX_PER_BUCKET),
		reaches(&fallback),
		reaches(&|state| state.fullest_signer() == TRIED_PER_SIGNER),
		reaches(&|state| state.tried_failures().any(|failures| failures == MAX_PEER_TRIED_FAILURES - 1)),
		reaches(&owed),
		reaches(&ranked),
		reaches(&|state| state.anchor_verified),
		reaches(&|state| state.own_excluded),
	];
	assert_eq!(hazards, [true; 9]);
}

/// Neither learned table passes its cap.
#[test]
fn the_peer_table_model_keeps_each_table_within_its_cap() {
	let past = house().states_where(|state| {
		let (new, tried) = state.table_lengths();
		new > MAX_ENTRIES || tried > MAX_ENTRIES
	});
	assert!(past.is_empty(), "{past:?}");
}

/// No prefix bucket of either table passes its cap.
#[test]
fn the_peer_table_model_keeps_each_bucket_within_its_cap() {
	let past = house().states_where(|state| state.fullest_bucket() > MAX_PER_BUCKET);
	assert!(past.is_empty(), "{past:?}");
}

/// No address sits in both learned tables.
#[test]
fn the_peer_table_model_holds_no_address_in_both_tables() {
	let twice = house().states_where(Snapshot::holds_one_address_twice);
	assert!(twice.is_empty(), "{twice:?}");
}

/// Neither learned table holds the anchor, or the own address once the
/// gateway excludes it.
#[test]
fn the_peer_table_model_holds_no_excluded_address() {
	let held = house().states_where(Snapshot::holds_an_excluded_address);
	assert!(held.is_empty(), "{held:?}");
}

/// No signer holds more tried entries than its cap.
#[test]
fn the_peer_table_model_holds_each_signer_to_its_cap() {
	let past = house().states_where(|state| state.fullest_signer() > TRIED_PER_SIGNER);
	assert!(past.is_empty(), "{past:?}");
}

/// No tried peer stays at its failure bound.
#[test]
fn the_peer_table_model_evicts_each_tried_peer_at_its_bound() {
	let dead = house().states_where(Snapshot::keeps_a_dead_peer);
	assert!(dead.is_empty(), "{dead:?}");
}

/// No step drops a candidate that never failed a probe, other than the
/// candidate at its own address.
#[test]
fn the_peer_table_model_displaces_no_untested_candidate() {
	let states = house().states();
	let untested = displacements().filter(|(from, _, _, index)| states[*from].place(*index).new == Some(0));

	let displaced: Vec<(usize, Step, usize, usize)> = untested.collect();
	assert!(displaced.is_empty(), "{displaced:?}");
}

/// A candidate that yields its slot to an admission has the most failed
/// probes in the reach of the admitted address.
#[test]
fn the_peer_table_model_displaces_the_most_failed_candidate() {
	let states = house().states();
	let outranked = displacements().filter(|(from, step, _, index)| {
		let before = &states[*from];
		let failures = before.place(*index).new;
		let most = before.failed_in_reach(step.address()).map(|(_, failures)| failures).max();
		failures != most
	});

	let outranked: Vec<(usize, Step, usize, usize)> = outranked.collect();
	assert!(outranked.is_empty(), "{outranked:?}");
}

/// From each state where a hint passes a cap and a failed candidate in its
/// reach holds a slot, the hint lands in the new table.
#[test]
fn the_peer_table_model_gives_a_failed_slot_to_a_newcomer() {
	let states = house().states();
	let landed: HashSet<(usize, usize)> = house()
		.edges()
		.filter_map(|(from, step, to)| match step {
			Step::Learn(index) if states[to].place(index).new.is_some() => Some((from, index)),
			_ => None,
		})
		.collect();

	let mut refused = Vec::new();
	for (from, state) in states.iter().enumerate() {
		let owed = (0..ADDRESSES.len()).filter(|index| state.owes_a_slot_to(*index));
		let unpaid = owed.filter(|index| !landed.contains(&(from, *index)));
		refused.extend(unpaid.map(|index| (state, index)));
	}

	assert!(refused.is_empty(), "{refused:?}");
}
