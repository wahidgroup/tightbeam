//! The hive registry holds membership and utilization. Servlet routes live
//! in [`ServletRegistry`], and the colony membership view moves a hive
//! through both registries as one step.

use core::num::NonZeroU32;
use core::time::Duration;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use super::error::ClusterError;
use crate::basis_points::BasisPoints;
use crate::clock::{Clock, MonotonicInstant, UnixMillis};
use crate::cms::signed_data::SignerIdentifier;
use crate::colony::bound_dial::{BoundDial, ExpectedSigner};
use crate::colony::cluster::servlet_registry::{DialTarget, HiveSlate, ServletRegistry};
use crate::colony::cluster::{FreshnessWindow, PruneClock};
use crate::constants::DEFAULT_COMMAND_FRESHNESS_WINDOW_MS;
use crate::policy::TransitStatus;

/// The shared byte slice of a hive or servlet identifier.
pub type SharedId = Arc<[u8]>;

/// The entry of a registered hive in the cluster.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct HiveEntry {
	/// The hive's control address.
	pub address: SharedId,
	/// The utilization the hive last reported.
	pub utilization: BasisPoints,
	/// The lease that keeps the hive registered.
	pub lease: Lease,
	/// The metadata the hive supplied at registration, if any.
	pub metadata: Option<Arc<[u8]>>,
	/// The signer identifier bound at registration, read once from the frame
	/// that registered the hive.
	///
	/// Every registration binds one, so the field is required. An entry with no
	/// signer would accept re-registration from anyone (CWE-639).
	pub signer: Arc<SignerIdentifier>,
	/// The issue time of the newest control frame of the hive that the
	/// gateway applied. A later frame of the hive must state a later one.
	///
	/// The registry keeps the order of a hive whose lease ends for one control
	/// freshness window, so a frame that the hive sent before it left cannot
	/// register it again.
	applied: UnixMillis,
}

impl HiveEntry {
	/// The dial of this hive's control address, bound to the signer of its
	/// registration.
	///
	/// The control plane answers under the identity that signs the hive's
	/// registrations, so a heartbeat admits that identity alone (CWE-346).
	pub(crate) fn bound_dial<'a, P: 'a>(&self) -> BoundDial<'a, P> {
		let target = DialTarget::of_registered(&self.address);

		BoundDial::new(target, ExpectedSigner::Hive(Arc::clone(&self.signer)))
	}

	/// Admits a control frame that `signer` signed at `order`, which may
	/// change this registration.
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- another signer holds the registration (CWE-639).
	/// - [`ClusterError::StaleHiveControl`] -- the frame is no newer than the
	///   newest frame applied, so it can carry an older slate of the hive
	///   (CWE-362).
	fn admits(&self, signer: &SignerIdentifier, order: UnixMillis) -> Result<(), ClusterError> {
		if !self.binds(signer) {
			return Err(ClusterError::SignerMismatch);
		}
		if self.outdates(order) {
			return Err(ClusterError::StaleHiveControl);
		}

		Ok(())
	}

	/// Whether a frame of this hive at `order` is no newer than the newest
	/// frame applied for it.
	fn outdates(&self, order: UnixMillis) -> bool {
		order <= self.applied
	}

	/// Whether `signer` is the signer that this registration binds.
	fn binds(&self, signer: &SignerIdentifier) -> bool {
		self.signer.as_ref() == signer
	}

	/// Whether `other` names the registration of this entry: the same address
	/// under the same signer.
	pub(crate) fn same_registration(&self, other: &HiveEntry) -> bool {
		self.address == other.address && self.signer == other.signer
	}

	/// Settles, at `now`, the heartbeat that ended with `answer` on this
	/// registration under `policy`, and answers what it did to the lease. A
	/// live answer also stores the utilization it reported.
	fn settle(
		&mut self,
		answer: Result<BasisPoints, TransitStatus>,
		now: MonotonicInstant,
		policy: LeasePolicy,
	) -> LeaseStep {
		let step = self.lease.after(answer, now, policy);
		if let LeaseStep::Renewed(lease) | LeaseStep::Counted(lease) = step {
			self.lease = lease;
		}
		if let Ok(utilization) = answer {
			self.utilization = utilization;
		}

		step
	}

	/// A registration at `addr` under the signer whose key identifier is
	/// `signer`, with a lease granted at the start of a manual clock.
	#[cfg(test)]
	pub(crate) fn fixture(addr: &[u8], signer: &[u8]) -> Self {
		use crate::der::asn1::OctetString;
		use crate::testing::fixtures::TestClock;
		use crate::x509::ext::pkix::SubjectKeyIdentifier;

		let key_id = OctetString::new(signer).expect("a fixture key identifier fits an OCTET STRING");
		let signer = Arc::new(SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(key_id)));
		let lease = Lease::granted(TestClock::manual().monotonic());

		Self {
			address: SharedId::from(addr),
			utilization: BasisPoints::default(),
			lease,
			metadata: None,
			signer,
			applied: UnixMillis::default(),
		}
	}
}

/// The lease of one registered hive: when it last renewed, and how many
/// heartbeats in a row failed since.
///
/// - The registration of a hive that the registry does not hold grants a
///   lease, and a live heartbeat renews it.
/// - A registration of a held hive keeps its lease.
/// - A failed heartbeat ends it at the failure bound of its registry, or once
///   the hive gave no live answer for longer than the timeout of its registry.
/// - Only the registration of a hive that the registry does not hold, or the
///   end of a heartbeat, moves it, so a hive keeps its lease while it waits
///   for a dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
	renewed: MonotonicInstant,
	failures: u32,
}

/// What one heartbeat does to a [`Lease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseStep {
	/// A live answer renewed the lease to this one.
	Renewed(Lease),
	/// A failure counted, and the lease holds as this one.
	Counted(Lease),
	/// The lease ended, so the hive leaves the registry.
	Retired,
}

impl Lease {
	/// A lease that renewed at `now`, with no failure counted.
	const fn granted(now: MonotonicInstant) -> Self {
		Self { renewed: now, failures: 0 }
	}

	/// The instant of the last renewal, read on the gateway clock.
	#[must_use]
	pub const fn renewed(&self) -> MonotonicInstant {
		self.renewed
	}

	/// The count of heartbeats in a row that failed since the last renewal.
	#[must_use]
	pub const fn failures(&self) -> u32 {
		self.failures
	}

	/// What a heartbeat that ended with `answer` does to this lease at `now`,
	/// under `policy`.
	///
	/// - A live answer renews the lease at `now` and clears its count.
	/// - A failure counts one more, and ends the lease at the bound, or past
	///   the timeout since the last renewal.
	fn after(
		self,
		answer: Result<BasisPoints, TransitStatus>,
		now: MonotonicInstant,
		policy: LeasePolicy,
	) -> LeaseStep {
		if answer.is_ok() {
			return LeaseStep::Renewed(Self::granted(now));
		}

		let silence = now.saturating_duration_since(self.renewed);
		match policy.counted(self.failures) {
			Some(failures) if !policy.expired(silence) => LeaseStep::Counted(Self { failures, ..self }),
			_ => LeaseStep::Retired,
		}
	}
}

/// The bounds of every lease in one registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeasePolicy {
	/// The silence after which a failed heartbeat ends a lease.
	timeout: Duration,
	/// The count of heartbeats in a row whose failure ends a lease.
	max_failures: NonZeroU32,
}

impl LeasePolicy {
	/// The bounds of a lease that a failed heartbeat ends after `timeout` of
	/// silence, or at `max_failures` failed heartbeats in a row. A bound of 0
	/// ends a lease at its first failure, as 1 does.
	const fn new(timeout: Duration, max_failures: u32) -> Self {
		let max_failures = match NonZeroU32::new(max_failures) {
			Some(max_failures) => max_failures,
			None => NonZeroU32::MIN,
		};

		Self { timeout, max_failures }
	}

	/// The count after one more failure, or `None` when that failure reaches
	/// the bound.
	fn counted(self, failures: u32) -> Option<u32> {
		let counted = failures.saturating_add(1);
		(counted < self.max_failures.get()).then_some(counted)
	}

	/// Whether a lease silent for `silence` expired. A lease exactly at the
	/// timeout holds.
	fn expired(self, silence: Duration) -> bool {
		silence > self.timeout
	}
}

/// The registered hives, keyed by control address.
///
/// A hive's address update changes [`ServletRegistry`] alone, so readers ask
/// that registry, the one index every mutator keeps current.
///
/// A signer check and the insert it guards run under one guard (CWE-362,
/// CWE-367).
struct Members {
	hives: HashMap<SharedId, HiveEntry>,
	/// The registrations whose leases ended, one for each signer that left an
	/// id, kept as tombstones while their orders lie inside the window of
	/// `retired_clock`.
	retired: HashMap<SharedId, Vec<HiveEntry>>,
	/// The clock that the tombstones prune at, with the window they last.
	retired_clock: PruneClock,
}

impl Members {
	/// No hive and no tombstone, with tombstones that last `window`.
	fn new(window: FreshnessWindow) -> Self {
		Self {
			hives: HashMap::new(),
			retired: HashMap::new(),
			retired_clock: PruneClock::new(window),
		}
	}

	/// Whether `incoming` may claim `hive_id`.
	///
	/// A registered hive accepts re-registration only from the signer bound
	/// at its first registration. An unregistered id is free (CWE-639).
	fn admits_signer(&self, hive_id: impl AsRef<[u8]>, incoming: &SignerIdentifier) -> bool {
		let hive_id = hive_id.as_ref();
		let Some(existing) = self.hives.get(hive_id) else {
			return true;
		};

		existing.binds(incoming)
	}

	/// Admits a registration of `hive_id` that `signer` signed at `order`.
	///
	/// - A held id admits what [`HiveEntry::admits`] admits.
	/// - A free id admits a registration unless the tombstone that its signer left at the id outdates it.
	fn admits_registration(
		&self,
		hive_id: impl AsRef<[u8]>,
		signer: &SignerIdentifier,
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_id = hive_id.as_ref();
		if let Some(held) = self.hives.get(hive_id) {
			return held.admits(signer, order);
		}

		let tombstones = self.retired.get(hive_id).map(Vec::as_slice).unwrap_or_default();
		let outdated = tombstones.iter().any(|left| left.binds(signer) && left.outdates(order));
		match outdated {
			true => Err(ClusterError::StaleHiveControl),
			false => Ok(()),
		}
	}

	/// Admits an address update of `hive_id` that `signer` signed at `order`,
	/// by the rule of [`HiveEntry::admits`].
	///
	/// A free id refuses, unlike for [`Self::admits_registration`]. An update
	/// names a hive that holds a registration, so a claim on an id that nobody
	/// holds is unattributable (CWE-639).
	fn admits_update(
		&self,
		hive_id: impl AsRef<[u8]>,
		signer: &SignerIdentifier,
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_id = hive_id.as_ref();
		let Some(held) = self.hives.get(hive_id) else {
			return Err(ClusterError::SignerMismatch);
		};

		held.admits(signer, order)
	}

	/// Records that the gateway applied a control frame of `hive_id` at
	/// `order`.
	fn record_order(&mut self, hive_id: impl AsRef<[u8]>, order: UnixMillis) {
		let hive_id = hive_id.as_ref();
		if let Some(held) = self.hives.get_mut(hive_id) {
			held.applied = order;
		}
	}

	/// Replaces any prior registration and returns the entry it displaced.
	fn insert(&mut self, hive_id: SharedId, entry: HiveEntry) -> Option<HiveEntry> {
		self.hives.insert(hive_id, entry)
	}

	/// Installs `entry`, a registration of `hive_id`, by the lease rule of
	/// [`HiveRegistry::register`], and returns the entry it displaced.
	fn register(&mut self, hive_id: SharedId, mut entry: HiveEntry) -> Option<HiveEntry> {
		match self.hives.entry(hive_id) {
			Entry::Occupied(mut held) => {
				let settled = held.get();
				(entry.lease, entry.utilization) = (settled.lease, settled.utilization);
				Some(held.insert(entry))
			}
			Entry::Vacant(free) => {
				free.insert(entry);
				None
			}
		}
	}

	fn remove(&mut self, hive_id: impl AsRef<[u8]>) -> Option<HiveEntry> {
		let hive_id = hive_id.as_ref();
		self.hives.remove(hive_id)
	}

	fn signer_for(&self, hive_id: impl AsRef<[u8]>) -> Option<Arc<SignerIdentifier>> {
		let hive_id = hive_id.as_ref();
		self.hives.get(hive_id).map(|entry| Arc::clone(&entry.signer))
	}

	fn entry(&self, hive_id: impl AsRef<[u8]>) -> Option<HiveEntry> {
		let hive_id = hive_id.as_ref();
		self.hives.get(hive_id).cloned()
	}

	/// Settles, at `now`, the heartbeat that ended with `answer` on `dialed`,
	/// the registration that it dialed, and removes the hive whose lease it
	/// ends, which leaves its tombstone at `unix_now`. A hive that left, or an
	/// address that another signer holds, answers `None`.
	fn settle(
		&mut self,
		dialed: &HiveEntry,
		answer: Result<BasisPoints, TransitStatus>,
		now: MonotonicInstant,
		unix_now: UnixMillis,
		policy: LeasePolicy,
	) -> Option<LeaseStep> {
		let address = dialed.address.as_ref();
		let entry = self.hives.get_mut(address).filter(|held| held.same_registration(dialed))?;

		let step = entry.settle(answer, now, policy);
		if step == LeaseStep::Retired {
			let left = self.hives.remove(address);
			if let Some(left) = left {
				self.bury(left, unix_now);
			}
		}

		Some(step)
	}

	/// Keeps `left`, the registration of a hive whose lease ended, as a
	/// tombstone at `unix_now`, and drops each tombstone whose order left the
	/// window (CWE-770).
	///
	/// `left` replaces the tombstone of its own signer at its id alone, so the
	/// departure of another signer from the id keeps the order of each hive
	/// that left it before (CWE-362).
	fn bury(&mut self, left: HiveEntry, unix_now: UnixMillis) {
		let at = self.retired_clock.advance(unix_now);
		let clock = self.retired_clock;

		let buried = self.retired.entry(Arc::clone(&left.address)).or_default();
		buried.retain(|earlier| !earlier.binds(&left.signer));
		buried.push(left);

		self.retired.retain(|_, buried| {
			buried.retain(|left| clock.keeps(left.applied, at));
			!buried.is_empty()
		});
	}

	fn all(&self) -> Vec<HiveEntry> {
		self.hives.values().cloned().collect()
	}

	fn len(&self) -> usize {
		self.hives.len()
	}
}

/// The registry of hives, keyed by control address.
///
/// [`ServletRegistry`] owns every route and answers which servlet types a
/// hive serves.
///
/// # Lock order
///
/// Each method takes this registry's one lock, runs only registry code under
/// the guard, and releases it before it returns. So a call here is its
/// caller's innermost acquisition, and the membership view relies on that to
/// touch this registry and [`ServletRegistry`] in sequence.
///
/// # Poisoned lock
///
/// A panic under the member lock can leave a half-written table, so every
/// method propagates [`ClusterError::LockPoisoned`] rather than read around
/// it. A poisoned std lock never clears, so the caller that sees it is the
/// one that ends.
pub struct HiveRegistry {
	members: RwLock<Members>,
	/// The bounds of every lease this registry grants.
	policy: LeasePolicy,
	/// The clock that stamps and judges leases.
	clock: Arc<dyn Clock>,
}

impl HiveRegistry {
	/// Creates a registry that evicts a hive at a failed heartbeat once it
	/// gave no live answer for longer than `timeout`, or at `max_failures`
	/// failed heartbeats in a row, judged on `clock`. A `max_failures` of 0
	/// evicts a hive at its first failure, as 1 does.
	pub fn new(timeout: Duration, max_failures: u32, clock: Arc<dyn Clock>) -> Self {
		let policy = LeasePolicy::new(timeout, max_failures);
		let window = FreshnessWindow::new(Duration::from_millis(DEFAULT_COMMAND_FRESHNESS_WINDOW_MS));
		Self { members: RwLock::new(Members::new(window)), policy, clock }
	}

	/// Sets the window that the tombstone of a retired hive lasts, normally
	/// the control freshness window of the gateway. A frame past that window
	/// meets the freshness gate, so the two bounds together refuse each frame
	/// that the hive sent before it left.
	#[must_use]
	pub(crate) fn with_tombstone_window(mut self, window: Duration) -> Self {
		let members = self.members.get_mut().unwrap_or_else(PoisonError::into_inner);
		members.retired_clock = PruneClock::new(FreshnessWindow::new(window));
		self
	}

	/// Registers a hive and binds its control-plane signer.
	///
	/// Returns the registration this call displaced, if any. A caller that next
	/// installs dependent state needs it to put the previous registration back
	/// if that install fails, so dropping it forfeits the rollback.
	///
	/// # Signer binding
	///
	/// `signer` is the [`SignerIdentifier`] of the registration frame. Later
	/// `ServletAddressUpdate` calls must present the same signer for this hive
	/// id, and the registry admits re-registration only from the signer it
	/// bound first (CWE-639).
	///
	/// # Order
	///
	/// `order` is the issue time of the registration frame. The registry
	/// refuses a registration at or below the order of the newest frame it
	/// applied for this hive, or that the tombstone of its signer holds, so a
	/// slate that the hive sent earlier never replaces one that it sent later
	/// (CWE-362).
	///
	/// # Lease
	///
	/// A registration of a free id grants a lease. A registration of a held id
	/// keeps the lease and the utilization that the heartbeats of the hive
	/// settled, so only a live heartbeat renews the lease, and a hive that
	/// registers again between failed heartbeats still leaves at the bound.
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- a different signer already holds this hive id.
	/// - [`ClusterError::StaleHiveControl`] -- the order is at or below the last order applied for the hive.
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn register(
		&self,
		hive_id: SharedId,
		metadata: Option<Vec<u8>>,
		signer: Arc<SignerIdentifier>,
		order: UnixMillis,
	) -> Result<Option<HiveEntry>, ClusterError> {
		let metadata: Option<Arc<[u8]>> = metadata.map(Into::into);
		let claimed = Arc::clone(&signer);

		let address = Arc::clone(&hive_id);
		let entry = HiveEntry {
			address,
			utilization: BasisPoints::default(),
			lease: Lease::granted(self.clock.monotonic()),
			metadata,
			signer,
			applied: order,
		};

		let mut members = self.members.write()?;
		members.admits_registration(hive_id.as_ref(), &claimed, order)?;
		Ok(members.register(hive_id, entry))
	}

	/// Puts back the registration that a rolled-back registration displaced.
	///
	/// # Signer check
	///
	/// The restored entry passes its registration's signer check under one
	/// guard, so this mutator keeps the binding that [`HiveRegistry::register`]
	/// enforces (CWE-639). The check refuses only while another signer holds
	/// the id, and a refusal leaves the table as it is, as for a refused
	/// registration.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn restore(&self, hive_id: SharedId, entry: HiveEntry) -> Result<(), ClusterError> {
		let mut members = self.members.write()?;
		let claimed = Arc::clone(&entry.signer);
		if members.admits_signer(hive_id.as_ref(), &claimed) {
			members.insert(hive_id, entry);
		}

		Ok(())
	}

	/// The signer bound to `hive_id` at registration, if any.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	pub fn signer_for(&self, hive_id: impl AsRef<[u8]>) -> Result<Option<Arc<SignerIdentifier>>, ClusterError> {
		let hive_id = hive_id.as_ref();
		let members = self.members.read()?;
		Ok(members.signer_for(hive_id))
	}

	/// The registration of the hive at `hive_id`, if one is held.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	pub(crate) fn entry(&self, hive_id: impl AsRef<[u8]>) -> Result<Option<HiveEntry>, ClusterError> {
		let hive_id = hive_id.as_ref();
		let members = self.members.read()?;
		Ok(members.entry(hive_id))
	}

	/// Admits an address update of `hive_id` that `claimed` signed at
	/// `order`, by the rule of [`Members::admits_update`].
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- no registration of `hive_id` binds `claimed`.
	/// - [`ClusterError::StaleHiveControl`] -- the order is at or below the last order applied for the hive.
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn admits_update(
		&self,
		hive_id: impl AsRef<[u8]>,
		claimed: &SignerIdentifier,
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_id = hive_id.as_ref();
		let members = self.members.read()?;
		members.admits_update(hive_id, claimed, order)
	}

	/// Records that the gateway applied a control frame of `hive_id` at
	/// `order`.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn record_order(&self, hive_id: impl AsRef<[u8]>, order: UnixMillis) -> Result<(), ClusterError> {
		let hive_id = hive_id.as_ref();
		self.members.write()?.record_order(hive_id, order);
		Ok(())
	}

	/// Unregisters a hive and returns the entry it held.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn unregister(&self, hive_id: impl AsRef<[u8]>) -> Result<Option<HiveEntry>, ClusterError> {
		let hive_id = hive_id.as_ref();
		Ok(self.members.write()?.remove(hive_id))
	}

	/// Settles the heartbeat that ended with `answer` on `dialed`, the
	/// registration that it dialed, at the instant of the registry's clock,
	/// and removes the hive whose lease it ends. A registration that holds no
	/// lease answers `None`.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn settle(
		&self,
		dialed: &HiveEntry,
		answer: Result<BasisPoints, TransitStatus>,
	) -> Result<Option<LeaseStep>, ClusterError> {
		let now = self.clock.monotonic();
		let unix_now = self.clock.unix();
		Ok(self.members.write()?.settle(dialed, answer, now, unix_now, self.policy))
	}

	/// A snapshot of every registered hive.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	pub fn all_hives(&self) -> Result<Vec<HiveEntry>, ClusterError> {
		let members = self.members.read()?;
		Ok(members.all())
	}

	/// The number of registered hives.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	pub fn len(&self) -> Result<usize, ClusterError> {
		let members = self.members.read()?;
		Ok(members.len())
	}

	/// Whether no hive is registered.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	pub fn is_empty(&self) -> Result<bool, ClusterError> {
		Ok(self.len()? == 0)
	}
}

/// What one heartbeat does to the membership of the registration it dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BeatOutcome {
	/// The hive answered alive, so its lease renewed and its count cleared.
	Renewed,
	/// The heartbeat failed, and the failure counted. The hive stays below
	/// the bound with this many failures.
	Counted(u32),
	/// The failure reached the bound, or came past the timeout since the last
	/// renewal, so the hive left with its routes. `remaining` is the count of
	/// hives in the registry after the retire.
	Retired { remaining: usize },
	/// The registration that the heartbeat dialed holds no lease, because the
	/// hive left or another signer holds its address. The heartbeat settles
	/// nothing.
	Unregistered,
}

/// The two registries one hive's membership spans.
///
/// A hive's entry is in [`HiveRegistry`] and its servlet routes are in
/// [`ServletRegistry`]. The pair enters and leaves together, so admission and
/// retirement are operations here, not a sequence each caller repeats.
/// Retiring the entry alone would leave routes to a retired hive.
pub(crate) struct ColonyMembership<'a> {
	hives: &'a HiveRegistry,
	servlets: &'a ServletRegistry,
	/// Every operation here holds this lock, so the pair moves as one step
	/// even though each registry takes its own lock.
	admission: &'a Mutex<()>,
}

impl<'a> ColonyMembership<'a> {
	/// Views the pair of registries a gateway serves.
	///
	/// `admission` is the gateway's own, so every view it hands out shares
	/// one serialized path.
	pub(crate) fn new(hives: &'a HiveRegistry, servlets: &'a ServletRegistry, admission: &'a Mutex<()>) -> Self {
		Self { hives, servlets, admission }
	}

	/// Holds the admission path for one whole membership move.
	///
	/// The guarded value is `()`, so a poisoned lock carries no damaged state,
	/// and the guard recovers rather than refuse the caller.
	fn hold_admission(&self) -> MutexGuard<'_, ()> {
		self.admission.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// Admits one hive with the servlet slate it registered at `order` and the
	/// `metadata` it sent, and returns the count of hives after the install.
	///
	/// - A slate that fails to install rolls the entry back, so a refused registration leaves no half of it.
	/// - The count reads under the hold of the install, so no other membership move lands between the two.
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- a different signer holds this hive id.
	/// - [`ClusterError::StaleHiveControl`] -- the order is at or below the last order applied for the hive.
	/// - [`ClusterError::ServletNotOwned`] -- the slate claims an address another owner holds.
	/// - [`ClusterError::LockPoisoned`] -- either registry is poisoned.
	pub(crate) fn admit(
		&self,
		metadata: Option<Vec<u8>>,
		signer: Arc<SignerIdentifier>,
		slate: HiveSlate,
		order: UnixMillis,
	) -> Result<usize, ClusterError> {
		let hive_addr = Arc::clone(slate.hive_id());
		let _admission = self.hold_admission();

		let displaced = self.hives.register(Arc::clone(&hive_addr), metadata, signer, order)?;
		let Err(refused) = self.servlets.reconcile_by_hive(slate) else {
			return self.hives.len();
		};

		// A re-registration rolls back to the entry it replaced, with the
		// order of that entry, so a hive that served before this request
		// arrived continues to serve.
		match displaced {
			Some(previous) => self.hives.restore(hive_addr, previous)?,
			None => self.drop_membership(&hive_addr)?,
		}

		Err(refused)
	}

	/// Applies one hive's servlet address delta under its signer bind and its
	/// order.
	///
	/// The checks, the route write, and the record of the order share the
	/// admission hold, so a concurrent retirement cannot have its dropped
	/// routes reinstalled behind it (CWE-362, CWE-367). A refused update
	/// records no order.
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- `signer` is not the signer bound at registration.
	/// - [`ClusterError::StaleHiveControl`] -- the order is at or below the last order applied for the hive.
	/// - [`ClusterError::ServletNotOwned`] -- an address belongs to another owner.
	/// - [`ClusterError::ServletNotFound`] -- a removal names an absent address.
	/// - [`ClusterError::LockPoisoned`] -- either registry is poisoned.
	pub(crate) fn update_addresses(
		&self,
		signer: &SignerIdentifier,
		added: HiveSlate,
		removed: &[&[u8]],
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_id = Arc::clone(added.hive_id());
		let _admission = self.hold_admission();

		self.hives.admits_update(&hive_id, signer, order)?;
		self.servlets.apply_address_update(added, removed)?;
		self.hives.record_order(&hive_id, order)
	}

	/// Settles one heartbeat against `dialed`, the registration that the
	/// heartbeat dialed.
	///
	/// - A live answer renews the lease, stores the utilization it carries, and clears the failure count.
	/// - Any other end counts one failure. The failure that reaches the bound,
	///   or that comes past the timeout since the last renewal, retires the hive
	///   with every route it owned.
	/// - A heartbeat of a registration that holds no lease settles nothing, so
	///   a heartbeat that outlives its hive never counts against another
	///   signer that holds the address later (CWE-367).
	///
	/// The lease or the count, the retire, and the read of the remaining hives
	/// hold one admission, so a retire's count names the registry it left.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- either registry is poisoned.
	pub(crate) fn settle_beat(
		&self,
		dialed: &HiveEntry,
		answer: Result<BasisPoints, TransitStatus>,
	) -> Result<BeatOutcome, ClusterError> {
		let _admission = self.hold_admission();

		let settled = match self.hives.settle(dialed, answer)? {
			None => BeatOutcome::Unregistered,
			Some(LeaseStep::Renewed(_)) => BeatOutcome::Renewed,
			Some(LeaseStep::Counted(lease)) => BeatOutcome::Counted(lease.failures()),
			Some(LeaseStep::Retired) => {
				self.servlets.remove_by_hive(&dialed.address)?;
				BeatOutcome::Retired { remaining: self.hives.len()? }
			}
		};

		Ok(settled)
	}

	/// Retires one hive for a caller that already holds `admission`.
	fn drop_membership(&self, hive_addr: impl AsRef<[u8]>) -> Result<(), ClusterError> {
		let hive_addr = hive_addr.as_ref();

		self.hives.unregister(hive_addr)?;
		self.servlets.remove_by_hive(hive_addr)?;

		Ok(())
	}
}

#[cfg(all(test, feature = "testing-fdr"))]
mod model;

#[cfg(all(test, feature = "testing-fdr"))]
mod order_model;

#[cfg(test)]
mod tests {
	use core::mem::discriminant;
	use core::str::from_utf8;

	use super::*;
	use crate::clock::ManualClock;
	use crate::colony::cluster::ClusterConfig;
	use crate::colony::protocol::{IssueClock, ServletInfo};
	use crate::colony::urn::ColonyNamespace;
	use crate::der::asn1::OctetString;
	use crate::tb_cases;
	use crate::testing::fixtures::TestClock;
	use crate::testing::TestResult;
	use crate::x509::ext::pkix::SubjectKeyIdentifier;

	/// The silence after which a failed beat ends a fixture lease.
	const TTL: Duration = Duration::from_secs(15);

	/// The count of failed beats in a row that ends a fixture lease.
	const MAX_FAILURES: u32 = 3;

	/// The order at which the order tests register their fixture hive.
	const REGISTERED_AT: UnixMillis = UnixMillis::new(1_000);

	/// The control address of the hive of the order tests.
	pub(super) const HIVE: &[u8] = b"hive-a";

	/// A hive registry whose lease a failed beat ends after `ttl` of silence,
	/// or at `max_failures` failed beats, beside the manual clock it reads.
	fn hive_registry_on(ttl: Duration, max_failures: u32) -> (HiveRegistry, Arc<ManualClock>) {
		let clock = TestClock::manual();
		(HiveRegistry::new(ttl, max_failures, TestClock::erased(&clock)), clock)
	}

	/// A hive registry with the fixture lease, on a manual clock.
	fn hive_registry() -> HiveRegistry {
		hive_registry_on(TTL, MAX_FAILURES).0
	}

	/// A signer named by the subject key identifier `id`.
	fn signer_named(id: &[u8]) -> Arc<SignerIdentifier> {
		let key_id = OctetString::new(id).expect("a fixture key identifier fits an OCTET STRING");
		Arc::new(SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(key_id)))
	}

	/// The signer every fixture registration binds. Registration always
	/// names one, so the tests name one too.
	fn test_signer() -> Arc<SignerIdentifier> {
		signer_named(b"test-signer")
	}

	/// The shared id of the hive at `addr`.
	fn hive_id(addr: &[u8]) -> SharedId {
		SharedId::from(addr)
	}

	/// The locator of the route of `servlet` that the hive at `addr` installs,
	/// which is also the address of that route.
	fn route_locator(addr: &[u8], servlet: &str) -> String {
		let hive = from_utf8(addr).expect("fixture addresses are UTF-8");
		format!("{hive}.{servlet}")
	}

	/// One local route for `hive_addr` of each of `servlets`, the shape a
	/// registration installs. Each route has a locator of its own, as each
	/// instance of a hive listens at its own address.
	fn slate(hive_addr: &SharedId, servlets: &[&str]) -> HiveSlate {
		let servlet_at = |servlet: &&str| {
			let locator = route_locator(hive_addr, servlet);
			ServletInfo {
				servlet_id: ColonyNamespace::instance_fixture(servlet, &locator),
				address: locator.into_bytes(),
				signer: ServletInfo::fixture_signer(),
			}
		};

		let servlets: Vec<ServletInfo> = servlets.iter().map(servlet_at).collect();
		let slate = ClusterConfig::fixture().servlet_slate(&servlets, hive_addr);
		slate.expect("fixture locators name their own address")
	}

	/// The pair of registries one gateway serves, with the admission lock
	/// that binds them, the manual clock of its hive lease, and the orders
	/// that its hives stamp on that clock.
	pub(super) struct Colony {
		pub(super) hives: HiveRegistry,
		pub(super) servlets: ServletRegistry,
		admission: Mutex<()>,
		pub(super) clock: Arc<ManualClock>,
		orders: IssueClock,
	}

	impl Colony {
		/// The registries of a gateway under the fixture lease.
		pub(super) fn new() -> Self {
			Self::with_lease(TTL, MAX_FAILURES)
		}

		/// The registries of a gateway whose lease ends at `max_failures`
		/// failed beats in a row.
		fn failing_at(max_failures: u32) -> Self {
			Self::with_lease(TTL, max_failures)
		}

		/// The registries of a gateway whose lease a failed beat ends after
		/// `ttl` of silence, or at `max_failures` failed beats in a row.
		pub(super) fn with_lease(ttl: Duration, max_failures: u32) -> Self {
			let (hives, clock) = hive_registry_on(ttl, max_failures);
			let orders = IssueClock::new(TestClock::erased(&clock));
			Self {
				hives,
				servlets: ServletRegistry::fixture(),
				admission: Mutex::new(()),
				clock,
				orders,
			}
		}

		pub(super) fn membership(&self) -> ColonyMembership<'_> {
			ColonyMembership::new(&self.hives, &self.servlets, &self.admission)
		}

		/// The order of the next control frame of a fixture hive.
		pub(super) fn next_order(&self) -> UnixMillis {
			self.orders.issue().instant()
		}

		/// The registration that the colony holds at `addr`, which a
		/// heartbeat dials.
		fn dialed(&self, addr: &[u8]) -> HiveEntry {
			let entry = self.hives.entry(addr).expect("the fixture never poisons the registry");
			entry.expect("the fixture dials a registered hive")
		}
	}

	/// Admits the hive at `addr` into `colony` with one route of `servlet`,
	/// at the next order of the colony.
	pub(super) fn admit(colony: &Colony, addr: &[u8], servlet: &str) -> Result<(), ClusterError> {
		register_at(colony, addr, &[servlet], colony.next_order())
	}

	/// Admits the hive at `addr` into `colony` at `order`, with one route of
	/// each of `servlets`.
	pub(super) fn register_at(
		colony: &Colony,
		addr: &[u8],
		servlets: &[&str],
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		register_as(colony, addr, test_signer(), servlets, order)
	}

	/// Admits the hive at `addr` into `colony` under `signer` at `order`, with
	/// one route of each of `servlets`.
	fn register_as(
		colony: &Colony,
		addr: &[u8],
		signer: Arc<SignerIdentifier>,
		servlets: &[&str],
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_addr = hive_id(addr);
		let membership = colony.membership();
		let admitted = membership.admit(None, signer, slate(&hive_addr, servlets), order);
		admitted.map(drop)
	}

	/// Updates the hive at `addr` in `colony` at `order`. The update adds a
	/// route of each of `added` and removes the route of each of `removed`.
	pub(super) fn update_at(
		colony: &Colony,
		addr: &[u8],
		added: &[&str],
		removed: &[&str],
		order: UnixMillis,
	) -> Result<(), ClusterError> {
		let hive_addr = hive_id(addr);
		let locators: Vec<String> = removed.iter().map(|servlet| route_locator(addr, servlet)).collect();
		let removed: Vec<&[u8]> = locators.iter().map(String::as_bytes).collect();

		let membership = colony.membership();
		membership.update_addresses(&test_signer(), slate(&hive_addr, added), &removed, order)
	}

	/// Fails the beats of the hive at `addr` in `colony` until its lease ends.
	pub(super) fn retire(colony: &Colony, addr: &[u8]) -> Result<(), ClusterError> {
		let membership = colony.membership();
		let dialed = colony.dialed(addr);
		for _ in 0..MAX_FAILURES {
			membership.settle_beat(&dialed, Err(REFUSED))?;
		}

		Ok(())
	}

	/// The order of the newest control frame that `colony` applied for the
	/// hive at `addr`, while it holds the hive.
	pub(super) fn applied(colony: &Colony, addr: &[u8]) -> Result<Option<UnixMillis>, ClusterError> {
		let entry = colony.hives.entry(addr)?;
		Ok(entry.map(|entry| entry.applied))
	}

	/// Admits a hive at each of `addrs` into `colony`, each with one route.
	fn admit_hives(colony: &Colony, addrs: &[&[u8]]) {
		let admitted = addrs.iter().try_for_each(|addr| admit(colony, addr, "ping"));
		admitted.expect("a fresh colony admits each fixture hive");
	}

	/// The status of a beat that the hive refused.
	pub(super) const REFUSED: TransitStatus = TransitStatus::Unavailable;

	/// An entry at `addr` bound to `signer` that `colony` does not hold, as a
	/// heartbeat that outlived its registration dialed it.
	fn unheld_entry(colony: &Colony, addr: &[u8], signer: Arc<SignerIdentifier>) -> HiveEntry {
		let address = SharedId::from(addr);
		let lease = Lease::granted(colony.clock.monotonic());
		HiveEntry {
			address,
			utilization: BasisPoints::default(),
			lease,
			metadata: None,
			signer,
			applied: UnixMillis::default(),
		}
	}

	/// The registration that a fixture heartbeat dialed.
	#[derive(Debug, Clone, Copy)]
	enum Dialed {
		/// The registration that the colony holds at this address.
		Held(&'static [u8]),
		/// A registration at this address that the colony never held.
		Absent(&'static [u8]),
		/// A registration at a held address under another signer than the
		/// one bound there.
		Rebound(&'static [u8]),
	}

	impl Dialed {
		/// The entry that the heartbeat dialed in `colony`.
		fn entry(self, colony: &Colony) -> HiveEntry {
			match self {
				Self::Held(addr) => colony.dialed(addr),
				Self::Absent(addr) => unheld_entry(colony, addr, test_signer()),
				Self::Rebound(addr) => unheld_entry(colony, addr, signer_named(b"another-signer")),
			}
		}
	}

	/// A hive whose beats fail `max_failures` times in a row leaves the
	/// registry with every route it owned.
	#[test]
	fn a_hive_whose_beats_fail_max_failures_times_leaves_with_its_routes() -> TestResult {
		let colony = Colony::failing_at(2);
		admit_hives(&colony, &[b"hive1"]);

		let membership = colony.membership();
		let dialed = colony.dialed(b"hive1");
		membership.settle_beat(&dialed, Err(REFUSED))?;
		membership.settle_beat(&dialed, Err(REFUSED))?;

		assert_eq!((colony.hives.len()?, colony.servlets.len()?), (0, 0));
		Ok(())
	}

	/// One failed beat: the registration it dialed, the failure bound, the
	/// seconds since the registration, what it settled, and the hives and the
	/// routes that it left of two.
	type Failed = (Dialed, u32, u64, BeatOutcome, (usize, usize));

	// A failure below the bound and within the timeout counts and keeps the
	// hive. The failure that reaches the bound, or that comes past the
	// timeout, retires the hive with its route, and names the hives that the
	// retire left. A failure of a registration the registry does not hold, at
	// a free address or at one that another signer holds, settles nothing.
	tb_cases! {
		fn a_failed_beat((dialed, max_failures, silence, expected, left): Failed) -> TestResult {
			let colony = Colony::failing_at(max_failures);
			admit_hives(&colony, &[b"hive1", b"hive2"]);
			colony.clock.advance(Duration::from_secs(silence));

			let dialed = dialed.entry(&colony);
			let settled = colony.membership().settle_beat(&dialed, Err(REFUSED))?;
			let after = (colony.hives.len()?, colony.servlets.len()?);
			assert_eq!((settled, after), (expected, left));
			Ok(())
		}
		cases {
			below_the_bound_within_the_timeout_counts => (Dialed::Held(b"hive1"), 2, 1, BeatOutcome::Counted(1), (2, 2)),
			at_the_bound_retires => (Dialed::Held(b"hive1"), 1, 1, BeatOutcome::Retired { remaining: 1 }, (1, 1)),
			past_the_timeout_retires_below_the_bound => (Dialed::Held(b"hive1"), 2, 16, BeatOutcome::Retired { remaining: 1 }, (1, 1)),
			of_an_unregistered_hive_settles_nothing => (Dialed::Absent(b"hive9"), 1, 16, BeatOutcome::Unregistered, (2, 2)),
			of_a_rebound_address_settles_nothing => (Dialed::Rebound(b"hive1"), 1, 16, BeatOutcome::Unregistered, (2, 2)),
		}
	}

	// A live answer of a registration the registry does not hold renews no
	// lease and stores no utilization, so the holder of the address keeps
	// its own.
	tb_cases! {
		fn a_live_beat_of_an_unheld_registration_settles_nothing(dialed: Dialed) -> TestResult {
			let colony = Colony::new();
			admit_hives(&colony, &[b"hive1"]);

			let granted = colony.dialed(b"hive1").lease;

			colony.clock.advance(Duration::from_secs(1));

			let dialed = dialed.entry(&colony);
			let settled = colony.membership().settle_beat(&dialed, Ok(crate::bps!(5000)))?;

			let held = colony.dialed(b"hive1");
			let expected = (BeatOutcome::Unregistered, granted, BasisPoints::default());
			assert_eq!((settled, held.lease, held.utilization), expected);
			Ok(())
		}
		cases {
			at_a_free_address => Dialed::Absent(b"hive9"),
			at_an_address_another_signer_holds => Dialed::Rebound(b"hive1"),
		}
	}

	/// A live beat stores the utilization that the hive reported.
	#[test]
	fn a_live_beat_records_the_utilization_it_reported() -> TestResult {
		let colony = Colony::new();
		admit_hives(&colony, &[b"hive1"]);
		let dialed = colony.dialed(b"hive1");
		colony.membership().settle_beat(&dialed, Ok(crate::bps!(5000)))?;

		let hives = colony.hives.all_hives()?.into_iter();
		let utilization: Vec<BasisPoints> = hives.map(|hive| hive.utilization).collect();
		assert_eq!(utilization, [crate::bps!(5000)]);
		Ok(())
	}

	/// A live beat clears the failures counted before it, so the next refused
	/// beat counts from one.
	#[test]
	fn a_live_beat_clears_the_failures_counted_before_it() -> TestResult {
		let colony = Colony::new();
		admit_hives(&colony, &[b"hive1"]);

		let membership = colony.membership();
		let dialed = colony.dialed(b"hive1");
		membership.settle_beat(&dialed, Err(REFUSED))?;
		membership.settle_beat(&dialed, Ok(BasisPoints::default()))?;

		let settled = membership.settle_beat(&dialed, Err(REFUSED))?;
		assert_eq!(settled, BeatOutcome::Counted(1));
		Ok(())
	}

	/// A registration again keeps the lease, so a beat that fails past the
	/// timeout since the last renewal retires the hive, whatever registration
	/// comes between.
	#[test]
	fn a_failure_after_a_registration_again_reads_the_silence_since_the_renewal() -> TestResult {
		let colony = Colony::new();
		admit_hives(&colony, &[b"hive1"]);
		let dialed = colony.dialed(b"hive1");

		colony.clock.advance(TTL + Duration::from_secs(1));
		admit_hives(&colony, &[b"hive1"]);

		let settled = colony.membership().settle_beat(&dialed, Err(REFUSED))?;
		assert_eq!((settled, colony.hives.len()?), (BeatOutcome::Retired { remaining: 0 }, 0));
		Ok(())
	}

	/// A registration again keeps the count of failed beats, so a hive that
	/// registers between its failed beats leaves at the bound.
	#[test]
	fn a_registration_again_keeps_the_count_of_failed_beats() -> TestResult {
		let colony = Colony::failing_at(2);
		admit(&colony, HIVE, "ping")?;

		let membership = colony.membership();
		membership.settle_beat(&colony.dialed(HIVE), Err(REFUSED))?;
		admit(&colony, HIVE, "ping")?;

		let settled = membership.settle_beat(&colony.dialed(HIVE), Err(REFUSED))?;
		assert_eq!(settled, BeatOutcome::Retired { remaining: 0 });
		Ok(())
	}

	/// A registration again keeps the utilization of the last live beat.
	#[test]
	fn a_registration_again_keeps_the_utilization() -> TestResult {
		let colony = Colony::new();
		admit(&colony, HIVE, "ping")?;
		colony.membership().settle_beat(&colony.dialed(HIVE), Ok(crate::bps!(5000)))?;
		admit(&colony, HIVE, "ping")?;
		assert_eq!(colony.dialed(HIVE).utilization, crate::bps!(5000));
		Ok(())
	}

	/// A registered hive lists at the address it registered from.
	#[test]
	fn a_registered_hive_lists_at_its_address() -> TestResult {
		let registry = hive_registry();
		registry.register(hive_id(b"127.0.0.1:8080"), None, test_signer(), REGISTERED_AT)?;

		let hives = registry.all_hives()?.into_iter();
		let addresses: Vec<SharedId> = hives.map(|hive| hive.address).collect();
		assert_eq!(addresses, [SharedId::from(b"127.0.0.1:8080".as_slice())]);
		Ok(())
	}

	/// An unregistered hive leaves the registry, and the call returns the
	/// entry it removed.
	#[test]
	fn an_unregistered_hive_leaves_the_registry() -> TestResult {
		let registry = hive_registry();
		registry.register(hive_id(b"127.0.0.1:8080"), None, test_signer(), REGISTERED_AT)?;

		let removed = registry.unregister(b"127.0.0.1:8080")?.map(|hive| hive.address);
		let left = SharedId::from(b"127.0.0.1:8080".as_slice());
		assert_eq!((removed, registry.len()?), (Some(left), 0));
		Ok(())
	}

	/// `all_hives` lists every registered hive with the metadata it
	/// registered, in address order.
	#[test]
	fn all_hives_lists_every_registered_hive() -> TestResult {
		let registry = hive_registry();
		let described = Some(b"metadata".to_vec());

		registry.register(hive_id(b"hive1"), None, test_signer(), REGISTERED_AT)?;
		registry.register(hive_id(b"hive2"), described, test_signer(), REGISTERED_AT)?;

		let hives = registry.all_hives()?.into_iter();
		let mut listed: Vec<(SharedId, Option<Arc<[u8]>>)> = hives.map(|hive| (hive.address, hive.metadata)).collect();
		listed.sort();

		let expected = [
			(SharedId::from(b"hive1".as_slice()), None),
			(SharedId::from(b"hive2".as_slice()), Some(Arc::from(b"metadata".as_slice()))),
		];
		assert_eq!(listed, expected);
		Ok(())
	}

	/// The policy of the lease table: a timeout of 2 seconds, and a bound of
	/// 2 failed beats in a row.
	const TABLE_POLICY: LeasePolicy = LeasePolicy::new(Duration::from_secs(2), 2);

	/// One cell of the lease table: the count of the lease, the seconds since
	/// its renewal, the answer of the beat, and what the beat leaves.
	type Cell = (u32, u64, Result<BasisPoints, TransitStatus>, Leaves);

	/// What one cell of the lease table leaves.
	#[derive(Debug, Clone, Copy)]
	enum Leaves {
		/// The lease renews at the instant of the beat, with no failure.
		Renewed,
		/// The lease holds with this count.
		Counted(u32),
		/// The lease ends.
		Retired,
	}

	impl Leaves {
		/// The step that this cell names for `lease`, under a beat that ended
		/// at `now`.
		fn of(self, lease: Lease, now: MonotonicInstant) -> LeaseStep {
			match self {
				Self::Renewed => LeaseStep::Renewed(Lease::granted(now)),
				Self::Counted(failures) => LeaseStep::Counted(Lease { failures, ..lease }),
				Self::Retired => LeaseStep::Retired,
			}
		}
	}

	// Every cell of the lease table: a count below the bound by more than one
	// failure, or by one, against a silence within, at, and past the timeout,
	// under a live and a failed answer. Only a failure reads the silence, and
	// a lease exactly at the timeout holds.
	tb_cases! {
		fn the_lease_table((failures, silence, answer, leaves): Cell) -> TestResult {
			let start = TestClock::manual().monotonic();
			let now = start.checked_add(Duration::from_secs(silence)).ok_or("the fixture instant fits")?;
			let lease = Lease { renewed: start, failures };

			assert_eq!(lease.after(answer, now, TABLE_POLICY), leaves.of(lease, now));
			Ok(())
		}
		cases {
			below_within_live_renews => (0, 1, Ok(BasisPoints::default()), Leaves::Renewed),
			below_within_failed_counts => (0, 1, Err(REFUSED), Leaves::Counted(1)),
			below_at_timeout_live_renews => (0, 2, Ok(BasisPoints::default()), Leaves::Renewed),
			below_at_timeout_failed_counts => (0, 2, Err(REFUSED), Leaves::Counted(1)),
			below_past_live_renews => (0, 3, Ok(BasisPoints::default()), Leaves::Renewed),
			below_past_failed_retires => (0, 3, Err(REFUSED), Leaves::Retired),
			one_short_within_live_renews => (1, 1, Ok(BasisPoints::default()), Leaves::Renewed),
			one_short_within_failed_retires => (1, 1, Err(REFUSED), Leaves::Retired),
			one_short_at_timeout_live_renews => (1, 2, Ok(BasisPoints::default()), Leaves::Renewed),
			one_short_at_timeout_failed_retires => (1, 2, Err(REFUSED), Leaves::Retired),
			one_short_past_live_renews => (1, 3, Ok(BasisPoints::default()), Leaves::Renewed),
			one_short_past_failed_retires => (1, 3, Err(REFUSED), Leaves::Retired),
		}
	}

	// A bound of 0 ends a lease at its first failure, as a bound of 1 does.
	tb_cases! {
		fn a_first_failure_ends_a_lease_under_a_bound_of(max_failures: u32) {
			let now = TestClock::manual().monotonic();
			let lease = Lease::granted(now);
			let policy = LeasePolicy::new(Duration::from_secs(2), max_failures);
			assert_eq!(lease.after(Err(REFUSED), now, policy), LeaseStep::Retired);
		}
		cases {
			zero => 0,
			one => 1,
		}
	}

	/// Over every run of eight beats under each bound up to four, a lease ends
	/// on the failure that makes its bound of failures in a row and not
	/// before, and a live beat clears the count. Each beat ends at the instant
	/// of the grant, so a lease ends on its count of failures alone.
	#[test]
	fn a_lease_ends_at_its_bound_over_every_run_of_eight_beats() {
		const BEATS: u32 = 8;
		let now = TestClock::manual().monotonic();

		for bound in 1..=4 {
			let policy = LeasePolicy::new(Duration::from_secs(2), bound);
			for run in 0..1u32 << BEATS {
				let mut lease = Lease::granted(now);
				let mut in_a_row = 0;
				for beat in 0..BEATS {
					let at = format!("bound {bound}, run {run:#010b}, beat {beat}");
					let live = run & 1 << beat != 0;
					let answer = if live {
						Ok(BasisPoints::default())
					} else {
						Err(REFUSED)
					};

					in_a_row = if live {
						0
					} else {
						in_a_row + 1
					};

					match lease.after(answer, now, policy) {
						LeaseStep::Renewed(renewed) => {
							assert!(live, "{at}");
							lease = renewed;
						}
						LeaseStep::Counted(counted) => {
							assert!(!live && in_a_row < bound, "{at}");
							lease = counted;
						}
						LeaseStep::Retired => {
							assert!(!live && in_a_row == bound, "{at}");
							break;
						}
					}

					assert_eq!(lease.failures(), in_a_row, "{at}");
				}
			}
		}
	}

	/// A second claim to one hive id: the signer that claims it first, the
	/// signer that claims it second, and the refusal of the second claim.
	type Rebind = (&'static [u8], &'static [u8], Option<ClusterError>);

	// A hive id stays bound to the signer that first claimed it, and the
	// signer bound first survives the attempt. The type requires a signer on
	// every registration, so the rows cover a bound hive alone.
	tb_cases! {
		fn a_hive_id_stays_bound_to_its_first_signer((first, second, refusal): Rebind) -> TestResult {
			let registry = hive_registry();
			registry.register(hive_id(b"hive1"), None, signer_named(first), REGISTERED_AT)?;

			let later = REGISTERED_AT.saturating_add(Duration::from_millis(1));
			let result = registry.register(hive_id(b"hive1"), None, signer_named(second), later);

			let bound = registry.signer_for(b"hive1")?;
			let expected = (refusal.as_ref().map(discriminant), Some(signer_named(first)));
			assert_eq!((ClusterError::variant_of(&result), bound), expected);
			Ok(())
		}
		cases {
			refuses_a_different_signer => (b"sid-a", b"sid-b", Some(ClusterError::SignerMismatch)),
			admits_the_bound_signer => (b"sid-a", b"sid-a", None),
		}
	}

	/// What one race between two signers for one hive id left behind: how
	/// many registrations the registry accepted, and which signer it bound.
	struct RaceOutcome {
		accepted: usize,
		bound: Option<Arc<SignerIdentifier>>,
	}

	/// Races `first` and `second` to claim `contested` on a fresh registry.
	fn race_to_claim(
		contested: &'static [u8],
		first: &Arc<SignerIdentifier>,
		second: &Arc<SignerIdentifier>,
	) -> RaceOutcome {
		let registry = Arc::new(hive_registry());

		let one = Arc::clone(&registry);
		let one_signer = Arc::clone(first);
		let left = std::thread::spawn(move || one.register(hive_id(contested), None, one_signer, REGISTERED_AT));

		let two = Arc::clone(&registry);
		let two_signer = Arc::clone(second);
		let right = std::thread::spawn(move || two.register(hive_id(contested), None, two_signer, REGISTERED_AT));
		let outcomes = [left.join().expect("thread joins"), right.join().expect("thread joins")];

		let accepted = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
		let bound = registry.signer_for(contested).expect("the registry lock is live");
		RaceOutcome { accepted, bound }
	}

	/// Runs [`race_to_claim`] `rounds` times and answers how many races bound
	/// exactly one of the two signers.
	fn races_binding_one_signer(rounds: usize) -> usize {
		let first = signer_named(b"signer-one");
		let second = signer_named(b"signer-two");
		let names_a_racer = |bound: &Option<Arc<SignerIdentifier>>| {
			let bound = bound.as_deref();
			bound == Some(first.as_ref()) || bound == Some(second.as_ref())
		};

		(0..rounds)
			.map(|_| race_to_claim(b"hive-contested", &first, &second))
			.filter(|outcome| outcome.accepted == 1 && names_a_racer(&outcome.bound))
			.count()
	}

	/// Two signers race to claim one hive id. Exactly one binds, because the
	/// check and the insert share a guard (CWE-639).
	#[test]
	fn concurrent_registration_binds_one_signer() {
		let rounds = 2_000;
		let clean = races_binding_one_signer(rounds);
		assert_eq!(clean, rounds);
	}

	/// The kind of a control frame of a fixture hive.
	#[derive(Debug, Clone, Copy)]
	enum Control {
		/// A registration with one route.
		Registration,
		/// An address update that adds one route.
		Update,
	}

	impl Control {
		/// Sends this frame of [`HIVE`] to `colony` at `order`.
		fn send(self, colony: &Colony, order: UnixMillis) -> Result<(), ClusterError> {
			match self {
				Self::Registration => register_at(colony, HIVE, &["ping"], order),
				Self::Update => update_at(colony, HIVE, &["ping"], &[], order),
			}
		}
	}

	/// An order that a frame of a fixture hive states, beside the order of
	/// its registration at [`REGISTERED_AT`].
	#[derive(Debug, Clone, Copy)]
	enum Stated {
		/// One millisecond before the registration.
		Older,
		/// The order of the registration.
		Registered,
		/// One millisecond after the registration.
		Newer,
	}

	impl Stated {
		/// The instant of this order.
		fn order(self) -> UnixMillis {
			match self {
				Self::Older => UnixMillis::new(REGISTERED_AT.get().saturating_sub(1)),
				Self::Registered => REGISTERED_AT,
				Self::Newer => REGISTERED_AT.saturating_add(Duration::from_millis(1)),
			}
		}
	}

	/// A frame of the order table and what it leaves: its kind, the order it
	/// states, its refusal, and the newest order that the registry then holds.
	type OrderRow = (Control, Stated, Option<ClusterError>, Stated);

	// A control frame of a hive lands only past the order of the newest frame
	// that the gateway applied for the hive, and its order then becomes the
	// newest. A frame at or below that order refuses and leaves the order, so
	// a slate that the hive sent earlier never replaces one that it sent later
	// (CWE-362).
	tb_cases! {
		fn a_hive_frame_lands_past_the_newest_order((control, stated, refusal, newest): OrderRow) -> TestResult {
			let colony = Colony::new();
			register_at(&colony, HIVE, &["ping"], REGISTERED_AT)?;

			let result = control.send(&colony, stated.order());

			let reached = (ClusterError::variant_of(&result), applied(&colony, HIVE)?);
			let expected = (refusal.as_ref().map(discriminant), Some(newest.order()));
			assert_eq!(reached, expected);
			Ok(())
		}
		cases {
			an_older_registration_refuses => (
				Control::Registration,
				Stated::Older,
				Some(ClusterError::StaleHiveControl),
				Stated::Registered
			),
			a_registration_at_the_newest_order_refuses => (
				Control::Registration,
				Stated::Registered,
				Some(ClusterError::StaleHiveControl),
				Stated::Registered
			),
			a_newer_registration_lands => (Control::Registration, Stated::Newer, None, Stated::Newer),
			an_older_update_refuses => (
				Control::Update,
				Stated::Older,
				Some(ClusterError::StaleHiveControl),
				Stated::Registered
			),
			an_update_at_the_newest_order_refuses => (
				Control::Update,
				Stated::Registered,
				Some(ClusterError::StaleHiveControl),
				Stated::Registered
			),
			a_newer_update_lands => (Control::Update, Stated::Newer, None, Stated::Newer),
		}
	}

	/// An update past the newest order that the routes refuse leaves that
	/// order, so a frame that the hive sent between the two still lands.
	#[test]
	fn a_refused_update_leaves_the_newest_order() -> TestResult {
		let colony = Colony::new();
		register_at(&colony, HIVE, &[], REGISTERED_AT)?;

		// The hive holds no route, so a removal of one refuses.
		let later = |millis| REGISTERED_AT.saturating_add(Duration::from_millis(millis));
		let absent = update_at(&colony, HIVE, &[], &["ping"], later(2));
		let between = Control::Update.send(&colony, later(1));

		let refused = discriminant(&ClusterError::ServletNotFound);
		assert_eq!((ClusterError::variant_of(&absent), between.is_ok()), (Some(refused), true));
		Ok(())
	}

	/// Poisons the route lock, so the next slate install refuses.
	///
	/// Each fixture slate claims only its own hive's address, so a poisoned
	/// lock is how these tests make `reconcile_by_hive` fail and reach the
	/// rollback.
	fn poison_routes(servlets: &ServletRegistry) {
		servlets.poison_routes();
		servlets.local_servlets().expect_err("a poisoned route lock refuses each read");
	}

	/// A re-registration whose slate will not install must leave the
	/// registration it displaced in service, with the order it held.
	#[test]
	fn a_refused_reregistration_restores_the_hive_it_displaced() -> TestResult {
		let colony = Colony::new();
		register_at(&colony, HIVE, &["ping"], REGISTERED_AT)?;
		poison_routes(&colony.servlets);

		let refused = admit(&colony, HIVE, "echo");
		let bound = colony.hives.signer_for(HIVE)?;
		assert!(matches!(refused, Err(ClusterError::LockPoisoned)));

		let held = (colony.hives.len()?, bound, applied(&colony, HIVE)?);
		assert_eq!(held, (1, Some(test_signer()), Some(REGISTERED_AT)));
		Ok(())
	}

	/// A registration of the fixture hive after its lease ended: the signer
	/// that signs it, the milliseconds past the last order of the hive that it
	/// states, and its refusal.
	type ReturnRow = (Arc<SignerIdentifier>, u64, Option<ClusterError>);

	// The tombstone of a retired hive refuses a registration of its signer at
	// or below the last order of the hive, so a frame that the hive sent
	// before it left cannot register it again (CWE-362). A later frame lands,
	// and so does a frame of another signer, which no frame of the hive can
	// be.
	tb_cases! {
		fn a_retired_hive_refuses_its_older_frames((signer, past, refusal): ReturnRow) -> TestResult {
			let colony = Colony::new();
			let last = colony.next_order();
			register_at(&colony, HIVE, &["ping"], last)?;
			retire(&colony, HIVE)?;

			let order = last.saturating_add(Duration::from_millis(past));
			let result = register_as(&colony, HIVE, signer, &["ping"], order);

			let expected = refusal.as_ref().map(discriminant);
			assert_eq!(ClusterError::variant_of(&result), expected);
			Ok(())
		}
		cases {
			the_last_order_refuses => (test_signer(), 0, Some(ClusterError::StaleHiveControl)),
			a_later_order_lands => (test_signer(), 1, None),
			another_signer_lands => (signer_named(b"another-signer"), 0, None),
		}
	}

	/// The departure of another signer from the id of a retired hive keeps the
	/// tombstone of that hive, so a frame that the hive sent before it left
	/// cannot register it again (CWE-362).
	#[test]
	fn a_departure_of_another_signer_keeps_the_tombstone_of_the_first() -> TestResult {
		let colony = Colony::new();
		let last = colony.next_order();
		register_at(&colony, HIVE, &["ping"], last)?;
		retire(&colony, HIVE)?;

		let occupant = signer_named(b"another-signer");
		register_as(&colony, HIVE, occupant, &["echo"], colony.next_order())?;
		retire(&colony, HIVE)?;

		let result = register_at(&colony, HIVE, &["ping"], last);
		let stale = discriminant(&ClusterError::StaleHiveControl);
		assert_eq!(ClusterError::variant_of(&result), Some(stale));
		Ok(())
	}

	/// A hive that leaves its id twice keeps one tombstone there, at the order
	/// of its second departure (CWE-770).
	#[test]
	fn a_second_departure_of_a_hive_replaces_its_tombstone() -> TestResult {
		let colony = Colony::new();
		admit(&colony, HIVE, "ping")?;
		retire(&colony, HIVE)?;

		let last = colony.next_order();
		register_at(&colony, HIVE, &["ping"], last)?;
		retire(&colony, HIVE)?;

		let members = colony.hives.members.read().expect("the fixture never poisons the registry");
		let kept: Vec<UnixMillis> = members.retired.values().flatten().map(|left| left.applied).collect();
		assert_eq!(kept, [last]);
		Ok(())
	}

	/// A tombstone leaves the registry at the first retirement after its
	/// order leaves the tombstone window, so the tombstones of a gateway stay
	/// within the hives that left in one window (CWE-770).
	#[test]
	fn a_tombstone_leaves_once_its_order_leaves_the_window() -> TestResult {
		let window = Duration::from_secs(5);
		let mut colony = Colony::new();
		colony.hives = colony.hives.with_tombstone_window(window);

		admit_hives(&colony, &[b"hive1"]);
		retire(&colony, b"hive1")?;

		colony.clock.advance(window.saturating_add(Duration::from_millis(1)));

		admit_hives(&colony, &[b"hive2"]);
		retire(&colony, b"hive2")?;

		let members = colony.hives.members.read().expect("the fixture never poisons the registry");
		let kept: Vec<&SharedId> = members.retired.keys().collect();
		assert_eq!(kept, [&hive_id(b"hive2")]);
		Ok(())
	}

	/// A first registration whose slate will not install must leave no half
	/// of it in either registry.
	#[test]
	fn a_refused_first_registration_leaves_no_half() -> TestResult {
		let colony = Colony::new();
		poison_routes(&colony.servlets);

		let refused = admit(&colony, b"hive-a", "echo");
		assert!(matches!(refused, Err(ClusterError::LockPoisoned)));
		assert_eq!(colony.hives.len()?, 0);
		Ok(())
	}
}

/// Code proofs of the lease failure bound, which `cargo kani` runs.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// For every count and every bound, a failure counts one more while the
	/// new count stays below the bound, and ends the lease otherwise. So no
	/// lease holds a count at or past its bound, and the count never wraps.
	#[kani::proof]
	fn a_failure_ends_the_lease_at_its_bound_alone() {
		let failures: u32 = kani::any();
		let policy = LeasePolicy::new(Duration::ZERO, kani::any());
		let bound = policy.max_failures.get();

		kani::cover!(bound == 1, "the smallest bound");
		kani::cover!(bound == u32::MAX, "the largest bound");

		let next = policy.counted(failures);

		kani::cover!(next.is_some(), "a failure below the bound counts one more");
		kani::cover!(next == Some(bound - 1), "a failure reaches the last count below the bound");
		kani::cover!(next.is_none(), "a failure at the bound ends the lease");
		kani::cover!(
			next.is_none() && failures == u32::MAX,
			"the largest count ends the lease without a wrap"
		);

		match next {
			Some(counted) => {
				assert!(counted < bound);
				assert!(counted.checked_sub(failures) == Some(1));
			}
			None => assert!(failures >= bound - 1),
		}
	}
}
