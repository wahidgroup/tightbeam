//! The hive registry holds membership and utilization. Servlet routes live
//! in [`ServletRegistry`], and the colony membership view moves a hive
//! through both registries as one step.

use core::num::NonZeroU32;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use super::error::ClusterError;
use crate::basis_points::BasisPoints;
use crate::clock::{Clock, MonotonicInstant};
use crate::cms::signed_data::SignerIdentifier;
use crate::colony::bound_dial::{BoundDial, ExpectedSigner};
use crate::colony::cluster::servlet_registry::{DialTarget, HiveSlate, ServletRegistry};
use crate::colony::protocol::RegisterHiveRequest;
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

	/// Whether `other` names the registration of this entry: the same address
	/// under the same signer.
	pub(crate) fn same_registration(&self, other: &HiveEntry) -> bool {
		self.address == other.address && self.signer == other.signer
	}

	/// Settles `beat` on this registration at `now` under `policy`, and
	/// answers what the beat did to the lease. A live beat also stores the
	/// utilization it reported.
	fn settle(&mut self, beat: Beat, now: MonotonicInstant, policy: LeasePolicy) -> LeaseStep {
		let step = self.lease.after(beat, now, policy);
		if let LeaseStep::Renewed(lease) | LeaseStep::Counted(lease) = step {
			self.lease = lease;
		}
		if let Beat::Live(utilization) = beat {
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
		}
	}
}

/// The lease of one registered hive: when it last renewed, and how many
/// heartbeats in a row failed since.
///
/// - A registration grants a lease, and a live heartbeat renews it.
/// - The heartbeat failure that reaches the bound of its registry ends it.
/// - A heartbeat that its hive leaves unanswered for the heartbeat timeout ends it.
/// - Only a heartbeat of the registration moves it, so a hive keeps its lease while it waits for a dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
	renewed: MonotonicInstant,
	failures: u32,
}

/// How one heartbeat ended, as the lease of the registration it dialed reads
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Beat {
	/// The hive answered alive, with the utilization it reported.
	Live(BasisPoints),
	/// The hive answered dead, or the dial or the exchange failed, with the
	/// status that the failure forwards as.
	Failed(TransitStatus),
	/// The hive left the heartbeat unanswered for the heartbeat timeout.
	Silent,
}

impl Beat {
	/// The status that this beat traces as when it is no live answer. A
	/// silent beat traces as [`TransitStatus::DeadlineExceeded`], because the
	/// gateway stopped its wait at the heartbeat timeout.
	pub(crate) const fn failure(self) -> Option<TransitStatus> {
		match self {
			Self::Live(_) => None,
			Self::Failed(status) => Some(status),
			Self::Silent => Some(TransitStatus::DeadlineExceeded),
		}
	}
}

/// What one [`Beat`] does to a [`Lease`].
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

	/// What `beat`, which ended at `now`, does to this lease under `policy`.
	///
	/// - A live beat renews the lease at `now` and clears its count.
	/// - A failed beat counts one more failure, and the failure that reaches the bound ends the lease.
	/// - A silent beat ends the lease.
	fn after(self, beat: Beat, now: MonotonicInstant, policy: LeasePolicy) -> LeaseStep {
		match beat {
			Beat::Live(_) => LeaseStep::Renewed(Self::granted(now)),
			Beat::Failed(_) => match policy.counted(self.failures) {
				Some(failures) => LeaseStep::Counted(Self { failures, ..self }),
				None => LeaseStep::Retired,
			},
			Beat::Silent => LeaseStep::Retired,
		}
	}
}

/// The failure bound of every lease in one registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeasePolicy {
	/// The count of heartbeats in a row whose failure ends a lease.
	max_failures: NonZeroU32,
}

impl LeasePolicy {
	/// The bound of a lease that ends at `max_failures` failed heartbeats in a
	/// row. A bound of 0 ends a lease at its first failure, as 1 does.
	const fn new(max_failures: u32) -> Self {
		let max_failures = match NonZeroU32::new(max_failures) {
			Some(max_failures) => max_failures,
			None => NonZeroU32::MIN,
		};

		Self { max_failures }
	}

	/// The count after one more failure, or `None` when that failure reaches
	/// the bound.
	fn counted(self, failures: u32) -> Option<u32> {
		let counted = failures.saturating_add(1);
		(counted < self.max_failures.get()).then_some(counted)
	}
}

/// The registered hives, keyed by control address.
///
/// A hive's address update changes [`ServletRegistry`] alone, so readers ask
/// that registry, the one index every mutator keeps current.
///
/// A signer check and the insert it guards run under one guard (CWE-362,
/// CWE-367).
#[derive(Default)]
struct Members {
	hives: HashMap<SharedId, HiveEntry>,
}

impl Members {
	/// Whether `incoming` may claim `hive_id`.
	///
	/// A registered hive accepts re-registration only from the signer bound
	/// at its first registration. An unregistered id is free (CWE-639).
	fn admits_signer(&self, hive_id: impl AsRef<[u8]>, incoming: &SignerIdentifier) -> bool {
		let hive_id = hive_id.as_ref();
		let Some(existing) = self.hives.get(hive_id) else {
			return true;
		};

		existing.signer.as_ref() == incoming
	}

	/// Replaces any prior registration and returns the entry it displaced.
	fn insert(&mut self, hive_id: SharedId, entry: HiveEntry) -> Option<HiveEntry> {
		self.hives.insert(hive_id, entry)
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

	/// Settles `beat`, which ended at `now`, on `dialed`, the registration
	/// that the heartbeat dialed, and removes the hive whose lease the beat
	/// ends. A hive that left, or an address that another signer holds,
	/// answers `None`.
	fn settle(
		&mut self,
		dialed: &HiveEntry,
		beat: Beat,
		now: MonotonicInstant,
		policy: LeasePolicy,
	) -> Option<LeaseStep> {
		let address = dialed.address.as_ref();
		let entry = self.hives.get_mut(address).filter(|held| held.same_registration(dialed))?;

		let step = entry.settle(beat, now, policy);
		if step == LeaseStep::Retired {
			self.hives.remove(address);
		}

		Some(step)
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
	/// Creates a registry that evicts a hive whose heartbeats fail
	/// `max_failures` times in a row, and that stamps each lease on `clock`.
	/// A `max_failures` of 0 evicts a hive at its first failure, as 1 does.
	pub fn new(max_failures: u32, clock: Arc<dyn Clock>) -> Self {
		let policy = LeasePolicy::new(max_failures);
		Self { members: RwLock::new(Members::default()), policy, clock }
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
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- a different signer already holds this hive id.
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn register(
		&self,
		request: RegisterHiveRequest,
		signer: Arc<SignerIdentifier>,
	) -> Result<Option<HiveEntry>, ClusterError> {
		let hive_id: SharedId = request.hive_addr.into();
		let metadata: Option<Arc<[u8]>> = request.metadata.map(Into::into);
		let claimed = Arc::clone(&signer);

		let address = Arc::clone(&hive_id);
		let entry = HiveEntry {
			address,
			utilization: BasisPoints::default(),
			lease: Lease::granted(self.clock.monotonic()),
			metadata,
			signer,
		};

		let mut members = self.members.write()?;
		if !members.admits_signer(hive_id.as_ref(), &claimed) {
			return Err(ClusterError::SignerMismatch);
		}

		Ok(members.insert(hive_id, entry))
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

	/// Whether `claimed` is the signer bound to `hive_id` at registration.
	///
	/// An unregistered hive answers `false`, unlike [`Members::admits_signer`],
	/// which answers `true` for a free id. An update names a hive that holds a
	/// registration, so a claim on an id that nobody holds is unattributable
	/// (CWE-639).
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn binds_signer(&self, hive_id: impl AsRef<[u8]>, claimed: &SignerIdentifier) -> Result<bool, ClusterError> {
		let hive_id = hive_id.as_ref();
		let bound = self.signer_for(hive_id)?;
		Ok(bound.is_some_and(|signer| signer.as_ref() == claimed))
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

	/// Settles `beat` on `dialed`, the registration that the heartbeat
	/// dialed, at the instant of the registry's clock, and removes the hive
	/// whose lease the beat ends. A registration that holds no lease answers
	/// `None`.
	///
	/// # Errors
	///
	/// - [`ClusterError::LockPoisoned`] -- the member table is poisoned.
	fn settle(&self, dialed: &HiveEntry, beat: Beat) -> Result<Option<LeaseStep>, ClusterError> {
		let now = self.clock.monotonic();
		Ok(self.members.write()?.settle(dialed, beat, now, self.policy))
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

/// What one heartbeat answer does to the membership of the registration it
/// dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BeatOutcome {
	/// The hive answered alive, so its lease renewed and its count cleared.
	Renewed,
	/// The hive answered dead or refused, and the failure counted. The hive
	/// stays below the bound with this many failures.
	Counted(u32),
	/// The failure reached the bound, or the hive left the heartbeat
	/// unanswered, so the hive left with its routes. `remaining` is the count
	/// of hives in the registry after the retire.
	Retired { remaining: usize },
	/// The registration that the heartbeat dialed holds no lease, because the
	/// hive left or another signer holds its address. The answer settles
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

	/// Admits one hive with the servlet slate it registered, and returns the
	/// count of hives in the registry after the install.
	///
	/// A slate that fails to install rolls the hive entry back, so a
	/// refused registration leaves no half of it in either registry. The
	/// count reads under the same admission hold as the install, so no other
	/// membership move lands between them.
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- a different signer holds this hive id.
	/// - [`ClusterError::ServletNotOwned`] -- the slate claims an address another owner holds.
	/// - [`ClusterError::LockPoisoned`] -- either registry is poisoned.
	pub(crate) fn admit(
		&self,
		request: RegisterHiveRequest,
		signer: Arc<SignerIdentifier>,
		slate: HiveSlate,
	) -> Result<usize, ClusterError> {
		let hive_addr: SharedId = Arc::from(request.hive_addr.as_slice());
		let _admission = self.hold_admission();

		let displaced = self.hives.register(request, signer)?;
		let Err(refused) = self.servlets.reconcile_by_hive(slate) else {
			return self.hives.len();
		};

		// A re-registration rolls back to the entry it replaced, so a hive
		// that served before this request arrived continues to serve.
		match displaced {
			Some(previous) => self.hives.restore(hive_addr, previous)?,
			None => self.drop_membership(&hive_addr)?,
		}

		Err(refused)
	}

	/// Applies one hive's servlet address delta under its signer bind.
	///
	/// The signer check and the route write share the admission hold, so a
	/// concurrent retirement cannot have its dropped routes reinstalled behind
	/// it (CWE-362, CWE-367).
	///
	/// # Errors
	///
	/// - [`ClusterError::SignerMismatch`] -- `signer` is not the signer bound at registration.
	/// - [`ClusterError::ServletNotOwned`] -- an address belongs to another owner.
	/// - [`ClusterError::ServletNotFound`] -- a removal names an absent address.
	/// - [`ClusterError::LockPoisoned`] -- either registry is poisoned.
	pub(crate) fn update_addresses(
		&self,
		signer: &SignerIdentifier,
		added: HiveSlate,
		removed: &[&[u8]],
	) -> Result<(), ClusterError> {
		let _admission = self.hold_admission();

		if !self.hives.binds_signer(added.hive_id(), signer)? {
			return Err(ClusterError::SignerMismatch);
		}

		self.servlets.apply_address_update(added, removed)
	}

	/// Settles one heartbeat against `dialed`, the registration that the
	/// heartbeat dialed.
	///
	/// - A live answer renews the lease, stores the utilization it carries, and clears the failure count.
	/// - A dead or refused answer counts one failure, and the failure that
	///   reaches the bound of the lease retires the hive with every route it
	///   owned.
	/// - A silent heartbeat retires the hive with every route it owned.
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
	pub(crate) fn settle_beat(&self, dialed: &HiveEntry, beat: Beat) -> Result<BeatOutcome, ClusterError> {
		let _admission = self.hold_admission();

		let settled = match self.hives.settle(dialed, beat)? {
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

#[cfg(test)]
mod tests {
	use core::mem::discriminant;
	use core::str::from_utf8;
	use core::time::Duration;

	use super::*;
	use crate::clock::ManualClock;
	use crate::colony::cluster::ClusterConfig;
	use crate::colony::protocol::ServletInfo;
	use crate::colony::urn::ColonyNamespace;
	use crate::der::asn1::OctetString;
	use crate::tb_cases;
	use crate::testing::fixtures::TestClock;
	use crate::testing::TestResult;
	use crate::x509::ext::pkix::SubjectKeyIdentifier;

	/// The count of failed beats in a row that ends a fixture lease.
	const MAX_FAILURES: u32 = 3;

	/// A hive registry whose lease ends at `max_failures` failed beats,
	/// beside the manual clock it reads.
	fn hive_registry_on(max_failures: u32) -> (HiveRegistry, Arc<ManualClock>) {
		let clock = TestClock::manual();
		(HiveRegistry::new(max_failures, TestClock::erased(&clock)), clock)
	}

	/// A hive registry with the fixture lease, on a manual clock.
	fn hive_registry() -> HiveRegistry {
		hive_registry_on(MAX_FAILURES).0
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

	/// A registration of `servlets` at `addr`, whose locators each name that
	/// same address, as a hive advertises its own instances.
	fn request(addr: impl AsRef<[u8]>, servlets: &[&str]) -> RegisterHiveRequest {
		let addr = addr.as_ref();
		let locator = from_utf8(addr).expect("fixture addresses are UTF-8");
		let servlet_at = |servlet: &&str| ServletInfo {
			servlet_id: ColonyNamespace::instance_fixture(servlet, locator),
			address: addr.to_vec(),
			signer: ServletInfo::fixture_signer(),
		};

		let servlet_addresses = servlets.iter().map(servlet_at).collect();
		RegisterHiveRequest { hive_addr: addr.to_vec(), metadata: None, servlet_addresses }
	}

	/// One local route for `hive_addr`, the shape a registration installs.
	fn slate(hive_addr: &SharedId, servlet: &str) -> HiveSlate {
		let servlets = request(hive_addr, &[servlet]).servlet_addresses;
		let slate = ClusterConfig::fixture().servlet_slate(&servlets, hive_addr);
		slate.expect("fixture locators name their own address")
	}

	/// The pair of registries one gateway serves, with the admission lock
	/// that binds them, and the manual clock of its hive lease.
	pub(super) struct Colony {
		pub(super) hives: HiveRegistry,
		pub(super) servlets: ServletRegistry,
		admission: Mutex<()>,
		clock: Arc<ManualClock>,
	}

	impl Colony {
		/// The registries of a gateway under the fixture lease.
		fn new() -> Self {
			Self::failing_at(MAX_FAILURES)
		}

		/// The registries of a gateway whose lease ends at `max_failures`
		/// failed beats in a row.
		pub(super) fn failing_at(max_failures: u32) -> Self {
			let (hives, clock) = hive_registry_on(max_failures);
			Self { hives, servlets: ServletRegistry::fixture(), admission: Mutex::new(()), clock }
		}

		pub(super) fn membership(&self) -> ColonyMembership<'_> {
			ColonyMembership::new(&self.hives, &self.servlets, &self.admission)
		}

		/// The registration that the colony holds at `addr`, which a
		/// heartbeat dials.
		fn dialed(&self, addr: &[u8]) -> HiveEntry {
			let entry = self.hives.entry(addr).expect("the fixture never poisons the registry");
			entry.expect("the fixture dials a registered hive")
		}
	}

	/// Admits the hive at `addr` into `colony` with one route of `servlet`.
	pub(super) fn admit(colony: &Colony, addr: &[u8], servlet: &str) -> Result<(), ClusterError> {
		let hive_addr: SharedId = Arc::from(addr);
		let membership = colony.membership();
		let admitted = membership.admit(request(addr, &[servlet]), test_signer(), slate(&hive_addr, servlet));
		admitted.map(drop)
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
		HiveEntry { address, utilization: BasisPoints::default(), lease, metadata: None, signer }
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
		membership.settle_beat(&dialed, Beat::Failed(REFUSED))?;
		membership.settle_beat(&dialed, Beat::Failed(REFUSED))?;

		assert_eq!((colony.hives.len()?, colony.servlets.len()?), (0, 0));
		Ok(())
	}

	/// One beat with no live answer: the registration it dialed, how it ended,
	/// the failure bound, what it settled, and the hives and the routes that
	/// it left of two.
	type Unanswered = (Dialed, Beat, u32, BeatOutcome, (usize, usize));

	// A failure below the bound counts and keeps the hive. The failure that
	// reaches it, or a silent beat at any count, retires the hive with its
	// route, and names the hives that the retire left. A beat of a
	// registration the registry does not hold, at a free address or at one
	// that another signer holds, settles nothing.
	tb_cases! {
		fn a_beat_with_no_live_answer((dialed, beat, max_failures, expected, left): Unanswered) -> TestResult {
			let colony = Colony::failing_at(max_failures);
			admit_hives(&colony, &[b"hive1", b"hive2"]);

			let dialed = dialed.entry(&colony);
			let settled = colony.membership().settle_beat(&dialed, beat)?;
			let after = (colony.hives.len()?, colony.servlets.len()?);
			assert_eq!((settled, after), (expected, left));
			Ok(())
		}
		cases {
			failed_below_the_bound_counts => (Dialed::Held(b"hive1"), Beat::Failed(REFUSED), 2, BeatOutcome::Counted(1), (2, 2)),
			failed_at_the_bound_retires => (Dialed::Held(b"hive1"), Beat::Failed(REFUSED), 1, BeatOutcome::Retired { remaining: 1 }, (1, 1)),
			silent_below_the_bound_retires => (Dialed::Held(b"hive1"), Beat::Silent, 2, BeatOutcome::Retired { remaining: 1 }, (1, 1)),
			failed_of_an_unregistered_hive_settles_nothing => (Dialed::Absent(b"hive9"), Beat::Failed(REFUSED), 1, BeatOutcome::Unregistered, (2, 2)),
			silent_of_an_unregistered_hive_settles_nothing => (Dialed::Absent(b"hive9"), Beat::Silent, 1, BeatOutcome::Unregistered, (2, 2)),
			failed_of_a_rebound_address_settles_nothing => (Dialed::Rebound(b"hive1"), Beat::Failed(REFUSED), 1, BeatOutcome::Unregistered, (2, 2)),
			silent_of_a_rebound_address_settles_nothing => (Dialed::Rebound(b"hive1"), Beat::Silent, 1, BeatOutcome::Unregistered, (2, 2)),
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
			let settled = colony.membership().settle_beat(&dialed, Beat::Live(crate::bps!(5000)))?;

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
		colony.membership().settle_beat(&dialed, Beat::Live(crate::bps!(5000)))?;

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
		membership.settle_beat(&dialed, Beat::Failed(REFUSED))?;
		membership.settle_beat(&dialed, Beat::Live(BasisPoints::default()))?;

		let settled = membership.settle_beat(&dialed, Beat::Failed(REFUSED))?;
		assert_eq!(settled, BeatOutcome::Counted(1));
		Ok(())
	}

	/// A registered hive lists at the address it registered from.
	#[test]
	fn a_registered_hive_lists_at_its_address() -> TestResult {
		let registry = hive_registry();
		registry.register(request(b"127.0.0.1:8080", &["ping", "calc"]), test_signer())?;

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
		registry.register(request(b"127.0.0.1:8080", &["ping"]), test_signer())?;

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
		let mut described = request(b"hive2", &["calc"]);
		described.metadata = Some(b"metadata".to_vec());
		registry.register(request(b"hive1", &["ping"]), test_signer())?;
		registry.register(described, test_signer())?;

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

	/// The bound of the lease table: 2 failed beats in a row.
	const TABLE_POLICY: LeasePolicy = LeasePolicy::new(2);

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
	// failure, or by one, under each way a beat ends. The beat ends one second
	// after the last renewal, so a renewal shows the instant of the beat.
	tb_cases! {
		fn the_lease_table((failures, beat, leaves): (u32, Beat, Leaves)) -> TestResult {
			let start = TestClock::manual().monotonic();
			let now = start.checked_add(Duration::from_secs(1)).ok_or("the fixture instant fits")?;
			let lease = Lease { renewed: start, failures };

			assert_eq!(lease.after(beat, now, TABLE_POLICY), leaves.of(lease, now));
			Ok(())
		}
		cases {
			below_live_renews => (0, Beat::Live(BasisPoints::default()), Leaves::Renewed),
			below_failed_counts => (0, Beat::Failed(REFUSED), Leaves::Counted(1)),
			below_silent_retires => (0, Beat::Silent, Leaves::Retired),
			one_short_live_renews => (1, Beat::Live(BasisPoints::default()), Leaves::Renewed),
			one_short_failed_retires => (1, Beat::Failed(REFUSED), Leaves::Retired),
			one_short_silent_retires => (1, Beat::Silent, Leaves::Retired),
		}
	}

	// A bound of 0 ends a lease at its first failure, as a bound of 1 does.
	tb_cases! {
		fn a_first_failure_ends_a_lease_under_a_bound_of(max_failures: u32) {
			let now = TestClock::manual().monotonic();
			let lease = Lease::granted(now);
			let policy = LeasePolicy::new(max_failures);
			assert_eq!(lease.after(Beat::Failed(REFUSED), now, policy), LeaseStep::Retired);
		}
		cases {
			zero => 0,
			one => 1,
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
			registry.register(request(b"hive1", &["ping"]), signer_named(first))?;

			let result = registry.register(request(b"hive1", &["ping"]), signer_named(second));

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
		let left = std::thread::spawn(move || one.register(request(contested, &["echo"]), one_signer));

		let two = Arc::clone(&registry);
		let two_signer = Arc::clone(second);
		let right = std::thread::spawn(move || two.register(request(contested, &["echo"]), two_signer));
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
	/// registration it displaced in service.
	#[test]
	fn a_refused_reregistration_restores_the_hive_it_displaced() -> TestResult {
		let colony = Colony::new();
		admit_hives(&colony, &[b"hive-a"]);
		poison_routes(&colony.servlets);

		let refused = admit(&colony, b"hive-a", "echo");
		let bound = colony.hives.signer_for(b"hive-a")?;
		assert!(matches!(refused, Err(ClusterError::LockPoisoned)));
		assert_eq!((colony.hives.len()?, bound), (1, Some(test_signer())));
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

/// Code proofs of the lease bounds, which `cargo kani` runs.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// For every count and every bound, a failure counts one more while the
	/// new count stays below the bound, and ends the lease otherwise. So no
	/// lease holds a count at or past its bound, and the count never wraps.
	#[kani::proof]
	fn a_failure_ends_the_lease_at_its_bound_alone() {
		let failures: u32 = kani::any();
		let policy = LeasePolicy::new(kani::any());
		let bound = policy.max_failures.get();

		match policy.counted(failures) {
			Some(counted) => {
				assert!(counted < bound);
				assert!(counted.checked_sub(failures) == Some(1));
			}
			None => assert!(failures >= bound - 1),
		}
	}
}
