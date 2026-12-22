//! The registries of one gateway, which the registry tests and the lease and
//! order models drive.

use core::str::from_utf8;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use crate::clock::{ManualClock, UnixMillis};
use crate::cms::signed_data::SignerIdentifier;
use crate::colony::cluster::registry::{ColonyMembership, HiveEntry, HiveRegistry, SharedId};
use crate::colony::cluster::servlet_registry::{HiveSlate, ServletRegistry};
use crate::colony::cluster::{ClusterConfig, ClusterError};
use crate::colony::protocol::{IssueClock, ServletInfo};
use crate::colony::urn::ColonyNamespace;
use crate::der::asn1::OctetString;
use crate::policy::TransitStatus;
use crate::testing::fixtures::TestClock;
use crate::x509::ext::pkix::SubjectKeyIdentifier;

/// The silence after which a failed beat ends a fixture lease.
pub const TTL: Duration = Duration::from_secs(15);

/// The count of failed beats in a row that ends a fixture lease.
pub const MAX_FAILURES: u32 = 3;

/// The control address of the hive of the order tests.
pub const HIVE: &[u8] = b"hive-a";

/// A hive registry whose lease a failed beat ends after `ttl` of silence, or at
/// `max_failures` failed beats, beside the manual clock it reads.
pub fn hive_registry_on(ttl: Duration, max_failures: u32) -> (HiveRegistry, Arc<ManualClock>) {
	let clock = TestClock::manual();
	(HiveRegistry::new(ttl, max_failures, TestClock::erased(&clock)), clock)
}

/// A signer named by the subject key identifier `id`.
pub fn signer_named(id: &[u8]) -> Arc<SignerIdentifier> {
	let key_id = OctetString::new(id).expect("a fixture key identifier fits an OCTET STRING");
	Arc::new(SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(key_id)))
}

/// The signer every fixture registration binds. Registration always names one,
/// so the tests name one too.
pub fn test_signer() -> Arc<SignerIdentifier> {
	signer_named(b"test-signer")
}

/// The shared id of the hive at `addr`.
pub fn hive_id(addr: &[u8]) -> SharedId {
	SharedId::from(addr)
}

/// The locator of the route of `servlet` that the hive at `addr` installs,
/// which is also the address of that route.
pub fn route_locator(addr: &[u8], servlet: &str) -> String {
	let hive = from_utf8(addr).expect("fixture addresses are UTF-8");
	format!("{hive}.{servlet}")
}

/// One local route for `hive_addr` of each of `servlets`, the shape a
/// registration installs. Each route has a locator of its own, as each instance
/// of a hive listens at its own address.
pub fn slate(hive_addr: &SharedId, servlets: &[&str]) -> HiveSlate {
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

/// The pair of registries one gateway serves, with the admission lock that
/// binds them, the manual clock of its hive lease, and the orders that its
/// hives stamp on that clock.
pub struct Colony {
	/// The registry of the hives of the gateway.
	pub hives: HiveRegistry,
	/// The registry of the routes of the gateway.
	pub servlets: ServletRegistry,
	admission: Mutex<()>,
	/// The manual clock of the hive lease and of the hive orders.
	pub clock: Arc<ManualClock>,
	orders: IssueClock,
}

impl Default for Colony {
	/// The registries of a gateway under the fixture lease.
	fn default() -> Self {
		Self::with_lease(TTL, MAX_FAILURES)
	}
}

impl Colony {
	/// The registries of a gateway whose lease a failed beat ends after `ttl`
	/// of silence, or at `max_failures` failed beats in a row.
	pub fn with_lease(ttl: Duration, max_failures: u32) -> Self {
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

	/// The registries of a gateway whose lease ends at `max_failures` failed
	/// beats in a row.
	#[cfg(test)]
	pub(crate) fn failing_at(max_failures: u32) -> Self {
		Self::with_lease(TTL, max_failures)
	}

	/// The membership of the two registries under the admission lock of the
	/// colony.
	pub fn membership(&self) -> ColonyMembership<'_> {
		ColonyMembership::new(&self.hives, &self.servlets, &self.admission)
	}

	/// The order of the next control frame of a fixture hive.
	pub fn next_order(&self) -> UnixMillis {
		self.orders.issue().instant()
	}

	/// The registration that the colony holds at `addr`, which a heartbeat
	/// dials.
	pub fn dialed(&self, addr: &[u8]) -> HiveEntry {
		let entry = self.hives.entry(addr).expect("the fixture never poisons the registry");
		entry.expect("the fixture dials a registered hive")
	}
}

/// Admits the hive at `addr` into `colony` with one route of `servlet`, at the
/// next order of the colony.
pub fn admit(colony: &Colony, addr: &[u8], servlet: &str) -> Result<(), ClusterError> {
	register_at(colony, addr, &[servlet], colony.next_order())
}

/// Admits the hive at `addr` into `colony` at `order`, with one route of each
/// of `servlets`.
pub fn register_at(colony: &Colony, addr: &[u8], servlets: &[&str], order: UnixMillis) -> Result<(), ClusterError> {
	register_as(colony, addr, test_signer(), servlets, order)
}

/// Admits the hive at `addr` into `colony` under `signer` at `order`, with one
/// route of each of `servlets`.
pub fn register_as(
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

/// Updates the hive at `addr` in `colony` at `order`. The update adds a route
/// of each of `added` and removes the route of each of `removed`.
pub fn update_at(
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
pub fn retire(colony: &Colony, addr: &[u8]) -> Result<(), ClusterError> {
	let membership = colony.membership();
	let dialed = colony.dialed(addr);
	for _ in 0..MAX_FAILURES {
		membership.settle_beat(&dialed, Err(REFUSED))?;
	}

	Ok(())
}

/// The order of the newest control frame that `colony` applied for the hive at
/// `addr`, while it holds the hive.
pub fn applied(colony: &Colony, addr: &[u8]) -> Result<Option<UnixMillis>, ClusterError> {
	let entry = colony.hives.entry(addr)?;
	Ok(entry.map(|entry| entry.applied()))
}

/// The status of a beat that the hive refused.
pub const REFUSED: TransitStatus = TransitStatus::Unavailable;
