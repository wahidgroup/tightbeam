//! The creation time, the age, and the lifetime of a bundle.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.6 and §4.2.7: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.2.6>
//! - RFC 9171 §4.4.2, the bundle age: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.4.2>

use core::num::NonZeroU64;
use core::time::Duration;

use crate::bundle::cbor::{Reader, Writer};
use crate::bundle::BundleRefusal;
use crate::clock::UnixMillis;
use crate::Metadata;

/// The milliseconds in one second.
const SECOND_MILLIS: u64 = 1_000;

/// The milliseconds from the unix epoch to the DTN epoch, 2000-01-01T00:00:00Z.
const EPOCH_UNIX_MILLIS: u64 = 946_684_800_000;

/// A known DTN time: the milliseconds since 2000-01-01T00:00:00Z (RFC 9171
/// §4.2.6).
///
/// Zero says on the wire that the time is unknown. An `Option<DtnTime>` holds
/// that case as `None`.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{BundleRefusal, DtnTime};
/// use tightbeam::clock::UnixMillis;
///
/// let start_of_2026 = UnixMillis::new(1_767_225_600_000);
///
/// let time = DtnTime::try_from(start_of_2026)?;
///
/// assert_eq!(time.get().get(), 820_540_800_000);
/// assert_eq!(time.unix(), start_of_2026);
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DtnTime(NonZeroU64);

impl DtnTime {
	/// The time `millis` milliseconds after the DTN epoch.
	#[must_use]
	pub const fn new(millis: NonZeroU64) -> Self {
		Self(millis)
	}

	/// The milliseconds since the DTN epoch.
	#[must_use]
	pub const fn get(self) -> NonZeroU64 {
		self.0
	}

	/// The time as unix milliseconds. A time past the last instant of
	/// [`UnixMillis`] is that instant.
	#[must_use]
	pub const fn unix(self) -> UnixMillis {
		UnixMillis::new(self.0.get().saturating_add(EPOCH_UNIX_MILLIS))
	}

	/// The time that the DTN time field `millis` states.
	fn from_field(millis: u64) -> Option<Self> {
		NonZeroU64::new(millis).map(Self)
	}

	/// Reads a DTN time field, where zero is an unknown time.
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Option<Self>, BundleRefusal> {
		Ok(Self::from_field(reader.unsigned()?))
	}

	/// Writes the DTN time field that states `time`.
	pub(super) fn write(time: Option<Self>, writer: &mut Writer) {
		writer.unsigned(time.map_or(0, |time| time.0.get()));
	}
}

/// # Errors
///
/// - [`BundleRefusal::BeforeEpoch`] -- the instant is at the DTN epoch or before it.
impl TryFrom<UnixMillis> for DtnTime {
	type Error = BundleRefusal;

	fn try_from(instant: UnixMillis) -> Result<Self, Self::Error> {
		let millis = instant.get().saturating_sub(EPOCH_UNIX_MILLIS);
		Self::from_field(millis).ok_or(BundleRefusal::BeforeEpoch)
	}
}

/// A creation timestamp (RFC 9171 §4.2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Timestamp {
	/// The creation time, or `None` when the source has no clock.
	pub(super) created: Option<DtnTime>,
	pub(super) sequence: u64,
}

impl Timestamp {
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		reader.array_of(2, |reader| {
			Ok(Self { created: DtnTime::read(reader)?, sequence: reader.unsigned()? })
		})
	}

	pub(super) fn write(self, writer: &mut Writer) {
		writer.array(2);
		DtnTime::write(self.created, writer);
		writer.unsigned(self.sequence);
	}
}

/// How long a bundle is of use after its creation, in milliseconds (RFC 9171
/// §4.3.1).
///
/// # Examples
///
/// ```
/// use core::time::Duration;
///
/// use tightbeam::bundle::{BundleRefusal, Lifetime};
///
/// let lifetime = Lifetime::try_from(Duration::from_secs(3_600))?;
///
/// assert_eq!(lifetime, Lifetime::from_millis(3_600_000));
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lifetime(u64);

impl Lifetime {
	/// A lifetime of `millis` milliseconds.
	#[must_use]
	pub const fn from_millis(millis: u64) -> Self {
		Self(millis)
	}

	/// The lifetime in milliseconds.
	#[must_use]
	pub const fn as_millis(self) -> u64 {
		self.0
	}

	/// The lifetime of a frame that states `seconds`.
	const fn of_frame(seconds: Option<u64>) -> Result<Self, BundleRefusal> {
		let seconds = match seconds {
			None | Some(0) => return Err(BundleRefusal::NoLifetime),
			Some(seconds) => seconds,
		};
		match seconds.checked_mul(SECOND_MILLIS) {
			None => Err(BundleRefusal::LifetimeRange),
			Some(millis) => Ok(Self(millis)),
		}
	}
}

/// The whole milliseconds of a span. A part of a millisecond is dropped.
///
/// # Errors
///
/// - [`BundleRefusal::LifetimeRange`] -- the span has more milliseconds than a `u64` holds.
impl TryFrom<Duration> for Lifetime {
	type Error = BundleRefusal;

	fn try_from(span: Duration) -> Result<Self, Self::Error> {
		u64::try_from(span.as_millis())
			.map(Self)
			.map_err(|_| BundleRefusal::LifetimeRange)
	}
}

/// The lifetime that a frame states, which is the one of a bundle that carries
/// the frame.
///
/// # Errors
///
/// - [`BundleRefusal::NoLifetime`] -- the frame has no lifetime, or a lifetime of zero.
/// - [`BundleRefusal::LifetimeRange`] -- the lifetime has more milliseconds than a `u64` holds.
impl TryFrom<&Metadata> for Lifetime {
	type Error = BundleRefusal;

	fn try_from(metadata: &Metadata) -> Result<Self, Self::Error> {
		Self::of_frame(metadata.lifetime())
	}
}

impl From<Lifetime> for Duration {
	fn from(lifetime: Lifetime) -> Self {
		Self::from_millis(lifetime.0)
	}
}

/// When a source made a bundle, as far as the bundle says.
///
/// The sequence number tells apart the bundles that one source makes at one
/// creation time. A source with no clock never sets its sequence number back
/// (RFC 9171 §4.2.7).
///
/// An age is in whole milliseconds on the wire, where a part of a millisecond
/// is dropped. An age past the last value of the field is that value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Birth {
	/// The source has a clock.
	Clocked {
		/// The creation time.
		at: DtnTime,
		/// The sequence number.
		sequence: u64,
		/// The age, for a bundle that also passes nodes with no clock.
		age: Option<Duration>,
	},
	/// The source has no clock, so the age of the bundle says when it expires.
	Unclocked {
		/// The sequence number.
		sequence: u64,
		/// The age.
		age: Duration,
	},
}

impl Birth {
	/// The birth that a creation timestamp and a Bundle Age Block state.
	pub(super) fn stated(timestamp: Timestamp, age: Option<Duration>) -> Result<Self, BundleRefusal> {
		let Timestamp { created, sequence } = timestamp;
		match (created, age) {
			(Some(at), age) => Ok(Self::Clocked { at, sequence, age }),
			(None, Some(age)) => Ok(Self::Unclocked { sequence, age }),
			(None, None) => Err(BundleRefusal::MissingAge),
		}
	}

	pub(super) const fn timestamp(&self) -> Timestamp {
		match *self {
			Self::Clocked { at, sequence, .. } => Timestamp { created: Some(at), sequence },
			Self::Unclocked { sequence, .. } => Timestamp { created: None, sequence },
		}
	}

	/// The age, or `None` when the bundle states only its creation time or
	/// BPSec encrypts the age.
	#[must_use]
	pub const fn age(&self) -> Option<Duration> {
		match self {
			Self::Clocked { age, .. } => *age,
			Self::Unclocked { age, .. } => Some(*age),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;

	tb_cases! {
		fn a_unix_instant_becomes_a_dtn_time((unix, millis): (u64, Result<u64, BundleRefusal>)) {
			let time = DtnTime::try_from(UnixMillis::new(unix));
			assert_eq!(time.map(|time| time.get().get()), millis);
		}
		cases {
			before_the_dtn_epoch => (946_684_799_999, Err(BundleRefusal::BeforeEpoch)),
			at_the_dtn_epoch => (946_684_800_000, Err(BundleRefusal::BeforeEpoch)),
			after_the_dtn_epoch => (946_684_800_001, Ok(1)),
		}
	}

	#[test]
	fn a_dtn_time_past_the_last_unix_instant_is_that_instant() {
		let last = DtnTime::new(NonZeroU64::MAX);
		assert_eq!(last.unix(), UnixMillis::new(u64::MAX));
	}

	#[test]
	fn a_lifetime_is_a_span_of_the_same_length() {
		let span = Duration::from(Lifetime::from_millis(1_500));
		assert_eq!(span, Duration::from_millis(1_500));
	}

	tb_cases! {
		fn a_span_becomes_a_lifetime((span, lifetime): (Duration, Result<Lifetime, BundleRefusal>)) {
			assert_eq!(Lifetime::try_from(span), lifetime);
		}
		cases {
			of_whole_milliseconds => (Duration::from_millis(1_500), Ok(Lifetime::from_millis(1_500))),
			with_a_part_of_a_millisecond => (Duration::from_micros(1_999), Ok(Lifetime::from_millis(1))),
			of_the_longest_lifetime => (Duration::from_millis(u64::MAX), Ok(Lifetime::from_millis(u64::MAX))),
			past_the_longest_lifetime => (Duration::MAX, Err(BundleRefusal::LifetimeRange)),
		}
	}

	tb_cases! {
		fn the_seconds_of_a_frame_become_a_lifetime((seconds, lifetime): (Option<u64>, Result<u64, BundleRefusal>)) {
			assert_eq!(Lifetime::of_frame(seconds).map(Lifetime::as_millis), lifetime);
		}
		cases {
			of_no_lifetime => (None, Err(BundleRefusal::NoLifetime)),
			of_zero => (Some(0), Err(BundleRefusal::NoLifetime)),
			of_one_second => (Some(1), Ok(1_000)),
			of_the_longest_lifetime => (Some(18_446_744_073_709_551), Ok(18_446_744_073_709_551_000)),
			past_the_longest_lifetime => (Some(18_446_744_073_709_552), Err(BundleRefusal::LifetimeRange)),
			of_the_last_integer => (Some(u64::MAX), Err(BundleRefusal::LifetimeRange)),
		}
	}
}

/// Code proofs of the lifetime of a frame, which `cargo kani` runs over each
/// value of the field.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The rule: a frame with a lifetime other than zero gives the same span in
	/// milliseconds, and each other frame gives none.
	fn a_lifetime_keeps_its_span(of_frame: impl Fn(Option<u64>) -> Result<Lifetime, BundleRefusal>) {
		let seconds: Option<u64> = kani::any();
		let millis = u128::from(seconds.unwrap_or(0)) * 1_000;
		let range = u128::from(u64::MAX);

		kani::cover!(millis != 0 && millis <= range, "a lifetime");
		kani::cover!(millis == 0, "no lifetime");
		kani::cover!(millis > range, "a lifetime past the range");

		match of_frame(seconds) {
			Ok(lifetime) => assert!(millis != 0 && u128::from(lifetime.as_millis()) == millis),
			Err(BundleRefusal::NoLifetime) => assert!(millis == 0),
			Err(refusal) => assert!(refusal == BundleRefusal::LifetimeRange && millis > range),
		}
	}

	/// Each value of the lifetime field.
	#[kani::proof]
	fn each_lifetime_of_a_frame_keeps_its_span() {
		a_lifetime_keeps_its_span(Lifetime::of_frame);
	}

	/// The control: a product that wraps breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_product_that_wraps_breaks_the_span() {
		a_lifetime_keeps_its_span(|seconds| {
			let millis = seconds.unwrap_or(0).wrapping_mul(SECOND_MILLIS);
			if millis == 0 {
				Err(BundleRefusal::NoLifetime)
			} else {
				Ok(Lifetime(millis))
			}
		});
	}
}
