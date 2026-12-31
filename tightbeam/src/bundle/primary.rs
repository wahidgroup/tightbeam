//! The primary block of a bundle, and the identity that it gives the bundle.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.3 and §4.3.1: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.3.1>
//! - RFC 9171 §5.8, the rules of a fragment: <https://datatracker.ietf.org/doc/html/rfc9171#section-5.8>

use core::ops::Range;

use crate::bundle::block::OpenBlock;
use crate::bundle::cbor::{Reader, Writer};
use crate::bundle::eid::Source;
use crate::bundle::time::Timestamp;
use crate::bundle::{BundleRefusal, Checksum, DtnTime, EndpointId, Lifetime};

/// The version of the Bundle Protocol that this module speaks.
const VERSION: u64 = 7;

/// The items of a primary block of a whole bundle before its CRC.
const FIELDS: u64 = 8;

/// The items that a fragment adds to the primary block.
const FRAGMENT_FIELDS: u64 = 2;

/// What a node did with a bundle, as a status report states it (RFC 9171
/// §6.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BundleStatus {
	/// The node received the bundle.
	Received,
	/// The node forwarded the bundle.
	Forwarded,
	/// The node delivered the bundle.
	Delivered,
	/// The node deleted the bundle.
	Deleted,
}

/// The processing control flags of a bundle (RFC 9171 §4.2.3). A flag of no
/// known meaning has no effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct BundleFlags(u64);

impl BundleFlags {
	pub(super) const IS_FRAGMENT: Self = Self(0x00_0001);
	pub(super) const IS_RECORD: Self = Self(0x00_0002);
	pub(super) const MUST_NOT_FRAGMENT: Self = Self(0x00_0004);
	pub(super) const REQUESTS_ACKNOWLEDGMENT: Self = Self(0x00_0020);
	pub(super) const REQUESTS_STATUS_TIME: Self = Self(0x00_0040);

	/// The flags that request a report, one for each status.
	const REPORTS: Self = Self::report(BundleStatus::Received)
		.with(Self::report(BundleStatus::Forwarded))
		.with(Self::report(BundleStatus::Delivered))
		.with(Self::report(BundleStatus::Deleted));

	/// The flag that requests a report of `status`.
	pub(super) const fn report(status: BundleStatus) -> Self {
		match status {
			BundleStatus::Received => Self(0x00_4000),
			BundleStatus::Forwarded => Self(0x01_0000),
			BundleStatus::Delivered => Self(0x02_0000),
			BundleStatus::Deleted => Self(0x04_0000),
		}
	}

	/// Whether one of `flags` is set.
	pub(super) const fn has(self, flags: Self) -> bool {
		self.0 & flags.0 != 0
	}

	#[must_use]
	pub(super) const fn with(self, flags: Self) -> Self {
		Self(self.0 | flags.0)
	}
}

/// A run of one octet or more of an application data unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Part {
	start: u64,
	end: u64,
}

impl Part {
	const fn new(range: Range<u64>) -> Result<Self, BundleRefusal> {
		let Range { start, end } = range;
		if start >= end {
			return Err(BundleRefusal::InvalidExtent);
		}

		Ok(Self { start, end })
	}

	/// The part of `len` octets that starts at `offset`.
	fn at(offset: u64, len: u64) -> Result<Self, BundleRefusal> {
		let end = offset.checked_add(len).ok_or(BundleRefusal::InvalidExtent)?;
		Self::new(offset..end)
	}

	const fn range(self) -> Range<u64> {
		self.start..self.end
	}

	/// Reads the offset and the length of the part.
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		Self::at(reader.unsigned()?, reader.unsigned()?)
	}

	/// Writes the offset and the length of the part.
	pub(super) fn write(self, writer: &mut Writer) {
		writer.unsigned(self.start);
		writer.unsigned(self.end.saturating_sub(self.start));
	}
}

/// The part of an application data unit that a fragment carries (RFC 9171
/// §5.8).
///
/// The part holds one octet or more, and does not pass the end of the data
/// unit. It is the whole data unit when a node on the way joined the fragments
/// (RFC 9171 §5.9).
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{BundleRefusal, Extent};
///
/// let first_half = Extent::new(0..50, 100)?;
///
/// assert_eq!(first_half.range(), 0..50);
/// assert_eq!(Extent::new(50..101, 100), Err(BundleRefusal::InvalidExtent));
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Extent {
	part: Part,
	total: u64,
}

impl Extent {
	/// The part `range` of a data unit of `total` octets.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::InvalidExtent`] -- `range` is empty, or ends past the data unit.
	pub const fn new(range: Range<u64>, total: u64) -> Result<Self, BundleRefusal> {
		match Part::new(range) {
			Ok(part) if part.end <= total => Ok(Self { part, total }),
			_ => Err(BundleRefusal::InvalidExtent),
		}
	}

	pub(super) const fn part(&self) -> Part {
		self.part
	}

	/// Whether the fragment carries the whole data unit.
	pub(super) const fn is_whole(&self) -> bool {
		self.part.start == 0 && self.part.end == self.total
	}

	/// The octets of the data unit that the fragment carries.
	#[must_use]
	pub const fn range(&self) -> Range<u64> {
		self.part.range()
	}

	/// The length of the whole data unit.
	#[must_use]
	pub const fn total(&self) -> u64 {
		self.total
	}
}

/// The identity of a bundle, or of one fragment of it (RFC 9171 §4.2.7 and
/// §4.3.1).
///
/// A bundle with no source has no identity, so a `BundleId` always names a
/// source.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BundleId {
	source: Source,
	timestamp: Timestamp,
	fragment: Option<Part>,
}

impl BundleId {
	/// The identity that the fields give, or `None` for an anonymous source.
	pub(super) fn new(source: Source, timestamp: Timestamp, fragment: Option<Part>) -> Option<Self> {
		(!source.is_anonymous()).then_some(Self { source, timestamp, fragment })
	}

	pub(super) const fn timestamp(&self) -> Timestamp {
		self.timestamp
	}

	pub(super) const fn part(&self) -> Option<Part> {
		self.fragment
	}

	/// The endpoint that made the bundle.
	#[must_use]
	pub const fn source(&self) -> &EndpointId {
		self.source.endpoint()
	}

	/// The creation time, or `None` when the source has no clock.
	#[must_use]
	pub const fn created(&self) -> Option<DtnTime> {
		self.timestamp.created
	}

	/// The sequence number of the creation timestamp.
	#[must_use]
	pub const fn sequence(&self) -> u64 {
		self.timestamp.sequence
	}

	/// The octets of the data unit that a fragment carries, or `None` for a
	/// whole bundle.
	#[must_use]
	pub fn fragment(&self) -> Option<Range<u64>> {
		self.fragment.map(Part::range)
	}
}

/// The fields of a primary block that hold for the bundle as a whole.
///
/// [`ArrivedPrimary::read`] is the one way to it, so each rule of the block
/// holds for the bundles that arrive and for the bundles that this node makes.
#[derive(Debug)]
pub(super) struct Primary {
	flags: BundleFlags,
	checksum: Option<Checksum>,
	destination: EndpointId,
	source: Source,
	report_to: EndpointId,
	lifetime: Lifetime,
}

impl Primary {
	pub(super) const fn flags(&self) -> BundleFlags {
		self.flags
	}

	pub(super) const fn checksum(&self) -> Option<Checksum> {
		self.checksum
	}

	/// The kind of the CRC that this node gives to a block that it writes.
	pub(super) fn block_checksum(&self) -> Checksum {
		self.checksum.unwrap_or_default()
	}

	pub(super) const fn destination(&self) -> &EndpointId {
		&self.destination
	}

	pub(super) const fn source(&self) -> &Source {
		&self.source
	}

	pub(super) const fn report_to(&self) -> &EndpointId {
		&self.report_to
	}

	pub(super) const fn lifetime(&self) -> Lifetime {
		self.lifetime
	}

	/// Whether an endpoint of the block has a meaning on its own node alone.
	pub(super) fn names_local_node(&self) -> bool {
		[&self.destination, self.source.endpoint(), &self.report_to]
			.into_iter()
			.any(EndpointId::is_local_node)
	}

	/// Whether no block of the bundle can request a status report.
	pub(super) fn forbids_reports(&self) -> bool {
		self.source.is_anonymous() || self.flags.has(BundleFlags::IS_RECORD)
	}

	/// The block, when its fields hold together.
	fn checked(self) -> Result<Self, BundleRefusal> {
		let must_not_fragment = self.flags.has(BundleFlags::MUST_NOT_FRAGMENT);
		if self.source.is_anonymous() && !must_not_fragment {
			return Err(BundleRefusal::AnonymousFragments);
		}
		if self.forbids_reports() && self.flags.has(BundleFlags::REPORTS) {
			return Err(BundleRefusal::ForbiddenReport);
		}
		if must_not_fragment && self.flags.has(BundleFlags::IS_FRAGMENT) {
			return Err(BundleRefusal::ForbiddenFragment);
		}

		Ok(self)
	}
}

/// A primary block as it arrived, with the fields that the later blocks of the
/// bundle complete.
#[derive(Debug)]
pub(super) struct ArrivedPrimary {
	pub(super) primary: Primary,
	/// The creation timestamp, which a Bundle Age Block completes.
	pub(super) timestamp: Timestamp,
	/// The fragment fields, which the length of the payload completes.
	pub(super) fragment: Option<FragmentFields>,
}

/// The fields that the primary block of a fragment adds.
#[derive(Clone, Copy, Debug)]
pub(super) struct FragmentFields {
	offset: u64,
	total: u64,
}

impl FragmentFields {
	/// The extent of a payload of `len` octets.
	pub(super) fn extent(self, len: usize) -> Result<Extent, BundleRefusal> {
		let part = Part::at(self.offset, len as u64)?;
		Extent::new(part.range(), self.total)
	}
}

impl ArrivedPrimary {
	pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let block = OpenBlock::open(reader)?;
		let version = reader.unsigned()?;
		if version != VERSION {
			return Err(BundleRefusal::UnknownVersion(version));
		}

		let flags = BundleFlags(reader.unsigned()?);
		let checksum = Checksum::from_code(reader.unsigned()?)?;
		let destination = EndpointId::read(reader)?;
		let source = Source::read(reader)?;
		let report_to = EndpointId::read(reader)?;
		let timestamp = Timestamp::read(reader)?;
		let lifetime = Lifetime::from_millis(reader.unsigned()?);
		let (fragment, fields) = if flags.has(BundleFlags::IS_FRAGMENT) {
			let fragment = FragmentFields { offset: reader.unsigned()?, total: reader.unsigned()? };
			(Some(fragment), FIELDS.saturating_add(FRAGMENT_FIELDS))
		} else {
			(None, FIELDS)
		};

		block.close(reader, fields, checksum)?;

		let primary = Primary { flags, checksum, destination, source, report_to, lifetime };
		Ok(Self { primary: primary.checked()?, timestamp, fragment })
	}
}

/// The fields of the primary block of a whole bundle that this node makes.
#[derive(Clone, Copy, Debug)]
pub(super) struct NewPrimary<'a> {
	pub(super) flags: BundleFlags,
	pub(super) checksum: Checksum,
	pub(super) destination: &'a EndpointId,
	pub(super) source: &'a EndpointId,
	pub(super) report_to: &'a EndpointId,
	pub(super) timestamp: Timestamp,
	pub(super) lifetime: Lifetime,
}

impl NewPrimary<'_> {
	pub(super) fn write(&self, writer: &mut Writer) {
		let start = writer.position();

		writer.array(FIELDS.saturating_add(1));
		writer.unsigned(VERSION);
		writer.unsigned(self.flags.0);
		writer.unsigned(Checksum::code(Some(self.checksum)));

		self.destination.write(writer);
		self.source.write(writer);
		self.report_to.write(writer);
		self.timestamp.write(writer);

		writer.unsigned(self.lifetime.as_millis());

		let field = self.checksum.field([writer.since(start)]);
		writer.encoded(field);
	}
}
