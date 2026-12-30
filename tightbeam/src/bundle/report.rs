//! The bundle status report (RFC 9171 §6.1.1).
//!
//! # Sources
//!
//! - RFC 9171 §6.1 and §9.5: <https://datatracker.ietf.org/doc/html/rfc9171#section-6.1>
//! - RFC 9172 §11.2, the reason codes of BPSec: <https://datatracker.ietf.org/doc/html/rfc9172#section-11.2>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::cbor::{Reader, Writer};
use crate::bundle::eid::Source;
use crate::bundle::primary::Part;
use crate::bundle::registry::registry;
use crate::bundle::time::Timestamp;
use crate::bundle::{Bundle, BundleId, BundleRefusal, BundleStatus, DtnTime};

/// The administrative record type of a status report (RFC 9171 §6.1).
const STATUS_REPORT: u64 = 1;

/// The items of a report on a whole bundle.
const FIELDS: u64 = 4;

/// The items that a report on a fragment adds.
const FRAGMENT_FIELDS: u64 = 2;

/// The status items that each report holds.
const ITEMS: u64 = 4;

registry! {
	/// Why a node reports a status, from the IANA registry "Bundle Status
	/// Report Reason Codes" (RFC 9171 §9.5).
	pub enum ReasonCode {
		/// No additional information.
		NoInformation = 0,
		/// The lifetime expired.
		LifetimeExpired = 1,
		/// The bundle went over a link of one direction.
		UnidirectionalLink = 2,
		/// The transmission was canceled.
		TransmissionCanceled = 3,
		/// The storage is depleted.
		DepletedStorage = 4,
		/// The destination endpoint is unavailable.
		DestinationUnavailable = 5,
		/// The node knows no route to the destination.
		NoRoute = 6,
		/// The next node on the route has no contact in time.
		NoTimelyContact = 7,
		/// A block is unintelligible.
		BlockUnintelligible = 8,
		/// The hop limit is exceeded.
		HopLimitExceeded = 9,
		/// The node pared its traffic.
		TrafficPared = 10,
		/// The node cannot process a block.
		BlockUnsupported = 11,
		/// A security operation that the policy demands is missing.
		MissingSecurityOperation = 12,
		/// A security operation is unknown.
		UnknownSecurityOperation = 13,
		/// The node neither verifies nor accepts a security operation of the
		/// bundle, which is no error (RFC 9172 §7.1).
		UnexpectedSecurityOperation = 14,
		/// A security operation failed.
		FailedSecurityOperation = 15,
		/// Two security operations conflict.
		ConflictingSecurityOperation = 16,
	}
}

/// What a report says of one status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum StatusItem {
	/// The report does not assert the status.
	#[default]
	Unasserted,
	/// The report asserts the status with no time field.
	Asserted,
	/// The report asserts the status, and its time field holds this time or
	/// says that the time is unknown.
	Timed(Option<DtnTime>),
}

impl StatusItem {
	fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let array = reader.array()?;
		let asserted = reader.boolean()?;
		if !asserted || !reader.has_more(&array, 1) {
			reader.close(array, 1)?;
			return Ok(if asserted {
				Self::Asserted
			} else {
				Self::Unasserted
			});
		}

		let time = DtnTime::read(reader)?;
		reader.close(array, 2)?;
		Ok(Self::Timed(time))
	}

	fn write(self, writer: &mut Writer) {
		match self {
			Self::Unasserted => {
				writer.array(1);
				writer.boolean(false);
			}
			Self::Asserted => {
				writer.array(1);
				writer.boolean(true);
			}
			Self::Timed(time) => {
				writer.array(2);
				writer.boolean(true);
				DtnTime::write(time, writer);
			}
		}
	}
}

/// What a node reports of one bundle (RFC 9171 §6.1.1).
///
/// [`BundleBuilder::build_report`](crate::bundle::BundleBuilder::build_report)
/// makes the bundle that carries a report, and `StatusReport::try_from` reads
/// the report of a bundle that arrived.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{
///     Birth, BundleBuilder, BundleRefusal, BundleStatus, DtnTime, Lifetime, ReasonCode, StatusReport,
/// };
/// use tightbeam::clock::UnixMillis;
///
/// let now = DtnTime::try_from(UnixMillis::new(1_767_225_600_000))?;
/// let birth = Birth::Clocked { at: now, sequence: 0, age: None };
/// let hour = Lifetime::from_millis(3_600_000);
///
/// let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
///     .with_source("ipn:10.1".parse()?)
///     .with_report_of(BundleStatus::Delivered)
///     .build(hour, b"telemetry")?;
///
/// let report = StatusReport::new(&bundle, BundleStatus::Delivered, Some(now), ReasonCode::NoInformation)?;
/// let carrier = BundleBuilder::new(bundle.report_to().clone(), birth)
///     .with_source("ipn:20.0".parse()?)
///     .build_report(hour, &report)?;
///
/// let read = StatusReport::try_from(&carrier)?;
/// assert!(read.asserts(BundleStatus::Delivered));
/// assert_eq!(Some(read.subject()), bundle.id().as_ref());
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReport {
	received: StatusItem,
	forwarded: StatusItem,
	delivered: StatusItem,
	deleted: StatusItem,
	reason: ReasonCode,
	subject: BundleId,
}

impl StatusReport {
	/// A report that `subject` reached `status` at `at`, for `reason`.
	///
	/// The report states the time when `subject` requests it, and `None` says
	/// that the node does not know the time.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::NoIdentity`] -- `subject` has no source.
	pub fn new(
		subject: &Bundle,
		status: BundleStatus,
		at: Option<DtnTime>,
		reason: ReasonCode,
	) -> Result<Self, BundleRefusal> {
		let mut report = Self {
			received: StatusItem::Unasserted,
			forwarded: StatusItem::Unasserted,
			delivered: StatusItem::Unasserted,
			deleted: StatusItem::Unasserted,
			reason,
			subject: subject.id().ok_or(BundleRefusal::NoIdentity)?,
		};
		*report.item_mut(status) = if subject.requests_status_time() {
			StatusItem::Timed(at)
		} else {
			StatusItem::Asserted
		};

		Ok(report)
	}

	/// The bundle that the report is about.
	#[must_use]
	pub const fn subject(&self) -> &BundleId {
		&self.subject
	}

	/// Why the node reports.
	#[must_use]
	pub const fn reason(&self) -> ReasonCode {
		self.reason
	}

	/// Whether the report asserts `status`.
	#[must_use]
	pub fn asserts(&self, status: BundleStatus) -> bool {
		self.item(status) != StatusItem::Unasserted
	}

	/// When the bundle reached `status`, or `None` when the report does not
	/// say.
	#[must_use]
	pub const fn time_of(&self, status: BundleStatus) -> Option<DtnTime> {
		match self.item(status) {
			StatusItem::Timed(time) => time,
			StatusItem::Unasserted | StatusItem::Asserted => None,
		}
	}

	const fn item(&self, status: BundleStatus) -> StatusItem {
		match status {
			BundleStatus::Received => self.received,
			BundleStatus::Forwarded => self.forwarded,
			BundleStatus::Delivered => self.delivered,
			BundleStatus::Deleted => self.deleted,
		}
	}

	const fn item_mut(&mut self, status: BundleStatus) -> &mut StatusItem {
		match status {
			BundleStatus::Received => &mut self.received,
			BundleStatus::Forwarded => &mut self.forwarded,
			BundleStatus::Delivered => &mut self.delivered,
			BundleStatus::Deleted => &mut self.deleted,
		}
	}

	/// The administrative record that holds the report.
	pub(super) fn to_record(&self) -> Vec<u8> {
		let fragment = self.subject.part();
		let fragment_fields = fragment.map_or(0, |_| FRAGMENT_FIELDS);

		let mut writer = Writer::default();
		writer.array(2);
		writer.unsigned(STATUS_REPORT);
		writer.array(FIELDS.saturating_add(fragment_fields));
		writer.array(ITEMS);
		for item in [self.received, self.forwarded, self.delivered, self.deleted] {
			item.write(&mut writer);
		}
		writer.unsigned(self.reason.code());
		self.subject.source().write(&mut writer);
		self.subject.timestamp().write(&mut writer);
		if let Some(part) = fragment {
			part.write(&mut writer);
		}

		writer.into_octets()
	}

	/// Reads the content of a status report.
	fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let array = reader.array()?;
		let [received, forwarded, delivered, deleted] = Self::read_items(reader)?;
		let reason = ReasonCode::from(reader.unsigned()?);
		let source = Source::read(reader)?;
		let timestamp = Timestamp::read(reader)?;
		let (fragment, fields) = if reader.has_more(&array, FIELDS) {
			(Some(Part::read(reader)?), FIELDS.saturating_add(FRAGMENT_FIELDS))
		} else {
			(None, FIELDS)
		};

		reader.close(array, fields)?;

		let subject = BundleId::new(source, timestamp, fragment).ok_or(BundleRefusal::NoIdentity)?;
		Ok(Self { received, forwarded, delivered, deleted, reason, subject })
	}

	/// Reads the status items. A later definition can add items after the first
	/// four, and each one is a status item (RFC 9171 §6.1.1).
	fn read_items(reader: &mut Reader<'_>) -> Result<[StatusItem; 4], BundleRefusal> {
		let array = reader.array()?;
		let mut items = [StatusItem::Unasserted; 4];
		for item in &mut items {
			*item = StatusItem::read(reader)?;
		}

		let mut read = ITEMS;
		while reader.has_more(&array, read) {
			StatusItem::read(reader)?;
			read = read.saturating_add(1);
		}

		reader.close(array, read)?;
		Ok(items)
	}
}

/// Reads the report that a bundle carries.
///
/// # Errors
///
/// - [`BundleRefusal::NotARecord`] -- the bundle holds no administrative record, or one part of it alone.
/// - [`BundleRefusal::UnknownRecord`] -- the record is of another type.
/// - [`BundleRefusal::NoIdentity`] -- the report names a bundle with no source.
/// - [`BundleRefusal::NotANode`] -- the report names a bundle whose source is a group of nodes.
/// - [`BundleRefusal::InvalidExtent`] -- the report names a fragment that no bundle can carry.
/// - Each refusal of the CBOR encoding or of an endpoint ID.
impl TryFrom<&Bundle> for StatusReport {
	type Error = BundleRefusal;

	fn try_from(bundle: &Bundle) -> Result<Self, Self::Error> {
		let is_part = bundle.extent().is_some_and(|extent| !extent.is_whole());
		if !bundle.is_record() || is_part {
			return Err(BundleRefusal::NotARecord);
		}

		let mut reader = Reader::new(bundle.payload());
		let report = reader.array_of(2, |reader| match reader.unsigned()? {
			STATUS_REPORT => Self::read(reader),
			record_type => Err(BundleRefusal::UnknownRecord(record_type)),
		})?;

		reader.end()?;
		Ok(report)
	}
}

#[cfg(test)]
mod tests {
	use core::num::NonZeroU64;

	use super::*;
	use crate::bundle::fixtures::{decode, endpoint, flag, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::{Birth, BundleBuilder, Lifetime};
	use crate::tb_cases;
	use crate::testing::vectors::unhex;

	const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

	const RECORD: RawPrimary = RawPrimary {
		flags: flag::IS_RECORD,
		source: "ipn:20.0",
		timestamp: (1, 0),
		..RawPrimary::DATA
	};

	const FRAGMENT: RawPrimary =
		RawPrimary { flags: flag::IS_FRAGMENT, source: "ipn:2.1", fragment: Some((96, 200)), ..RECORD };

	const RECORD_FRAGMENT: RawPrimary = RawPrimary { flags: flag::IS_RECORD | flag::IS_FRAGMENT, ..RECORD };

	/// The DTN time 9 ms.
	fn at() -> Option<DtnTime> {
		NonZeroU64::new(9).map(DtnTime::new)
	}

	fn builder(source: &str) -> BundleBuilder {
		let birth = Birth::Clocked { at: DtnTime::new(NonZeroU64::MIN), sequence: 0, age: None };
		BundleBuilder::new(endpoint("ipn:10.1"), birth).with_source(endpoint(source))
	}

	/// The report in a record of the octets `data`.
	fn read(primary: RawPrimary, data: &'static str) -> Result<StatusReport, BundleRefusal> {
		StatusReport::try_from(&decode(raw_bundle(primary, &[RawBlock::new(1, 1, data)]))?)
	}

	// The registry of RFC 9171 §9.5, and the codes that RFC 9172 §11.2 adds.
	tb_cases! {
		fn a_reason_has_its_registered_code((reason, code): (ReasonCode, u64)) {
			assert_eq!(reason.code(), code);
			assert_eq!(ReasonCode::from(code), reason);
		}
		cases {
			no_additional_information => (ReasonCode::NoInformation, 0),
			lifetime_expired => (ReasonCode::LifetimeExpired, 1),
			forwarded_over_unidirectional_link => (ReasonCode::UnidirectionalLink, 2),
			transmission_canceled => (ReasonCode::TransmissionCanceled, 3),
			depleted_storage => (ReasonCode::DepletedStorage, 4),
			destination_endpoint_id_unavailable => (ReasonCode::DestinationUnavailable, 5),
			no_known_route_to_destination_from_here => (ReasonCode::NoRoute, 6),
			no_timely_contact_with_next_node_on_route => (ReasonCode::NoTimelyContact, 7),
			block_unintelligible => (ReasonCode::BlockUnintelligible, 8),
			hop_limit_exceeded => (ReasonCode::HopLimitExceeded, 9),
			traffic_pared => (ReasonCode::TrafficPared, 10),
			block_unsupported => (ReasonCode::BlockUnsupported, 11),
			missing_security_operation => (ReasonCode::MissingSecurityOperation, 12),
			unknown_security_operation => (ReasonCode::UnknownSecurityOperation, 13),
			unexpected_security_operation => (ReasonCode::UnexpectedSecurityOperation, 14),
			failed_security_operation => (ReasonCode::FailedSecurityOperation, 15),
			conflicting_security_operation => (ReasonCode::ConflictingSecurityOperation, 16),
			unassigned => (ReasonCode::Other(17), 17),
		}
	}

	/// A bundle of `ipn:2.1`.
	fn plain() -> Result<Bundle, BundleRefusal> {
		builder("ipn:2.1").build(HOUR, b"payload")
	}

	/// A bundle of `ipn:2.1` that requests a time in each report.
	fn timed() -> Result<Bundle, BundleRefusal> {
		builder("ipn:2.1").with_status_time().build(HOUR, b"payload")
	}

	/// Four octets of a data unit of `ipn:2.1`, from octet 96 on.
	fn fragment() -> Result<Bundle, BundleRefusal> {
		decode(raw_bundle(FRAGMENT, &[RawBlock::PAYLOAD]))
	}

	// The records of RFC 9171 §6.1.1, written by hand from its text. Each one
	// has the reason code 11.
	tb_cases! {
		fn a_report_has_its_record(
			(subject, status, record): (Result<Bundle, BundleRefusal>, BundleStatus, &str)
		) -> Result<(), BundleRefusal> {
			let report = StatusReport::new(&subject?, status, at(), ReasonCode::BlockUnsupported)?;
			assert_eq!(report.to_record(), unhex(record));
			assert_eq!(StatusReport::try_from(&builder("ipn:20.0").build_report(HOUR, &report)?)?, report);
			Ok(())
		}
		cases {
			of_a_reception => (plain(), BundleStatus::Received, "8201848481f581f481f481f40b8202820201820100"),
			of_a_forwarding => (plain(), BundleStatus::Forwarded, "8201848481f481f581f481f40b8202820201820100"),
			of_a_delivery => (plain(), BundleStatus::Delivered, "8201848481f481f481f581f40b8202820201820100"),
			of_a_deletion => (plain(), BundleStatus::Deleted, "8201848481f481f481f481f50b8202820201820100"),
			with_a_time => (timed(), BundleStatus::Deleted, "8201848481f481f481f482f5090b8202820201820100"),
			on_a_fragment => (
				fragment(),
				BundleStatus::Received,
				"8201868481f581f481f481f40b8202820201820100186004",
			),
		}
	}

	#[test]
	fn a_report_with_an_unknown_time_says_so() -> Result<(), BundleRefusal> {
		let report = StatusReport::new(&timed()?, BundleStatus::Deleted, None, ReasonCode::BlockUnsupported)?;
		assert_eq!(report.to_record(), unhex("8201848481f481f481f482f5000b8202820201820100"));
		assert!(report.asserts(BundleStatus::Deleted));
		assert_eq!(
			StatusReport::try_from(&builder("ipn:20.0").build_report(HOUR, &report)?)?,
			report
		);
		Ok(())
	}

	/// A node on the way can join each fragment of a record, and send the whole
	/// data unit on as one fragment.
	#[test]
	fn a_record_in_a_fragment_of_the_whole_data_unit_reads() -> Result<(), BundleRefusal> {
		let joined = RawPrimary { fragment: Some((0, 21)), ..RECORD_FRAGMENT };
		let report = read(joined, "8201848481f581f481f481f4008202820201820100")?;
		assert!(report.asserts(BundleStatus::Received));
		Ok(())
	}

	#[test]
	fn a_report_gives_its_fields() -> Result<(), BundleRefusal> {
		let subject = timed()?;
		let report = StatusReport::new(&subject, BundleStatus::Forwarded, at(), ReasonCode::UnidirectionalLink)?;
		assert_eq!(Some(report.subject()), subject.id().as_ref());
		assert_eq!(report.reason(), ReasonCode::UnidirectionalLink);
		assert_eq!(report.time_of(BundleStatus::Forwarded), at());
		assert_eq!(report.time_of(BundleStatus::Received), None);
		assert!(report.asserts(BundleStatus::Forwarded) && !report.asserts(BundleStatus::Received));
		Ok(())
	}

	#[test]
	fn a_record_that_requests_a_report_is_not_made() -> Result<(), BundleRefusal> {
		let report = StatusReport::new(&plain()?, BundleStatus::Received, None, ReasonCode::NoInformation)?;
		let requesting = builder("ipn:20.0").with_report_of(BundleStatus::Received);

		let carrier = requesting.build_report(HOUR, &report);
		assert_eq!(carrier.err(), Some(BundleRefusal::ForbiddenReport));
		Ok(())
	}

	#[test]
	fn a_report_on_a_bundle_with_no_source_is_refused() -> Result<(), BundleRefusal> {
		let subject = builder("dtn:none").build(HOUR, b"payload")?;
		let report = StatusReport::new(&subject, BundleStatus::Deleted, at(), ReasonCode::LifetimeExpired);
		assert_eq!(report, Err(BundleRefusal::NoIdentity));
		Ok(())
	}

	// The record of a report on `ipn:2.1`, with one part of it changed in each
	// row.
	tb_cases! {
		fn a_record_outside_the_format_is_refused((primary, data, refusal): (RawPrimary, &'static str, BundleRefusal)) {
			assert_eq!(read(primary, data), Err(refusal));
		}
		cases {
			of_an_unknown_type => (RECORD, "820200", BundleRefusal::UnknownRecord(2)),
			in_a_bundle_of_data => (RawPrimary { flags: 0, ..RECORD }, "820200", BundleRefusal::NotARecord),
			in_the_first_part_of_a_data_unit => (
				RawPrimary { fragment: Some((0, 22)), ..RECORD_FRAGMENT },
				"8201848481f581f481f481f4008202820201820100",
				BundleRefusal::NotARecord,
			),
			in_the_last_part_of_a_data_unit => (
				RawPrimary { fragment: Some((1, 22)), ..RECORD_FRAGMENT },
				"8201848481f581f481f481f4008202820201820100",
				BundleRefusal::NotARecord,
			),
			with_three_status_items => (
				RECORD,
				"8201848381f581f481f4008202820201820100",
				BundleRefusal::UnexpectedItem,
			),
			with_a_time_of_no_assertion => (
				RECORD,
				"8201848482f40981f481f481f4008202820201820100",
				BundleRefusal::ItemCount,
			),
			with_four_status_items_that_declare_three => (
				RECORD,
				"8201848381f581f481f481f4008202820201820100",
				BundleRefusal::ItemCount,
			),
			with_a_fifth_status_item_that_is_no_array => (
				RECORD,
				"8201848581f581f481f481f405008202820201820100",
				BundleRefusal::UnexpectedItem,
			),
			with_a_status_item_of_three => (
				RECORD,
				"8201848483f50981f481f481f4008202820201820100",
				BundleRefusal::ItemCount,
			),
			with_a_status_item_that_declares_nothing => (
				RECORD,
				"8201848480f581f481f481f4008202820201820100",
				BundleRefusal::ItemCount,
			),
			with_four_fields_that_declare_three => (
				RECORD,
				"8201838481f581f481f481f4008202820201820100",
				BundleRefusal::ItemCount,
			),
			with_no_source => (RECORD, "8201848481f581f481f481f400820100820100", BundleRefusal::NoIdentity),
			with_a_group_as_the_source => (
				RECORD,
				"8201848481f581f481f481f4008201672f2f6e312f7e67820100",
				BundleRefusal::NotANode,
			),
			with_an_empty_fragment => (
				RECORD,
				"8201868481f581f481f481f40082028202018201000500",
				BundleRefusal::InvalidExtent,
			),
			with_a_fragment_past_the_integers => (
				RECORD,
				"8201868481f581f481f481f4008202820201820100051bffffffffffffffff",
				BundleRefusal::InvalidExtent,
			),
			with_an_offset_and_no_length => (
				RECORD,
				"8201858481f581f481f481f400820282020182010005",
				BundleRefusal::Truncated,
			),
			with_octets_after_it => (
				RECORD,
				"8201848481f581f481f481f400820282020182010000",
				BundleRefusal::TrailingOctets,
			),
		}
	}

	/// A later definition can add a fifth status item.
	#[test]
	fn a_report_with_a_fifth_status_item_reads() -> Result<(), BundleRefusal> {
		let report = read(RECORD, "8201848581f581f481f481f482f5090b8202820201820100")?;
		assert!(report.asserts(BundleStatus::Received));
		assert_eq!(report.reason(), ReasonCode::BlockUnsupported);
		Ok(())
	}
}
