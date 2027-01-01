//! The builder of a bundle that this node makes.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use core::num::NonZeroU8;

use crate::bundle::block::BlockHeader;
use crate::bundle::cbor::Writer;
use crate::bundle::primary::{BundleFlags, NewPrimary};
use crate::bundle::{
	Birth, BlockFlags, BlockType, Bundle, BundleRefusal, BundleStatus, Checksum, EndpointId, HopCount, Lifetime,
	StatusReport,
};
use crate::clock::saturating_millis;

/// The number of the Hop Count Block of a bundle that this node makes.
const HOP_COUNT_NUMBER: u64 = 2;

/// The number of the Bundle Age Block of a bundle that this node makes.
const AGE_NUMBER: u64 = 3;

/// The hop limit of a bundle whose builder states none.
const DEFAULT_HOP_LIMIT: NonZeroU8 = NonZeroU8::MIN.saturating_add(31);

/// The payload of a bundle that this node makes: the data of an application, or
/// a [`StatusReport`].
///
/// - Each type that converts into a `Vec<u8>` is data. A `Vec` moves with no copy.
/// - A `&StatusReport` is an administrative record (RFC 9171 §6.1).
pub struct Payload {
	octets: Vec<u8>,
	/// The flags of a bundle that carries the payload.
	flags: BundleFlags,
}

impl<T: Into<Vec<u8>>> From<T> for Payload {
	fn from(octets: T) -> Self {
		Self { octets: octets.into(), flags: BundleFlags::default() }
	}
}

impl From<&StatusReport> for Payload {
	fn from(report: &StatusReport) -> Self {
		Self { octets: report.to_record(), flags: BundleFlags::IS_RECORD }
	}
}

/// Makes a [`Bundle`] from its fields and a payload.
///
/// Each bundle has a CRC on its primary block and a Hop Count Block, which
/// bounds a routing loop. A bundle with no source is anonymous, and must not be
/// fragmented (RFC 9171 §4.2.3).
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, DtnTime, Lifetime};
/// use tightbeam::clock::UnixMillis;
///
/// let now = DtnTime::try_from(UnixMillis::new(1_767_225_600_000))?;
/// let birth = Birth::Clocked { at: now, sequence: 0, age: None };
///
/// let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
///     .with_source("ipn:10.1".parse()?)
///     .build(Lifetime::from_millis(3_600_000), b"telemetry")?;
///
/// let decoded = Bundle::decode(bundle.encoding().to_vec(), &BundleLimits::default())?;
/// assert_eq!(decoded.payload(), b"telemetry");
/// assert_eq!(decoded.id(), bundle.id());
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct BundleBuilder {
	destination: EndpointId,
	source: EndpointId,
	report_to: Option<EndpointId>,
	birth: Birth,
	flags: BundleFlags,
	hop_limit: NonZeroU8,
	checksum: Checksum,
	payload_checksum: Option<Checksum>,
}

impl BundleBuilder {
	/// A builder of an anonymous bundle to `destination`.
	pub fn new(destination: EndpointId, birth: Birth) -> Self {
		Self {
			destination,
			source: EndpointId::Null,
			report_to: None,
			birth,
			flags: BundleFlags::default(),
			hop_limit: DEFAULT_HOP_LIMIT,
			checksum: Checksum::default(),
			payload_checksum: Some(Checksum::default()),
		}
	}

	/// Names the endpoint that sends the bundle, which has one member.
	pub fn with_source(mut self, source: EndpointId) -> Self {
		self.source = source;
		self
	}

	/// Names the endpoint that receives the status reports, which is the source
	/// by default.
	pub fn with_report_to(mut self, report_to: EndpointId) -> Self {
		self.report_to = Some(report_to);
		self
	}

	/// Requests a status report when the bundle reaches `status`.
	pub fn with_report_of(mut self, status: BundleStatus) -> Self {
		self.flags = self.flags.with(BundleFlags::report(status));
		self
	}

	/// Requests a time in each status report.
	pub fn with_status_time(mut self) -> Self {
		self.flags = self.flags.with(BundleFlags::REQUESTS_STATUS_TIME);
		self
	}

	/// Requests an acknowledgment from the application that receives the
	/// payload.
	pub fn with_acknowledgment(mut self) -> Self {
		self.flags = self.flags.with(BundleFlags::REQUESTS_ACKNOWLEDGMENT);
		self
	}

	/// Forbids each node to fragment the bundle.
	pub fn without_fragments(mut self) -> Self {
		self.flags = self.flags.with(BundleFlags::MUST_NOT_FRAGMENT);
		self
	}

	/// Sets the most hops that the bundle makes, which is 32 by default.
	pub fn with_hop_limit(mut self, limit: NonZeroU8) -> Self {
		self.hop_limit = limit;
		self
	}

	/// Sets the CRC of the primary block and the extension blocks, which is
	/// [`Checksum::Crc32C`] by default.
	pub fn with_checksum(mut self, checksum: Checksum) -> Self {
		self.checksum = checksum;
		self
	}

	/// Sets the CRC of the payload block, which is [`Checksum::Crc32C`] by
	/// default. `None` leaves it out, for a payload that another check covers.
	pub fn with_payload_checksum(mut self, checksum: Option<Checksum>) -> Self {
		self.payload_checksum = checksum;
		self
	}

	/// Makes the bundle. A `Vec` payload moves into it with no copy.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::NotANode`] -- the source is a group of nodes.
	/// - [`BundleRefusal::ForbiddenReport`] -- an anonymous bundle or a report requests a status report.
	pub fn build(mut self, lifetime: Lifetime, payload: impl Into<Payload>) -> Result<Bundle, BundleRefusal> {
		let Payload { octets, flags } = payload.into();
		self.flags = self.flags.with(flags);

		let mut head = Writer::default();
		head.open_bundle();

		self.write_primary(&mut head, lifetime);
		self.write_extensions(&mut head);

		let header = BlockHeader::payload(self.payload_checksum);
		Bundle::made(head, &header, octets.into())
	}

	fn write_primary(&self, writer: &mut Writer, lifetime: Lifetime) {
		let flags = if self.source == EndpointId::Null {
			self.flags.with(BundleFlags::MUST_NOT_FRAGMENT)
		} else {
			self.flags
		};

		let primary = NewPrimary {
			flags,
			checksum: self.checksum,
			destination: &self.destination,
			source: &self.source,
			report_to: self.report_to.as_ref().unwrap_or(&self.source),
			timestamp: self.birth.timestamp(),
			lifetime,
		};
		primary.write(writer);
	}

	fn write_extensions(&self, writer: &mut Writer) {
		let flags = BlockFlags::default();
		let checksum = Some(self.checksum);

		let hops = BlockHeader { block_type: BlockType::HopCount, number: HOP_COUNT_NUMBER, flags, checksum };
		hops.write_block(writer, |data| HopCount::new(self.hop_limit).write(data));

		if let Some(age) = self.birth.age() {
			let block = BlockHeader { block_type: BlockType::BundleAge, number: AGE_NUMBER, flags, checksum };
			block.write_block(writer, |data| data.unsigned(saturating_millis(age)));
		}
	}
}

#[cfg(test)]
mod tests {
	use core::num::NonZeroU64;
	use core::time::Duration;

	use super::*;
	use crate::bundle::fixtures::{decode, endpoint};
	use crate::bundle::DtnTime;
	use crate::tb_cases;
	use crate::testing::vectors::{patterned, unhex};

	const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

	const AGED: Birth = Birth::Clocked {
		at: DtnTime::new(NonZeroU64::MIN),
		sequence: 7,
		age: Some(Duration::from_millis(1_500)),
	};
	const UNCLOCKED: Birth = Birth::Unclocked { sequence: 7, age: Duration::from_millis(1_500) };

	fn builder() -> BundleBuilder {
		let clocked = Birth::Clocked { at: DtnTime::new(NonZeroU64::MIN), sequence: 7, age: None };
		BundleBuilder::new(endpoint("ipn:20.1"), clocked).with_source(endpoint("dtn://n1/app"))
	}

	// The octets come from an encoder that shares no code with this crate.
	tb_cases! {
		fn a_made_bundle_has_the_octets_of_another_encoder(
			(builder, octets): (BundleBuilder, &str)
		) -> Result<(), BundleRefusal> {
			let made = builder.build(HOUR, b"hi")?;
			assert_eq!(made.encoding().to_vec(), unhex(octets));
			assert_eq!(decode(unhex(octets))?.payload(), b"hi");
			Ok(())
		}
		cases {
			of_the_default_fields => (
				builder(),
				"9f8907000282028214018201682f2f6e312f6170708201682f2f6e312f6170708201071a0036ee804482e19638860a02\
				00024482182000441d1947f18601010002426869441ff585a4ff",
			),
			with_no_source => (
				builder().with_source(EndpointId::Null),
				"9f8907040282028214018201008201008201071a0036ee80440a83a0c4860a0200024482182000441d1947f186010100\
				02426869441ff585a4ff",
			),
			with_a_clock_and_an_age => (
				BundleBuilder { birth: AGED, ..builder() },
				"9f8907000282028214018201682f2f6e312f6170708201682f2f6e312f6170708201071a0036ee804482e19638860a02\
				00024482182000441d1947f18607030002431905dc441eff468f8601010002426869441ff585a4ff",
			),
			with_no_clock => (
				BundleBuilder { birth: UNCLOCKED, ..builder() },
				"9f8907000282028214018201682f2f6e312f6170708201682f2f6e312f6170708200071a0036ee8044b3904208860a02\
				00024482182000441d1947f18607030002431905dc441eff468f8601010002426869441ff585a4ff",
			),
			with_a_crc_of_16_bits => (
				builder().with_checksum(Checksum::Crc16X25),
				"9f8907000182028214018201682f2f6e312f6170708201682f2f6e312f6170708201071a0036ee8042ea4e860a020001\
				44821820004288118601010002426869441ff585a4ff",
			),
			with_a_payload_crc_of_16_bits => (
				builder().with_payload_checksum(Some(Checksum::Crc16X25)),
				"9f8907000282028214018201682f2f6e312f6170708201682f2f6e312f6170708201071a0036ee804482e19638860a02\
				00024482182000441d1947f1860101000142686942b4eaff",
			),
			with_no_payload_crc => (
				builder().with_payload_checksum(None),
				"9f8907000282028214018201682f2f6e312f6170708201682f2f6e312f6170708201071a0036ee804482e19638860a02\
				00024482182000441d1947f18501010000426869ff",
			),
		}
	}

	// The first octets of the bundle: its version, its flags (RFC 9171 §4.2.3),
	// and its CRC type.
	tb_cases! {
		fn a_request_sets_its_flag((builder, start): (BundleBuilder, &str)) -> Result<(), BundleRefusal> {
			let octets = builder.build(HOUR, b"payload")?.encoding().to_vec();
			assert!(octets.starts_with(&unhex(start)));
			Ok(())
		}
		cases {
			for_no_fragments => (builder().without_fragments(), "9f89070402"),
			for_an_acknowledgment => (builder().with_acknowledgment(), "9f8907182002"),
			for_a_status_time => (builder().with_status_time(), "9f8907184002"),
			for_a_report_of_reception => (builder().with_report_of(BundleStatus::Received), "9f890719400002"),
			for_a_report_of_forwarding => (builder().with_report_of(BundleStatus::Forwarded), "9f89071a0001000002"),
			for_a_report_of_delivery => (builder().with_report_of(BundleStatus::Delivered), "9f89071a0002000002"),
			for_a_report_of_deletion => (builder().with_report_of(BundleStatus::Deleted), "9f89071a0004000002"),
		}
	}

	#[test]
	fn a_long_payload_survives() -> Result<(), BundleRefusal> {
		let payload = patterned(300);
		let made = builder().build(HOUR, &payload[..])?;

		let decoded = decode(made.encoding().to_vec())?;
		assert_eq!(decoded.payload(), payload);
		assert_eq!(made.encoding().size(), made.encoding().to_vec().len());
		Ok(())
	}

	#[test]
	fn a_made_bundle_states_the_fields_of_its_builder() -> Result<(), BundleRefusal> {
		let builder = BundleBuilder { birth: UNCLOCKED, ..builder() }
			.with_report_to(endpoint("ipn:30.3"))
			.with_report_of(BundleStatus::Delivered)
			.with_report_of(BundleStatus::Deleted)
			.with_status_time()
			.with_acknowledgment()
			.with_hop_limit(NonZeroU8::MAX);

		let bundle = builder.build(HOUR, b"payload")?;

		let statuses = [
			BundleStatus::Received,
			BundleStatus::Forwarded,
			BundleStatus::Delivered,
			BundleStatus::Deleted,
		];
		assert_eq!(
			statuses.map(|status| bundle.requests_report_of(status)),
			[false, false, true, true]
		);
		assert!(bundle.requests_status_time() && bundle.requests_acknowledgment() && bundle.may_fragment());
		assert_eq!(bundle.report_to(), &endpoint("ipn:30.3"));
		assert_eq!(bundle.hop_count(), Some(HopCount::new(NonZeroU8::MAX)));
		assert_eq!((*bundle.birth(), bundle.lifetime()), (UNCLOCKED, HOUR));
		Ok(())
	}

	#[test]
	fn a_made_bundle_requests_nothing_by_default() -> Result<(), BundleRefusal> {
		let bundle = builder().build(HOUR, b"payload")?;
		assert!(!bundle.requests_report_of(BundleStatus::Received));
		assert!(!bundle.requests_status_time());
		assert!(!bundle.requests_acknowledgment());
		assert_eq!(bundle.report_to(), bundle.source());
		Ok(())
	}

	tb_cases! {
		fn a_bundle_that_must_stay_whole_says_so(builder: BundleBuilder) -> Result<(), BundleRefusal> {
			assert!(!builder.build(HOUR, b"payload")?.may_fragment());
			Ok(())
		}
		cases {
			by_its_builder => builder().without_fragments(),
			for_want_of_a_source => builder().with_source(EndpointId::Null),
			by_its_builder_and_for_want_of_a_source => builder().with_source(EndpointId::Null).without_fragments(),
		}
	}

	#[test]
	fn a_made_bundle_keeps_the_payload_buffer() -> Result<(), BundleRefusal> {
		let payload = patterned(64);
		let address = payload.as_ptr();

		let bundle = builder().build(HOUR, payload)?;
		assert_eq!(bundle.payload().as_ptr(), address);
		Ok(())
	}

	tb_cases! {
		fn a_builder_that_breaks_a_rule_makes_no_bundle((builder, refusal): (BundleBuilder, BundleRefusal)) {
			assert_eq!(builder.build(HOUR, b"payload").err(), Some(refusal));
		}
		cases {
			with_a_group_as_its_source => (
				builder().with_source(endpoint("dtn://n1/~group")),
				BundleRefusal::NotANode,
			),
			with_no_source_and_a_report_request => (
				builder().with_source(EndpointId::Null).with_report_of(BundleStatus::Received),
				BundleRefusal::ForbiddenReport,
			),
		}
	}
}
