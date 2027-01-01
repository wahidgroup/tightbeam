//! The bundles that other encoders write, and the bundle of this crate with a
//! Frame that `bp7-rs` reads. Each one is a seed of `fuzz/bundle/seeds`.

#[cfg(all(feature = "bpsec", feature = "colony"))]
mod colony;
#[cfg(feature = "bpsec")]
mod security;

use core::num::NonZeroU64;
use core::time::Duration;

use tightbeam::bundle::{
	Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, BundleStatus, DtnTime, EndpointId, Extent, Lifetime,
	StatusReport,
};
use tightbeam::der::{Decode, Encode};
use tightbeam::{tb_cases, Frame};

const PAYLOAD_CRC32C: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_payload_crc32c.bin");
const BLOCKS_CRC16: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_blocks_crc16.bin");
const ANONYMOUS: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_anonymous.bin");
const FRAGMENT: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_fragment.bin");
const STATUS_REPORT: &[u8] = include_bytes!("../../fuzz/bundle/seeds/bp7_status_report.bin");
const FRAME_PAYLOAD: &[u8] = include_bytes!("../../fuzz/bundle/seeds/frame_payload.bin");
const FRAME: &[u8] = include_bytes!("../../fuzz/frame_der/seeds/frame_v0.bin");

/// The lifetime of each bundle of the corpus.
const HOUR: Lifetime = Lifetime::from_millis(3_600_000);

fn decode(octets: &[u8]) -> Result<Bundle, BundleRefusal> {
	Bundle::decode(octets, &BundleLimits::default())
}

/// The creation time and the sequence number of each bundle of the corpus.
fn birth(age: Option<Duration>) -> Result<Birth, BundleRefusal> {
	let millis = NonZeroU64::new(820_540_800_000).ok_or(BundleRefusal::BeforeEpoch)?;
	Ok(Birth::Clocked { at: DtnTime::new(millis), sequence: 5, age })
}

tb_cases! {
	fn a_bundle_of_bp7_rs_gives_its_fields(
		(octets, source, age, payload): (&[u8], &str, Option<Duration>, &[u8])
	) -> Result<(), BundleRefusal> {
		let bundle = decode(octets)?;

		assert_eq!(bundle.source(), &source.parse::<EndpointId>()?);
		assert_eq!(bundle.destination(), &"ipn:20.1".parse::<EndpointId>()?);
		assert_eq!(bundle.report_to(), &"dtn://ground/reports".parse::<EndpointId>()?);
		assert_eq!(bundle.birth(), &birth(age)?);
		assert_eq!(bundle.lifetime(), HOUR);
		assert_eq!(bundle.payload(), payload);
		assert_eq!(bundle.encoding().to_vec(), octets);
		Ok(())
	}
	cases {
		with_a_payload_alone => (PAYLOAD_CRC32C, "ipn:10.1", None, b"telemetry"),
		with_extension_blocks => (
			BLOCKS_CRC16,
			"dtn://probe/science",
			Some(Duration::from_millis(300)),
			b"telemetry",
		),
		with_no_source => (ANONYMOUS, "dtn:none", None, b""),
		that_is_a_fragment => (FRAGMENT, "ipn:10.1", None, b"telemetry"),
	}
}

#[test]
fn the_extension_blocks_of_bp7_rs_give_their_fields() -> Result<(), BundleRefusal> {
	let bundle = decode(BLOCKS_CRC16)?;
	let hops = bundle.hop_count().map(|hops| (hops.limit().get(), hops.count()));
	assert_eq!(hops, Some((32, 0)));
	assert_eq!(bundle.previous_node(), "dtn://relay/".parse::<EndpointId>()?.node().as_ref());
	assert!(!bundle.is_record());
	Ok(())
}

#[test]
fn the_flags_of_bp7_rs_give_its_requests() -> Result<(), BundleRefusal> {
	let bundle = decode(BLOCKS_CRC16)?;
	let statuses = [
		BundleStatus::Received,
		BundleStatus::Forwarded,
		BundleStatus::Delivered,
		BundleStatus::Deleted,
	];

	let requests = statuses.map(|status| bundle.requests_report_of(status));
	assert_eq!(requests, [false, false, true, false]);
	assert!(bundle.requests_status_time() && !bundle.requests_acknowledgment());
	Ok(())
}

#[test]
fn a_fragment_of_bp7_rs_gives_its_extent() -> Result<(), BundleRefusal> {
	assert_eq!(decode(FRAGMENT)?.extent(), Some(&Extent::new(9..18, 100)?));
	Ok(())
}

#[test]
fn a_status_report_of_bp7_rs_names_the_bundle_that_was_delivered() -> Result<(), BundleRefusal> {
	let report = StatusReport::try_from(&decode(STATUS_REPORT)?)?;
	assert_eq!(Some(report.subject()), decode(PAYLOAD_CRC32C)?.id().as_ref());
	assert!(report.asserts(BundleStatus::Delivered));
	assert!(!report.asserts(BundleStatus::Received));
	Ok(())
}

#[test]
fn a_frame_travels_in_a_bundle() -> Result<(), Box<dyn std::error::Error>> {
	let frame = Frame::from_der(FRAME)?;
	let (destination, source) = ("ipn:20.1".parse()?, "ipn:10.1".parse()?);
	let builder = BundleBuilder::new(destination, birth(None)?).with_source(source);

	let sent = builder.build(HOUR, frame.to_der()?)?;
	let arrived = decode(FRAME_PAYLOAD)?;
	assert_eq!(sent.encoding().to_vec(), FRAME_PAYLOAD);
	assert_eq!(Frame::from_der(arrived.payload())?, frame);
	Ok(())
}
