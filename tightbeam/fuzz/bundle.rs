//! `Bundle::decode` against arbitrary bytes.
//!
//! Every byte that a neighbor node sends reaches the bundle decoder before any
//! check of its source. The target asserts five properties of each bundle that
//! decodes:
//!
//! - Its encoding is the input.
//! - Its departure form is a bundle, with the same identity and payload.
//! - The departure is one hop further, or the bundle had no hop count.
//! - A departure is refused for the hop limit or a LocalNode endpoint alone.
//! - A status report that it carries survives a second bundle.
//!
//! Run with:
//!   cargo afl build --bin fuzz_bundle --features "std,bundle,testing-fuzz"
//!   cargo afl fuzz -i tightbeam/fuzz/bundle/seeds -o fuzz_out \
//!     target/debug/fuzz_bundle

#![allow(unexpected_cfgs)]
#![cfg(all(feature = "std", feature = "bundle", feature = "testing-fuzz"))]

use core::time::Duration;

use tightbeam::bundle::{
	Birth, Bundle, BundleBuilder, BundleLimits, BundleRefusal, EndpointId, HopCount, Lifetime, NodeId, StatusReport,
};
use tightbeam::tb_scenario;

/// The node that sends each departure.
fn relay() -> NodeId {
	let endpoint: EndpointId = "ipn:4294967294.0".parse().expect("the URI is valid");
	endpoint.node().expect("an ipn endpoint names one node")
}

/// Asserts that `bundle` leaves the relay as the same bundle, one hop further.
fn assert_departure(bundle: &Bundle) {
	let departure = match bundle.departure(&relay(), Duration::ZERO) {
		Ok(departure) => departure,
		Err(BundleRefusal::HopLimitExceeded | BundleRefusal::LocalNode) => return,
		Err(refusal) => panic!("a departure is refused: {refusal}"),
	};

	// A departure adds one block at most, so its limits are wider.
	let limits = BundleLimits::default()
		.with_max_octets(usize::MAX)
		.with_max_extension_blocks(usize::MAX);

	let next = Bundle::decode(departure.to_vec(), &limits).expect("a departure is a bundle");
	let stepped = bundle.hop_count().map(|hops| hops.step().expect("the departure stepped it"));
	assert_eq!(next.hop_count().map(HopCount::count), stepped.map(HopCount::count));
	assert_eq!(next.id(), bundle.id());
	assert_eq!(next.payload(), bundle.payload());
}

/// Asserts that a report that `bundle` carries reads back from a bundle that
/// this node makes.
fn assert_report(bundle: &Bundle) {
	let Ok(report) = StatusReport::try_from(bundle) else {
		return;
	};

	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let builder = BundleBuilder::new(EndpointId::Null, birth);

	let carrier = builder
		.build_report(Lifetime::from_millis(0), &report)
		.expect("the builder requests no report");
	assert_eq!(StatusReport::try_from(&carrier), Ok(report));
}

tb_scenario! {
	fuzz: afl,
	raw: |data: &[u8]| {
		if let Ok(bundle) = Bundle::decode(data, &BundleLimits::default()) {
			assert_eq!(bundle.encoding().to_vec(), data, "a bundle keeps its octets");
			assert_departure(&bundle);
			assert_report(&bundle);
		}
	}
}
