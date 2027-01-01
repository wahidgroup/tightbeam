//! Bundles that a test writes field by field, so that it can break one rule
//! while each CRC still matches.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use core::num::NonZeroU64;

use crate::bundle::cbor::Writer;
use crate::bundle::time::Timestamp;
use crate::bundle::{Bundle, BundleLimits, BundleRefusal, Checksum, DtnTime, EndpointId, NodeId};
use crate::testing::vectors::unhex;

/// A flag of the primary block, by its bit in RFC 9171 §4.2.3.
pub(super) mod flag {
	pub(crate) const IS_FRAGMENT: u64 = 0x01;
	pub(crate) const IS_RECORD: u64 = 0x02;
	pub(crate) const MUST_NOT_FRAGMENT: u64 = 0x04;
}

/// The endpoint of a test URI.
pub(super) fn endpoint(uri: &str) -> EndpointId {
	uri.parse().expect("a test URI is valid")
}

/// The node of a test URI.
pub(super) fn node(uri: &str) -> NodeId {
	endpoint(uri).node().expect("a test URI names one node")
}

/// The bundle that `octets` hold, under the default limits.
pub(super) fn decode(octets: impl AsRef<[u8]> + Into<Vec<u8>>) -> Result<Bundle, BundleRefusal> {
	Bundle::decode(octets, &BundleLimits::default())
}

/// The fields of a primary block.
#[derive(Clone, Copy)]
pub(super) struct RawPrimary {
	pub(super) version: u64,
	pub(super) flags: u64,
	pub(super) checksum: Option<Checksum>,
	pub(super) destination: &'static str,
	pub(super) source: &'static str,
	pub(super) report_to: &'static str,
	/// The creation time and the sequence number.
	pub(super) timestamp: (u64, u64),
	/// The lifetime in milliseconds.
	pub(super) lifetime: u64,
	/// The offset and the length of the data unit.
	pub(super) fragment: Option<(u64, u64)>,
	/// The count of items that the block declares in place of its own count.
	pub(super) declared: Option<u64>,
}

impl RawPrimary {
	/// The primary block of a whole bundle of application data.
	pub(super) const DATA: Self = Self {
		version: 7,
		flags: 0,
		checksum: Some(Checksum::Crc32C),
		destination: "ipn:20.1",
		source: "ipn:10.1",
		report_to: "ipn:10.2",
		timestamp: (820_540_800_000, 5),
		lifetime: 3_600_000,
		fragment: None,
		declared: None,
	};

	fn write(&self, writer: &mut Writer) {
		let start = writer.position();
		let fragment = self.fragment.map_or(0, |_| 2);
		let (time, sequence) = self.timestamp;
		let created = NonZeroU64::new(time).map(DtnTime::new);
		let items = 8 + fragment + u64::from(self.checksum.is_some());

		writer.array(self.declared.unwrap_or(items));
		writer.unsigned(self.version);
		writer.unsigned(self.flags);
		writer.unsigned(Checksum::code(self.checksum));

		endpoint(self.destination).write(writer);
		endpoint(self.source).write(writer);
		endpoint(self.report_to).write(writer);

		Timestamp { created, sequence }.write(writer);

		writer.unsigned(self.lifetime);

		if let Some((offset, total)) = self.fragment {
			writer.unsigned(offset);
			writer.unsigned(total);
		}

		seal(writer, start, self.checksum);
	}
}

/// The fields of a canonical block.
#[derive(Clone, Copy)]
pub(super) struct RawBlock {
	pub(super) block_type: u64,
	pub(super) number: u64,
	pub(super) flags: u64,
	pub(super) checksum: Option<Checksum>,
	/// The data in hex.
	pub(super) data: &'static str,
	/// The count of items that the block declares in place of its own count.
	pub(super) declared: Option<u64>,
}

impl RawBlock {
	/// The payload block of the four octets `01020304`.
	pub(super) const PAYLOAD: Self = Self::new(1, 1, "01020304");

	/// The payload block of `octets`, which stay in memory until the test ends.
	#[cfg(all(feature = "std", feature = "bpsec", feature = "signature", feature = "builder"))]
	pub(super) fn payload_of(octets: impl AsRef<[u8]>) -> Self {
		let hex: String = octets.as_ref().iter().map(|octet| format!("{octet:02x}")).collect();
		Self { data: hex.leak(), ..Self::PAYLOAD }
	}

	/// A block of the type `block_type` with no flags and a CRC of 16 bits.
	pub(super) const fn new(block_type: u64, number: u64, data: &'static str) -> Self {
		Self {
			block_type,
			number,
			flags: 0,
			checksum: Some(Checksum::Crc16X25),
			data,
			declared: None,
		}
	}

	fn write(&self, writer: &mut Writer) {
		let start = writer.position();
		let items = 5 + u64::from(self.checksum.is_some());
		let data = unhex(self.data);

		writer.array(self.declared.unwrap_or(items));
		writer.unsigned(self.block_type);
		writer.unsigned(self.number);
		writer.unsigned(self.flags);
		writer.unsigned(Checksum::code(self.checksum));
		writer.byte_head(data.len());
		writer.encoded(data);

		seal(writer, start, self.checksum);
	}
}

/// Ends the block that starts at `start`.
fn seal(writer: &mut Writer, start: usize, checksum: Option<Checksum>) {
	if let Some(checksum) = checksum {
		let field = checksum.field([writer.since(start)]);
		writer.encoded(field);
	}
}

/// The octets of the bundle of `primary` and `blocks`, in that order.
pub(super) fn raw_bundle(primary: RawPrimary, blocks: &[RawBlock]) -> Vec<u8> {
	let mut writer = Writer::default();
	writer.open_bundle();
	primary.write(&mut writer);
	blocks.iter().for_each(|block| block.write(&mut writer));
	writer.close_bundle();
	writer.into_octets()
}
