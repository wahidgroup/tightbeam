//! The codec of the Bundle Protocol, version 7, which is the store-and-forward
//! layer of delay-tolerant networking.
//!
//! A bundle carries one payload across nodes that may never be connected at one
//! time. [`Bundle::decode`] parses a bundle that arrives, [`BundleBuilder`]
//! makes a new one, and [`Bundle::departure`] writes the form that goes to the
//! next hop.
//!
//! # Guarantees
//!
//! - Each [`Bundle`] meets RFC 9171 §4 and RFC 9172 §3 in the fields that the codec reads.
//! - A hop replaces the Previous Node Block, changes an age and a hop count in
//!   the clear, and removes the operations on these blocks that it can read.
//! - The payload stays in one buffer, which a [`Bundle`] owns and a [`BundleOctets`] borrows.
//!
//! # What a bundle does not prove
//!
//! A CRC finds accidental damage alone. The source, the payload, and the hop
//! count of a bundle are claims of the nodes that it came through. With the
//! feature `bpsec`, a bundle that meets a demand for an operation of its source
//! on the payload proves both ([`security`]).
//!
//! An extension block stays a claim until a verified operation covers it. A hop
//! count in the clear always does, because each hop changes it.
//!
//! # Sources
//!
//! - RFC 9171, Bundle Protocol Version 7: <https://datatracker.ietf.org/doc/html/rfc9171>
//! - RFC 9172, Bundle Protocol Security: <https://datatracker.ietf.org/doc/html/rfc9172>
//! - RFC 9758, Updates to the 'ipn' URI Scheme: <https://datatracker.ietf.org/doc/html/rfc9758>

mod block;
mod builder;
mod cbor;
mod crc;
mod eid;
mod error;
#[cfg(test)]
mod fixtures;
mod octets;
mod primary;
mod registry;
mod report;
pub mod security;
mod time;

pub use block::{BlockFlags, BlockType, ExtensionBlock, HopCount, Unprocessable};
pub use builder::{BundleBuilder, Payload};
pub use crc::Checksum;
pub use eid::{DtnEndpoint, EndpointId, NodeId};
pub use error::BundleRefusal;
pub use octets::BundleOctets;
pub use primary::{BundleId, BundleStatus, Extent};
pub use report::{ReasonCode, StatusReport};
pub use time::{Birth, DtnTime, Lifetime};

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use core::fmt;
use core::time::Duration;

use crate::bundle::block::{BlockHeader, Extensions, OpenPayload, PAYLOAD_NUMBER};
use crate::bundle::cbor::{Reader, Span, Writer};
use crate::bundle::octets::{HeldOctets, HeldPayload};
use crate::bundle::primary::{ArrivedPrimary, BundleFlags, Primary};
use crate::bundle::security::SecurityOperation;

/// The most octets and extension blocks that [`Bundle::decode`] accepts.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::{Bundle, BundleLimits, BundleRefusal};
///
/// let limits = BundleLimits::default().with_max_octets(1_024);
///
/// let refused = Bundle::decode(vec![0; 2_048], &limits);
///
/// assert_eq!(refused.err(), Some(BundleRefusal::TooLarge));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleLimits {
	max_octets: usize,
	max_extension_blocks: usize,
}

/// 16 MiB, and 32 extension blocks.
impl Default for BundleLimits {
	fn default() -> Self {
		Self { max_octets: 16 * 1024 * 1024, max_extension_blocks: 32 }
	}
}

impl BundleLimits {
	/// Sets the most octets of an encoded bundle.
	#[must_use]
	pub const fn with_max_octets(self, max_octets: usize) -> Self {
		Self { max_octets, ..self }
	}

	/// Sets the most extension blocks of a bundle.
	#[must_use]
	pub const fn with_max_extension_blocks(self, max_extension_blocks: usize) -> Self {
		Self { max_extension_blocks, ..self }
	}
}

/// A bundle that meets the format rules of RFC 9171 §4 and of RFC 9172 §3 in
/// the fields that the codec reads.
///
/// The codec leaves three fields unread: the payload, the data of a block that
/// BPSec encrypts, and the data of a block of an unknown type. It checks the
/// encoding of the values that a security context defines, up to 16 levels
/// deep, and leaves their meaning to that context.
///
/// # Examples
///
/// A relay decodes a bundle, holds it for 90 seconds, and sends it on:
///
/// ```
/// use core::time::Duration;
///
/// use tightbeam::bundle::{Bundle, BundleLimits, BundleRefusal, HopCount};
///
/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
/// # let made = BundleBuilder::new("ipn:20.1".parse()?, birth)
/// #     .with_source("ipn:10.1".parse()?)
/// #     .build(Lifetime::from_millis(3_600_000), b"telemetry")?;
/// # let octets = made.departure(&"ipn:10.0".parse()?, Duration::ZERO)?.to_vec();
/// let relay = "ipn:15.0".parse()?;
///
/// let bundle = Bundle::decode(octets, &BundleLimits::default())?;
/// let departure = bundle.departure(&relay, Duration::from_secs(90))?;
///
/// let next_hop = Bundle::decode(departure.to_vec(), &BundleLimits::default())?;
/// assert_eq!(next_hop.previous_node(), Some(&relay));
/// assert_eq!(next_hop.hop_count().map(HopCount::count), Some(2));
/// assert_eq!(next_hop.birth().age(), Some(Duration::from_secs(90)));
/// assert_eq!(next_hop.payload(), b"telemetry");
/// # Ok::<(), BundleRefusal>(())
/// ```
pub struct Bundle {
	octets: HeldOctets,
	preamble: Preamble,
}

/// The parsed octets of a bundle ahead of its payload.
#[derive(Debug)]
struct Preamble {
	primary: Primary,
	/// The start of the bundle, up to the end of the primary block.
	primary_head: Span,
	birth: Birth,
	extent: Option<Extent>,
	extensions: Extensions,
	/// The octets of the payload block ahead of the payload.
	payload_head: Span,
	/// The fields of the payload block.
	#[cfg(feature = "bpsec")]
	payload_header: BlockHeader,
}

impl Preamble {
	/// Reads a bundle up to the first octet of its payload.
	///
	/// This is the one constructor. It holds each rule that joins two of the
	/// primary block, the extension blocks, and the payload block.
	fn read(reader: &mut Reader<'_>, max_extension_blocks: usize) -> Result<(Self, OpenPayload), BundleRefusal> {
		reader.open_bundle()?;
		let ArrivedPrimary { primary, timestamp, fragment } = ArrivedPrimary::read(reader)?;
		let primary_head = reader.span_from(0);
		let (extensions, payload) = Extensions::read(reader, max_extension_blocks)?;

		let requests_report = extensions.requests_report() || payload.header().flags.reports_unprocessable();
		if primary.forbids_reports() && requests_report {
			return Err(BundleRefusal::ForbiddenReport);
		}
		if primary.checksum().is_none() && !extensions.covers_primary() {
			return Err(BundleRefusal::UnprotectedPrimary);
		}

		let birth = Birth::stated(timestamp, extensions.age())?;
		let extent = fragment.map(|fields| fields.extent(payload.len())).transpose()?;
		let preamble = Self {
			primary,
			primary_head,
			birth,
			extent,
			extensions,
			payload_head: payload.head(),
			#[cfg(feature = "bpsec")]
			payload_header: *payload.header(),
		};
		Ok((preamble, payload))
	}
}

/// The octets of a bundle that this node writes, up to the first octet of its
/// payload.
struct NewHead {
	octets: Vec<u8>,
	preamble: Preamble,
	payload: OpenPayload,
}

impl NewHead {
	/// The blocks in `blocks`, and after them the start of a payload block that
	/// has the fields of `header` and holds `len` octets.
	///
	/// The octets go through the same rules as those of a bundle that arrives.
	fn new(mut blocks: Writer, header: &BlockHeader, len: usize) -> Result<Self, BundleRefusal> {
		header.write(&mut blocks, len);

		let octets = blocks.into_octets();
		let (preamble, payload) = Preamble::read(&mut Reader::new(&octets), usize::MAX)?;
		Ok(Self { octets, preamble, payload })
	}

	/// The bundle that holds `payload`, whose length is the one that
	/// [`Self::new`] took.
	///
	/// The rest of the bundle needs no check, because [`HeldOctets::made`]
	/// writes the CRC and the break from the payload itself.
	fn close(self, payload: HeldPayload) -> Bundle {
		let octets = HeldOctets::made(self.octets, &self.payload, payload);
		Bundle { octets, preamble: self.preamble }
	}
}

#[cfg(feature = "bpsec")]
impl Preamble {
	/// The canonical form of the primary block, which `head` holds (RFC 9172
	/// §4).
	fn canonical_primary(&self, head: &[u8]) -> Result<Vec<u8>, BundleRefusal> {
		let mut reader = Reader::new(self.primary_head.of(head));
		reader.open_bundle()?;

		let mut writer = Writer::default();
		reader.copy_definite(&mut writer)?;
		Ok(writer.into_octets())
	}
}

impl Bundle {
	/// Parses the octets of one bundle, and holds them. A `Vec` moves into the
	/// bundle with no copy.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::TooLarge`] -- the octets are more than `limits` allows.
	/// - [`BundleRefusal::TooManyBlocks`] -- the extension blocks are more than `limits` allows.
	/// - [`BundleRefusal::ChecksumMismatch`] -- a block changed on its way.
	/// - Each other refusal names the rule of the format that the octets break.
	pub fn decode(octets: impl AsRef<[u8]> + Into<Vec<u8>>, limits: &BundleLimits) -> Result<Self, BundleRefusal> {
		if octets.as_ref().len() > limits.max_octets {
			return Err(BundleRefusal::TooLarge);
		}

		let octets = octets.into();
		let mut reader = Reader::new(&octets);
		let (preamble, payload) = Preamble::read(&mut reader, limits.max_extension_blocks)?;
		let payload = payload.close(&mut reader)?;
		reader.close_bundle()?;

		Ok(Self { octets: HeldOctets::arrived(octets, payload), preamble })
	}

	/// The bundle of the blocks in `blocks` and a payload block after them,
	/// which has the fields of `header` and holds `payload`.
	fn made(blocks: Writer, header: &BlockHeader, payload: HeldPayload) -> Result<Self, BundleRefusal> {
		let head = NewHead::new(blocks, header, payload.octets().len())?;
		Ok(head.close(payload))
	}

	/// The identity of the bundle, or `None` for a bundle with no source.
	#[must_use]
	pub fn id(&self) -> Option<BundleId> {
		let fragment = self.preamble.extent.as_ref().map(Extent::part);
		BundleId::new(
			self.preamble.primary.source().clone(),
			self.preamble.birth.timestamp(),
			fragment,
		)
	}

	/// The endpoint that the bundle goes to.
	#[must_use]
	pub fn destination(&self) -> &EndpointId {
		self.preamble.primary.destination()
	}

	/// The endpoint that made the bundle, or the null endpoint for an anonymous
	/// bundle.
	#[must_use]
	pub fn source(&self) -> &EndpointId {
		self.preamble.primary.source().endpoint()
	}

	/// The endpoint that receives the status reports.
	#[must_use]
	pub fn report_to(&self) -> &EndpointId {
		self.preamble.primary.report_to()
	}

	/// When the source made the bundle.
	#[must_use]
	pub const fn birth(&self) -> &Birth {
		&self.preamble.birth
	}

	/// How long the bundle is of use after its creation.
	#[must_use]
	pub const fn lifetime(&self) -> Lifetime {
		self.preamble.primary.lifetime()
	}

	/// The part of its data unit that a fragment carries, or `None` for a whole
	/// bundle.
	#[must_use]
	pub const fn extent(&self) -> Option<&Extent> {
		self.preamble.extent.as_ref()
	}

	const fn has(&self, flag: BundleFlags) -> bool {
		self.preamble.primary.flags().has(flag)
	}

	/// Whether the payload is an administrative record.
	#[must_use]
	pub const fn is_record(&self) -> bool {
		self.has(BundleFlags::IS_RECORD)
	}

	/// Whether a node can fragment the bundle. A node checks no security
	/// operation of a fragment, so such a bundle can lose its proof on the way.
	#[must_use]
	pub const fn may_fragment(&self) -> bool {
		!self.has(BundleFlags::MUST_NOT_FRAGMENT)
	}

	/// Whether the source requests a status report when the bundle reaches
	/// `status`.
	#[must_use]
	pub const fn requests_report_of(&self, status: BundleStatus) -> bool {
		self.has(BundleFlags::report(status))
	}

	/// Whether the source requests a time in each status report.
	#[must_use]
	pub const fn requests_status_time(&self) -> bool {
		self.has(BundleFlags::REQUESTS_STATUS_TIME)
	}

	/// Whether the source requests an acknowledgment from the application that
	/// receives the payload.
	#[must_use]
	pub const fn requests_acknowledgment(&self) -> bool {
		self.has(BundleFlags::REQUESTS_ACKNOWLEDGMENT)
	}

	/// The node that sent the bundle to this one, as the bundle states it, or
	/// `None` when the bundle does not say or BPSec encrypts it.
	#[must_use]
	pub fn previous_node(&self) -> Option<&NodeId> {
		self.preamble.extensions.previous_node()
	}

	/// The hop limit and the hop count, as the bundle states them, or `None`
	/// when the bundle has none or BPSec encrypts them.
	#[must_use]
	pub fn hop_count(&self) -> Option<HopCount> {
		self.preamble.extensions.hop_count()
	}

	/// The extension blocks, in their order.
	pub fn extension_blocks(&self) -> impl Iterator<Item = ExtensionBlock<'_>> {
		self.preamble.extensions.views(self.octets.head())
	}

	/// The security operations that this node can read, in the order of their
	/// blocks. An encrypted integrity block hides the operations that it holds.
	pub fn security_operations(&self) -> impl Iterator<Item = SecurityOperation<'_>> {
		self.preamble.extensions.operations(self.octets.head())
	}

	/// Whether a security operation encrypts the payload.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::bundle::Bundle;
	///
	/// /// The payload of `bundle`, once it is plaintext.
	/// fn plaintext(bundle: &Bundle) -> Option<&[u8]> {
	///     if bundle.has_encrypted_payload() {
	///         None
	///     } else {
	///         Some(bundle.payload())
	///     }
	/// }
	/// ```
	#[must_use]
	pub fn has_encrypted_payload(&self) -> bool {
		self.security_operations()
			.any(|operation| operation.encrypts() && operation.target() == PAYLOAD_NUMBER)
	}

	/// The payload, which is ciphertext when [`Self::has_encrypted_payload`]
	/// says so.
	#[must_use]
	pub fn payload(&self) -> &[u8] {
		self.octets.payload()
	}

	/// The encoded bundle as this node holds it, which is the form for a store.
	/// A link takes [`Self::departure`].
	///
	/// For a bundle that arrived, these are the octets that [`Self::decode`]
	/// took.
	#[must_use]
	pub fn encoding(&self) -> BundleOctets<'_> {
		self.octets.encoding()
	}

	/// Whether a field that leaves the node with the bundle names a LocalNode
	/// endpoint, which each node uses for itself (RFC 9758 §5.4): an address,
	/// the source of a security operation, or the subject of a status report.
	fn names_local_node(&self) -> bool {
		let Preamble { primary, extensions, .. } = &self.preamble;
		let reports_local_node =
			|| StatusReport::try_from(self).is_ok_and(|report| report.subject().source().is_local_node());
		primary.names_local_node() || extensions.has_local_security_source() || reports_local_node()
	}

	/// The encoded bundle as it leaves the node `sender`, which held it for the
	/// time `held` since it arrived or was made (RFC 9171 §5.4, step 4).
	///
	/// - The hop count, when the bundle has one, is one higher.
	/// - The age, when the bundle has one, is higher by `held`.
	/// - The Previous Node Block names `sender`. A bundle has none when `sender` is the node of its source.
	/// - An anonymous bundle names `sender` only in place of a Previous Node Block that it arrived with.
	/// - A security operation on one of these blocks leaves the bundle, because
	///   the block changes. The block takes a CRC when it has none.
	/// - An encrypted signature stays, because this node cannot read it, and
	///   fails its check when it covers a block that this node changed.
	/// - Each other block keeps its octets, and so does a hop count or an age that BPSec encrypts.
	///
	/// The result has one extension block more at most, which counts against
	/// the [`BundleLimits`] of the next node.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::HopLimitExceeded`] -- the bundle has made all its hops.
	/// - [`BundleRefusal::LocalNode`] -- `sender`, an address of the primary
	///   block, the source of a security operation, or the source of the bundle
	///   that a status report names is a LocalNode endpoint.
	pub fn departure(&self, sender: &NodeId, held: Duration) -> Result<BundleOctets<'_>, BundleRefusal> {
		let Preamble { primary, primary_head, extensions, payload_head, .. } = &self.preamble;
		if sender.is_local_node() || self.names_local_node() {
			return Err(BundleRefusal::LocalNode);
		}

		// An anonymous bundle does not say whether `sender` is its source, so
		// that name can only replace the name of another relay.
		let source = primary.source();
		let names_sender = if source.is_anonymous() {
			extensions.has_previous_node()
		} else {
			!source.is_on(sender)
		};

		let previous = names_sender.then_some(sender);
		let arrived = self.octets.head();
		let mut head = Writer::default();
		head.encoded(primary_head.of(arrived));

		extensions.write_departure(&mut head, arrived, previous, held, primary.block_checksum())?;
		head.encoded(payload_head.of(arrived));

		Ok(self.octets.with_head(head.into_octets()))
	}
}

/// Shows the parsed fields and the size of the payload in place of its octets.
impl fmt::Debug for Bundle {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Bundle")
			.field("preamble", &self.preamble)
			.field("payload_size", &self.payload().len())
			.finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use core::num::NonZeroU64;
	use core::ptr;

	use super::fixtures::{decode, endpoint, flag, node, raw_bundle, RawBlock, RawPrimary};
	use super::*;
	use crate::tb_cases;
	use crate::testing::vectors::{rfc9173, unhex};

	const PRIMARY: RawPrimary = RawPrimary::DATA;
	const ANONYMOUS: RawPrimary = RawPrimary { source: "dtn:none", flags: flag::MUST_NOT_FRAGMENT, ..PRIMARY };
	const FRAGMENT: RawPrimary = RawPrimary { flags: flag::IS_FRAGMENT, fragment: Some((96, 200)), ..PRIMARY };
	const UNCLOCKED: RawPrimary = RawPrimary { timestamp: (0, 5), ..PRIMARY };
	const UNCHECKED: RawPrimary = RawPrimary { checksum: None, ..PRIMARY };

	const PREVIOUS_NODE: RawBlock = RawBlock::new(6, 2, "8202820c00");
	const AGE: RawBlock = RawBlock::new(7, 3, "19012c");
	const HOP_COUNT: RawBlock = RawBlock::new(10, 4, "820602");
	const PAYLOAD: RawBlock = RawBlock::PAYLOAD;

	const BIB_OF_PRIMARY: RawBlock = RawBlock::new(11, 5, "8100010082028201008181820141ff");
	const BIB_OF_PAYLOAD: RawBlock = RawBlock::new(11, 5, "8101010082028201008181820141ff");
	const BIB_OF_AGE: RawBlock = RawBlock::new(11, 5, "8103010082028201008181820141fe");
	const BIB_OF_HOP_COUNT: RawBlock = RawBlock::new(11, 5, "8104010082028201008181820141fd");
	const BIB_OF_AGE_AND_PAYLOAD: RawBlock = RawBlock::new(11, 5, "820301010082028201008281820141fe81820141ff");
	const BIB_OF_AGE_AND_HOP_COUNT: RawBlock = RawBlock::new(11, 5, "820304010082028201008281820141fe81820141fd");
	const BIB_OF_PAYLOAD_AND_HOP_COUNT: RawBlock = RawBlock::new(11, 5, "820104010082028201008281820141ff81820141fd");
	const ENCRYPTED_BIB: RawBlock = RawBlock::new(11, 5, "deadbeef");
	const BCB_OF_BIB: RawBlock = RawBlock::new(12, 6, "8105020082028201008181820141ff");
	const BCB_OF_PAYLOAD: RawBlock = RawBlock { flags: 1, ..RawBlock::new(12, 6, "8101020082028201008181820141ff") };
	const BCB_OF_AGE: RawBlock = RawBlock::new(12, 6, "8103020082028201008181820141ff");
	const BCB_OF_BLOCK_7: RawBlock = RawBlock::new(12, 6, "8107020082028201008181820141ff");
	const BCB_OF_BLOCK_3: RawBlock = RawBlock::new(12, 6, "8103020082028201008181820141fe");
	const BCB_OF_BLOCKS_3_AND_7: RawBlock = RawBlock::new(12, 6, "820307020082028201008281820141fe81820141ff");
	const BCB_OF_AGE_AND_HOP_COUNT: RawBlock = RawBlock::new(
		12,
		6,
		"8203040200820282010082\
		81820141ff81820141ff",
	);
	const ENCRYPTED_PREVIOUS_NODE: RawBlock = RawBlock::new(6, 7, "deadbeef");
	const ENCRYPTED_AGE: RawBlock = RawBlock::new(7, 3, "deadbeef");
	const ENCRYPTED_HOP_COUNT: RawBlock = RawBlock::new(10, 4, "deadbeef");
	const UNKNOWN: RawBlock = RawBlock::new(192, 9, "ff");

	const fn with_flags(block: RawBlock, flags: u64) -> RawBlock {
		RawBlock { flags, ..block }
	}

	const fn with_checksum(block: RawBlock, checksum: Option<Checksum>) -> RawBlock {
		RawBlock { checksum, ..block }
	}

	const fn with_number(block: RawBlock, number: u64) -> RawBlock {
		RawBlock { number, ..block }
	}

	tb_cases! {
		fn an_accepted_bundle_keeps_its_octets((primary, blocks): (RawPrimary, &[RawBlock])) -> Result<(), BundleRefusal> {
			let octets = raw_bundle(primary, blocks);
			let bundle = decode(octets.clone())?;
			assert_eq!(bundle.encoding().to_vec(), octets);
			assert_eq!(bundle.payload(), [1, 2, 3, 4]);
			assert_eq!(bundle.extension_blocks().count(), blocks.len() - 1);
			Ok(())
		}
		cases {
			with_a_payload_alone => (PRIMARY, &[PAYLOAD]),
			with_each_extension_block => (PRIMARY, &[PREVIOUS_NODE, AGE, HOP_COUNT, PAYLOAD]),
			with_no_source => (ANONYMOUS, &[PAYLOAD]),
			with_no_clock => (UNCLOCKED, &[AGE, PAYLOAD]),
			that_is_a_fragment => (FRAGMENT, &[PAYLOAD]),
			that_is_a_fragment_of_the_whole_data_unit => (
				RawPrimary { fragment: Some((0, 4)), ..FRAGMENT },
				&[PAYLOAD],
			),
			with_an_unknown_primary_flag => (RawPrimary { flags: 1 << 40, ..PRIMARY }, &[PAYLOAD]),
			with_a_record_that_requests_a_status_time => (
				RawPrimary { flags: flag::IS_RECORD | 0x40, ..PRIMARY },
				&[PAYLOAD],
			),
			from_the_local_node => (RawPrimary { source: "ipn:!.1", ..PRIMARY }, &[PAYLOAD]),
			to_a_group => (
				RawPrimary { destination: "dtn://n1/~all", report_to: "dtn://n1/~all", ..PRIMARY },
				&[PAYLOAD],
			),
			with_an_unknown_block => (PRIMARY, &[UNKNOWN, PAYLOAD]),
			with_block_flags_and_a_hop_count_above_255 => (
				PRIMARY,
				&[with_flags(RawBlock::new(10, 4, "820219012c"), 0x100), PAYLOAD],
			),
			with_an_integrity_block_in_place_of_a_crc => (UNCHECKED, &[BIB_OF_PRIMARY, PAYLOAD]),
			with_the_second_integrity_block_in_place_of_a_crc => (
				UNCHECKED,
				&[BIB_OF_PAYLOAD, with_number(BIB_OF_PRIMARY, 8), PAYLOAD],
			),
			with_an_integrity_block_for_the_payload_and_the_primary => (
				UNCHECKED,
				&[RawBlock::new(11, 5, "820100010082028201008281820141ff81820141ff"), PAYLOAD],
			),
			with_an_integrity_block_ahead_of_an_encrypted_one => (
				UNCHECKED,
				&[with_number(BIB_OF_PRIMARY, 8), ENCRYPTED_BIB, BCB_OF_BIB, PAYLOAD],
			),
			with_an_encrypted_age => (PRIMARY, &[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD]),
			with_a_confidentiality_block_ahead_of_its_target => (PRIMARY, &[BCB_OF_AGE, ENCRYPTED_AGE, PAYLOAD]),
			with_a_service_of_the_previous_node => (PRIMARY, &[RawBlock::new(6, 2, "8202820c07"), PAYLOAD]),
			with_a_block_type_above_255 => (PRIMARY, &[RawBlock::new(263, 9, "ff"), PAYLOAD]),
			with_no_source_and_flags_of_no_meaning => (
				RawPrimary { flags: flag::MUST_NOT_FRAGMENT | 0x8000, ..ANONYMOUS },
				&[with_flags(UNKNOWN, 0x08), PAYLOAD],
			),
			with_two_confidentiality_blocks => (
				PRIMARY,
				&[ENCRYPTED_AGE, BCB_OF_AGE, ENCRYPTED_BIB, with_number(BCB_OF_BIB, 8), PAYLOAD],
			),
		}
	}

	// Each CRC matches, so the rule that the row names is the one that refuses.
	tb_cases! {
		fn a_bundle_that_breaks_a_rule_is_refused(
			(primary, blocks, refusal): (RawPrimary, &[RawBlock], BundleRefusal)
		) {
			let decoded = decode(raw_bundle(primary, blocks));
			assert_eq!(decoded.err(), Some(refusal));
		}
		cases {
			of_version_6 => (RawPrimary { version: 6, ..PRIMARY }, &[PAYLOAD], BundleRefusal::UnknownVersion(6)),
			from_a_group => (RawPrimary { source: "dtn://n1/~g", ..PRIMARY }, &[PAYLOAD], BundleRefusal::NotANode),
			with_no_source_that_can_be_fragmented => (
				RawPrimary { flags: 0, ..ANONYMOUS },
				&[PAYLOAD],
				BundleRefusal::AnonymousFragments,
			),
			with_no_source_and_a_block_that_requests_a_report => (
				ANONYMOUS,
				&[with_flags(HOP_COUNT, 0x02), PAYLOAD],
				BundleRefusal::ForbiddenReport,
			),
			with_a_record_in_a_payload_block_that_requests_a_report => (
				RawPrimary { flags: flag::IS_RECORD, ..PRIMARY },
				&[with_flags(PAYLOAD, 0x02)],
				BundleRefusal::ForbiddenReport,
			),
			that_is_a_forbidden_fragment => (
				RawPrimary { flags: flag::IS_FRAGMENT | flag::MUST_NOT_FRAGMENT, ..FRAGMENT },
				&[PAYLOAD],
				BundleRefusal::ForbiddenFragment,
			),
			that_is_a_fragment_past_its_data_unit => (
				RawPrimary { fragment: Some((197, 200)), ..FRAGMENT },
				&[PAYLOAD],
				BundleRefusal::InvalidExtent,
			),
			that_is_a_fragment_past_the_integers => (
				RawPrimary { fragment: Some((u64::MAX, u64::MAX)), ..FRAGMENT },
				&[PAYLOAD],
				BundleRefusal::InvalidExtent,
			),
			that_is_an_empty_fragment => (
				FRAGMENT,
				&[RawBlock::new(1, 1, "")],
				BundleRefusal::InvalidExtent,
			),
			with_an_item_missing_in_the_primary_block => (
				RawPrimary { declared: Some(10), ..PRIMARY },
				&[PAYLOAD],
				BundleRefusal::ItemCount,
			),
			with_an_item_missing_in_a_primary_block_with_no_crc => (
				RawPrimary { declared: Some(9), ..UNCHECKED },
				&[BIB_OF_PRIMARY, PAYLOAD],
				BundleRefusal::ItemCount,
			),
			with_an_item_missing_in_an_extension_block => (
				PRIMARY,
				&[RawBlock { declared: Some(7), ..HOP_COUNT }, PAYLOAD],
				BundleRefusal::ItemCount,
			),
			with_an_item_more_in_the_payload_block => (
				PRIMARY,
				&[RawBlock { declared: Some(5), ..PAYLOAD }],
				BundleRefusal::ItemCount,
			),
			with_no_crc_and_no_integrity_block => (UNCHECKED, &[PAYLOAD], BundleRefusal::UnprotectedPrimary),
			with_no_crc_and_an_integrity_block_for_the_payload => (
				UNCHECKED,
				&[BIB_OF_PAYLOAD, PAYLOAD],
				BundleRefusal::UnprotectedPrimary,
			),
			with_no_crc_and_an_encrypted_integrity_block => (
				UNCHECKED,
				&[ENCRYPTED_BIB, BCB_OF_BIB, PAYLOAD],
				BundleRefusal::UnprotectedPrimary,
			),
			with_no_crc_and_ciphertext_that_reads_as_an_integrity_block => (
				UNCHECKED,
				&[BIB_OF_PRIMARY, BCB_OF_BIB, PAYLOAD],
				BundleRefusal::UnprotectedPrimary,
			),
			with_no_clock_and_no_age => (UNCLOCKED, &[PAYLOAD], BundleRefusal::MissingAge),
			with_no_clock_and_an_encrypted_age => (
				UNCLOCKED,
				&[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD],
				BundleRefusal::MissingAge,
			),
			with_no_clock_and_ciphertext_that_reads_as_an_age => (
				UNCLOCKED,
				&[AGE, BCB_OF_AGE, PAYLOAD],
				BundleRefusal::MissingAge,
			),
			with_no_payload => (PRIMARY, &[HOP_COUNT], BundleRefusal::MissingPayload),
			with_a_block_after_the_payload => (PRIMARY, &[PAYLOAD, HOP_COUNT], BundleRefusal::PayloadNotLast),
			with_two_payloads => (PRIMARY, &[PAYLOAD, PAYLOAD], BundleRefusal::PayloadNotLast),
			with_another_payload_number => (
				PRIMARY,
				&[with_number(PAYLOAD, 2)],
				BundleRefusal::PayloadNumber(2),
			),
			with_the_number_of_the_primary_block => (
				PRIMARY,
				&[with_number(HOP_COUNT, 0), PAYLOAD],
				BundleRefusal::DuplicateNumber(0),
			),
			with_the_number_of_the_payload_block => (
				PRIMARY,
				&[with_number(HOP_COUNT, 1), PAYLOAD],
				BundleRefusal::DuplicateNumber(1),
			),
			with_one_number_twice => (
				PRIMARY,
				&[HOP_COUNT, AGE, with_number(PREVIOUS_NODE, 4), PAYLOAD],
				BundleRefusal::DuplicateNumber(4),
			),
			with_two_previous_nodes => (
				PRIMARY,
				&[PREVIOUS_NODE, with_number(PREVIOUS_NODE, 9), PAYLOAD],
				BundleRefusal::DuplicateBlock(BlockType::PreviousNode),
			),
			with_two_ages => (
				PRIMARY,
				&[AGE, with_number(AGE, 9), PAYLOAD],
				BundleRefusal::DuplicateBlock(BlockType::BundleAge),
			),
			with_an_encrypted_age_and_another_age => (
				PRIMARY,
				&[ENCRYPTED_AGE, with_number(AGE, 9), BCB_OF_AGE, PAYLOAD],
				BundleRefusal::DuplicateBlock(BlockType::BundleAge),
			),
			with_two_hop_counts => (
				PRIMARY,
				&[HOP_COUNT, with_number(HOP_COUNT, 9), PAYLOAD],
				BundleRefusal::DuplicateBlock(BlockType::HopCount),
			),
			with_a_null_previous_node => (
				PRIMARY,
				&[RawBlock::new(6, 2, "820100"), PAYLOAD],
				BundleRefusal::NotANode,
			),
			with_a_group_as_the_previous_node => (
				PRIMARY,
				&[RawBlock::new(6, 2, "8201672f2f6e312f7e67"), PAYLOAD],
				BundleRefusal::NotANode,
			),
			with_a_hop_limit_of_zero => (
				PRIMARY,
				&[RawBlock::new(10, 2, "820000"), PAYLOAD],
				BundleRefusal::InvalidHopLimit(0),
			),
			with_a_hop_limit_past_255 => (
				PRIMARY,
				&[RawBlock::new(10, 2, "8219010100"), PAYLOAD],
				BundleRefusal::InvalidHopLimit(257),
			),
			with_octets_after_an_age => (
				PRIMARY,
				&[RawBlock::new(7, 2, "0500"), PAYLOAD],
				BundleRefusal::TrailingOctets,
			),
			with_a_security_block_of_no_target_list => (
				PRIMARY,
				&[RawBlock::new(12, 2, "01"), PAYLOAD],
				BundleRefusal::UnexpectedItem,
			),
			with_a_target_list_that_ends_after_the_primary_block => (
				UNCHECKED,
				&[RawBlock::new(11, 2, "8200"), PAYLOAD],
				BundleRefusal::Truncated,
			),
		}
	}

	// The request flags of RFC 9171 §4.2.3.
	tb_cases! {
		fn no_node_reports_on_an_anonymous_bundle_or_a_record(request: u64) {
			let anonymous = RawPrimary { flags: flag::MUST_NOT_FRAGMENT | request, ..ANONYMOUS };
			let record = RawPrimary { flags: flag::IS_RECORD | request, ..PRIMARY };
			let decoded = [anonymous, record].map(|primary| decode(raw_bundle(primary, &[PAYLOAD])));

			let refused = Some(BundleRefusal::ForbiddenReport);
			assert_eq!(decoded.map(|bundle| bundle.err()), [refused, refused]);
		}
		cases {
			of_its_reception => 0x4000,
			of_its_forwarding => 0x1_0000,
			of_its_delivery => 0x2_0000,
			of_its_deletion => 0x4_0000,
		}
	}

	tb_cases! {
		fn octets_outside_the_format_are_refused((octets, refusal): (&str, BundleRefusal)) {
			assert_eq!(decode(unhex(octets)).err(), Some(refusal));
		}
		cases {
			of_no_octets => ("", BundleRefusal::NotABundle),
			of_a_definite_array => ("82", BundleRefusal::NotABundle),
			of_an_empty_array => ("9fff", BundleRefusal::ReservedHead),
			of_an_unknown_crc_type => ("9f88070003", BundleRefusal::UnknownChecksum(3)),
			of_a_crc_type_past_255 => ("9f880700190101", BundleRefusal::UnknownChecksum(257)),
		}
	}

	tb_cases! {
		fn a_bundle_ends_with_one_break((end, refusal): (&[u8], BundleRefusal)) {
			let mut octets = raw_bundle(PRIMARY, &[PAYLOAD]);
			octets.pop();
			octets.extend(end);
			assert_eq!(decode(octets).err(), Some(refusal));
		}
		cases {
			and_not_with_its_payload_block => (&[], BundleRefusal::Truncated),
			and_no_octet_after_it => (&[0xff, 0x00], BundleRefusal::TrailingOctets),
		}
	}

	// The CRC of each block covers its break, and comes from an encoder that
	// shares no code with this crate.
	tb_cases! {
		fn a_block_of_indefinite_length_with_a_crc_is_accepted(octets: &str) -> Result<(), BundleRefusal> {
			let bundle = decode(unhex(octets))?;
			assert_eq!(bundle.encoding().to_vec(), unhex(octets));
			assert_eq!(bundle.payload(), [1, 2, 3, 4]);
			Ok(())
		}
		cases {
			ahead_of_the_others => "9f9f07000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee80446ae1ad71ff\
				8601010001440102030442b1dcff",
			after_the_primary_block => "9f8907000282028214018202820a018202820a02821b000000bf0c0afc00051a0036ee804476b3fd52\
				9f18c009000241ff44783a86aaff8601010001440102030442b1dcff",
		}
	}

	/// The indexes below `count` at which `octets_at` gives a bundle.
	fn accepted(count: usize, octets_at: impl Fn(usize) -> Vec<u8>) -> Vec<usize> {
		(0..count).filter(|index| decode(octets_at(*index)).is_ok()).collect()
	}

	#[test]
	fn a_bundle_with_octets_missing_is_refused() {
		let octets = raw_bundle(PRIMARY, &[PREVIOUS_NODE, AGE, HOP_COUNT, PAYLOAD]);
		let lengths = accepted(octets.len(), |len| octets[..len].to_vec());
		assert_eq!(lengths, [0; 0]);
	}

	/// A CRC finds each burst of errors up to its own width, so one changed bit
	/// never passes.
	#[test]
	fn a_bundle_with_one_changed_bit_is_refused() {
		let octets = raw_bundle(PRIMARY, &[PREVIOUS_NODE, AGE, HOP_COUNT, PAYLOAD]);
		let bits = accepted(octets.len() * 8, |bit| {
			let mut changed = octets.clone();
			changed[bit / 8] ^= 1 << (bit % 8);
			changed
		});
		assert_eq!(bits, [0; 0]);
	}

	#[test]
	fn a_changed_payload_is_a_checksum_mismatch() {
		let mut octets = raw_bundle(PRIMARY, &[PAYLOAD]);
		let payload_end = octets.len() - b"\x42\x00\x00\xff".len();
		octets[payload_end - 1] ^= 1;
		assert_eq!(decode(octets).err(), Some(BundleRefusal::ChecksumMismatch));
	}

	// Each row starts with the CRC that its own head gives, from an encoder
	// that shares no code with this crate.
	tb_cases! {
		fn a_crc_field_holds_the_whole_crc((field, refusal): (&str, Option<BundleRefusal>)) {
			let mut octets = raw_bundle(PRIMARY, &[PAYLOAD]);
			octets.truncate(octets.len() - b"\x42\x00\x00\xff".len());
			octets.extend(unhex(field));
			octets.push(0xff);
			assert_eq!(decode(octets).err(), refusal);
		}
		cases {
			and_is_accepted => ("42b1dc", None),
			and_is_not_empty => ("40", Some(BundleRefusal::ChecksumMismatch)),
			and_not_its_start_alone => ("415e", Some(BundleRefusal::ChecksumMismatch)),
			and_no_octet_more => ("43eb0000", Some(BundleRefusal::ChecksumMismatch)),
		}
	}

	// Examples 1, 2, and 4 show the security blocks alone. Their primary blocks
	// have no CRC and no creation time, and RFC 9171 §4.3.1 and §4.4.2 demand
	// what those bundles leave out. Example 3 has it all.
	tb_cases! {
		fn a_published_security_example_meets_the_format((example, refusal): (usize, Option<BundleRefusal>)) {
			assert_eq!(decode(unhex(rfc9173::BUNDLES[example - 1])).err(), refusal);
		}
		cases {
			with_an_integrity_block_for_the_payload => (1, Some(BundleRefusal::UnprotectedPrimary)),
			with_a_confidentiality_block_alone => (2, Some(BundleRefusal::UnprotectedPrimary)),
			with_an_integrity_block_for_the_primary => (3, None),
			with_an_encrypted_integrity_block => (4, Some(BundleRefusal::UnprotectedPrimary)),
		}
	}

	#[test]
	fn a_block_says_whether_it_is_encrypted() -> Result<(), BundleRefusal> {
		let bundle = decode(raw_bundle(PRIMARY, &[ENCRYPTED_AGE, BCB_OF_AGE, HOP_COUNT, PAYLOAD]))?;
		let encrypted: Vec<bool> = bundle.extension_blocks().map(|block| block.is_encrypted()).collect();
		assert_eq!(encrypted, [true, false, false]);
		Ok(())
	}

	tb_cases! {
		fn a_bundle_says_whether_its_payload_is_encrypted(
			(blocks, is_encrypted): (&[RawBlock], bool)
		) -> Result<(), BundleRefusal> {
			assert_eq!(decode(raw_bundle(PRIMARY, blocks))?.has_encrypted_payload(), is_encrypted);
			Ok(())
		}
		cases {
			by_a_confidentiality_block => (&[BCB_OF_PAYLOAD, PAYLOAD], true),
			and_not_by_one_on_another_block => (&[ENCRYPTED_AGE, BCB_OF_AGE, PAYLOAD], false),
			and_not_by_an_integrity_block => (&[BIB_OF_PAYLOAD, PAYLOAD], false),
			and_not_by_no_block => (&[PAYLOAD], false),
		}
	}

	#[test]
	fn a_published_security_example_gives_its_fields() -> Result<(), BundleRefusal> {
		let bundle = decode(unhex(rfc9173::BUNDLES[2]))?;
		let types: Vec<_> = bundle
			.extension_blocks()
			.map(|block| (block.block_type(), block.number()))
			.collect();
		assert_eq!(
			types,
			[
				(BlockType::Integrity, 3),
				(BlockType::Confidentiality, 4),
				(BlockType::BundleAge, 2)
			]
		);

		let age = bundle.extension_blocks().last().map(|block| block.data());
		assert_eq!(age, Some(&[0x19, 0x01, 0x2c][..]));
		assert_eq!(bundle.source(), &endpoint("ipn:2.1"));
		assert_eq!(bundle.destination(), &endpoint("ipn:1.2"));
		assert_eq!(bundle.lifetime(), Lifetime::from_millis(1_000_000));
		assert_eq!(
			*bundle.birth(),
			Birth::Unclocked { sequence: 40, age: Duration::from_millis(300) }
		);

		Ok(())
	}

	tb_cases! {
		fn a_limit_holds_for_a_bundle_of_79_octets_and_2_blocks((limits, refusal): (BundleLimits, Option<BundleRefusal>)) {
			let octets = raw_bundle(PRIMARY, &[AGE, HOP_COUNT, PAYLOAD]);
			assert_eq!(Bundle::decode(octets, &limits).err(), refusal);
		}
		cases {
			at_its_size => (BundleLimits::default().with_max_octets(79), None),
			below_its_size => (BundleLimits::default().with_max_octets(78), Some(BundleRefusal::TooLarge)),
			at_its_blocks => (BundleLimits::default().with_max_extension_blocks(2), None),
			below_its_blocks => (
				BundleLimits::default().with_max_extension_blocks(1),
				Some(BundleRefusal::TooManyBlocks),
			),
			below_its_blocks_and_at_its_size => (
				BundleLimits::default().with_max_extension_blocks(1).with_max_octets(79),
				Some(BundleRefusal::TooManyBlocks),
			),
			below_its_size_and_at_its_blocks => (
				BundleLimits::default().with_max_octets(78).with_max_extension_blocks(2),
				Some(BundleRefusal::TooLarge),
			),
		}
	}

	/// The octets of a bundle with `count` extension blocks of an unknown type.
	fn with_unknown_blocks(count: u64) -> Vec<u8> {
		let unknown = (0..count).map(|index| with_number(UNKNOWN, 2 + index));
		let blocks: Vec<_> = unknown.chain([PAYLOAD]).collect();
		raw_bundle(PRIMARY, &blocks)
	}

	// 16 MiB of zeros pass the limit, and are no bundle.
	tb_cases! {
		fn the_default_limits_are_16_mebibytes_and_32_blocks((octets, refusal): (Vec<u8>, Option<BundleRefusal>)) {
			assert_eq!(decode(octets).err(), refusal);
		}
		cases {
			at_the_size => (vec![0; 16_777_216], Some(BundleRefusal::NotABundle)),
			past_the_size => (vec![0; 16_777_217], Some(BundleRefusal::TooLarge)),
			at_the_blocks => (with_unknown_blocks(32), None),
			past_the_blocks => (with_unknown_blocks(33), Some(BundleRefusal::TooManyBlocks)),
		}
	}

	#[test]
	fn an_arrived_bundle_gives_its_fields() -> Result<(), BundleRefusal> {
		let time = NonZeroU64::new(820_540_800_000)
			.map(DtnTime::new)
			.ok_or(BundleRefusal::BeforeEpoch)?;
		let primary = RawPrimary { timestamp: (820_540_800_000, u64::MAX), ..FRAGMENT };

		let bundle = decode(raw_bundle(primary, &[PREVIOUS_NODE, AGE, HOP_COUNT, PAYLOAD]))?;
		let id = bundle.id().ok_or(BundleRefusal::NoIdentity)?;
		assert_eq!(
			(id.source(), id.created(), id.sequence()),
			(&endpoint("ipn:10.1"), Some(time), u64::MAX)
		);
		assert_eq!(id.fragment(), Some(96..100));
		assert_eq!(bundle.extent(), Some(&Extent::new(96..100, 200)?));
		assert_eq!(bundle.extent().map(Extent::total), Some(200));
		assert_eq!(bundle.destination(), &endpoint("ipn:20.1"));
		assert_eq!(bundle.report_to(), &endpoint("ipn:10.2"));
		assert_eq!(bundle.previous_node(), Some(&node("ipn:12.0")));
		assert_eq!(bundle.birth().age(), Some(Duration::from_millis(300)));
		assert_eq!(bundle.hop_count().map(|hops| (hops.limit().get(), hops.count())), Some((6, 2)));
		Ok(())
	}

	// The flags of RFC 9171 §4.2.4. A delete flag comes before a discard flag.
	tb_cases! {
		fn a_block_gives_its_flags(
			(flags, replicated, action): (u64, bool, Unprocessable)
		) -> Result<(), BundleRefusal> {
			let bundle = decode(raw_bundle(PRIMARY, &[with_flags(HOP_COUNT, flags), PAYLOAD]))?;
			let block = bundle.extension_blocks().next().map(|block| block.flags());
			assert_eq!(block.map(BlockFlags::is_replicated), Some(replicated));
			assert_eq!(block.map(BlockFlags::when_unprocessable), Some(action));
			Ok(())
		}
		cases {
			of_no_meaning => (0x08, false, Unprocessable::KeepBlock),
			to_replicate => (0x01, true, Unprocessable::KeepBlock),
			to_discard => (0x10, false, Unprocessable::DiscardBlock),
			to_delete => (0x04, false, Unprocessable::DeleteBundle),
			to_delete_and_discard => (0x14, false, Unprocessable::DeleteBundle),
		}
	}

	#[test]
	fn a_bundle_with_no_source_has_no_identity() -> Result<(), BundleRefusal> {
		assert_eq!(decode(raw_bundle(ANONYMOUS, &[PAYLOAD]))?.id(), None);
		Ok(())
	}

	/// A primary block with the CRC of a [`RawBlock`]. A departure gives the
	/// CRC of the primary block to the block that it adds.
	const PRIMARY_CRC16: RawPrimary = RawPrimary { checksum: Some(Checksum::Crc16X25), ..PRIMARY };

	/// The targets of the block are an array of indefinite length.
	const INDEFINITE_BIB_OF_PAYLOAD: RawBlock = RawBlock::new(11, 5, "9f01ff01008202820a0081818201f6");

	/// The confidentiality block 6 of `data`, with the replicate flag and
	/// another CRC than the primary block.
	const fn in_each_fragment(data: &'static str) -> RawBlock {
		with_flags(with_checksum(RawBlock::new(12, 6, data), Some(Checksum::Crc32C)), 0x01)
	}

	/// The Previous Node Block of `ipn:15.0`.
	const RELAY: RawBlock = RawBlock::new(6, 2, "8202820f00");

	// Each row has the blocks that arrive at `ipn:15.0`, and the blocks that
	// leave it after 200.999 ms. An age counts whole milliseconds.
	tb_cases! {
		fn a_departure_is_the_bundle_one_hop_further(
			(arrived, departed): (&[RawBlock], &[RawBlock])
		) -> Result<(), BundleRefusal> {
			let bundle = decode(raw_bundle(PRIMARY_CRC16, arrived))?;
			let departure = bundle.departure(&node("ipn:15.0"), Duration::from_micros(200_999))?;
			assert_eq!(departure.to_vec(), raw_bundle(PRIMARY_CRC16, departed));
			Ok(())
		}
		cases {
			with_each_block_that_a_hop_changes => (
				&[with_flags(AGE, 0x01), with_flags(HOP_COUNT, 0x10), with_number(PREVIOUS_NODE, 7), PAYLOAD],
				&[
					with_number(RELAY, 7),
					with_flags(RawBlock::new(7, 3, "1901f4"), 0x01),
					with_flags(RawBlock::new(10, 4, "820603"), 0x10),
					PAYLOAD,
				],
			),
			with_a_flag_of_no_meaning_on_a_block_that_a_hop_changes => (
				&[with_flags(HOP_COUNT, 0x100), PAYLOAD],
				&[RELAY, with_flags(RawBlock::new(10, 4, "820603"), 0x100), PAYLOAD],
			),
			with_a_block_of_each_checksum => (
				&[with_checksum(AGE, None), with_checksum(HOP_COUNT, Some(Checksum::Crc32C)), PAYLOAD],
				&[
					RELAY,
					with_checksum(RawBlock::new(7, 3, "1901f4"), None),
					with_checksum(RawBlock::new(10, 4, "820603"), Some(Checksum::Crc32C)),
					PAYLOAD,
				],
			),
			with_blocks_that_a_hop_keeps => (
				&[UNKNOWN, BIB_OF_PAYLOAD, with_flags(PAYLOAD, 0x01)],
				&[RELAY, UNKNOWN, BIB_OF_PAYLOAD, with_flags(PAYLOAD, 0x01)],
			),
			with_a_signature_of_an_indefinite_length => (
				&[INDEFINITE_BIB_OF_PAYLOAD, PAYLOAD],
				&[RELAY, INDEFINITE_BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_a_signature_on_an_age => (
				&[AGE, BIB_OF_AGE, PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1901f4"), PAYLOAD],
			),
			with_a_signature_on_a_hop_count => (
				&[BIB_OF_HOP_COUNT, HOP_COUNT, PAYLOAD],
				&[RELAY, RawBlock::new(10, 4, "820603"), PAYLOAD],
			),
			with_a_signature_on_an_age_and_the_payload => (
				&[AGE, BIB_OF_AGE_AND_PAYLOAD, PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1901f4"), BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_a_signature_on_the_payload_and_a_hop_count => (
				&[HOP_COUNT, BIB_OF_PAYLOAD_AND_HOP_COUNT, PAYLOAD],
				&[RELAY, RawBlock::new(10, 4, "820603"), BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_a_signature_in_place_of_the_crc_of_an_age => (
				&[with_checksum(AGE, None), BIB_OF_AGE, PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1901f4"), PAYLOAD],
			),
			with_a_signature_in_place_of_the_crc_of_a_hop_count => (
				&[BIB_OF_HOP_COUNT, with_checksum(HOP_COUNT, None), with_checksum(AGE, None), PAYLOAD],
				&[
					RELAY,
					RawBlock::new(10, 4, "820603"),
					with_checksum(RawBlock::new(7, 3, "1901f4"), None),
					PAYLOAD,
				],
			),
			with_a_signature_in_place_of_the_crc_of_its_second_target => (
				&[with_checksum(HOP_COUNT, None), BIB_OF_PAYLOAD_AND_HOP_COUNT, PAYLOAD],
				&[RELAY, RawBlock::new(10, 4, "820603"), BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_a_signature_in_place_of_the_crc_of_its_first_target => (
				&[with_checksum(AGE, None), BIB_OF_AGE_AND_PAYLOAD, PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1901f4"), BIB_OF_PAYLOAD, PAYLOAD],
			),
			with_a_signature_in_place_of_the_crc_of_both_targets => (
				&[with_checksum(AGE, None), with_checksum(HOP_COUNT, None), BIB_OF_AGE_AND_HOP_COUNT, PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1901f4"), RawBlock::new(10, 4, "820603"), PAYLOAD],
			),
			with_the_second_signature_in_place_of_a_crc => (
				&[
					BIB_OF_PAYLOAD,
					with_flags(with_checksum(HOP_COUNT, None), 0x01),
					with_number(BIB_OF_HOP_COUNT, 8),
					PAYLOAD,
				],
				&[RELAY, BIB_OF_PAYLOAD, with_flags(RawBlock::new(10, 4, "820603"), 0x01), PAYLOAD],
			),
			with_a_signature_on_a_hop_count_of_another_crc => (
				&[BIB_OF_HOP_COUNT, with_checksum(HOP_COUNT, Some(Checksum::Crc32C)), PAYLOAD],
				&[RELAY, with_checksum(RawBlock::new(10, 4, "820603"), Some(Checksum::Crc32C)), PAYLOAD],
			),
			with_an_encrypted_age_and_hop_count => (
				&[ENCRYPTED_AGE, ENCRYPTED_HOP_COUNT, BCB_OF_AGE_AND_HOP_COUNT, PAYLOAD],
				&[RELAY, ENCRYPTED_AGE, ENCRYPTED_HOP_COUNT, BCB_OF_AGE_AND_HOP_COUNT, PAYLOAD],
			),
			with_an_encrypted_previous_node => (
				&[ENCRYPTED_PREVIOUS_NODE, BCB_OF_BLOCK_7, PAYLOAD],
				&[with_number(RELAY, 7), PAYLOAD],
			),
			with_an_encrypted_previous_node_and_an_unknown_block => (
				&[ENCRYPTED_PREVIOUS_NODE, with_number(UNKNOWN, 3), BCB_OF_BLOCKS_3_AND_7, PAYLOAD],
				&[with_number(RELAY, 7), with_number(UNKNOWN, 3), BCB_OF_BLOCK_3, PAYLOAD],
			),
			with_an_encrypted_previous_node_and_payload => (
				&[
					ENCRYPTED_PREVIOUS_NODE,
					in_each_fragment("820701020082028201008281820141fe81820141ff"),
					PAYLOAD,
				],
				&[
					with_number(RELAY, 7),
					in_each_fragment("8101020082028201008181820141ff"),
					PAYLOAD,
				],
			),
			with_a_signature_that_the_node_cannot_read => (
				&[ENCRYPTED_PREVIOUS_NODE, with_number(BCB_OF_BLOCK_7, 8), ENCRYPTED_BIB, BCB_OF_BIB, PAYLOAD],
				&[with_number(RELAY, 7), ENCRYPTED_BIB, BCB_OF_BIB, PAYLOAD],
			),
			with_the_lowest_numbers_in_use => (
				&[with_number(UNKNOWN, 3), with_number(UNKNOWN, u64::MAX), with_number(UNKNOWN, 2), PAYLOAD],
				&[
					with_number(RELAY, 4),
					with_number(UNKNOWN, 3),
					with_number(UNKNOWN, u64::MAX),
					with_number(UNKNOWN, 2),
					PAYLOAD,
				],
			),
			with_the_highest_age => (
				&[RawBlock::new(7, 3, "1bffffffffffffffff"), PAYLOAD],
				&[RELAY, RawBlock::new(7, 3, "1bffffffffffffffff"), PAYLOAD],
			),
		}
	}

	/// The octets that leave come from an encoder that shares no code with
	/// this crate.
	#[test]
	fn a_departure_adds_a_block_with_a_crc_to_a_bundle_that_has_none() -> Result<(), BundleRefusal> {
		let bundle = decode(raw_bundle(UNCHECKED, &[BIB_OF_PRIMARY, PAYLOAD]))?;
		let departure = bundle.departure(&node("ipn:15.0"), Duration::ZERO)?;

		let expected = unhex(
			"9f8807000082028214018202820a018202820a02821b000000bf0c0afc00051a0036ee808606020002458202820f0044de3d\
			e78d860b0500014f8100010082028201008181820141ff4299418601010001440102030442b1dcff",
		);
		assert_eq!(departure.to_vec(), expected);
		Ok(())
	}

	#[test]
	fn a_bundle_holds_the_buffer_that_arrived() -> Result<(), BundleRefusal> {
		let octets = raw_bundle(PRIMARY, &[PAYLOAD]);
		let address = octets.as_ptr();
		let bundle = decode(octets)?;

		let [head, _, _] = bundle.encoding().parts().map(<[u8]>::as_ptr);
		assert_eq!(head, address);
		Ok(())
	}

	#[test]
	fn a_departure_borrows_the_payload_that_arrived() -> Result<(), BundleRefusal> {
		let bundle = decode(raw_bundle(PRIMARY, &[PAYLOAD]))?;
		let departure = bundle.departure(&node("ipn:15.0"), Duration::ZERO)?;

		let [_, payload, _] = departure.parts();
		assert!(ptr::eq(payload, bundle.payload()));
		Ok(())
	}

	// A bundle that leaves its source has no Previous Node Block (RFC 9171
	// §4.4.1). Each row has the data of the block that leaves `sender`.
	tb_cases! {
		fn a_departure_names_its_sender_unless_that_is_the_source(
			(source, sender, data): (&'static str, &str, Option<&str>)
		) -> Result<(), BundleRefusal> {
			let primary = RawPrimary { source, flags: flag::MUST_NOT_FRAGMENT, ..PRIMARY };
			let bundle = decode(raw_bundle(primary, &[PREVIOUS_NODE, PAYLOAD]))?;

			let departure = bundle.departure(&node(sender), Duration::ZERO)?;

			let next = decode(departure.to_vec())?;
			let block = next.extension_blocks().next().map(|block| block.data().to_vec());
			assert_eq!(block, data.map(unhex));
			Ok(())
		}
		cases {
			of_the_ipn_scheme => ("ipn:10.1", "ipn:10.0", None),
			of_the_dtn_scheme => ("dtn://n1/a", "dtn://n1/", None),
			and_is_another_ipn_node => ("ipn:10.1", "ipn:15.0", Some("8202820f00")),
			and_is_another_dtn_node => ("dtn://n1/a", "dtn://n2/", Some("8201652f2f6e322f")),
			and_is_a_node_of_another_scheme => ("dtn://n1/a", "ipn:15.0", Some("8202820f00")),
		}
	}

	#[test]
	fn a_departure_from_the_source_has_no_encrypted_previous_node() -> Result<(), BundleRefusal> {
		let bundle = decode(raw_bundle(PRIMARY, &[ENCRYPTED_PREVIOUS_NODE, BCB_OF_BLOCK_7, PAYLOAD]))?;
		let departure = bundle.departure(&node("ipn:10.0"), Duration::ZERO)?;
		assert_eq!(departure.to_vec(), raw_bundle(PRIMARY, &[PAYLOAD]));
		Ok(())
	}

	// An anonymous bundle does not say whether its sender is its source, so a
	// departure adds no Previous Node Block to it.
	tb_cases! {
		fn an_anonymous_bundle_names_its_sender_in_place_of_another_node(
			(arrived, departed): (&[RawBlock], &[RawBlock])
		) -> Result<(), BundleRefusal> {
			let anonymous = RawPrimary { checksum: Some(Checksum::Crc16X25), ..ANONYMOUS };
			let bundle = decode(raw_bundle(anonymous, arrived))?;

			let departure = bundle.departure(&node("ipn:15.0"), Duration::ZERO)?;
			assert_eq!(departure.to_vec(), raw_bundle(anonymous, departed));
			Ok(())
		}
		cases {
			with_no_previous_node => (&[UNKNOWN, PAYLOAD], &[UNKNOWN, PAYLOAD]),
			with_a_previous_node => (&[PREVIOUS_NODE, PAYLOAD], &[RELAY, PAYLOAD]),
			with_an_encrypted_previous_node => (
				&[ENCRYPTED_PREVIOUS_NODE, BCB_OF_BLOCK_7, PAYLOAD],
				&[with_number(RELAY, 7), PAYLOAD],
			),
		}
	}

	#[test]
	fn an_anonymous_bundle_from_a_store_departs_as_the_one_that_was_made() -> Result<(), BundleRefusal> {
		let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
		let made = BundleBuilder::new(endpoint("ipn:20.1"), birth).build(Lifetime::from_millis(1), b"payload")?;
		let stored = decode(made.encoding().to_vec())?;

		let first = made.departure(&node("ipn:15.0"), Duration::ZERO)?;
		let second = stored.departure(&node("ipn:15.0"), Duration::ZERO)?;
		assert_eq!(decode(first.to_vec())?.previous_node(), None);
		assert_eq!(second.to_vec(), first.to_vec());
		Ok(())
	}

	tb_cases! {
		fn a_departure_past_the_hop_limit_is_refused(hops: &'static str) -> Result<(), BundleRefusal> {
			let bundle = decode(raw_bundle(PRIMARY, &[RawBlock::new(10, 2, hops), PAYLOAD]))?;
			let departure = bundle.departure(&node("ipn:15.0"), Duration::ZERO);
			assert_eq!(departure.err(), Some(BundleRefusal::HopLimitExceeded));
			Ok(())
		}
		cases {
			from_the_limit => "820101",
			from_a_count_past_the_limit => "8202190100",
		}
	}

	tb_cases! {
		fn a_local_node_endpoint_never_leaves_its_node(
			(primary, blocks, sender): (RawPrimary, &[RawBlock], &str)
		) -> Result<(), BundleRefusal> {
			let bundle = decode(raw_bundle(primary, blocks))?;
			let departure = bundle.departure(&node(sender), Duration::ZERO);
			assert_eq!(departure.err(), Some(BundleRefusal::LocalNode));
			Ok(())
		}
		cases {
			as_the_destination => (RawPrimary { destination: "ipn:!.1", ..PRIMARY }, &[PAYLOAD], "ipn:15.0"),
			as_the_source => (RawPrimary { source: "ipn:!.1", ..PRIMARY }, &[PAYLOAD], "ipn:15.0"),
			as_the_report_to_endpoint => (RawPrimary { report_to: "ipn:!.1", ..PRIMARY }, &[PAYLOAD], "ipn:15.0"),
			as_the_sender => (PRIMARY, &[PAYLOAD], "ipn:!.0"),
			as_a_security_source => (
				PRIMARY,
				&[RawBlock::new(11, 5, "810101008202821affffffff008181820141ff"), PAYLOAD],
				"ipn:15.0",
			),
			as_the_source_of_an_encryption => (
				PRIMARY,
				&[AGE, RawBlock::new(12, 6, "810302008202821affffffff008181820141ff"), PAYLOAD],
				"ipn:15.0",
			),
			as_the_second_security_source => (
				PRIMARY,
				&[BIB_OF_PRIMARY, RawBlock::new(11, 6, "810101008202821affffffff008181820141ff"), PAYLOAD],
				"ipn:15.0",
			),
			as_the_source_of_a_bundle_in_a_report => (
				RawPrimary { flags: flag::IS_RECORD, ..PRIMARY },
				&[RawBlock { data: "8201848481f581f481f481f4008202821affffffff01820100", ..PAYLOAD }],
				"ipn:15.0",
			),
		}
	}

	#[test]
	fn the_debug_text_of_a_bundle_has_the_size_of_its_payload() -> Result<(), BundleRefusal> {
		let text = format!("{:?}", decode(raw_bundle(PRIMARY, &[PAYLOAD]))?);
		assert!(text.contains("payload_size: 4"));
		assert!(!text.contains("1, 2, 3, 4"));
		Ok(())
	}

	#[test]
	fn the_debug_text_of_the_octets_has_their_size_alone() -> Result<(), BundleRefusal> {
		let bundle = decode(raw_bundle(PRIMARY, &[PAYLOAD]))?;
		let text = format!("{:?}", bundle.encoding());
		assert_eq!(text, "BundleOctets { size: 55, .. }");
		Ok(())
	}
}
