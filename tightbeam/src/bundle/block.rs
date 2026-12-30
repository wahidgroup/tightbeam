//! The canonical blocks of a bundle (RFC 9171 §4.3.2), and the extension blocks
//! that every node reads.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.4, §4.3.2, and §4.4: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.3.2>
//! - RFC 9172 §3.6, security targets: <https://datatracker.ietf.org/doc/html/rfc9172#section-3.6>

#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, vec::Vec};
#[cfg(feature = "std")]
use std::collections::BTreeSet;

use core::num::NonZeroU8;
use core::time::Duration;

use crate::bundle::cbor::{Array, Reader, Span, Writer};
use crate::bundle::registry::registry;
use crate::bundle::{BundleRefusal, Checksum, NodeId};
use crate::clock::saturating_millis;

/// The number of the primary block.
const PRIMARY_NUMBER: u64 = 0;

/// The number of the payload block.
const PAYLOAD_NUMBER: u64 = 1;

/// The items of a canonical block before its CRC.
const FIELDS: u64 = 5;

registry! {
	/// The type of a canonical block, from the IANA registry "Bundle Block
	/// Types" (RFC 9171 §9.1).
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::bundle::BlockType;
	///
	/// assert_eq!(BlockType::from(7), BlockType::BundleAge);
	/// assert_eq!(BlockType::from(192).code(), 192);
	/// ```
	pub enum BlockType {
		/// The payload.
		Payload = 1,
		/// The node that forwarded the bundle to this one (RFC 9171 §4.4.1).
		PreviousNode = 6,
		/// The age of the bundle (RFC 9171 §4.4.2).
		BundleAge = 7,
		/// The hop limit and the hop count (RFC 9171 §4.4.3).
		HopCount = 10,
		/// The Block Integrity Block of BPSec (RFC 9172 §3.7).
		Integrity = 11,
		/// The Block Confidentiality Block of BPSec (RFC 9172 §3.8).
		Confidentiality = 12,
	}
}

impl BlockType {
	/// The types that occur once at most in a bundle (RFC 9171 §4.4).
	const SINGLE: [Self; 3] = [Self::PreviousNode, Self::BundleAge, Self::HopCount];
}

/// The processing control flags of a block (RFC 9171 §4.2.4).
///
/// They say what a node does with a block of a type that it cannot process. A
/// flag of no known meaning has no effect.
///
/// # Examples
///
/// A node with no BPSec looks for a block that it cannot process and that
/// deletes the bundle:
///
/// ```
/// use tightbeam::bundle::{BlockType, Bundle, BundleLimits, BundleRefusal, Unprocessable};
///
/// # use core::time::Duration;
/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
/// # let made = BundleBuilder::new("ipn:20.1".parse()?, birth).build(Lifetime::from_millis(1_000), b"telemetry")?;
/// # let arrived = made.encoding().to_vec();
/// let bundle = Bundle::decode(arrived, &BundleLimits::default())?;
///
/// let is_unknown = |block_type| {
///     matches!(
///         block_type,
///         BlockType::Other { .. } | BlockType::Integrity | BlockType::Confidentiality
///     )
/// };
/// let must_delete = bundle
///     .extension_blocks()
///     .filter(|block| is_unknown(block.block_type()))
///     .any(|block| block.flags().when_unprocessable() == Unprocessable::DeleteBundle);
///
/// assert!(!must_delete);
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BlockFlags(u64);

/// What a node does with a block that it cannot process (RFC 9171 §5.6, step
/// 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unprocessable {
	/// The block stays in the bundle.
	KeepBlock,
	/// The node removes the block from the bundle.
	DiscardBlock,
	/// The node deletes the bundle, for the reason that the block is
	/// unsupported.
	DeleteBundle,
}

impl BlockFlags {
	const REPLICATE: u64 = 0x01;
	const REPORT: u64 = 0x02;
	const DELETE_BUNDLE: u64 = 0x04;
	const DISCARD_BLOCK: u64 = 0x10;

	const fn has(self, flag: u64) -> bool {
		self.0 & flag != 0
	}

	/// Whether each fragment of the bundle carries the block.
	#[must_use]
	pub const fn is_replicated(self) -> bool {
		self.has(Self::REPLICATE)
	}

	/// Whether a node that cannot process the block reports that to the
	/// report-to endpoint.
	#[must_use]
	pub const fn reports_unprocessable(self) -> bool {
		self.has(Self::REPORT)
	}

	/// What a node that cannot process the block does with it. A delete flag
	/// comes before a discard flag.
	#[must_use]
	pub const fn when_unprocessable(self) -> Unprocessable {
		if self.has(Self::DELETE_BUNDLE) {
			return Unprocessable::DeleteBundle;
		}
		if self.has(Self::DISCARD_BLOCK) {
			return Unprocessable::DiscardBlock;
		}

		Unprocessable::KeepBlock
	}
}

/// The hop limit and the hop count of a bundle (RFC 9171 §4.4.3).
///
/// # Examples
///
/// ```
/// use core::num::NonZeroU8;
///
/// use tightbeam::bundle::{BundleRefusal, HopCount};
///
/// let made = HopCount::new(NonZeroU8::MIN);
///
/// let relayed = made.step()?;
///
/// assert_eq!(relayed.count(), 1);
/// assert_eq!(relayed.step(), Err(BundleRefusal::HopLimitExceeded));
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HopCount {
	limit: NonZeroU8,
	count: u64,
}

impl HopCount {
	/// The hop count of a new bundle, which has made no hop.
	#[must_use]
	pub const fn new(limit: NonZeroU8) -> Self {
		Self { limit, count: 0 }
	}

	/// The most hops that the bundle makes.
	#[must_use]
	pub const fn limit(self) -> NonZeroU8 {
		self.limit
	}

	/// The hops that the bundle has made.
	#[must_use]
	pub const fn count(self) -> u64 {
		self.count
	}

	/// The hop count after one more hop.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::HopLimitExceeded`] -- the bundle has made all its hops.
	pub const fn step(self) -> Result<Self, BundleRefusal> {
		if self.count >= self.limit.get() as u64 {
			return Err(BundleRefusal::HopLimitExceeded);
		}

		Ok(Self { limit: self.limit, count: self.count.saturating_add(1) })
	}

	fn read(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let (limit, count) = reader.array_of(2, |reader| Ok((reader.unsigned()?, reader.unsigned()?)))?;
		let octet = u8::try_from(limit).ok().and_then(NonZeroU8::new);
		let limit = octet.ok_or(BundleRefusal::InvalidHopLimit(limit))?;
		Ok(Self { limit, count })
	}

	pub(super) fn write(self, writer: &mut Writer) {
		writer.array(2);
		writer.unsigned(self.limit.get().into());
		writer.unsigned(self.count);
	}
}

/// A block that a [`Reader`] has opened, which [`OpenBlock::close`] checks
/// against its CRC.
#[derive(Debug)]
#[must_use]
pub(super) struct OpenBlock {
	start: usize,
	array: Array,
}

impl OpenBlock {
	pub(super) fn open(reader: &mut Reader<'_>) -> Result<Self, BundleRefusal> {
		let start = reader.position();
		let array = reader.array()?;
		Ok(Self { start, array })
	}

	/// Reads the CRC field after `fields` items, and closes the block.
	pub(super) fn close(
		self,
		reader: &mut Reader<'_>,
		fields: u64,
		checksum: Option<Checksum>,
	) -> Result<(), BundleRefusal> {
		let Some(checksum) = checksum else {
			return reader.close(self.array, fields);
		};

		let len = reader.byte_head()?;
		let before = reader.span_from(self.start);
		let value = reader.take(len)?;
		let end_of_value = reader.position();
		reader.close(self.array, fields.saturating_add(1))?;

		let after = reader.span_from(end_of_value);
		let computed = checksum.value(reader.octets(before), reader.octets(after));
		if computed.as_ref() != reader.octets(value) {
			return Err(BundleRefusal::ChecksumMismatch);
		}

		Ok(())
	}
}

/// The fields of a canonical block before its data.
#[derive(Clone, Copy, Debug)]
pub(super) struct BlockHeader {
	pub(super) block_type: BlockType,
	pub(super) number: u64,
	pub(super) flags: BlockFlags,
	pub(super) checksum: Option<Checksum>,
}

impl BlockHeader {
	/// The fields of the payload block of a bundle that this node makes.
	pub(super) fn payload(checksum: Option<Checksum>) -> Self {
		Self {
			block_type: BlockType::Payload,
			number: PAYLOAD_NUMBER,
			flags: BlockFlags::default(),
			checksum,
		}
	}

	/// Reads the fields, and the length of the data, which comes next.
	fn read(reader: &mut Reader<'_>) -> Result<(Self, usize), BundleRefusal> {
		let block_type = BlockType::from(reader.unsigned()?);
		let number = reader.unsigned()?;
		let flags = BlockFlags(reader.unsigned()?);
		let checksum = Checksum::from_code(reader.unsigned()?)?;
		let len = reader.byte_head()?;
		Ok((Self { block_type, number, flags, checksum }, len))
	}

	/// Writes the fields, and the head of data of `len` octets.
	pub(super) fn write(&self, writer: &mut Writer, len: usize) {
		let crc_field = u64::from(self.checksum.is_some());
		writer.array(FIELDS.saturating_add(crc_field));
		writer.unsigned(self.block_type.code());
		writer.unsigned(self.number);
		writer.unsigned(self.flags.0);
		writer.unsigned(Checksum::code(self.checksum));
		writer.byte_head(len);
	}

	/// Writes a whole block whose data `write` writes.
	pub(super) fn write_block(&self, writer: &mut Writer, write: impl FnOnce(&mut Writer)) {
		let mut data = Writer::default();
		write(&mut data);

		let start = writer.position();
		self.write(writer, data.position());
		writer.encoded(data.into_octets());
		if let Some(checksum) = self.checksum {
			let field = checksum.field([writer.since(start)]);
			writer.encoded(field);
		}
	}
}

/// The payload block of a bundle, opened up to the first octet of its payload.
#[derive(Debug)]
#[must_use]
pub(super) struct OpenPayload {
	block: OpenBlock,
	header: BlockHeader,
	head: Span,
	len: usize,
}

impl OpenPayload {
	/// The octets of the payload block ahead of the payload.
	pub(super) const fn head(&self) -> Span {
		self.head
	}

	/// The count of octets of the payload.
	pub(super) const fn len(&self) -> usize {
		self.len
	}

	pub(super) const fn flags(&self) -> BlockFlags {
		self.header.flags
	}

	/// Reads the payload, closes the block, and returns the span of the
	/// payload.
	pub(super) fn close(self, reader: &mut Reader<'_>) -> Result<Span, BundleRefusal> {
		let payload = reader.take(self.len)?;
		self.block.close(reader, FIELDS, self.header.checksum)?;
		Ok(payload)
	}
}

/// What a node read in the data of an extension block.
#[derive(Debug)]
enum Content {
	PreviousNode(NodeId),
	Age(Duration),
	HopCount(HopCount),
	/// A Block Integrity Block, and whether it targets the primary block.
	Integrity {
		covers_primary: bool,
	},
	/// Data that a Block Confidentiality Block encrypts.
	Encrypted,
	/// The data of each other block type, which stays as octets.
	Opaque,
}

impl Content {
	fn read(block_type: BlockType, data: &[u8]) -> Result<Self, BundleRefusal> {
		let mut reader = Reader::new(data);
		let content = match block_type {
			BlockType::PreviousNode => Self::PreviousNode(NodeId::read(&mut reader)?),
			BlockType::BundleAge => Self::Age(Duration::from_millis(reader.unsigned()?)),
			BlockType::HopCount => Self::HopCount(HopCount::read(&mut reader)?),
			BlockType::Integrity => return Self::read_integrity(data),
			_ => return Ok(Self::Opaque),
		};

		reader.end()?;
		Ok(content)
	}

	fn read_integrity(data: &[u8]) -> Result<Self, BundleRefusal> {
		let mut covers_primary = false;
		Self::each_target(data, |target| covers_primary |= target == PRIMARY_NUMBER)?;
		Ok(Self::Integrity { covers_primary })
	}

	/// Calls `visit` with the number of each block that a security block
	/// targets. The data of the block starts with these numbers (RFC 9172
	/// §3.6).
	fn each_target(data: &[u8], mut visit: impl FnMut(u64)) -> Result<(), BundleRefusal> {
		let mut reader = Reader::new(data);
		let array = reader.array()?;
		let mut read = 0u64;
		while reader.has_more(&array, read) {
			visit(reader.unsigned()?);
			read = read.saturating_add(1);
		}

		reader.close(array, read)
	}
}

/// An extension block, with its place in the octets ahead of the payload.
#[derive(Debug)]
struct Extension {
	header: BlockHeader,
	content: Content,
	data: Span,
	span: Span,
}

impl Extension {
	/// Writes the block as it leaves this node: a hop count one higher, an age
	/// higher by `held`, and each other block as it is in `head`.
	fn write_departure(&self, writer: &mut Writer, head: &[u8], held: Duration) -> Result<(), BundleRefusal> {
		match self.content {
			Content::HopCount(hops) => {
				let hops = hops.step()?;
				self.header.write_block(writer, |data| hops.write(data));
			}
			Content::Age(stated) => {
				let age = saturating_millis(stated.saturating_add(held));
				self.header.write_block(writer, |data| data.unsigned(age));
			}
			Content::PreviousNode(_) | Content::Integrity { .. } | Content::Encrypted | Content::Opaque => {
				writer.encoded(self.span.of(head));
			}
		}

		Ok(())
	}
}

/// The extension blocks of a bundle, in their order.
///
/// Their numbers are unique and differ from the numbers of the primary and the
/// payload block, and each type of [`BlockType::SINGLE`] occurs once at most.
#[derive(Debug)]
pub(super) struct Extensions(Vec<Extension>);

impl Extensions {
	/// Reads up to `max` extension blocks, and opens the payload block after
	/// them.
	pub(super) fn read(reader: &mut Reader<'_>, max: usize) -> Result<(Self, OpenPayload), BundleRefusal> {
		let mut blocks = Vec::new();
		let payload = loop {
			if reader.at_break() {
				return Err(BundleRefusal::MissingPayload);
			}

			let start = reader.position();
			let block = OpenBlock::open(reader)?;
			let (header, len) = BlockHeader::read(reader)?;
			if header.block_type == BlockType::Payload {
				break OpenPayload { block, header, head: reader.span_from(start), len };
			}
			if blocks.len() >= max {
				return Err(BundleRefusal::TooManyBlocks);
			}

			let data = reader.take(len)?;
			block.close(reader, FIELDS, header.checksum)?;

			let span = reader.span_from(start);
			blocks.push(Extension { header, content: Content::Opaque, data, span });
		};
		if payload.header.number != PAYLOAD_NUMBER {
			return Err(BundleRefusal::PayloadNumber(payload.header.number));
		}

		let mut extensions = Self(blocks);
		let numbers = extensions.unique_numbers()?;
		extensions.check_types()?;
		extensions.read_content(reader, &numbers)?;
		Ok((extensions, payload))
	}

	/// The numbers of the blocks, in ascending order.
	fn numbers(&self) -> Vec<u64> {
		let mut numbers: Vec<u64> = self.0.iter().map(|block| block.header.number).collect();
		numbers.sort_unstable();
		numbers
	}

	/// The numbers of the blocks, in ascending order, when no two blocks of the
	/// bundle have one number.
	fn unique_numbers(&self) -> Result<Vec<u64>, BundleRefusal> {
		let numbers = self.numbers();
		let mut last = PAYLOAD_NUMBER;
		for number in &numbers {
			if *number <= last {
				return Err(BundleRefusal::DuplicateNumber(*number));
			}

			last = *number;
		}

		Ok(numbers)
	}

	fn check_types(&self) -> Result<(), BundleRefusal> {
		let occurs_twice = |single: &BlockType| self.of_type(*single).nth(1).is_some();
		match BlockType::SINGLE.into_iter().find(occurs_twice) {
			Some(block_type) => Err(BundleRefusal::DuplicateBlock(block_type)),
			None => Ok(()),
		}
	}

	/// Reads the content of each block that no Block Confidentiality Block
	/// encrypts. `numbers` holds the numbers of the blocks in ascending order.
	fn read_content(&mut self, reader: &Reader<'_>, numbers: &[u64]) -> Result<(), BundleRefusal> {
		let encrypted = self.encrypted(reader, numbers)?;
		for block in &mut self.0 {
			block.content = if encrypted.contains(&block.header.number) {
				Content::Encrypted
			} else {
				Content::read(block.header.block_type, reader.octets(block.data))?
			};
		}

		Ok(())
	}

	/// The members of `numbers` that a Block Confidentiality Block targets.
	///
	/// A list of targets can be as long as the bundle. The result holds the
	/// numbers of blocks alone, so the count of blocks bounds it.
	fn encrypted(&self, reader: &Reader<'_>, numbers: &[u64]) -> Result<BTreeSet<u64>, BundleRefusal> {
		let mut encrypted = BTreeSet::new();
		for block in self.of_type(BlockType::Confidentiality) {
			Content::each_target(reader.octets(block.data), |target| {
				if numbers.binary_search(&target).is_ok() {
					encrypted.insert(target);
				}
			})?;
		}

		Ok(encrypted)
	}

	fn of_type(&self, block_type: BlockType) -> impl Iterator<Item = &Extension> {
		self.0.iter().filter(move |block| block.header.block_type == block_type)
	}

	/// The age that a readable Bundle Age Block states.
	pub(super) fn age(&self) -> Option<Duration> {
		self.0.iter().find_map(|block| match block.content {
			Content::Age(age) => Some(age),
			_ => None,
		})
	}

	pub(super) fn hop_count(&self) -> Option<HopCount> {
		self.0.iter().find_map(|block| match block.content {
			Content::HopCount(hops) => Some(hops),
			_ => None,
		})
	}

	pub(super) fn previous_node(&self) -> Option<&NodeId> {
		self.0.iter().find_map(|block| match &block.content {
			Content::PreviousNode(node) => Some(node),
			_ => None,
		})
	}

	/// Whether the bundle has a Previous Node Block, which can be encrypted.
	pub(super) fn has_previous_node(&self) -> bool {
		self.of_type(BlockType::PreviousNode).next().is_some()
	}

	/// Whether a Block Integrity Block targets the primary block.
	///
	/// An encrypted one never does. Each of its targets is also a target of a
	/// Block Confidentiality Block, and none of those targets the primary block
	/// (RFC 9172 §3.8 and §3.9).
	pub(super) fn covers_primary(&self) -> bool {
		self.0
			.iter()
			.any(|block| matches!(block.content, Content::Integrity { covers_primary: true }))
	}

	/// Whether a block requests a report when a node cannot process it.
	pub(super) fn requests_report(&self) -> bool {
		self.0.iter().any(|block| block.header.flags.reports_unprocessable())
	}

	/// The lowest number that no block has.
	fn free_number(&self) -> u64 {
		let first = PAYLOAD_NUMBER.saturating_add(1);
		self.numbers().into_iter().fold(first, |free, number| {
			if number == free {
				free.saturating_add(1)
			} else {
				free
			}
		})
	}

	/// The number of the Previous Node Block that leaves this node. It is the
	/// number of the one that arrived, because each target of a security block
	/// names a block of the bundle (RFC 9172 §3.6).
	fn previous_number(&self) -> u64 {
		let arrived = self.of_type(BlockType::PreviousNode).next();
		arrived.map_or_else(|| self.free_number(), |block| block.header.number)
	}

	/// Writes the blocks as they leave a node: a Previous Node Block for
	/// `previous` in place of the one that arrived, and each other block as
	/// [`Extension::write_departure`] writes it.
	///
	/// `head` holds the octets that the blocks were read from.
	pub(super) fn write_departure(
		&self,
		writer: &mut Writer,
		head: &[u8],
		previous: Option<(&NodeId, Checksum)>,
		held: Duration,
	) -> Result<(), BundleRefusal> {
		if let Some((node, checksum)) = previous {
			let header = BlockHeader {
				block_type: BlockType::PreviousNode,
				number: self.previous_number(),
				flags: BlockFlags::default(),
				checksum: Some(checksum),
			};
			header.write_block(writer, |data| node.write(data));
		}

		let stays = |block: &&Extension| block.header.block_type != BlockType::PreviousNode;
		self.0
			.iter()
			.filter(stays)
			.try_for_each(|block| block.write_departure(writer, head, held))
	}

	/// Each block as a view over `head`, the octets that they were read from.
	pub(super) fn views<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = ExtensionBlock<'a>> {
		self.0
			.iter()
			.map(|block| ExtensionBlock { header: &block.header, data: block.data.of(head) })
	}
}

/// An extension block of a [`Bundle`](crate::bundle::Bundle).
#[derive(Clone, Copy, Debug)]
pub struct ExtensionBlock<'a> {
	header: &'a BlockHeader,
	data: &'a [u8],
}

impl<'a> ExtensionBlock<'a> {
	/// The type of the block.
	#[must_use]
	pub const fn block_type(&self) -> BlockType {
		self.header.block_type
	}

	/// The number of the block, which no other block of the bundle has.
	#[must_use]
	pub const fn number(&self) -> u64 {
		self.header.number
	}

	/// The processing control flags of the block.
	#[must_use]
	pub const fn flags(&self) -> BlockFlags {
		self.header.flags
	}

	/// The block-type-specific data, which is ciphertext when a Block
	/// Confidentiality Block targets the block.
	#[must_use]
	pub const fn data(&self) -> &'a [u8] {
		self.data
	}
}
