//! The canonical blocks of a bundle (RFC 9171 §4.3.2), and the extension blocks
//! that every node reads.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.4, §4.3.2, and §4.4: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.3.2>
//! - RFC 9172 §3.8, the flags of a confidentiality block:
//!   <https://datatracker.ietf.org/doc/html/rfc9172#section-3.8>

#[cfg(all(not(feature = "std"), feature = "bpsec"))]
use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(all(feature = "std", feature = "bpsec"))]
use std::collections::{BTreeMap, BTreeSet};

use core::num::NonZeroU8;
use core::time::Duration;

use crate::bundle::cbor::{Array, Reader, Span, Writer};
use crate::bundle::registry::registry;
use crate::bundle::security::{SecurityBody, SecurityOperation, SecurityService, Targets};
use crate::bundle::{BundleRefusal, Checksum, NodeId};
use crate::clock::saturating_millis;

/// The number of the primary block.
pub(super) const PRIMARY_NUMBER: u64 = 0;

/// The number of the payload block.
pub(super) const PAYLOAD_NUMBER: u64 = 1;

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

	/// Each flag of a known meaning.
	#[cfg(feature = "bpsec")]
	const ASSIGNED: u64 = Self::REPLICATE | Self::REPORT | Self::DELETE_BUNDLE | Self::DISCARD_BLOCK;

	/// The flags of a block that each fragment carries.
	#[cfg(feature = "bpsec")]
	pub(super) const REPLICATED: Self = Self(Self::REPLICATE);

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

	/// The canonical form of the type, the number, and the flags, one after the
	/// other, which a security operation covers (RFC 9172 §4).
	#[cfg(feature = "bpsec")]
	pub(super) fn canonical(&self) -> Vec<u8> {
		let mut writer = Writer::default();
		writer.unsigned(self.block_type.code());
		writer.unsigned(self.number);
		writer.unsigned(self.flags.0 & BlockFlags::ASSIGNED);
		writer.into_octets()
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

	/// The fields of the same block with a CRC of the kind `checksum`.
	pub(super) const fn with_checksum(self, checksum: Checksum) -> Self {
		Self { checksum: Some(checksum), ..self }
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
		self.write_data(writer, &data.into_octets());
	}

	/// Writes a whole block that holds `data`.
	fn write_data(&self, writer: &mut Writer, data: &[u8]) {
		let start = writer.position();
		self.write(writer, data.len());
		writer.encoded(data);
		if let Some(checksum) = self.checksum {
			let field = checksum.field([writer.since(start)]);
			writer.encoded(field);
		}
	}

	/// Writes a security block with the targets that `stays` accepts alone, or
	/// no block when it accepts none (RFC 9172 §5.1.1 and §5.1.2). `data` is
	/// the data that `body` was read from.
	fn write_security(&self, writer: &mut Writer, data: &[u8], body: &SecurityBody, stays: impl Fn(u64) -> bool) {
		if body.targets().any(&stays) {
			self.write_block(writer, |writer| body.write_with(writer, data, stays));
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

	pub(super) const fn header(&self) -> &BlockHeader {
		&self.header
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
	/// The body of a Block Integrity Block.
	Integrity(SecurityBody),
	/// The body of a Block Confidentiality Block.
	Confidentiality(SecurityBody),
	/// Data that a Block Confidentiality Block encrypts.
	Encrypted,
	/// The data of each other block type, which stays as octets.
	Opaque,
}

impl Content {
	/// Reads the data of a block that has no security service.
	fn read(block_type: BlockType, data: &[u8]) -> Result<Self, BundleRefusal> {
		let mut reader = Reader::new(data);
		let content = match block_type {
			BlockType::PreviousNode => Self::PreviousNode(NodeId::read(&mut reader)?),
			BlockType::BundleAge => Self::Age(Duration::from_millis(reader.unsigned()?)),
			BlockType::HopCount => Self::HopCount(HopCount::read(&mut reader)?),
			_ => return Ok(Self::Opaque),
		};

		reader.end()?;
		Ok(content)
	}

	/// The body of a security block that a node can read, with its service.
	const fn security(&self) -> Option<(SecurityService, &SecurityBody)> {
		match self {
			Self::Integrity(body) => Some((SecurityService::Integrity, body)),
			Self::Confidentiality(body) => Some((SecurityService::Confidentiality, body)),
			_ => None,
		}
	}
}

/// What one hop changes in the extension blocks of a bundle.
struct Hop {
	/// How long the node held the bundle.
	held: Duration,
	/// The numbers of the blocks that the hop writes again or removes.
	changed: Vec<u64>,
	/// The numbers of the ones that an integrity block covers.
	signed: Vec<u64>,
	/// The kind of the CRC that takes the place of a signature.
	checksum: Checksum,
}

impl Hop {
	/// The fields of the block `arrived` once the hop writes it again. Its
	/// signature leaves, so a block with no CRC takes one (RFC 9173 §3.8.2).
	fn header(&self, arrived: &BlockHeader) -> BlockHeader {
		if arrived.checksum.is_none() && self.signed.contains(&arrived.number) {
			arrived.with_checksum(self.checksum)
		} else {
			*arrived
		}
	}
}

/// The plaintext of each block that was encrypted, or `None` for a block that
/// this node cannot decrypt.
#[cfg(feature = "bpsec")]
#[derive(Default)]
pub(super) struct Plaintexts(BTreeMap<u64, Option<Vec<u8>>>);

#[cfg(feature = "bpsec")]
impl Plaintexts {
	pub(super) fn insert(&mut self, number: u64, plaintext: Option<Vec<u8>>) {
		self.0.insert(number, plaintext);
	}

	fn of(&self, number: u64) -> Revealed<'_> {
		match self.0.get(&number) {
			None => Revealed::Clear,
			Some(Some(data)) => Revealed::Plain(data),
			Some(None) => Revealed::Hidden,
		}
	}

	/// Whether the block `number` stays in the opened bundle.
	fn keeps(&self, number: u64) -> bool {
		!matches!(self.of(number), Revealed::Hidden)
	}
}

/// What an opening makes of a block.
#[cfg(feature = "bpsec")]
enum Revealed<'a> {
	/// The block was in the clear.
	Clear,
	/// The block was encrypted, and this is its plaintext.
	Plain(&'a [u8]),
	/// This node cannot decrypt the block, so it leaves the bundle (RFC 9172
	/// §5.1.1).
	Hidden,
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
	/// Reads the block as a Block Confidentiality Block, whose targets go to
	/// `targets`.
	fn read_confidentiality(&self, reader: &Reader<'_>, targets: &mut Targets) -> Result<Content, BundleRefusal> {
		let mut encrypts_payload = false;
		let body = SecurityBody::read(reader.octets(self.data), |target| {
			encrypts_payload |= target == PAYLOAD_NUMBER;
			targets.apply(SecurityService::Confidentiality, target)
		})?;

		let flags = self.header.flags;
		if flags.has(BlockFlags::DISCARD_BLOCK) || (encrypts_payload && !flags.is_replicated()) {
			return Err(BundleRefusal::ForbiddenBlockFlags(self.header.number));
		}

		Ok(Content::Confidentiality(body))
	}

	/// Reads the block as a Block Integrity Block, whose targets go to
	/// `targets`.
	fn read_integrity(&self, reader: &Reader<'_>, targets: &mut Targets) -> Result<Content, BundleRefusal> {
		let apply = |target| targets.apply(SecurityService::Integrity, target);
		Ok(Content::Integrity(SecurityBody::read(reader.octets(self.data), apply)?))
	}

	/// Whether a departure writes the block again or removes it.
	const fn is_of_one_hop(&self) -> bool {
		let is_previous_node = matches!(self.header.block_type, BlockType::PreviousNode);
		is_previous_node || matches!(self.content, Content::HopCount(_) | Content::Age(_))
	}

	/// Writes the block as it leaves this node after `hop`: a hop count one
	/// higher, an age higher by the time held, a security block with the
	/// targets that stay as they are, and each other block as it is in `head`.
	fn write_departure(&self, writer: &mut Writer, head: &[u8], hop: &Hop) -> Result<(), BundleRefusal> {
		match &self.content {
			Content::HopCount(hops) => {
				let hops = hops.step()?;
				hop.header(&self.header).write_block(writer, |data| hops.write(data));
			}
			Content::Age(stated) => {
				let age = saturating_millis(stated.saturating_add(hop.held));
				hop.header(&self.header).write_block(writer, |data| data.unsigned(age));
			}
			Content::Integrity(body) | Content::Confidentiality(body) => {
				let stays = |target| !hop.changed.contains(&target);
				if body.targets().all(stays) {
					writer.encoded(self.span.of(head));
				} else {
					self.header.write_security(writer, self.data.of(head), body, stays);
				}
			}
			Content::PreviousNode(_) | Content::Encrypted | Content::Opaque => {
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
		let targets = extensions.targets()?;
		extensions.check_types()?;
		extensions.read_content(reader, targets)?;
		Ok((extensions, payload))
	}

	/// The numbers of the blocks, in ascending order.
	fn numbers(&self) -> Vec<u64> {
		let mut numbers: Vec<u64> = self.0.iter().map(|block| block.header.number).collect();
		numbers.sort_unstable();
		numbers
	}

	fn check_types(&self) -> Result<(), BundleRefusal> {
		let occurs_twice = |single: &BlockType| self.of_type(*single).nth(1).is_some();
		match BlockType::SINGLE.into_iter().find(occurs_twice) {
			Some(block_type) => Err(BundleRefusal::DuplicateBlock(block_type)),
			None => Ok(()),
		}
	}

	/// Reads the content of each block that no Block Confidentiality Block
	/// encrypts.
	///
	/// The confidentiality blocks come first, because they decide which
	/// integrity blocks the node can read.
	fn read_content(&mut self, reader: &Reader<'_>, mut targets: Targets) -> Result<(), BundleRefusal> {
		for block in &mut self.0 {
			if block.header.block_type == BlockType::Confidentiality {
				block.content = block.read_confidentiality(reader, &mut targets)?;
			}
		}

		for block in &mut self.0 {
			block.content = match block.header.block_type {
				BlockType::Confidentiality => continue,
				_ if targets.is_encrypted(block.header.number) => Content::Encrypted,
				BlockType::Integrity => block.read_integrity(reader, &mut targets)?,
				block_type => Content::read(block_type, reader.octets(block.data))?,
			};
		}

		Ok(())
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

	/// The blocks that a security operation can target, with no operation yet.
	fn targets(&self) -> Result<Targets, BundleRefusal> {
		let headers = self.0.iter().map(|block| &block.header);
		Targets::new(headers.map(|header| (header.number, header.block_type)))
	}

	/// The body of each security block that a node can read, with its service.
	fn security(&self) -> impl Iterator<Item = (SecurityService, &SecurityBody)> {
		self.0.iter().filter_map(|block| block.content.security())
	}

	fn security_bodies(&self) -> impl Iterator<Item = &SecurityBody> {
		self.security().map(|(_, body)| body)
	}

	/// Whether the payload takes one more operation, of `service`, by the rules
	/// of [`Targets::apply`].
	#[cfg(feature = "bpsec")]
	pub(super) fn check_payload_operation(&self, service: SecurityService) -> Result<(), BundleRefusal> {
		let mut targets = self.targets()?;
		for (applied, body) in self.security() {
			body.targets().try_for_each(|number| targets.apply(applied, number))?;
		}

		targets.apply(service, PAYLOAD_NUMBER)
	}

	/// Whether a Block Integrity Block targets the primary block, which no
	/// Block Confidentiality Block can.
	///
	/// An encrypted one does not count. RFC 9172 §3.9 leaves the operation on a
	/// block that stays in the clear in a block that stays in the clear too.
	pub(super) fn covers_primary(&self) -> bool {
		self.security_bodies()
			.any(|body| body.targets().any(|target| target == PRIMARY_NUMBER))
	}

	/// Whether a security block names the LocalNode as the node that added it.
	pub(super) fn has_local_security_source(&self) -> bool {
		self.security_bodies().any(|body| body.source().is_local_node())
	}

	/// The security operations that a node can read, over `head`, the octets
	/// that the blocks were read from.
	pub(super) fn operations<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = SecurityOperation<'a>> {
		self.0.iter().flat_map(move |block| {
			let security = block.content.security().into_iter();
			let data = block.data.of(head);
			security.flat_map(move |(service, body)| SecurityOperation::all_of(&block.header, service, body, data))
		})
	}

	/// Whether a block requests a report when a node cannot process it.
	pub(super) fn requests_report(&self) -> bool {
		self.0.iter().any(|block| block.header.flags.reports_unprocessable())
	}

	/// The lowest number that no block has.
	pub(super) fn free_number(&self) -> u64 {
		let first = PAYLOAD_NUMBER.saturating_add(1);
		self.numbers().into_iter().fold(first, |free, number| {
			if number == free {
				free.saturating_add(1)
			} else {
				free
			}
		})
	}

	/// The number of the Previous Node Block that leaves this node, which is
	/// the number of the one that arrived.
	fn previous_number(&self) -> u64 {
		let arrived = self.of_type(BlockType::PreviousNode).next();
		arrived.map_or_else(|| self.free_number(), |block| block.header.number)
	}

	/// Writes the blocks as they leave a node: a Previous Node Block for
	/// `previous`, and each other block as [`Extension::write_departure`] does.
	///
	/// An operation on a block that this hop writes again covers the one that
	/// arrived. It leaves the bundle, and a CRC of the kind `checksum` takes
	/// its place. One in an encrypted block stays, because no node reads it
	/// here.
	pub(super) fn write_departure(
		&self,
		writer: &mut Writer,
		head: &[u8],
		previous: Option<&NodeId>,
		held: Duration,
		checksum: Checksum,
	) -> Result<(), BundleRefusal> {
		if let Some(node) = previous {
			let header = BlockHeader {
				block_type: BlockType::PreviousNode,
				number: self.previous_number(),
				flags: BlockFlags::default(),
				checksum: Some(checksum),
			};
			header.write_block(writer, |data| node.write(data));
		}

		let of_one_hop = self.0.iter().filter(|block| block.is_of_one_hop());
		let changed: Vec<u64> = of_one_hop.map(|block| block.header.number).collect();
		let targets = self.security_bodies().flat_map(SecurityBody::targets);
		let signed = targets.filter(|target| changed.contains(target)).collect();
		let hop = Hop { held, changed, signed, checksum };
		let stays = |block: &&Extension| block.header.block_type != BlockType::PreviousNode;
		self.0
			.iter()
			.filter(stays)
			.try_for_each(|block| block.write_departure(writer, head, &hop))
	}

	/// Writes the blocks of an opened bundle: no Block Confidentiality Block,
	/// and each encrypted block with its plaintext and a CRC of the kind
	/// `checksum` (RFC 9173 §4.8.2).
	///
	/// A block that `opened` does not keep leaves the bundle, with each
	/// security operation on it. `head` holds the octets that the blocks were
	/// read from.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::ForbiddenTarget`] -- no target of a decrypted integrity block was encrypted.
	/// - Each refusal of the body of a decrypted integrity block.
	#[cfg(feature = "bpsec")]
	pub(super) fn write_opened(
		&self,
		writer: &mut Writer,
		head: &[u8],
		opened: &Plaintexts,
		checksum: Checksum,
	) -> Result<(), BundleRefusal> {
		let (encrypting, others): (Vec<_>, Vec<_>) = self
			.0
			.iter()
			.partition(|block| matches!(block.content, Content::Confidentiality(_)));
		let bodies = encrypting.iter().filter_map(|block| block.content.security());
		let encrypted: BTreeSet<u64> = bodies.flat_map(|(_, body)| body.targets()).collect();

		let mut targets = self.targets()?;
		for block in others {
			let data = match opened.of(block.header.number) {
				Revealed::Plain(data) => data,
				Revealed::Hidden => continue,
				Revealed::Clear => {
					writer.encoded(block.span.of(head));
					continue;
				}
			};

			let header = block.header.with_checksum(checksum);
			if header.block_type == BlockType::Integrity {
				let mut covers_encrypted = false;
				let body = SecurityBody::read(data, |target| {
					covers_encrypted |= encrypted.contains(&target);
					targets.apply(SecurityService::Integrity, target)
				})?;
				if !covers_encrypted {
					return Err(BundleRefusal::ForbiddenTarget(header.number));
				}

				header.write_security(writer, data, &body, |target| opened.keeps(target));
			} else {
				header.write_data(writer, data);
			}
		}

		Ok(())
	}

	/// Each block as a view over `head`, the octets that they were read from.
	pub(super) fn views<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = ExtensionBlock<'a>> {
		self.0.iter().map(|block| ExtensionBlock {
			header: &block.header,
			data: block.data.of(head),
			is_encrypted: matches!(block.content, Content::Encrypted),
		})
	}
}

/// An extension block of a [`Bundle`](crate::bundle::Bundle).
#[derive(Clone, Copy, Debug)]
pub struct ExtensionBlock<'a> {
	pub(super) header: &'a BlockHeader,
	data: &'a [u8],
	is_encrypted: bool,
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

	/// The block-type-specific data, which is ciphertext when
	/// [`Self::is_encrypted`] says so.
	#[must_use]
	pub const fn data(&self) -> &'a [u8] {
		self.data
	}

	/// Whether a Block Confidentiality Block encrypts the data.
	#[must_use]
	pub const fn is_encrypted(&self) -> bool {
		self.is_encrypted
	}
}
