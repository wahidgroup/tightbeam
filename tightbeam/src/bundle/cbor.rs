//! The CBOR items of a bundle.
//!
//! RFC 9171 §4.1 takes the deterministic encoding of RFC 8949 §4.2.1, and
//! permits items of indefinite length. The byte strings of a bundle have a
//! definite length (RFC 9171 §4.2.2 and §4.3.2), so [`Reader`] accepts an
//! indefinite length for arrays and text strings alone. [`Writer`] writes each
//! item in one form.
//!
//! A security context defines the type of its values (RFC 9172 §3.10), so
//! [`Reader::item`] takes an item of any type.
//!
//! # Sources
//!
//! - RFC 9171 §4.1: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.1>
//! - RFC 8949 §3 and §4.2.1: <https://datatracker.ietf.org/doc/html/rfc8949#section-3>

#[cfg(not(feature = "std"))]
use alloc::{borrow::Cow, string::String, vec::Vec};
#[cfg(feature = "std")]
use std::borrow::Cow;

use core::str::from_utf8;

use crate::bundle::BundleRefusal;

/// The octet that opens a text string of indefinite length.
const OPEN_TEXT: u8 = 0x7f;

/// The octet that opens an array of indefinite length.
const OPEN_ARRAY: u8 = 0x9f;

/// The octet that ends an item of indefinite length.
const BREAK: u8 = 0xff;

/// The additional information of an item of indefinite length, and of a break.
const INDEFINITE: u8 = 31;

/// The most levels of a value whose type a security context defines. The signed
/// and encrypted messages of RFC 9052, the deepest such values, stay below it.
const MAX_DEPTH: u8 = 16;

const FALSE: u8 = 0xf4;
const TRUE: u8 = 0xf5;

/// The major type of an item (RFC 8949 §3.1), which is the top three bits of
/// its first octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[repr(u8)]
enum Major {
	Unsigned = 0x00,
	Negative = 0x20,
	Bytes = 0x40,
	Text = 0x60,
	Array = 0x80,
	Map = 0xa0,
	Tag = 0xc0,
	Simple = 0xe0,
}

impl Major {
	/// The major type of the item that starts with `initial`.
	const fn of(initial: u8) -> Self {
		match initial >> 5 {
			0 => Self::Unsigned,
			1 => Self::Negative,
			2 => Self::Bytes,
			3 => Self::Text,
			4 => Self::Array,
			5 => Self::Map,
			6 => Self::Tag,
			_ => Self::Simple,
		}
	}

	/// Whether an item of this type can have an indefinite length.
	const fn can_be_indefinite(self) -> bool {
		matches!(self, Self::Bytes | Self::Text | Self::Array | Self::Map)
	}
}

/// The head of an item of definite length: its major type and its argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Head {
	major: Major,
	argument: u64,
}

impl Head {
	/// The length of the longest head.
	const MAX_LEN: usize = 9;

	/// The head that starts `octets`, and the octets after it.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::Truncated`] -- `octets` end inside the head.
	/// - [`BundleRefusal::ReservedHead`] -- the head has a reserved value or an indefinite length.
	/// - [`BundleRefusal::NotShortest`] -- a shorter head holds the argument.
	fn decode(octets: &[u8]) -> Result<(Self, &[u8]), BundleRefusal> {
		let (&initial, rest) = octets.split_first().ok_or(BundleRefusal::Truncated)?;
		let additional = initial & 0x1f;
		let (argument, least, rest) = match additional {
			0..=23 => (u64::from(additional), 0, rest),
			24 => {
				let (octets, rest) = rest.split_first_chunk().ok_or(BundleRefusal::Truncated)?;
				(u64::from(u8::from_be_bytes(*octets)), 24, rest)
			}
			25 => {
				let (octets, rest) = rest.split_first_chunk().ok_or(BundleRefusal::Truncated)?;
				(u64::from(u16::from_be_bytes(*octets)), 0x100, rest)
			}
			26 => {
				let (octets, rest) = rest.split_first_chunk().ok_or(BundleRefusal::Truncated)?;
				(u64::from(u32::from_be_bytes(*octets)), 0x1_0000, rest)
			}
			27 => {
				let (octets, rest) = rest.split_first_chunk().ok_or(BundleRefusal::Truncated)?;
				(u64::from_be_bytes(*octets), 0x1_0000_0000, rest)
			}
			_ => return Err(BundleRefusal::ReservedHead),
		};
		if argument < least {
			return Err(BundleRefusal::NotShortest);
		}

		Ok((Self { major: Major::of(initial), argument }, rest))
	}

	/// The shortest form of the head: a buffer, and the count of octets that
	/// the head fills in it.
	const fn encode(self) -> ([u8; Self::MAX_LEN], usize) {
		let major = self.major as u8;
		let [a, b, c, d, e, f, g, h] = self.argument.to_be_bytes();
		match self.argument {
			0..=23 => ([major | h, 0, 0, 0, 0, 0, 0, 0, 0], 1),
			24..=0xff => ([major | 24, h, 0, 0, 0, 0, 0, 0, 0], 2),
			0x100..=0xffff => ([major | 25, g, h, 0, 0, 0, 0, 0, 0], 3),
			0x1_0000..=0xffff_ffff => ([major | 26, e, f, g, h, 0, 0, 0, 0], 5),
			_ => ([major | 27, a, b, c, d, e, f, g, h], 9),
		}
	}
}

/// An array that a [`Reader`] has opened: its declared count of items, or
/// `None` when a break ends it.
#[derive(Debug)]
#[must_use]
pub(super) struct Array(Option<u64>);

/// The place of some octets in the buffer that a [`Reader`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Span {
	start: usize,
	end: usize,
}

impl Span {
	/// The octets of `whole` before the span, in it, and after it.
	///
	/// `whole` is the buffer of the reader that made the span, or a prefix of
	/// that buffer which holds the span. No input reaches the defaults below.
	pub(super) fn split(self, whole: &[u8]) -> [&[u8]; 3] {
		let (before, rest) = whole.split_at_checked(self.start).unwrap_or_default();
		let len = self.end.saturating_sub(self.start);
		let (octets, after) = rest.split_at_checked(len).unwrap_or_default();
		[before, octets, after]
	}

	/// The octets of `whole` that the span covers, as [`Self::split`] finds
	/// them.
	pub(super) fn of(self, whole: &[u8]) -> &[u8] {
		let [_, octets, _] = self.split(whole);
		octets
	}

	/// The span of each octet of `whole`.
	pub(super) fn whole(whole: &[u8]) -> Self {
		Self { start: 0, end: whole.len() }
	}

	/// The first `len` octets of the span, or the whole span when it is
	/// shorter.
	#[cfg(feature = "bpsec")]
	pub(super) fn first(self, len: usize) -> Self {
		Self { start: self.start, end: self.start.saturating_add(len).min(self.end) }
	}

	/// The octets of `whole` before the span, and the ones in it, as
	/// [`Self::split`] finds them.
	#[cfg(feature = "bpsec")]
	pub(super) fn split_mut(self, whole: &mut [u8]) -> (&[u8], &mut [u8]) {
		let (before, rest) = whole.split_at_mut_checked(self.start).unwrap_or_default();
		let len = self.end.saturating_sub(self.start);
		let (octets, _) = rest.split_at_mut_checked(len).unwrap_or_default();
		(before, octets)
	}
}

/// Reads items in order from octets that it borrows.
#[derive(Debug)]
pub(super) struct Reader<'a> {
	whole: &'a [u8],
	rest: &'a [u8],
}

impl<'a> Reader<'a> {
	/// A reader at the first of `octets`.
	pub(super) fn new(octets: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
		let whole = octets.as_ref();
		Self { whole, rest: whole }
	}

	/// The count of octets before the next item.
	pub(super) fn position(&self) -> usize {
		self.whole.len().saturating_sub(self.rest.len())
	}

	/// The span from `start`, an earlier [`Self::position`], to the next item.
	pub(super) fn span_from(&self, start: usize) -> Span {
		Span { start, end: self.position() }
	}

	/// The octets that `span` covers.
	pub(super) fn octets(&self, span: Span) -> &'a [u8] {
		span.of(self.whole)
	}

	/// Ends the read, or refuses when octets are left.
	pub(super) fn end(self) -> Result<(), BundleRefusal> {
		if !self.rest.is_empty() {
			return Err(BundleRefusal::TrailingOctets);
		}

		Ok(())
	}

	/// Whether the next octet is a break.
	pub(super) fn at_break(&self) -> bool {
		self.rest.first() == Some(&BREAK)
	}

	/// Whether the next item is a text string.
	pub(super) fn at_text(&self) -> bool {
		self.at(Major::Text)
	}

	fn at(&self, major: Major) -> bool {
		self.rest.first().is_some_and(|initial| Major::of(*initial) == major)
	}

	/// Takes the next octet when it equals `octet`.
	fn take_if(&mut self, octet: u8) -> bool {
		let Some(rest) = self.rest.strip_prefix(&[octet]) else {
			return false;
		};

		self.rest = rest;
		true
	}

	/// Takes the next `len` octets, and returns the span that they cover.
	pub(super) fn take(&mut self, len: usize) -> Result<Span, BundleRefusal> {
		let start = self.position();
		let (_, rest) = self.rest.split_at_checked(len).ok_or(BundleRefusal::Truncated)?;

		self.rest = rest;
		Ok(self.span_from(start))
	}

	/// The argument of the next head, which has the major type `major`.
	fn argument(&mut self, major: Major) -> Result<u64, BundleRefusal> {
		let (head, rest) = Head::decode(self.rest)?;
		if head.major != major {
			return Err(BundleRefusal::UnexpectedItem);
		}

		self.rest = rest;
		Ok(head.argument)
	}

	/// The length that the next head of type `major` states. A length past the
	/// address space reads as `usize::MAX`, which no octets reach.
	fn length(&mut self, major: Major) -> Result<usize, BundleRefusal> {
		let length = self.argument(major)?;
		Ok(usize::try_from(length).unwrap_or(usize::MAX))
	}

	/// The next item, an unsigned integer.
	pub(super) fn unsigned(&mut self) -> Result<u64, BundleRefusal> {
		self.argument(Major::Unsigned)
	}

	/// The next item, a signed integer of 16 bits.
	pub(super) fn signed(&mut self) -> Result<i16, BundleRefusal> {
		let (head, rest) = Head::decode(self.rest)?;
		let argument = i16::try_from(head.argument).map_err(|_| BundleRefusal::UnexpectedItem)?;
		let value = match head.major {
			Major::Unsigned => argument,
			// The argument `n` of a negative integer states `-1 - n`.
			Major::Negative => !argument,
			_ => return Err(BundleRefusal::UnexpectedItem),
		};

		self.rest = rest;
		Ok(value)
	}

	/// The next item, a Boolean.
	pub(super) fn boolean(&mut self) -> Result<bool, BundleRefusal> {
		if self.rest.is_empty() {
			return Err(BundleRefusal::Truncated);
		}
		if self.take_if(TRUE) {
			return Ok(true);
		}
		if self.take_if(FALSE) {
			return Ok(false);
		}

		Err(BundleRefusal::UnexpectedItem)
	}

	/// The length of the next item, a byte string. The reader then stands at
	/// the first octet of the string.
	pub(super) fn byte_head(&mut self) -> Result<usize, BundleRefusal> {
		self.length(Major::Bytes)
	}

	/// The next item, a byte string.
	pub(super) fn bytes(&mut self) -> Result<&'a [u8], BundleRefusal> {
		let len = self.byte_head()?;
		let content = self.take(len)?;
		Ok(self.octets(content))
	}

	/// The next item, a text string. A string of indefinite length is the
	/// chunks that it holds, joined.
	pub(super) fn text(&mut self) -> Result<Cow<'a, str>, BundleRefusal> {
		if !self.take_if(OPEN_TEXT) {
			return Ok(Cow::Borrowed(self.text_chunk()?));
		}

		let mut joined = String::new();
		while !self.take_if(BREAK) {
			joined.push_str(self.text_chunk()?);
		}

		Ok(Cow::Owned(joined))
	}

	/// The next item, a text string of definite length.
	fn text_chunk(&mut self) -> Result<&'a str, BundleRefusal> {
		let len = self.length(Major::Text)?;
		let span = self.take(len)?;
		from_utf8(self.octets(span)).map_err(|_| BundleRefusal::UnexpectedItem)
	}

	/// Opens the next item, an array.
	pub(super) fn array(&mut self) -> Result<Array, BundleRefusal> {
		if self.take_if(OPEN_ARRAY) {
			return Ok(Array(None));
		}

		Ok(Array(Some(self.argument(Major::Array)?)))
	}

	/// Whether `array` holds an item after the first `read` items.
	pub(super) fn has_more(&self, array: &Array, read: u64) -> bool {
		array.0.map_or(!self.at_break(), |declared| read < declared)
	}

	/// Closes `array` after `read` items, or refuses when it holds another
	/// count.
	pub(super) fn close(&mut self, array: Array, read: u64) -> Result<(), BundleRefusal> {
		let closed = match array.0 {
			Some(declared) => declared == read,
			None => self.take_if(BREAK),
		};
		if !closed {
			return Err(BundleRefusal::ItemCount);
		}

		Ok(())
	}

	/// The next item, an array of `count` items that `read` takes.
	pub(super) fn array_of<T>(
		&mut self,
		count: u64,
		read: impl FnOnce(&mut Self) -> Result<T, BundleRefusal>,
	) -> Result<T, BundleRefusal> {
		let array = self.array()?;
		let items = read(self)?;
		self.close(array, count)?;
		Ok(items)
	}

	/// Takes the next item, which can have any type, and returns the span that
	/// it covers.
	pub(super) fn item(&mut self) -> Result<Span, BundleRefusal> {
		let start = self.position();
		self.skip(MAX_DEPTH)?;
		Ok(self.span_from(start))
	}

	/// Skips the next item, which has `depth` levels at most.
	fn skip(&mut self, depth: u8) -> Result<(), BundleRefusal> {
		let depth = depth.checked_sub(1).ok_or(BundleRefusal::TooDeep)?;
		let initial = *self.rest.first().ok_or(BundleRefusal::Truncated)?;
		let major = Major::of(initial);
		let additional = initial & 0x1f;
		if major == Major::Simple {
			return self.skip_simple(additional);
		}
		if additional == INDEFINITE && major.can_be_indefinite() {
			return self.skip_indefinite(major, depth);
		}

		if matches!(major, Major::Bytes | Major::Text) {
			return self.skip_string(major);
		}

		let argument = self.argument(major)?;
		match major {
			// Each item has one octet or more, so the octets bound each loop.
			Major::Array => (0..argument).try_for_each(|_| self.skip(depth)),
			Major::Map => (0..argument).try_for_each(|_| self.skip_pair(depth)),
			Major::Tag => self.skip(depth),
			_ => Ok(()),
		}
	}

	/// Skips a string of definite length and of the type `major`.
	fn skip_string(&mut self, major: Major) -> Result<(), BundleRefusal> {
		let len = self.length(major)?;
		self.take(len)?;
		Ok(())
	}

	/// Skips a key and a value of a map.
	fn skip_pair(&mut self, depth: u8) -> Result<(), BundleRefusal> {
		self.skip(depth)?;
		self.skip(depth)
	}

	/// Skips a simple value or a floating-point number (RFC 8949 §3.3). A
	/// number passes at each width, and its security context judges the width.
	fn skip_simple(&mut self, additional: u8) -> Result<(), BundleRefusal> {
		let len = match additional {
			0..=23 => 1,
			24 => 2,
			25 => 3,
			26 => 5,
			27 => 9,
			_ => return Err(BundleRefusal::ReservedHead),
		};
		let span = self.take(len)?;
		if matches!(self.octets(span), [_, 0..=31]) {
			return Err(BundleRefusal::NotShortest);
		}

		Ok(())
	}

	/// Skips an item of indefinite length up to its break.
	fn skip_indefinite(&mut self, major: Major, depth: u8) -> Result<(), BundleRefusal> {
		self.take(1)?;
		while !self.take_if(BREAK) {
			match major {
				Major::Array => self.skip(depth)?,
				Major::Map => self.skip_pair(depth)?,
				_ => self.skip_string(major)?,
			}
		}

		Ok(())
	}

	/// Copies the next item to `writer` with each length definite, which is the
	/// deterministic encoding of its values (RFC 8949 §4.2.1).
	///
	/// The item is a primary block that this module read before, so it holds
	/// arrays, strings, and unsigned integers alone, and few levels.
	#[cfg(feature = "bpsec")]
	pub(super) fn copy_definite(&mut self, writer: &mut Writer) -> Result<(), BundleRefusal> {
		if self.at(Major::Array) {
			let array = self.array()?;
			let mut items = Writer::default();
			let mut count = 0u64;
			while self.has_more(&array, count) {
				self.copy_definite(&mut items)?;
				count = count.saturating_add(1);
			}

			self.close(array, count)?;
			writer.array(count);
			writer.encoded(items.into_octets());
			return Ok(());
		}
		if self.at(Major::Text) {
			writer.text([&self.text()?]);
			return Ok(());
		}
		if self.at(Major::Bytes) {
			let content = self.bytes()?;
			writer.byte_head(content.len());
			writer.encoded(content);
			return Ok(());
		}

		writer.unsigned(self.unsigned()?);
		Ok(())
	}

	/// Opens the array of a bundle, which has an indefinite length.
	pub(super) fn open_bundle(&mut self) -> Result<(), BundleRefusal> {
		if !self.take_if(OPEN_ARRAY) {
			return Err(BundleRefusal::NotABundle);
		}

		Ok(())
	}

	/// Closes the array of a bundle after its payload block, and ends the read.
	pub(super) fn close_bundle(mut self) -> Result<(), BundleRefusal> {
		if self.rest.is_empty() {
			return Err(BundleRefusal::Truncated);
		}
		if !self.take_if(BREAK) {
			return Err(BundleRefusal::PayloadNotLast);
		}

		self.end()
	}
}

/// Writes items in order.
#[derive(Debug, Default)]
pub(super) struct Writer(Vec<u8>);

impl Writer {
	/// The octets that it wrote.
	pub(super) fn into_octets(self) -> Vec<u8> {
		self.0
	}

	/// The count of octets that it wrote.
	pub(super) fn position(&self) -> usize {
		self.0.len()
	}

	/// The octets that it wrote from `start`, an earlier [`Self::position`].
	pub(super) fn since(&self, start: usize) -> &[u8] {
		self.0.get(start..).unwrap_or_default()
	}

	fn head(&mut self, major: Major, argument: u64) {
		let (octets, len) = Head { major, argument }.encode();
		self.0.extend(octets.into_iter().take(len));
	}

	/// Writes octets that are already encoded.
	pub(super) fn encoded(&mut self, octets: impl AsRef<[u8]>) {
		self.0.extend_from_slice(octets.as_ref());
	}

	/// Writes an unsigned integer.
	pub(super) fn unsigned(&mut self, value: u64) {
		self.head(Major::Unsigned, value);
	}

	/// Writes a signed integer of 16 bits.
	#[cfg(feature = "bpsec")]
	pub(super) fn signed(&mut self, value: i16) {
		if value < 0 {
			self.head(Major::Negative, u64::from((!value).unsigned_abs()));
		} else {
			self.head(Major::Unsigned, u64::from(value.unsigned_abs()));
		}
	}

	/// Writes a Boolean.
	pub(super) fn boolean(&mut self, value: bool) {
		let octet = if value {
			TRUE
		} else {
			FALSE
		};
		self.0.push(octet);
	}

	/// Writes the head of a byte string of `len` octets, which the caller puts
	/// after it.
	pub(super) fn byte_head(&mut self, len: usize) {
		self.head(Major::Bytes, len as u64);
	}

	/// Writes one text string, which is `parts` joined.
	pub(super) fn text<const N: usize>(&mut self, parts: [&str; N]) {
		let len: usize = parts.iter().map(|part| part.len()).sum();
		self.head(Major::Text, len as u64);
		parts.into_iter().for_each(|part| self.encoded(part));
	}

	/// Opens an array of `count` items.
	pub(super) fn array(&mut self, count: u64) {
		self.head(Major::Array, count);
	}

	/// Opens the array of a bundle, which has an indefinite length.
	pub(super) fn open_bundle(&mut self) {
		self.0.push(OPEN_ARRAY);
	}

	/// Closes the array of a bundle.
	pub(super) fn close_bundle(&mut self) {
		self.0.push(BREAK);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;
	use crate::testing::vectors::unhex;

	/// The items of `octets`, read as unsigned integers from one array.
	fn unsigned_items(octets: &[u8]) -> Result<Vec<u64>, BundleRefusal> {
		let mut reader = Reader::new(octets);
		let array = reader.array()?;
		let mut items = Vec::new();
		while reader.has_more(&array, items.len() as u64) {
			items.push(reader.unsigned()?);
		}

		reader.close(array, items.len() as u64)?;
		reader.end()?;
		Ok(items)
	}

	// The integers of RFC 8949 Appendix A, each in its one encoding.
	tb_cases! {
		fn a_published_integer_has_one_encoding((value, encoding): (u64, &str)) -> Result<(), BundleRefusal> {
			let octets = unhex(encoding);
			let mut writer = Writer::default();
			writer.unsigned(value);

			assert_eq!(Reader::new(&octets).unsigned()?, value);
			assert_eq!(writer.into_octets(), octets);
			Ok(())
		}
		cases {
			zero => (0, "00"),
			the_last_direct_value => (23, "17"),
			the_first_one_octet_value => (24, "1818"),
			one_hundred => (100, "1864"),
			one_thousand => (1_000, "1903e8"),
			one_million => (1_000_000, "1a000f4240"),
			a_million_millions => (1_000_000_000_000, "1b000000e8d4a51000"),
			the_largest => (u64::MAX, "1bffffffffffffffff"),
		}
	}

	// The examples of RFC 8949 Appendix A, one of each major type.
	tb_cases! {
		fn a_head_gives_its_major_type((encoding, major, argument): (&str, Major, u64)) -> Result<(), BundleRefusal> {
			let octets = unhex(encoding);

			let (head, _) = Head::decode(&octets)?;

			assert_eq!(head, Head { major, argument });
			Ok(())
		}
		cases {
			of_an_unsigned_integer => ("0a", Major::Unsigned, 10),
			of_a_negative_integer => ("3863", Major::Negative, 99),
			of_a_byte_string => ("4401020304", Major::Bytes, 4),
			of_a_text_string => ("6161", Major::Text, 1),
			of_an_array => ("83010203", Major::Array, 3),
			of_a_map => ("a201020304", Major::Map, 2),
			of_a_tag => ("d74401020304", Major::Tag, 23),
			of_a_simple_value => ("f5", Major::Simple, 21),
		}
	}

	tb_cases! {
		fn a_head_outside_the_deterministic_form_is_refused((encoding, refusal): (&str, BundleRefusal)) {
			let octets = unhex(encoding);
			let read = Reader::new(&octets).unsigned();
			assert_eq!(read, Err(refusal));
		}
		cases {
			nothing => ("", BundleRefusal::Truncated),
			half_an_argument => ("19ff", BundleRefusal::Truncated),
			a_long_one_octet_value => ("1817", BundleRefusal::NotShortest),
			a_long_two_octet_value => ("1900ff", BundleRefusal::NotShortest),
			a_long_four_octet_value => ("1a0000ffff", BundleRefusal::NotShortest),
			a_long_eight_octet_value => ("1b00000000ffffffff", BundleRefusal::NotShortest),
			the_first_reserved_value => ("1c", BundleRefusal::ReservedHead),
			the_last_reserved_value => ("1e", BundleRefusal::ReservedHead),
			a_break => ("ff", BundleRefusal::ReservedHead),
			a_negative_integer => ("20", BundleRefusal::UnexpectedItem),
			a_tag => ("d81845", BundleRefusal::UnexpectedItem),
		}
	}

	tb_cases! {
		fn an_array_holds_its_items((encoding, items): (&str, Result<Vec<u64>, BundleRefusal>)) {
			let octets = unhex(encoding);
			assert_eq!(unsigned_items(&octets), items);
		}
		cases {
			of_definite_length => ("83010203", Ok(vec![1, 2, 3])),
			of_indefinite_length => ("9f010203ff", Ok(vec![1, 2, 3])),
			with_no_item => ("80", Ok(vec![])),
			with_an_item_missing => ("830102", Err(BundleRefusal::Truncated)),
			with_no_break => ("9f0102", Err(BundleRefusal::Truncated)),
			with_octets_after_it => ("810100", Err(BundleRefusal::TrailingOctets)),
			with_a_long_count => ("980101", Err(BundleRefusal::NotShortest)),
		}
	}

	tb_cases! {
		fn an_array_with_another_count_is_refused(encoding: &str) {
			let octets = unhex(encoding);
			let read = Reader::new(&octets).array_of(2, |reader| {
				reader.unsigned()?;
				reader.unsigned()
			});
			assert_eq!(read, Err(BundleRefusal::ItemCount));
		}
		cases {
			of_definite_length => "83010203",
			of_indefinite_length => "9f010203ff",
		}
	}

	tb_cases! {
		fn a_text_string_reads((encoding, text): (&str, Result<&str, BundleRefusal>)) {
			let octets = unhex(encoding);
			let read = Reader::new(&octets).text();
			assert_eq!(read.as_deref(), text.as_deref());
		}
		cases {
			of_definite_length => ("6449455446", Ok("IETF")),
			of_two_chunks => ("7f624945625446ff", Ok("IETF")),
			with_a_byte_string_chunk => ("7f4149ff", Err(BundleRefusal::UnexpectedItem)),
			with_a_chunk_of_indefinite_length => ("7f7f6100ffff", Err(BundleRefusal::ReservedHead)),
			with_no_break => ("7f6149", Err(BundleRefusal::Truncated)),
			that_is_no_utf_8 => ("61ff", Err(BundleRefusal::UnexpectedItem)),
		}
	}

	tb_cases! {
		fn a_byte_string_covers_its_octets((encoding, covered): (&str, Result<[&[u8]; 3], BundleRefusal>)) {
			let octets = unhex(encoding);
			let mut reader = Reader::new(&octets);

			let span = reader.byte_head().and_then(|len| reader.take(len));
			assert_eq!(span.map(|span| span.split(&octets)), covered);
		}
		cases {
			of_definite_length => ("440102030405", Ok([&[0x44], &[1, 2, 3, 4], &[5]])),
			of_indefinite_length => ("5f4101ff", Err(BundleRefusal::ReservedHead)),
			longer_than_the_octets => ("440102", Err(BundleRefusal::Truncated)),
			longer_than_the_address_space => ("5bffffffffffffffff", Err(BundleRefusal::Truncated)),
		}
	}

	tb_cases! {
		fn a_boolean_reads((encoding, value): (&str, Result<bool, BundleRefusal>)) {
			let octets = unhex(encoding);
			assert_eq!(Reader::new(&octets).boolean(), value);
		}
		cases {
			of_false => ("f4", Ok(false)),
			of_true => ("f5", Ok(true)),
			of_the_integer_one => ("01", Err(BundleRefusal::UnexpectedItem)),
			of_nothing => ("", Err(BundleRefusal::Truncated)),
		}
	}

	tb_cases! {
		fn a_signed_integer_reads((encoding, value): (&str, Result<i16, BundleRefusal>)) {
			let octets = unhex(encoding);
			assert_eq!(Reader::new(&octets).signed(), value);
		}
		cases {
			of_zero => ("00", Ok(0)),
			of_minus_one => ("20", Ok(-1)),
			of_the_greatest_value => ("197fff", Ok(i16::MAX)),
			of_the_least_value => ("397fff", Ok(i16::MIN)),
			past_the_greatest_value => ("198000", Err(BundleRefusal::UnexpectedItem)),
			past_the_least_value => ("398000", Err(BundleRefusal::UnexpectedItem)),
			of_a_byte_string => ("40", Err(BundleRefusal::UnexpectedItem)),
			of_nothing => ("", Err(BundleRefusal::Truncated)),
		}
	}

	#[cfg(feature = "bpsec")]
	tb_cases! {
		fn a_signed_integer_has_one_encoding((value, encoding): (i16, &str)) {
			let mut writer = Writer::default();
			writer.signed(value);
			assert_eq!(writer.into_octets(), unhex(encoding));
		}
		cases {
			of_zero => (0, "00"),
			of_minus_one => (-1, "20"),
			of_minus_25 => (-25, "3818"),
			of_the_greatest_value => (i16::MAX, "197fff"),
			of_the_least_value => (i16::MIN, "397fff"),
		}
	}

	// The examples of RFC 8949 Appendix A, with an octet of the next item after
	// each one.
	tb_cases! {
		fn an_item_of_any_type_covers_its_octets(encoding: &str) -> Result<(), BundleRefusal> {
			let item = unhex(encoding);
			let octets = [&item[..], &[0x00]].concat();
			let mut reader = Reader::new(&octets);

			let span = reader.item()?;
			assert_eq!(reader.octets(span), item);
			Ok(())
		}
		cases {
			of_an_unsigned_integer => "1bffffffffffffffff",
			of_a_negative_integer => "3903e7",
			of_a_byte_string => "4401020304",
			of_a_text_string => "6449455446",
			of_an_empty_array => "80",
			of_nested_arrays => "8301820203820405",
			of_a_map => "a26161016162820203",
			of_a_tag => "c11a514b67b0",
			of_a_boolean => "f4",
			of_the_first_simple_value_of_two_octets => "f820",
			of_the_last_simple_value_of_two_octets => "f8ff",
			of_a_float_of_16_bits => "f97e00",
			of_a_float_of_32_bits => "fa47c35000",
			of_a_float_of_64_bits => "fb3ff199999999999a",
			of_a_byte_string_of_chunks => "5f42010243030405ff",
			of_a_text_string_of_chunks => "7f657374726561646d696e67ff",
			of_nested_arrays_of_indefinite_length => "9f018202039f0405ffff",
			of_a_map_of_indefinite_length => "bf61610161629f0203ffff",
		}
	}

	tb_cases! {
		fn an_item_outside_the_format_is_refused((encoding, refusal): (&str, BundleRefusal)) {
			let octets = unhex(encoding);
			assert_eq!(Reader::new(&octets).item(), Err(refusal));
		}
		cases {
			of_no_octets => ("", BundleRefusal::Truncated),
			of_a_string_that_ends_early => ("4201", BundleRefusal::Truncated),
			of_an_array_with_an_item_missing => ("8201", BundleRefusal::Truncated),
			of_an_array_past_the_octets => ("9bffffffffffffffff01", BundleRefusal::Truncated),
			of_a_map_with_a_value_missing => ("a101", BundleRefusal::Truncated),
			of_a_tag_of_nothing => ("c1", BundleRefusal::Truncated),
			of_a_float_that_ends_early => ("f97e", BundleRefusal::Truncated),
			of_an_open_array_with_no_break => ("9f01", BundleRefusal::Truncated),
			of_an_open_string_with_no_break => ("5f4101", BundleRefusal::Truncated),
			of_an_open_map_with_a_value_missing => ("bf01ff", BundleRefusal::ReservedHead),
			of_a_break => ("ff", BundleRefusal::ReservedHead),
			of_a_reserved_simple_value => ("fc", BundleRefusal::ReservedHead),
			of_an_integer_of_indefinite_length => ("1f", BundleRefusal::ReservedHead),
			of_a_tag_of_indefinite_length => ("df00ff", BundleRefusal::ReservedHead),
			of_an_open_chunk => ("5f5f4101ffff", BundleRefusal::ReservedHead),
			of_a_chunk_of_another_type => ("5f6161ff", BundleRefusal::UnexpectedItem),
			of_a_long_count => ("980101", BundleRefusal::NotShortest),
			of_a_long_simple_value => ("f81f", BundleRefusal::NotShortest),
		}
	}

	/// A zero inside `levels - 1` items, each written as `open` and `close`.
	fn nested((open, close): (&str, &str), levels: usize) -> Vec<u8> {
		let around = levels.saturating_sub(1);
		unhex(&[&open.repeat(around), "00", &close.repeat(around)].concat())
	}

	tb_cases! {
		fn an_item_has_16_levels_at_most(around: (&str, &str)) {
			let deepest = nested(around, 16);
			assert_eq!(Reader::new(&deepest).item(), Ok(Span::whole(&deepest)));
			assert_eq!(Reader::new(&nested(around, 17)).item(), Err(BundleRefusal::TooDeep));
		}
		cases {
			of_arrays => ("81", ""),
			of_arrays_of_indefinite_length => ("9f", "ff"),
			of_maps => ("a100", ""),
			of_maps_of_indefinite_length => ("bf00", "ff"),
			of_tags => ("c1", ""),
		}
	}

	#[cfg(feature = "bpsec")]
	tb_cases! {
		fn a_copy_has_each_length_definite((encoding, copy): (&str, &str)) -> Result<(), BundleRefusal> {
			let octets = unhex(encoding);
			let mut writer = Writer::default();
			Reader::new(&octets).copy_definite(&mut writer)?;
			assert_eq!(writer.into_octets(), unhex(copy));
			Ok(())
		}
		cases {
			of_an_array => ("9f010203ff", "83010203"),
			of_nested_arrays => ("829f01ff9f41ff9fffff", "8281018241ff80"),
			of_a_text_string_of_chunks => ("7f624945625446ff", "6449455446"),
			of_definite_items => ("83018202036449455446", "83018202036449455446"),
		}
	}
}

/// Code proofs of the heads, which `cargo kani` runs. Each harness names the
/// bound of the input that it builds.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The rule: a head that `decode` accepts from up to the longest head is
	/// the head that `encode` writes.
	fn an_accepted_head_is_the_shortest_one(decode: impl Fn(&[u8]) -> Result<(Head, &[u8]), BundleRefusal>) {
		let octets: [u8; Head::MAX_LEN] = kani::any();
		let count: usize = kani::any_where(|count: &usize| *count <= Head::MAX_LEN);
		let Some(octets) = octets.get(..count) else {
			return;
		};

		let decoded = decode(octets);

		kani::cover!(decoded == Err(BundleRefusal::Truncated), "a head with octets missing");
		kani::cover!(decoded == Err(BundleRefusal::ReservedHead), "a reserved head");
		kani::cover!(decoded.is_ok_and(|(_, rest)| rest.is_empty()), "a head that fills the octets");
		kani::cover!(
			decoded.is_ok_and(|(head, _)| head.argument > u64::from(u32::MAX)),
			"a head of the longest form"
		);

		let Ok((head, rest)) = decoded else {
			return;
		};
		let (encoding, len) = head.encode();
		assert!(count == len + rest.len());
		assert!(octets.get(..len) == encoding.get(..len));
	}

	/// Each head of up to nine octets that decodes is in its one encoding.
	#[kani::proof]
	#[kani::unwind(10)]
	fn an_accepted_head_has_one_encoding() {
		an_accepted_head_is_the_shortest_one(Head::decode);
	}

	/// The control: a decoder that takes a one-octet argument below 24 breaks
	/// the rule.
	#[kani::proof]
	#[kani::unwind(10)]
	#[kani::should_panic]
	fn a_head_with_a_long_argument_breaks_the_rule() {
		an_accepted_head_is_the_shortest_one(|octets| match octets {
			[initial, argument, rest @ ..] if initial & 0x1f == 24 => {
				let head = Head { major: Major::of(*initial), argument: u64::from(*argument) };
				Ok((head, rest))
			}
			_ => Head::decode(octets),
		});
	}

	/// The rule: `decode` reads back each major type with each 64-bit argument.
	fn each_head_reads_back(decode: impl Fn(&[u8]) -> Result<(Head, &[u8]), BundleRefusal>) {
		let head = Head { major: kani::any(), argument: kani::any() };
		let (encoding, len) = head.encode();
		let Some(octets) = encoding.get(..len) else {
			return;
		};

		kani::cover!(len == 1, "a head of one octet");
		kani::cover!(len == Head::MAX_LEN, "a head of the longest form");

		assert!(decode(octets) == Ok((head, &[][..])));
	}

	/// Each major type with each 64-bit argument survives encode and decode.
	#[kani::proof]
	#[kani::unwind(10)]
	fn every_head_round_trips() {
		each_head_reads_back(Head::decode);
	}

	/// The control: a decoder that drops the last bit of the argument breaks
	/// the rule.
	#[kani::proof]
	#[kani::unwind(10)]
	#[kani::should_panic]
	fn a_decoder_that_drops_a_bit_breaks_the_rule() {
		each_head_reads_back(|octets| {
			let (head, rest) = Head::decode(octets)?;
			Ok((Head { argument: head.argument & !1, ..head }, rest))
		});
	}
}
