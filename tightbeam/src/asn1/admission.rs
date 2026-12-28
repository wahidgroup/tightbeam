//! The admission walk: it checks the DER a peer sent before a typed decode
//! reads it.
//!
//! `der` 0.7 insertion-sorts each `SET OF` it decodes, so a set that arrives
//! in descending order costs quadratic compares before any cap, signature, or
//! tag runs (CWE-407).
//!
//! # Owners
//!
//! Each decoder of peer DER reads every SET it holds through one owner, which
//! runs [`DerAdmission::admit`] on the DER it decodes:
//!
//! | Owner | Rules | What it reads |
//! | --- | --- | --- |
//! | [`WireDer`] | CMS | Each handshake container, the frame envelope, and a receipt's sealed acknowledgement |
//! | [`Signed`](crate::frame::Signed) | CMS | Each signer structure, the client Finished among them |
//! | `AuthEnvelopedData::decode_detached` | CMS | Each session record |
//! | The opened closing of an anonymous client | CMS | Its attribute set |
//! | [`decode`](crate::decode) | A | Each message body |
//! | [`CleartextFrame::decode`] | A ([`DerAdmission::SetOrder`]) | The body of a routed frame |
//! | [`Frame::decode_message`] | A ([`DerAdmission::SetOrder`]) | The body of a borrowed frame |
//! | `Frame::decrypt`, `Frame::open_typed` | A ([`DerAdmission::SetOrder`]) | The body of a frame they open in place |
//! | `CertificateExt::extension` | A | Each extension value |
//!
//! A schema with no SET of its own runs no walk. `Frame`, `Metadata`, and
//! `TransportEnvelope` hold their SETs inside a
//! [`Signed`](crate::frame::Signed) or a [`WireDer`](crate::asn1::WireDer).
//! `ClientHello`, `ServerHandshake`, `OpeningContent`, and `SessionReceipt`
//! hold none.
//!
//! # Arrangement
//!
//! An encoder whose `der` order differs from DER's puts its output in DER
//! order with [`DerAdmission::arrange`], and the IMPLICIT SET OF fields that
//! only its schema names with [`DerAdmission::arrange_fields`].
//!
//! [`DerAdmission::is_arranged`] reads in place whether the arrangement
//! leaves a run as it is, so a digest streams an encoding that needs no
//! arrangement.
//!
//! # Arrival
//!
//! Each reader of peer CMS below holds its decoded value to the octets it
//! arrived as with [`DerAdmission::arrived_as`]:
//!
//! - [`WireDer`](crate::asn1::WireDer): each handshake container and the frame envelope.
//! - [`Signed`](crate::frame::Signed): each signer structure.
//! - `AuthEnvelopedData::decode_detached`: each session record.
//! - The view of an envelope that an open reads its attributes through.
//!
//! # Rules
//!
//! - Rule A refuses a universal SET whose elements are out of ascending DER order, or repeat.
//! - Rule B, at the CMS owners, refuses a universal SET or a constructed
//!   context-specific element of more than [`MAX_CMS_SET_LEN`] elements.
//!
//! X.690 § 11.6 orders a SET OF by its encodings, and `der` refuses two equal
//! ones. Where `der` orders a type as DER does, its sort moves no element of
//! an admitted set, so it runs in linear time.
//!
//! `der` orders a CHOICE of CMS, such as a `SignerInfo` or a `RecipientInfo`,
//! another way, and only the schema tells an IMPLICIT SET, such as
//! `certificates`, from an IMPLICIT SEQUENCE. Rule B bounds the sort of either
//! by its length instead.
//!
//! # Scope
//!
//! The walk reads every universal SET as a SET OF. X.690 § 10.3 orders the
//! components of an ASN.1 `SET` by their tags instead, so a consumer type
//! that holds one decodes outside [`decode`](crate::decode). No schema of
//! the crate holds one, and `der` 0.7 derives none.
//!
//! # Cost
//!
//! The walk is one loop with fixed state at any depth. It reads each header
//! once in document order, and once more when it checks its parent's elements.
//!
//! A rule A comparison stops at the first octet that differs, so the
//! comparisons of a value of `n` octets read `O(n log n)` octets at worst,
//! against the `O(n²)` compares of the sort they guard.
//!
//! # Sources
//!
//! - ITU-T X.690 (02/2021) § 8.9.2, sequence components, § 10.3, set
//!   components, § 11.5, components of a default value, and § 11.6, set-of
//!   components:
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=29>
//! - CWE-20, improper input validation: <https://cwe.mitre.org/data/definitions/20.html>
//! - CWE-407, inefficient algorithmic complexity: <https://cwe.mitre.org/data/definitions/407.html>
//!
//! [`WireDer`]: crate::asn1::WireDer
//! [`CleartextFrame::decode`]: crate::router::CleartextFrame::decode
//! [`Frame::decode_message`]: crate::Frame::decode_message

#[cfg(not(feature = "std"))]
use alloc::vec;

use core::cmp::Ordering;

use crate::constants::MAX_CMS_SET_LEN;
use crate::der::{
	Decode, EncodeValue, ErrorKind, Header, Reader, Result as DerResult, SliceReader, SliceWriter, Tag, Tagged, Writer,
};

/// A wire value of the crate, the encoding that its house sender writes, and
/// the hold of an arrival to that encoding.
///
/// The provided encoder writes the `der` encoding, which is DER for a type
/// whose every SET `der` orders as DER does. A type whose SET `der` orders
/// otherwise, such as a `SignedData`, writes its own.
pub(crate) trait Canonical: EncodeValue + Tagged {
	/// Write the contents octets of this value, after its tag and length, as
	/// its house sender writes them.
	///
	/// # Errors
	///
	/// - The encode error of the value.
	fn encode_canonical(&self, writer: &mut impl Writer) -> DerResult<()> {
		self.encode_value(writer)
	}

	/// Whether `arrived`, the contents octets that this value decoded from,
	/// are the encoding that [`Self::encode_canonical`] writes. Rule A
	/// admitted `arrived` before the decode.
	///
	/// The provided hold streams that encoding against `arrived`.
	///
	/// # Errors
	///
	/// - The encode error of the value.
	fn is_encoded_as(&self, arrived: &[u8]) -> DerResult<bool> {
		Comparing::is_written_by(arrived, |writer| self.encode_canonical(writer))
	}
}

/// The rules an owner of peer DER applies before its typed decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DerAdmission {
	/// Rule A: every universal SET holds its elements in DER order.
	SetOrder,
	/// Rules A and B: every universal SET holds its elements in DER order, and
	/// every universal SET and constructed context-specific element holds at
	/// most [`MAX_CMS_SET_LEN`] elements.
	Cms,
}

impl DerAdmission {
	/// Admit `der`, a run of DER elements such as one value or the contents of
	/// one, under these rules.
	///
	/// # Errors
	///
	/// - The header error, or [`ErrorKind::Length`] -- an element is no DER header, or runs past its parent.
	/// - [`ErrorKind::SetOrdering`] -- a universal SET holds an element after one that sorts after it.
	/// - [`ErrorKind::SetDuplicate`] -- a universal SET holds one encoding twice.
	/// - [`ErrorKind::Overlength`] -- under [`Self::Cms`], a universal SET or a
	///   constructed context-specific element holds more than
	///   [`MAX_CMS_SET_LEN`] elements.
	pub(crate) fn admit(self, der: impl AsRef<[u8]>) -> DerResult<()> {
		let der = der.as_ref();
		let mut at = 0usize;
		while let Some(rest) = der.get(at..).filter(|rest| !rest.is_empty()) {
			let element = Element::first(rest)?;

			// A constructed element continues the walk at its first element,
			// so the walk meets every header in document order. The check of
			// its elements already proved that they fill it exactly.
			let step = if element.tag.is_constructed() {
				self.admit_elements(&element)?;
				element.header_len
			} else {
				element.encoding.len()
			};

			at = at.checked_add(step).ok_or(ErrorKind::Overflow)?;
		}

		Ok(())
	}

	/// Decode `der`, one DER value, as `T` once these rules admit it, so every
	/// decoder of peer DER runs the walk before the decode sorts a SET.
	///
	/// # Errors
	///
	/// - The errors of [`Self::admit`].
	/// - The decode error of `T`, or [`ErrorKind::TrailingData`] -- `der` is no single `T`.
	pub(crate) fn decode<'a, T: Decode<'a>>(self, der: &'a [u8]) -> DerResult<T> {
		self.admit(der)?;
		T::from_der(der)
	}

	/// Check the elements of the constructed `parent` against these rules,
	/// and check that they fill its contents exactly.
	///
	/// # Errors
	///
	/// - The errors of [`Self::admit`], for the elements of `parent` alone.
	fn admit_elements(self, parent: &Element<'_>) -> DerResult<()> {
		let is_set = parent.tag == Tag::Set;
		let is_capped = self == Self::Cms && (is_set || parent.tag.is_context_specific());

		let mut previous: Option<&[u8]> = None;
		for (count, element) in Run(parent.contents()).enumerate() {
			let element = element?;
			if is_capped && count >= MAX_CMS_SET_LEN {
				return Err(ErrorKind::Overlength.into());
			}

			// DER encodings delimit themselves, so neither of two encodings
			// is a prefix of the other, and their octet order is the padded
			// order of X.690 § 11.6.
			if let Some(previous) = previous.filter(|_| is_set) {
				match previous.cmp(element.encoding) {
					Ordering::Less => {}
					Ordering::Equal => return Err(ErrorKind::SetDuplicate.into()),
					Ordering::Greater => return Err(ErrorKind::SetOrdering.into()),
				}
			}

			previous = Some(element.encoding);
		}

		Ok(())
	}

	/// Hold `value` to `arrived`, the contents octets it decoded from, so a
	/// value decodes only from its DER (X.690 § 8.9.2, § 11.5).
	///
	/// - `der` 0.7 skips a context-specific element whose number is below the
	///   one a field looks for, so a decoded value can name less than it
	///   arrived as.
	/// - The compare is the [`Canonical::is_encoded_as`] of the type of `value`.
	///
	/// # Errors
	///
	/// - [`ErrorKind::Noncanonical`] -- `arrived` is another encoding than the canonical one of `value`.
	/// - The encode error of `value`.
	pub(crate) fn arrived_as(value: &impl Canonical, arrived: &[u8]) -> DerResult<()> {
		if !value.is_encoded_as(arrived)? {
			return Err(value.tag().non_canonical_error());
		}

		Ok(())
	}

	/// Put the elements of every universal SET of `der` in the DER order that
	/// rule A admits, in place.
	///
	/// `der` 0.7 sorts a SET OF a CHOICE, such as the `SignerInfos` of a
	/// countersigned `SignedData`, in another order than X.690 § 11.6. A SET
	/// inside an element changes the octets of that element, so the passes
	/// repeat until one moves no element.
	///
	/// # Errors
	///
	/// - The header error, or [`ErrorKind::Length`] -- an element is no DER header, or runs past its parent.
	/// - [`ErrorKind::Overflow`] -- an element runs past `der`.
	pub(crate) fn arrange(der: &mut [u8]) -> DerResult<()> {
		while Self::arrange_pass(der)? {}
		Ok(())
	}

	/// Put the elements of each element of `fields`, a run of DER elements,
	/// whose tag is one of `sets` in DER order, in place.
	///
	/// Only a schema tells an IMPLICIT SET OF, such as the `certificates` of
	/// a `SignedData`, from an IMPLICIT SEQUENCE, so its encoder names the
	/// tags of its SET OF fields here.
	///
	/// # Errors
	///
	/// - The errors of [`Self::arrange`].
	pub(crate) fn arrange_fields(fields: &mut [u8], sets: &[Tag]) -> DerResult<()> {
		let mut at = 0usize;
		while let Some(rest) = fields.get(at..).filter(|rest| !rest.is_empty()) {
			let element = Element::first(rest)?;
			let (tag, header_len, len) = (element.tag, element.header_len, element.encoding.len());
			if sets.contains(&tag) {
				let start = at.checked_add(header_len).ok_or(ErrorKind::Overflow)?;
				let end = at.checked_add(len).ok_or(ErrorKind::Overflow)?;

				let contents = fields.get_mut(start..end).ok_or(ErrorKind::Overflow)?;
				Element::sort_run(contents)?;
			}

			at = at.checked_add(len).ok_or(ErrorKind::Overflow)?;
		}

		Ok(())
	}

	/// Whether, for each element of `fields` (a run of DER elements) whose tag
	/// is one of `sets`, the elements of its contents are in the DER order that
	/// [`Self::arrange_fields`] puts them in, read in place.
	///
	/// # Errors
	///
	/// - The errors of [`Element::first`], for each element read.
	pub(crate) fn fields_in_order(fields: &[u8], sets: &[Tag]) -> DerResult<bool> {
		for element in Run(fields) {
			let element = element?;
			if sets.contains(&element.tag) && !Element::is_sorted_run(element.contents())? {
				return Ok(false);
			}
		}

		Ok(true)
	}

	/// Put `contents`, the contents octets of one value, in DER order, in
	/// place: every universal SET, as [`Self::arrange`] puts it, and the
	/// elements of each field whose tag is one of `sets`, as
	/// [`Self::arrange_fields`] puts them.
	///
	/// # Errors
	///
	/// - The errors of [`Self::arrange`].
	pub(crate) fn arrange_contents(contents: &mut [u8], sets: &[Tag]) -> DerResult<()> {
		Self::arrange(contents)?;
		Self::arrange_fields(contents, sets)
	}

	/// Write the contents octets of `value` to `writer` in the DER order that
	/// [`Self::arrange_contents`] puts them in.
	///
	/// The contents pass through one buffer of their length.
	///
	/// # Errors
	///
	/// - The encode error of `value`.
	/// - The errors of [`Self::arrange`].
	pub(crate) fn write_arranged(value: &impl EncodeValue, sets: &[Tag], writer: &mut impl Writer) -> DerResult<()> {
		let contents_len = usize::try_from(value.value_len()?)?;
		let mut contents = vec![0u8; contents_len];

		let mut contents_writer = SliceWriter::new(&mut contents);
		value.encode_value(&mut contents_writer)?;

		let written = contents_writer.finish()?.len();
		contents.truncate(written);

		Self::arrange_contents(&mut contents, sets)?;
		writer.write(&contents)
	}

	/// Sort the elements of each universal SET of `der` once, in document
	/// order, and report whether an element moved.
	///
	/// # Errors
	///
	/// - The errors of [`Self::arrange`].
	fn arrange_pass(der: &mut [u8]) -> DerResult<bool> {
		let mut moved = false;
		let mut at = 0usize;
		while let Some(rest) = der.get(at..).filter(|rest| !rest.is_empty()) {
			let element = Element::first(rest)?;
			let (tag, header_len, len) = (element.tag, element.header_len, element.encoding.len());
			if tag == Tag::Set {
				let start = at.checked_add(header_len).ok_or(ErrorKind::Overflow)?;
				let end = at.checked_add(len).ok_or(ErrorKind::Overflow)?;
				let contents = der.get_mut(start..end).ok_or(ErrorKind::Overflow)?;
				moved |= Element::sort_run(contents)?;
			}

			let step = if tag.is_constructed() {
				header_len
			} else {
				len
			};

			at = at.checked_add(step).ok_or(ErrorKind::Overflow)?;
		}

		Ok(moved)
	}

	/// Whether [`Self::arrange`] leaves `der`, a run of DER elements, as it
	/// is. The check reads `der` in place, header by header, as one pass of
	/// the arrangement reads it.
	///
	/// # Errors
	///
	/// - The errors of [`Self::arrange`], where it refuses `der` before it moves an element.
	#[cfg(any(feature = "digest", feature = "colony-wire"))]
	pub(crate) fn is_arranged(der: &[u8]) -> DerResult<bool> {
		let mut at = 0usize;
		while let Some(rest) = der.get(at..).filter(|rest| !rest.is_empty()) {
			let element = Element::first(rest)?;
			if element.tag == Tag::Set && !Element::is_sorted_run(element.contents())? {
				return Ok(false);
			}

			let step = if element.tag.is_constructed() {
				element.header_len
			} else {
				element.encoding.len()
			};

			at = at.checked_add(step).ok_or(ErrorKind::Overflow)?;
		}

		Ok(true)
	}

	/// Whether [`Self::arrange`] leaves the element of `tag` around `contents`
	/// as it is, read in place.
	///
	/// # Errors
	///
	/// - The errors of [`Self::is_arranged`], for `contents`.
	#[cfg(any(feature = "digest", feature = "colony-wire"))]
	pub(crate) fn is_arranged_element(tag: Tag, contents: &[u8]) -> DerResult<bool> {
		if tag == Tag::Set && !Element::is_sorted_run(contents)? {
			return Ok(false);
		}

		// The arrangement steps over the contents of a primitive element.
		if !tag.is_constructed() {
			return Ok(true);
		}

		Self::is_arranged(contents)
	}
}

/// One DER element as it arrived: its tag, and its encoding whole.
struct Element<'a> {
	tag: Tag,
	/// The header and the contents.
	encoding: &'a [u8],
	/// The length of the header, where the contents start.
	header_len: usize,
}

impl<'a> Element<'a> {
	/// The element that `bytes` starts with.
	///
	/// # Errors
	///
	/// - The header error -- `bytes` starts with no DER header.
	/// - [`ErrorKind::Length`] -- the contents run past `bytes`.
	fn first(bytes: &'a [u8]) -> DerResult<Self> {
		let mut reader = SliceReader::new(bytes)?;
		let header = Header::decode(&mut reader)?;
		let header_len = usize::try_from(reader.position())?;
		let contents_len = usize::try_from(header.length)?;

		let len = header_len.checked_add(contents_len).ok_or(ErrorKind::Overflow)?;
		let encoding = bytes.get(..len).ok_or_else(|| header.tag.length_error())?;
		Ok(Self { tag: header.tag, encoding, header_len })
	}

	/// The contents octets, after the header.
	fn contents(&self) -> &'a [u8] {
		self.encoding.get(self.header_len..).unwrap_or_default()
	}

	/// Sort the run of elements that fills `run` by their octets, in place,
	/// and report whether an element moved. Each pass rotates the least
	/// element of the rest of `run` to the front of that rest, so the sort
	/// allocates nothing.
	///
	/// # Errors
	///
	/// - The errors of [`Self::first`], for each element of `run`.
	fn sort_run(run: &mut [u8]) -> DerResult<bool> {
		if Self::is_sorted_run(run)? {
			return Ok(false);
		}

		let mut at = 0usize;
		while let Some(rest) = run.get_mut(at..) {
			let Some((least_at, least_len)) = Self::least_of_run(rest)? else {
				break;
			};

			let end = least_at.checked_add(least_len).ok_or(ErrorKind::Overflow)?;
			let span = rest.get_mut(..end).ok_or(ErrorKind::Overflow)?;
			span.rotate_right(least_len);

			at = at.checked_add(least_len).ok_or(ErrorKind::Overflow)?;
		}

		Ok(true)
	}

	/// The offset and the length of the least element of `run` by its octets,
	/// the first of equal ones, or `None` for an empty run.
	///
	/// # Errors
	///
	/// - The errors of [`Self::first`], for each element of `run`.
	fn least_of_run(run: &[u8]) -> DerResult<Option<(usize, usize)>> {
		let mut least: Option<(usize, &[u8])> = None;
		let mut offset = 0usize;
		for element in Run(run) {
			let encoding = element?.encoding;
			if least.is_none_or(|(_, held)| held > encoding) {
				least = Some((offset, encoding));
			}

			offset = offset.checked_add(encoding.len()).ok_or(ErrorKind::Overflow)?;
		}

		Ok(least.map(|(at, encoding)| (at, encoding.len())))
	}

	/// Whether the elements of `run` are in octet order.
	///
	/// # Errors
	///
	/// - The errors of [`Self::first`], for each element of `run`.
	fn is_sorted_run(run: &[u8]) -> DerResult<bool> {
		let mut previous: Option<&[u8]> = None;
		for element in Run(run) {
			let encoding = element?.encoding;
			if previous.is_some_and(|previous| previous > encoding) {
				return Ok(false);
			}

			previous = Some(encoding);
		}

		Ok(true)
	}
}

/// The elements of a run that fills a buffer, each as it arrived, in order.
struct Run<'a>(&'a [u8]);

impl<'a> Iterator for Run<'a> {
	type Item = DerResult<Element<'a>>;

	fn next(&mut self) -> Option<Self::Item> {
		if self.0.is_empty() {
			return None;
		}

		// A failed read ends the run, so its error is the last item.
		let element = Element::first(self.0);
		self.0 = match &element {
			Ok(element) => self.0.get(element.encoding.len()..).unwrap_or_default(),
			Err(_) => &[],
		};
		Some(element)
	}
}

/// A [`Writer`] that compares the octets an encoder writes with the octets
/// it expects, run by run, and holds no copy of them.
pub(crate) struct Comparing<'a> {
	/// The expected octets the encoder has yet to write, or `None` once a run
	/// differs from them.
	rest: Option<&'a [u8]>,
}

impl<'a> Comparing<'a> {
	/// Whether `encode` writes exactly `expected`, compared as it writes.
	///
	/// # Errors
	///
	/// - The error of `encode`.
	pub(crate) fn is_written_by(
		expected: &'a [u8],
		encode: impl FnOnce(&mut Self) -> DerResult<()>,
	) -> DerResult<bool> {
		let mut comparing = Self { rest: Some(expected) };
		encode(&mut comparing)?;
		Ok(comparing.is_spent())
	}

	/// Whether the encoder wrote exactly the expected octets.
	fn is_spent(&self) -> bool {
		self.rest.is_some_and(<[u8]>::is_empty)
	}
}

impl Writer for Comparing<'_> {
	fn write(&mut self, slice: &[u8]) -> DerResult<()> {
		self.rest = self.rest.and_then(|rest| rest.strip_prefix(slice));
		Ok(())
	}
}

/// The DER the owner tests of the walk build.
#[cfg(test)]
pub(crate) mod fixtures {
	use crate::der::asn1::ObjectIdentifier;
	use crate::der::{Encode, ErrorKind, Header, Length, Result as DerResult, Tag};

	use super::{Element, Run};

	/// The number of elements in every descending set an owner test sends. At
	/// four thousand, the quadratic sort is measurable.
	pub(crate) const DESCENDING_LEN: u16 = 4_000;

	/// The DER of one element of `tag` around `contents`.
	pub(crate) fn tlv(tag: Tag, contents: &[u8]) -> Vec<u8> {
		let length = Length::try_from(contents.len()).expect("a test element fits a DER length");
		let header = Header::new(tag, length).expect("a test header encodes");
		let mut encoding = header.to_der().expect("a test header encodes");
		encoding.extend_from_slice(contents);
		encoding
	}

	/// The elements inside the constructed element that `der` starts with,
	/// each as it arrived: its header and its contents.
	pub(crate) fn elements_of(der: impl AsRef<[u8]>) -> Vec<Vec<u8>> {
		let element = Element::first(der.as_ref()).expect("a test encoding starts with a whole element");
		let children = Run(element.contents()).map(|read| read.map(|child| child.encoding.to_vec()));
		let children = children.collect::<DerResult<_>>();
		children.expect("the contents of a test element are DER elements")
	}

	/// The kind of the DER error that `result` holds, or `None` when it holds
	/// a value.
	pub(crate) fn der_refusal<T>(result: DerResult<T>) -> Option<ErrorKind> {
		result.err().map(|error| error.kind())
	}

	/// A universal SET OF `count` two-octet OCTET STRING values, in ascending
	/// order.
	pub(crate) fn ascending_set_of(count: usize) -> Vec<u8> {
		let value = |value: usize| u16::try_from(value).expect("a test count fits a u16").to_be_bytes();
		let values = (0..count).map(|count| tlv(Tag::OctetString, &value(count)));
		tlv(Tag::Set, &values.collect::<Vec<_>>().concat())
	}

	/// The contents of a SET OF `count` two-octet OCTET STRING values, in
	/// descending order.
	pub(crate) fn descending_values(count: u16) -> Vec<u8> {
		let values = (0..count).rev().map(|value| tlv(Tag::OctetString, &value.to_be_bytes()));
		values.collect::<Vec<_>>().concat()
	}

	/// A universal SET OF [`DESCENDING_LEN`] values in descending order.
	pub(crate) fn descending_set() -> Vec<u8> {
		tlv(Tag::Set, &descending_values(DESCENDING_LEN))
	}

	/// The DER of an `Attribute` whose values are [`descending_set`], which
	/// `der` decodes and sorts.
	pub(crate) fn descending_attribute() -> Vec<u8> {
		let oid = ObjectIdentifier::new_unwrap("1.2.3.4");
		let oid = oid.to_der().expect("a test OID encodes");
		tlv(Tag::Sequence, &[oid, descending_set()].concat())
	}
}

#[cfg(test)]
mod tests {
	use crate::der::asn1::OctetString;
	use crate::der::TagNumber;
	use crate::testing::TestResult;

	use super::fixtures::{ascending_set_of, der_refusal, descending_set, tlv};
	use super::*;

	/// A SET OF three values in ascending order.
	fn ascending_set() -> Vec<u8> {
		tlv(Tag::Set, &[0x04, 0x01, 0x01, 0x04, 0x01, 0x02, 0x04, 0x01, 0x03])
	}

	/// A constructed `[0]` of `count` NULL elements.
	fn tagged_of(count: usize) -> Vec<u8> {
		let tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N0 };
		tlv(tag, &[0x05, 0x00].repeat(count))
	}

	/// A [`descending_set`] in a SEQUENCE, in a constructed `[3]`, in a
	/// SEQUENCE.
	fn nested_descending_set() -> Vec<u8> {
		let tag = Tag::ContextSpecific { constructed: true, number: TagNumber::N3 };
		tlv(Tag::Sequence, &tlv(tag, &tlv(Tag::Sequence, &descending_set())))
	}

	// The walk admits the DER its rules accept, and refuses the rest with the
	// kind of the rule it breaks.
	crate::tb_cases! {
		fn the_walk_holds_der_to_its_rules((rules, der, expected): (DerAdmission, Vec<u8>, Option<ErrorKind>)) {
			assert_eq!(der_refusal(rules.admit(der)), expected);
		}
		cases {
			a_set_in_der_order => (DerAdmission::SetOrder, ascending_set(), None),
			a_descending_set => (DerAdmission::SetOrder, descending_set(), Some(ErrorKind::SetOrdering)),
			a_set_that_repeats_an_encoding => (
				DerAdmission::SetOrder,
				tlv(Tag::Set, &[0x04, 0x01, 0x01, 0x04, 0x01, 0x01]),
				Some(ErrorKind::SetDuplicate),
			),
			/// The walk reaches a set at any depth, inside sequences and tagged
			/// elements.
			a_nested_descending_set => (DerAdmission::SetOrder, nested_descending_set(), Some(ErrorKind::SetOrdering)),
			/// The contents of an OCTET STRING may be ciphertext, so the owner
			/// that decodes them walks them.
			the_contents_of_an_octet_string => (DerAdmission::SetOrder, tlv(Tag::OctetString, &descending_set()), None),
			a_tagged_element_at_the_cap => (DerAdmission::Cms, tagged_of(MAX_CMS_SET_LEN), None),
			a_tagged_element_past_the_cap => (
				DerAdmission::Cms,
				tagged_of(MAX_CMS_SET_LEN + 1),
				Some(ErrorKind::Overlength),
			),
			/// `der` sorts a SET OF a CHOICE of CMS in another order than
			/// DER's, so rule B bounds a universal SET at the CMS owners too.
			a_universal_set_past_the_cap_under_cms => (
				DerAdmission::Cms,
				ascending_set_of(MAX_CMS_SET_LEN + 1),
				Some(ErrorKind::Overlength),
			),
			/// Rule B binds the CMS owners alone.
			a_tagged_element_past_the_cap_under_set_order => (
				DerAdmission::SetOrder,
				tagged_of(MAX_CMS_SET_LEN + 1),
				None,
			),
			/// An element whose length runs past its parent is refused at the
			/// parent, before the walk reads into it.
			an_element_past_its_parent => (
				DerAdmission::SetOrder,
				vec![0x30, 0x03, 0x30, 0x05, 0x05, 0x00, 0x05, 0x00],
				Some(ErrorKind::Length { tag: Tag::Sequence }),
			),
		}
	}

	/// A set of a CHOICE that `der` sorts in another order than DER's goes
	/// out in DER's.
	#[test]
	fn a_set_out_of_der_order_is_arranged_into_it() -> TestResult {
		let mut arranged = tlv(Tag::Set, &[0x04, 0x01, 0x02, 0x04, 0x01, 0x01]);
		DerAdmission::arrange(&mut arranged)?;
		assert_eq!(arranged, tlv(Tag::Set, &[0x04, 0x01, 0x01, 0x04, 0x01, 0x02]));
		Ok(())
	}

	/// The arrangement of a set inside an element of another set changes the
	/// octets of that element, here from after its sibling to before it, so
	/// the outer set is arranged again.
	#[test]
	fn a_set_is_arranged_after_the_sets_inside_it() -> TestResult {
		let first_once_sorted = tlv(Tag::Sequence, &tlv(Tag::Set, &[0x04, 0x01, 0x03, 0x04, 0x01, 0x01]));
		let sibling = tlv(Tag::Sequence, &tlv(Tag::Set, &[0x04, 0x01, 0x02, 0x04, 0x01, 0x05]));
		let mut nested = tlv(Tag::Set, &[first_once_sorted, sibling.clone()].concat());

		DerAdmission::arrange(&mut nested)?;

		let first_sorted = tlv(Tag::Sequence, &tlv(Tag::Set, &[0x04, 0x01, 0x01, 0x04, 0x01, 0x03]));
		assert_eq!(nested, tlv(Tag::Set, &[first_sorted, sibling].concat()));
		Ok(())
	}

	/// The arrangement moves elements of unequal lengths into DER order.
	#[test]
	fn a_set_of_unequal_elements_is_arranged_into_der_order() -> TestResult {
		let mut arranged = tlv(Tag::Set, &[0x04, 0x02, 0x05, 0x05, 0x04, 0x01, 0x07, 0x04, 0x01, 0x03]);
		DerAdmission::arrange(&mut arranged)?;
		assert_eq!(
			arranged,
			tlv(Tag::Set, &[0x04, 0x01, 0x03, 0x04, 0x01, 0x07, 0x04, 0x02, 0x05, 0x05])
		);
		Ok(())
	}

	/// A constructed `[number]` around `contents`.
	fn constructed(number: TagNumber, contents: &[u8]) -> Vec<u8> {
		tlv(Tag::ContextSpecific { constructed: true, number }, contents)
	}

	// The field check reads the order of each field it names in place, and
	// passes a field it does not name: (the fields, whether they are in order).
	crate::tb_cases! {
		fn the_named_fields_are_read_for_their_order((fields, in_order): (Vec<u8>, bool)) -> TestResult {
			let named = Tag::ContextSpecific { constructed: true, number: TagNumber::N0 };
			assert_eq!(DerAdmission::fields_in_order(&fields, &[named])?, in_order);
			Ok(())
		}
		cases {
			ascending_in_a_named_field => (constructed(TagNumber::N0, &[0x04, 0x01, 0x01, 0x04, 0x01, 0x02]), true),
			descending_in_a_named_field => (constructed(TagNumber::N0, &[0x04, 0x01, 0x02, 0x04, 0x01, 0x01]), false),
			descending_in_another_field => (constructed(TagNumber::N1, &[0x04, 0x01, 0x02, 0x04, 0x01, 0x01]), true),
		}
	}

	/// The check that reads whether the arrangement leaves DER as it is.
	#[cfg(any(feature = "digest", feature = "colony-wire"))]
	mod arranged {
		use crate::asn1::admission::fixtures::descending_values;

		use super::*;

		/// Whether [`DerAdmission::arrange`] leaves `der` as it is, or its
		/// refusal.
		fn arrangement_of(der: &[u8]) -> DerResult<bool> {
			let mut arranged = der.to_vec();
			DerAdmission::arrange(&mut arranged).map(|()| arranged == der)
		}

		/// A SET OF three values in descending order.
		fn short_descending_set() -> Vec<u8> {
			tlv(Tag::Set, &descending_values(3))
		}

		// The check of a run agrees with the arrangement of it: it reads the
		// run as arranged where the arrangement leaves it as it is, and
		// refuses it with the refusal of the arrangement.
		crate::tb_cases! {
			fn the_check_of_a_run_agrees_with_the_arrangement(der: Vec<u8>) {
				assert_eq!(DerAdmission::is_arranged(&der), arrangement_of(&der));
			}
			cases {
				a_set_in_der_order => ascending_set(),
				a_descending_set => short_descending_set(),
				/// The check reads a set at any depth, inside sequences and
				/// tagged elements.
				a_nested_descending_set => tlv(Tag::Sequence, &constructed(TagNumber::N3, &short_descending_set())),
				/// The arrangement steps over the contents of an OCTET STRING.
				a_set_in_an_octet_string => tlv(Tag::OctetString, &short_descending_set()),
				an_element_past_its_parent => vec![0x30, 0x03, 0x30, 0x05, 0x05, 0x00, 0x05, 0x00],
			}
		}

		// The check of one element agrees with the arrangement of its DER:
		// (its tag, its contents).
		crate::tb_cases! {
			fn the_check_of_an_element_agrees_with_the_arrangement((tag, contents): (Tag, Vec<u8>)) {
				let checked = DerAdmission::is_arranged_element(tag, &contents);
				assert_eq!(checked, arrangement_of(&tlv(tag, &contents)));
			}
			cases {
				a_set_in_der_order => (Tag::Set, vec![0x04, 0x01, 0x01, 0x04, 0x01, 0x02]),
				a_descending_set => (Tag::Set, descending_values(3)),
				a_sequence_around_a_descending_set => (Tag::Sequence, short_descending_set()),
				/// The arrangement steps over the contents of an OCTET STRING.
				an_octet_string_around_a_descending_set => (Tag::OctetString, short_descending_set()),
				/// `der` 0.7 reads no tag number past 30.
				a_sequence_around_a_tag_number_past_30 => (Tag::Sequence, vec![0x1F, 0x00]),
			}
		}

		/// The check agrees with the arrangement on every SET of two SETs of
		/// two values of [`every_draw`].
		#[test]
		fn the_check_agrees_with_the_arrangement_on_every_set_of_sets() {
			for [first, second, third, fourth] in every_draw::<4>() {
				let sent = set_of(&[set_of_values(&[first, second]), set_of_values(&[third, fourth])]);
				assert_eq!(DerAdmission::is_arranged(&sent), arrangement_of(&sent));
			}
		}
	}

	/// Each array of `N` values from 0 to 3, which take two bits each from one
	/// index.
	///
	/// The arrangement reads the order of the values alone, and four values
	/// reach each order of up to four elements and each tie, so a walk over
	/// these arrays meets each case of a SET of `N` elements.
	fn every_draw<const N: usize>() -> impl Iterator<Item = [u8; N]> {
		(0..1u16 << (2 * N)).map(|index| core::array::from_fn(|place| (index >> (2 * place) & 0b11) as u8))
	}

	/// The DER of a one-octet OCTET STRING of `value`.
	fn octet(value: u8) -> Vec<u8> {
		tlv(Tag::OctetString, &[value])
	}

	/// The DER of a SET of `elements`, in the order given.
	fn set_of(elements: &[Vec<u8>]) -> Vec<u8> {
		tlv(Tag::Set, &elements.concat())
	}

	/// The DER of a SET of `values`, each a one-octet OCTET STRING, in the
	/// order given.
	fn set_of_values(values: &[u8]) -> Vec<u8> {
		let elements: Vec<Vec<u8>> = values.iter().copied().map(octet).collect();
		set_of(&elements)
	}

	/// The arrangement turns `sent` into `ascending`, the same SET with the
	/// elements of each SET in the ascending order of X.690 § 11.6. `repeats`
	/// states whether a SET of it holds one element twice, and the SET order
	/// then admits it exactly when none does.
	fn is_arranged_into(sent: Vec<u8>, ascending: &[u8], repeats: bool) -> TestResult {
		let mut arranged = sent;
		DerAdmission::arrange(&mut arranged)?;
		assert_eq!(arranged, ascending);

		let admitted = DerAdmission::SetOrder.admit(&arranged).is_ok();
		assert_eq!(admitted, !repeats);
		Ok(())
	}

	/// The arrangement orders every SET of two one-octet values, and the SET
	/// order admits it when no value repeats.
	#[test]
	#[cfg_attr(
		miri,
		ignore = "Miri takes about two hours over the 65 536 cases, and the native run covers each one"
	)]
	fn every_set_of_two_is_arranged_and_admitted_without_a_repeat() -> TestResult {
		for first in 0..=u8::MAX {
			for second in 0..=u8::MAX {
				let ascending = set_of_values(&[first.min(second), first.max(second)]);
				is_arranged_into(set_of_values(&[first, second]), &ascending, first == second)?;
			}
		}

		Ok(())
	}

	/// The arrangement orders every SET of three values of [`every_draw`], and
	/// the SET order admits it when no value repeats.
	#[test]
	fn every_set_of_three_is_arranged_and_admitted_without_a_repeat() -> TestResult {
		for sent in every_draw::<3>() {
			let mut values = sent;
			values.sort_unstable();

			let repeats = values[0] == values[1] || values[1] == values[2];
			is_arranged_into(set_of_values(&sent), &set_of_values(&values), repeats)?;
		}

		Ok(())
	}

	/// The arrangement orders every SET of two SETs of two values of
	/// [`every_draw`]. It orders each inner SET first, because the order of
	/// the outer SET reads the encodings of the inner SETs once they are in
	/// order. The SET order admits it when no SET repeats an element.
	#[test]
	fn every_set_of_sets_is_arranged_and_admitted_without_a_repeat() -> TestResult {
		for [first, second, third, fourth] in every_draw::<4>() {
			let first_set = (first.min(second), first.max(second));
			let second_set = (third.min(fourth), third.max(fourth));
			let (low, high) = (first_set.min(second_set), first_set.max(second_set));

			let ascending = set_of(&[set_of_values(&[low.0, low.1]), set_of_values(&[high.0, high.1])]);
			let repeats = first == second || third == fourth || first_set == second_set;
			let sent = set_of(&[set_of_values(&[first, second]), set_of_values(&[third, fourth])]);
			is_arranged_into(sent, &ascending, repeats)?;
		}

		Ok(())
	}

	/// The arrangement orders every SET of a NULL and two values of
	/// [`every_draw`], with the NULL at each place. The tag of an OCTET
	/// STRING, `0x04`, sorts before the tag of a NULL, `0x05`, so the longer
	/// elements go first. The SET order admits it when no value repeats.
	#[test]
	fn every_set_with_a_null_is_arranged_and_admitted_without_a_repeat() -> TestResult {
		let null = tlv(Tag::Null, &[]);
		for null_at in 0..3 {
			for [first, second] in every_draw::<2>() {
				let mut sent = vec![octet(first), octet(second)];
				sent.insert(null_at, null.clone());

				let ascending = set_of(&[octet(first.min(second)), octet(first.max(second)), null.clone()]);
				is_arranged_into(set_of(&sent), &ascending, first == second)?;
			}
		}

		Ok(())
	}

	/// The identifier octets that a short input draws, beside the tag that
	/// each names in one octet (X.690 § 8.1.2): two primitive universal tags,
	/// the two constructed universal tags, a constructed context-specific tag,
	/// and two octets of the high-tag-number form, whose tag runs past them.
	const SHORT_INPUT_TAGS: [(u8, Option<Tag>); 7] = [
		(0x04, Some(Tag::OctetString)),
		(0x05, Some(Tag::Null)),
		(0x30, Some(Tag::Sequence)),
		(0x31, Some(Tag::Set)),
		(0xA0, Some(Tag::ContextSpecific { constructed: true, number: TagNumber::N0 })),
		(0x1F, None),
		(0xFF, None),
	];

	/// The length octets that a short input draws (X.690 § 8.1.3): the short
	/// form from 0 to 4, the indefinite form, the long form of one and of four
	/// octets, and the reserved octet.
	const SHORT_INPUT_LENGTHS: [u8; 9] = [0, 1, 2, 3, 4, 0x80, 0x81, 0x84, 0xFF];

	/// Each header of a short input: an identifier octet of
	/// [`SHORT_INPUT_TAGS`] beside its tag, and a length octet of
	/// [`SHORT_INPUT_LENGTHS`].
	fn short_headers() -> impl Iterator<Item = (u8, Option<Tag>, u8)> {
		SHORT_INPUT_TAGS
			.into_iter()
			.flat_map(|(octet, tag)| SHORT_INPUT_LENGTHS.into_iter().map(move |length| (octet, tag, length)))
	}

	/// The walk on each short input, under each set of rules:
	///
	/// - It ends, and its arithmetic does not overflow, since a debug build panics on an overflow.
	/// - It refuses a child whose contents run past the end of its parent,
	///   with the [`ErrorKind::Length`] of the child (X.690 § 8.1.1), when the
	///   parent is a constructed element that fits the input and holds a whole
	///   child header, and both headers take the short form.
	///
	/// A short input holds at most six octets that alternate an identifier
	/// octet of [`SHORT_INPUT_TAGS`] and a length octet of
	/// [`SHORT_INPUT_LENGTHS`], which hold each form of a header.
	#[test]
	#[cfg_attr(
		miri,
		ignore = "Miri takes hours over the 3.5 million walks, and the native run covers each one"
	)]
	fn the_walk_refuses_each_child_past_its_parent_on_short_input() {
		// Bit 6 of an identifier octet marks a constructed encoding (X.690
		// § 8.1.2.5). A header holds the short form when its tag fits the
		// identifier octet and its length fits the length octet (X.690
		// § 8.1.2.2, § 8.1.3.4).
		let constructed = |octet: u8| octet & 0x20 != 0;
		let short_form = |octet: u8, length: u8| octet & 0x1F != 0x1F && length < 0x80;
		for (parent, _, parent_len) in short_headers() {
			for (child, child_tag, child_len) in short_headers() {
				for (last, _, last_len) in short_headers() {
					let input = [parent, parent_len, child, child_len, last, last_len];
					let short = short_form(parent, parent_len) && short_form(child, child_len);
					let (parent_len, child_len) = (usize::from(parent_len), usize::from(child_len));
					for len in 0..=input.len() {
						let parent_fits = constructed(parent) && parent_len >= 2 && 2 + parent_len <= len;
						let child_past_parent = short && parent_fits && 2 + child_len > parent_len;
						for rules in [DerAdmission::SetOrder, DerAdmission::Cms] {
							let verdict = der_refusal(rules.admit(&input[..len]));
							if child_past_parent {
								let refusal = child_tag.map(|tag| ErrorKind::Length { tag });
								assert_eq!(verdict, refusal);
							}
						}
					}
				}
			}
		}
	}

	/// An OCTET STRING is its contents octets in DER.
	impl Canonical for OctetString {}

	/// The refusal of an arrival in another encoding than its value's.
	const NONCANONICAL: Option<ErrorKind> = Some(ErrorKind::Noncanonical { tag: Tag::OctetString });

	// The hold of a value to its arrival admits the canonical encoding of the
	// value alone.
	crate::tb_cases! {
		fn an_arrival_is_held_to_the_canonical_encoding((arrived, expected): (&[u8], Option<ErrorKind>)) -> TestResult {
			let value = OctetString::new(b"abc")?;
			assert_eq!(der_refusal(DerAdmission::arrived_as(&value, arrived)), expected);
			Ok(())
		}
		cases {
			equal_to_it => (b"abc", None),
			differing_in_its_last_octet => (b"abx", NONCANONICAL),
			running_past_it => (b"abc\x00", NONCANONICAL),
			ending_short_of_it => (b"ab", NONCANONICAL),
		}
	}
}

/// Code proofs of the admission walk and of the compare against an expected
/// encoding, which `cargo kani` runs.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// A universal SET that a proof draws, with the order that X.690 § 11.6
	/// gives its elements.
	struct DrawnSet<const N: usize, const P: usize> {
		/// The DER that encodes the SET.
		der: [u8; N],
		/// The order of each element and the one after it, in each SET of
		/// `der`, read from the drawn values apart from their encodings.
		pairs: [Ordering; P],
	}

	/// The DER of a SET that holds the one-octet OCTET STRING values `first`
	/// and `second`, in that order. The encodings `04 01 v` of two such values
	/// differ at `v` alone, so they sort as the values do.
	fn set_of_two(first: u8, second: u8) -> [u8; 8] {
		[0x31, 0x06, 0x04, 0x01, first, 0x04, 0x01, second]
	}

	/// A SET that holds two one-octet OCTET STRING values.
	fn a_set_of_two() -> DrawnSet<8, 1> {
		let [first, second]: [u8; 2] = kani::any();
		DrawnSet { der: set_of_two(first, second), pairs: [first.cmp(&second)] }
	}

	/// A SET that holds three one-octet OCTET STRING values.
	fn a_set_of_three() -> DrawnSet<11, 2> {
		let [first, second, third]: [u8; 3] = kani::any();
		let pairs = [first.cmp(&second), second.cmp(&third)];
		let rises = pairs.map(|pair| pair == Ordering::Less);

		kani::cover!(rises == [false, true], "the first pair alone breaks the order");
		kani::cover!(rises == [true, false], "the last pair alone breaks the order");

		let der = [0x31, 0x09, 0x04, 0x01, first, 0x04, 0x01, second, 0x04, 0x01, third];
		DrawnSet { der, pairs }
	}

	/// A SET that holds two SETs of two one-octet OCTET STRING values each. The
	/// two inner SETs share their header octets and differ at their values
	/// alone, so they sort as their pairs of values do, the first value first.
	fn a_set_of_sets() -> DrawnSet<18, 3> {
		let [first, second, third, fourth]: [u8; 4] = kani::any();
		let outer = (first, second).cmp(&(third, fourth));
		let pairs = [outer, first.cmp(&second), third.cmp(&fourth)];
		let rises = pairs.map(|pair| pair == Ordering::Less);

		kani::cover!(rises == [false, true, true], "the outer set alone breaks the order");
		kani::cover!(rises == [true, false, true], "the first inner set alone breaks the order");
		kani::cover!(rises == [true, true, false], "the second inner set alone breaks the order");

		let mut der = [0; 18];
		der[..2].copy_from_slice(&[0x31, 0x10]);
		der[2..10].copy_from_slice(&set_of_two(first, second));
		der[10..].copy_from_slice(&set_of_two(third, fourth));
		DrawnSet { der, pairs }
	}

	/// A SET that holds a NULL and two one-octet OCTET STRING values, with the
	/// NULL at place `null_at` of the three. The NULL differs from each
	/// OCTET STRING in tag and in length, and it sorts after both, because the
	/// tag 04 of an OCTET STRING lies below the tag 05 of a NULL.
	fn a_set_with_a_null(null_at: usize) -> DrawnSet<10, 2> {
		const NULL: (u8, u8) = (0x05, 0);

		let [first, second]: [u8; 2] = kani::any();
		let (der, keys) = match null_at {
			0 => (
				[0x31, 0x08, 0x05, 0x00, 0x04, 0x01, first, 0x04, 0x01, second],
				[NULL, (0x04, first), (0x04, second)],
			),
			1 => (
				[0x31, 0x08, 0x04, 0x01, first, 0x05, 0x00, 0x04, 0x01, second],
				[(0x04, first), NULL, (0x04, second)],
			),
			_ => (
				[0x31, 0x08, 0x04, 0x01, first, 0x04, 0x01, second, 0x05, 0x00],
				[(0x04, first), (0x04, second), NULL],
			),
		};

		let pairs = [keys[0].cmp(&keys[1]), keys[1].cmp(&keys[2])];
		DrawnSet { der, pairs }
	}

	/// The rule of the walk over a universal SET whose elements are one-octet
	/// OCTET STRING values, a NULL, or SETs of them, as
	/// [`DerAdmission::admit`] and its controls decide it under each set of
	/// rules:
	///
	/// - The walk admits the DER exactly when each SET in it holds each element
	///   below the one after it, which is the ascending order of X.690 § 11.6.
	/// - A refusal for a repeat needs two equal adjacent elements in a SET, and
	///   a refusal for the order needs an element above the one after it.
	///
	/// So the walk refuses each SET that repeats an element or holds one out of
	/// order, at each depth of the shape that `draw` gives.
	fn each_set_holds_its_elements_in_ascending_order<const N: usize, const P: usize>(
		draw: impl Fn() -> DrawnSet<N, P>,
		admit: impl Fn(DerAdmission, [u8; N]) -> DerResult<()>,
	) {
		let DrawnSet { der, pairs } = draw();
		let rules = if kani::any() {
			DerAdmission::SetOrder
		} else {
			DerAdmission::Cms
		};

		let ascending = pairs.iter().all(|pair| *pair == Ordering::Less);
		let repeats = pairs.contains(&Ordering::Equal);
		let descends = pairs.contains(&Ordering::Greater);

		kani::cover!(ascending, "each set holds its elements in ascending order");
		kani::cover!(repeats && !descends, "a repeat alone breaks the order");
		kani::cover!(descends && !repeats, "a descending pair alone breaks the order");

		let verdict = admit(rules, der).map_err(|error| error.kind());
		assert!(verdict.is_ok() == ascending);
		if let Err(kind) = verdict {
			let refused_for_a_repeat = kind == ErrorKind::SetDuplicate && repeats;
			let refused_for_the_order = kind == ErrorKind::SetOrdering && descends;
			assert!(refused_for_a_repeat || refused_for_the_order);
		}
	}

	/// The walk holds the rule of
	/// [`each_set_holds_its_elements_in_ascending_order`] over a SET of two.
	#[kani::proof]
	#[kani::unwind(8)]
	fn a_set_of_two_is_admitted_in_ascending_order_alone() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_two, DerAdmission::admit);
	}

	/// The control: a walk that names a repeat as an element out of order
	/// breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(8)]
	fn a_walk_that_names_a_repeat_out_of_order_breaks_the_rule() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_two, |rules: DerAdmission, der: [u8; 8]| {
			rules.admit(der).map_err(|error| match error.kind() {
				ErrorKind::SetDuplicate => ErrorKind::SetOrdering.into(),
				_ => error,
			})
		});
	}

	/// The walk holds the rule of
	/// [`each_set_holds_its_elements_in_ascending_order`] over a SET of three.
	#[kani::proof]
	#[kani::unwind(8)]
	fn a_set_of_three_is_admitted_in_ascending_order_alone() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_three, DerAdmission::admit);
	}

	/// The control: a walk that stops one element short of the end of a SET,
	/// as an off-by-one in its count of elements does, breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(8)]
	fn a_walk_that_stops_one_element_short_breaks_the_rule() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_three, |rules: DerAdmission, der: [u8; 11]| {
			rules.admit(set_of_two(der[4], der[7]))
		});
	}

	/// The walk holds the rule of
	/// [`each_set_holds_its_elements_in_ascending_order`] over a SET of SETs.
	/// The compare of the two inner SETs loops over their 8 octets, so the
	/// unwind bound is 9.
	#[kani::proof]
	#[kani::unwind(9)]
	fn a_set_of_sets_is_admitted_in_ascending_order_alone() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_sets, DerAdmission::admit);
	}

	/// The control: a walk that checks the outer SET alone breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(9)]
	fn a_walk_of_the_outer_set_alone_breaks_the_rule() {
		each_set_holds_its_elements_in_ascending_order(a_set_of_sets, |rules: DerAdmission, der: [u8; 18]| {
			rules.admit_elements(&Element::first(&der)?)
		});
	}

	/// The walk holds the rule of
	/// [`each_set_holds_its_elements_in_ascending_order`] over a SET whose
	/// elements differ in tag and in length, with the NULL at each place in
	/// turn. Under a drawn place, the walk needs more than 12 GB.
	#[kani::proof]
	#[kani::unwind(8)]
	fn a_set_with_a_null_is_admitted_in_ascending_order_alone() {
		for null_at in 0..3 {
			each_set_holds_its_elements_in_ascending_order(|| a_set_with_a_null(null_at), DerAdmission::admit);
		}
	}

	/// The control: a walk that sorts the shorter element first, as a compare
	/// by length does, breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(8)]
	fn a_walk_that_sorts_the_shorter_element_first_breaks_the_rule() {
		for null_at in 0..3 {
			each_set_holds_its_elements_in_ascending_order(
				|| a_set_with_a_null(null_at),
				|rules: DerAdmission, der: [u8; 10]| {
					let null_first = der[2] == 0x05;
					if null_first && der[6] < der[9] {
						Ok(())
					} else {
						rules.admit(der)
					}
				},
			);
		}
	}

	/// The most octets that the expected encoding and each run hold.
	const OCTETS: usize = 3;

	/// The most runs that the encoder writes.
	const RUNS: usize = 3;

	/// The compare answers `true` exactly when the runs that the encoder writes
	/// join to the expected octets. A prefix, an extension, and a changed octet
	/// each answer `false`, whatever the split into runs.
	#[kani::proof]
	#[kani::unwind(10)]
	fn the_compare_answers_true_for_the_expected_octets_alone() {
		let expected: [u8; OCTETS] = kani::any();
		let expected_len: usize = kani::any();
		kani::assume(expected_len <= OCTETS);

		let runs: [[u8; OCTETS]; RUNS] = kani::any();
		let run_lens: [usize; RUNS] = kani::any();
		kani::assume(run_lens.iter().all(|len| *len <= OCTETS));

		kani::cover!(expected_len == OCTETS, "the longest expected encoding");
		kani::cover!(expected_len == 0, "an empty expected encoding");
		kani::cover!(run_lens.iter().all(|len| *len == OCTETS), "every run holds the most octets");
		kani::cover!(run_lens.iter().all(|len| *len == 0), "every run is empty");

		let mut written = [0u8; OCTETS * RUNS];
		let mut written_len = 0;
		for (run, len) in runs.iter().zip(run_lens) {
			written[written_len..written_len + len].copy_from_slice(&run[..len]);
			written_len += len;
		}

		let verdict = Comparing::is_written_by(&expected[..expected_len], |comparing| {
			for (run, len) in runs.iter().zip(run_lens) {
				comparing.write(&run[..len])?;
			}

			Ok(())
		});

		kani::cover!(
			verdict == Ok(true) && expected_len == OCTETS && run_lens.iter().all(|len| *len < OCTETS),
			"the expected octets in several runs answer true"
		);
		kani::cover!(
			verdict == Ok(false) && written_len < expected_len && written[..written_len] == expected[..written_len],
			"a prefix of the expected octets answers false"
		);
		kani::cover!(
			verdict == Ok(false) && written_len > expected_len && written[..expected_len] == expected[..expected_len],
			"an extension of the expected octets answers false"
		);
		kani::cover!(
			verdict == Ok(false) && written_len == expected_len,
			"a changed octet answers false"
		);

		let same = written[..written_len] == expected[..expected_len];
		assert!(verdict == Ok(same));
	}
}
