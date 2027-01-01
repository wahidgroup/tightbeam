//! DER Sequence codecs that encode owned byte fields as OCTET STRING.
//!
//! `der_derive` 0.7 encodes an owned `Vec<u8>` field as `SEQUENCE OF INTEGER`,
//! which costs three to four wire bytes per payload byte and contradicts the
//! OCTET STRING schema this crate documents. The derive accepts
//! `#[asn1(type = "OCTET STRING")]` only for a borrowed `&[u8]`, so this
//! module keeps public fields as `Vec<u8>` and encodes the octet form.
//!
//! # Sources
//!
//! ITU publishes these Recommendations as PDF. Each link opens the 02/2021
//! English PDF at the file page that begins the cited clause (`#page=N`).
//!
//! - ITU-T X.680 (02/2021) § 23, notation for the octetstring type:
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=56>
//! - ITU-T X.680 (02/2021) § 25, notation for sequence types
//!   (`OPTIONAL` / `DEFAULT`):
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=57>
//! - ITU-T X.680 (02/2021) § 31, notation for prefixed types
//!   (`TaggedType` / `EXPLICIT`):
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=66>
//! - ITU-T X.690 (02/2021) § 8.7 / § 8.9, octetstring and sequence encodings:
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=18>
//! - ITU-T X.690 (02/2021) § 8.10 / § 8.14, sequence-of and prefixed-type
//!   encodings:
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=19>
//! - ITU-T X.690 (02/2021) § 11.5, set and sequence components with default
//!   value (DER omits a component equal to its default):
//!   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=29>

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::der::asn1::{ContextSpecific, OctetString, OctetStringRef};
use crate::der::{Decode, ErrorKind, FixedTag, Reader, Result, Tag, TagNumber};

#[cfg(any(
	all(feature = "transport", feature = "preview-pqc"),
	all(feature = "x509", feature = "std")
))]
use crate::der::DecodeValue;
#[cfg(feature = "colony")]
use crate::der::{Encode, EncodeValue, Length, Writer};

/// Decode one field through its own [`Decode`] impl, so a macro expansion
/// compiles whatever traits its call site imports.
pub(crate) fn decode_plain<'a, R: Reader<'a>, T: Decode<'a>>(reader: &mut R) -> Result<T> {
	reader.decode()
}

/// Refuse a context field numbered below `number` ahead of the field
/// `number`, whose tag is constructed when `constructed` holds.
///
/// `der` 0.7 skips a context field numbered below `number` while it looks for
/// `number`, so a repeated field, or one out of schema order, would decode as
/// if it were absent. DER encodes each field of a SEQUENCE once, in the order
/// of the definition, so the context-field decoders refuse it.
///
/// # Sources
///
/// - ITU-T X.690 (02/2021) § 8.9.2, the order of sequence components:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=18>
fn refuse_lower_context<'a, R: Reader<'a>>(reader: &mut R, number: TagNumber, constructed: bool) -> Result<()> {
	if let Some(octet) = reader.peek_byte() {
		let next = Tag::try_from(octet)?;
		if next.is_context_specific() && next.number() < number {
			let expected = Tag::ContextSpecific { constructed, number };
			return Err(next.unexpected_error(Some(expected)));
		}
	}

	Ok(())
}

/// Decode an optional EXPLICIT `[number]` field, the `ctx` kind. It refuses
/// a context field numbered below `number` ahead of it.
pub(crate) fn decode_ctx_explicit<'a, R: Reader<'a>, T: Decode<'a>>(
	reader: &mut R,
	number: TagNumber,
) -> Result<Option<T>> {
	refuse_lower_context(reader, number, true)?;

	let field = ContextSpecific::<T>::decode_explicit(reader, number)?;
	Ok(field.map(|field| field.value))
}

/// Decode an optional IMPLICIT `[number]` field, the `implicit` kind. It
/// refuses a context field numbered below `number` ahead of it.
///
/// It sits behind the gates of its consumers, so a minimal build omits it.
#[cfg(any(
	all(feature = "transport", feature = "preview-pqc"),
	all(feature = "x509", feature = "std")
))]
pub(crate) fn decode_ctx_implicit<'a, R: Reader<'a>, T: DecodeValue<'a> + FixedTag>(
	reader: &mut R,
	number: TagNumber,
) -> Result<Option<T>> {
	refuse_lower_context(reader, number, T::TAG.is_constructed())?;

	let field = ContextSpecific::<T>::decode_implicit(reader, number)?;
	Ok(field.map(|field| field.value))
}

/// Decode a trailing `DEFAULT` field: an absent field takes the schema
/// default (a field equal to its default is omitted from the encoding).
///
/// A present field equal to the default is refused as non-canonical.
/// Accepting both forms would give one value two distinct signed encodings.
///
/// # Sources
///
/// - ITU-T X.690 (02/2021) § 11.5, set and sequence components with default
///   value:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=29>
pub(crate) fn decode_or_default<'a, R: Reader<'a>, T>(reader: &mut R, default: T) -> Result<T>
where
	T: Decode<'a> + FixedTag + PartialEq,
{
	if reader.is_finished() {
		return Ok(default);
	}

	let value = reader.decode::<T>()?;
	if value == default {
		return Err(ErrorKind::Noncanonical { tag: T::TAG }.into());
	}

	Ok(value)
}

/// Encode a `DEFAULT` field, which DER omits when its value equals the
/// schema default.
///
/// # Sources
///
/// - ITU-T X.690 (02/2021) § 11.5, set and sequence components with default
///   value:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=29>
pub(crate) fn default_field<T: Copy + PartialEq>(value: &T, default: T) -> Option<T> {
	if *value == default {
		return None;
	}

	Some(*value)
}

/// Decode one `OCTET STRING` into owned bytes.
pub(crate) fn decode_octets<'a, R: Reader<'a>>(reader: &mut R) -> Result<Vec<u8>> {
	Ok(OctetString::decode(reader)?.into_bytes())
}

/// Decode an optional `OCTET STRING` into owned bytes.
///
/// It sits behind the `colony-wire` gate of its only consumers, the colony
/// message codecs, so a minimal build omits it.
#[cfg(feature = "colony-wire")]
pub(crate) fn decode_octets_opt<'a, R: Reader<'a>>(reader: &mut R) -> Result<Option<Vec<u8>>> {
	Ok(Option::<OctetString>::decode(reader)?.map(OctetString::into_bytes))
}

/// Decode a `SEQUENCE OF OCTET STRING` into owned byte vectors.
///
/// It sits behind the `colony` gate of its only consumers, the colony
/// message codecs, so a minimal build omits it.
#[cfg(feature = "colony")]
pub(crate) fn decode_octets_seq<'a, R: Reader<'a>>(reader: &mut R) -> Result<Vec<Vec<u8>>> {
	Ok(Vec::<OctetString>::decode(reader)?
		.into_iter()
		.map(OctetString::into_bytes)
		.collect())
}

/// Borrow bytes as an encodable `OCTET STRING`.
pub(crate) fn octets_ref(bytes: &(impl AsRef<[u8]> + ?Sized)) -> Result<OctetStringRef<'_>> {
	let bytes = bytes.as_ref();
	OctetStringRef::new(bytes)
}

/// Borrow optional bytes as an encodable `OCTET STRING OPTIONAL`.
///
/// It sits behind the `colony-wire` gate of its only consumers, the colony
/// message codecs, so a minimal build omits it.
#[cfg(feature = "colony-wire")]
pub(crate) fn octets_opt_ref(bytes: &Option<Vec<u8>>) -> Result<Option<OctetStringRef<'_>>> {
	bytes.as_deref().map(OctetStringRef::new).transpose()
}

/// Borrow byte vectors as an encodable `SEQUENCE OF OCTET STRING`.
///
/// It sits behind the `colony` gate of its only consumers, the colony
/// message codecs, so a minimal build omits it.
#[cfg(feature = "colony")]
pub(crate) fn octets_seq_refs(list: &(impl AsRef<[Vec<u8>]> + ?Sized)) -> Result<Vec<OctetStringRef<'_>>> {
	let list = list.as_ref();
	list.iter().map(|bytes| OctetStringRef::new(bytes)).collect()
}

/// A borrowed slice as an encodable `SEQUENCE OF`, which encodes each element
/// in place, as `der` encodes a `Vec` of them.
///
/// It sits behind the `colony` gate of its only consumers, the lent colony
/// messages, so a minimal build omits it.
#[cfg(feature = "colony")]
pub(crate) struct SequenceOfRef<'a, T>(pub(crate) &'a [T]);

#[cfg(feature = "colony")]
impl<T: Encode> EncodeValue for SequenceOfRef<'_, T> {
	fn value_len(&self) -> Result<Length> {
		self.0
			.iter()
			.try_fold(Length::ZERO, |length, element| length + element.encoded_len()?)
	}

	fn encode_value(&self, writer: &mut impl Writer) -> Result<()> {
		self.0.iter().try_for_each(|element| element.encode(writer))
	}
}

#[cfg(feature = "colony")]
impl<T> FixedTag for SequenceOfRef<'_, T> {
	const TAG: Tag = Tag::Sequence;
}

/// Implements [`der::Sequence`] with `OCTET STRING` wire encoding for byte
/// fields while the public field types remain `Vec<u8>` and `Vec<Vec<u8>>`.
///
/// The generated impls follow `#[derive(der::Sequence)]` field for field.
/// The byte-field codecs differ, and the `ctx`, `implicit`, and `default`
/// kinds refuse the non-canonical forms that the derive accepts. Field kinds:
///
/// - `plain`: delegate to the field type's `Decode`/`Encode` impls (including plain `Option<T>` fields).
/// - `octets`: `Vec<u8>` as `OCTET STRING`.
/// - `octets_opt`: `Option<Vec<u8>>` as `OCTET STRING OPTIONAL`.
/// - `octets_seq`: `Vec<Vec<u8>>` as `SEQUENCE OF OCTET STRING`.
/// - `ctx($tag)`: `Option<T>` as EXPLICIT `[$tag] T OPTIONAL`.
/// - `implicit($tag)`: `Option<T>` as IMPLICIT `[$tag] T OPTIONAL`.
/// - `default($value)`: trailing `T DEFAULT $value` for `Copy` scalars.
///   The field is omitted when equal to `$value`.
///
/// One more form:
///
/// - `encode $name { .. }` writes the encoder alone, for a type that has a
///   [`DecodeValue`](der::DecodeValue) of its own.
///
/// # Sources
///
/// - ITU-T X.680 (02/2021) § 23 / § 25 / § 31:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=56>,
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=57>,
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.680-202102-I%21%21PDF-E&lang=e&type=items#page=66>
/// - ITU-T X.690 (02/2021) § 8.7 / § 8.9:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=18>
/// - ITU-T X.690 (02/2021) § 8.10 / § 8.14:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=19>
/// - ITU-T X.690 (02/2021) § 11.5:
///   <https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.690-202102-I%21%21PDF-E&lang=e&type=items#page=29>
macro_rules! wire_sequence {
	(@decode $reader:ident, plain) => {
		$crate::wire::decode_plain($reader)?
	};
	(@decode $reader:ident, octets) => {
		$crate::wire::decode_octets($reader)?
	};
	(@decode $reader:ident, octets_opt) => {
		$crate::wire::decode_octets_opt($reader)?
	};
	(@decode $reader:ident, octets_seq) => {
		$crate::wire::decode_octets_seq($reader)?
	};
	(@decode $reader:ident, ctx($tag:expr)) => {
		$crate::wire::decode_ctx_explicit($reader, $tag)?
	};
	(@decode $reader:ident, implicit($tag:expr)) => {
		$crate::wire::decode_ctx_implicit($reader, $tag)?
	};
	(@decode $reader:ident, default($value:expr)) => {
		$crate::wire::decode_or_default($reader, $value)?
	};
	(@encodable $self:ident, $field:ident, plain) => {
		&$self.$field
	};
	(@encodable $self:ident, $field:ident, octets) => {
		&$crate::wire::octets_ref(&$self.$field)?
	};
	(@encodable $self:ident, $field:ident, octets_opt) => {
		&$crate::wire::octets_opt_ref(&$self.$field)?
	};
	(@encodable $self:ident, $field:ident, octets_seq) => {
		&$crate::wire::octets_seq_refs(&$self.$field)?
	};
	(@encodable $self:ident, $field:ident, ctx($tag:expr)) => {
		&$self.$field.as_ref().map(|value| ::der::asn1::ContextSpecificRef {
			tag_number: $tag,
			tag_mode: ::der::TagMode::Explicit,
			value,
		})
	};
	(@encodable $self:ident, $field:ident, implicit($tag:expr)) => {
		&$self.$field.as_ref().map(|value| ::der::asn1::ContextSpecificRef {
			tag_number: $tag,
			tag_mode: ::der::TagMode::Implicit,
			value,
		})
	};
	(@encodable $self:ident, $field:ident, default($value:expr)) => {
		&$crate::wire::default_field(&$self.$field, $value)
	};
	(encode $name:ident { $($fields:tt)+ }) => {
		wire_sequence!(@encoder ['wire] [] [$name] { $($fields)+ });
	};
	($name:ident { $($fields:tt)+ }) => {
		wire_sequence!(@decoder ['wire] [$name] { $($fields)+ });
		wire_sequence!(@encoder ['wire] [] [$name] { $($fields)+ });
	};
	($name:ident<$lt:lifetime> { $($fields:tt)+ }) => {
		wire_sequence!(@decoder [$lt] [$name<$lt>] { $($fields)+ });
		wire_sequence!(@encoder [$lt] [<$lt>] [$name<$lt>] { $($fields)+ });
	};
	(
		@decoder [$lt:lifetime] [$($ty:tt)+]
		{ $($field:ident : $kind:tt $(($tag:expr))?),+ $(,)? }
	) => {
		impl<$lt> ::der::DecodeValue<$lt> for $($ty)+ {
			fn decode_value<R: ::der::Reader<$lt>>(
				reader: &mut R,
				header: ::der::Header,
			) -> ::der::Result<Self> {
				reader.read_nested(header.length, |reader| {
					$(let $field = wire_sequence!(@decode reader, $kind $(($tag))?);)+

					::core::result::Result::Ok(Self { $($field),+ })
				})
			}
		}
	};
	(
		@encoder [$lt:lifetime] [$($generics:tt)*] [$($ty:tt)+]
		{ $($field:ident : $kind:tt $(($tag:expr))?),+ $(,)? }
	) => {
		impl $($generics)* ::der::EncodeValue for $($ty)+ {
			fn value_len(&self) -> ::der::Result<::der::Length> {
				use ::der::Encode as _;

				// A field that the list leaves out does not compile.
				let Self { $($field: _),+ } = self;

				let mut length = ::der::Length::ZERO;
				$(length = (length + wire_sequence!(@encodable self, $field, $kind $(($tag))?).encoded_len()?)?;)+

				::core::result::Result::Ok(length)
			}

			fn encode_value(&self, writer: &mut impl ::der::Writer) -> ::der::Result<()> {
				use ::der::Encode as _;

				$(wire_sequence!(@encodable self, $field, $kind $(($tag))?).encode(writer)?;)+

				::core::result::Result::Ok(())
			}
		}

		impl<$lt> ::der::Sequence<$lt> for $($ty)+ {}
	};
}

pub(crate) use wire_sequence;

#[cfg(test)]
mod tests {
	use core::ops::RangeInclusive;

	use crate::asn1::admission::fixtures::{der_refusal, tlv};
	use crate::asn1::GcmParameters;
	use crate::der::{AnyRef, Encode};
	use crate::testing::fixtures::der_round_trip;
	use crate::testing::TestResult;

	#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
	use crate::asn1::GcmParametersRef;
	#[cfg(feature = "colony")]
	use crate::colony::protocol::{GossipRumor, GossipRumorKind};
	#[cfg(feature = "colony-wire")]
	use crate::colony::work::ClusterWorkRequest;
	#[cfg(feature = "colony")]
	use crate::der::TagNumber;
	#[cfg(feature = "transport-multiplex")]
	use crate::transport::envelopes::{MuxOpenPackage, MuxStreamKind};
	#[cfg(feature = "colony")]
	use crate::DigestInfo;

	use super::*;

	#[derive(Debug, Clone, PartialEq, Eq)]
	struct Probe {
		count: u64,
		body: Vec<u8>,
	}

	wire_sequence!(Probe { count: plain, body: octets });

	fn probe() -> Probe {
		Probe { count: 7, body: Vec::from([0x78; 4]) }
	}

	/// A plain field and an octet field decode again to the value that wrote
	/// them.
	#[test]
	fn round_trips_plain_and_octet_fields() {
		assert_eq!(der_round_trip(&probe()), probe());
	}

	/// An owned byte field costs one wire byte per payload byte plus the
	/// two-byte OCTET STRING header, which is less than the SEQUENCE OF
	/// INTEGER form costs.
	#[test]
	fn encodes_bytes_as_octet_string() -> TestResult {
		let encoded = probe().to_der()?;
		// SEQUENCE { INTEGER 7, OCTET STRING 78 78 78 78 }.
		assert_eq!(encoded, [0x30, 0x09, 0x02, 0x01, 0x07, 0x04, 0x04, 0x78, 0x78, 0x78, 0x78]);
		Ok(())
	}

	// The field kinds are gated with the helpers they expand to.
	#[cfg(feature = "colony")]
	#[derive(Debug, Clone, PartialEq, Eq)]
	struct ColonyProbe {
		count: u64,
		note: Option<Vec<u8>>,
		digests: Vec<Vec<u8>>,
		tagged: Option<DigestInfo>,
	}

	#[cfg(feature = "colony")]
	wire_sequence!(ColonyProbe { count: plain, note: octets_opt, digests: octets_seq, tagged: ctx(TagNumber::N0) });

	#[cfg(feature = "colony")]
	fn colony_probe() -> ColonyProbe {
		ColonyProbe {
			count: 7,
			note: Some(Vec::from([0xAA, 0xBB])),
			digests: Vec::from([Vec::from([1, 2]), Vec::from([3])]),
			tagged: None,
		}
	}

	// Each field kind decodes again to the value that wrote it, with its
	// optionals present or absent.
	#[cfg(feature = "colony")]
	crate::tb_cases! {
		fn round_trips(original: ColonyProbe) {
			assert_eq!(der_round_trip(&original), original);
		}
		cases {
			all_field_kinds => colony_probe(),
			absent_optionals => ColonyProbe { note: None, digests: Vec::new(), ..colony_probe() },
		}
	}

	#[derive(Debug, Clone, PartialEq, Eq)]
	struct BudgetProbe {
		budget: u8,
	}

	const BUDGET_DEFAULT: u8 = 7;

	wire_sequence!(BudgetProbe { budget: default(BUDGET_DEFAULT) });

	/// A field equal to its default is omitted from the wire, and the decode
	/// restores the default.
	#[test]
	fn default_field_is_omitted_on_the_wire() -> TestResult {
		let encoded = BudgetProbe { budget: BUDGET_DEFAULT }.to_der()?;
		let decoded = BudgetProbe::from_der(&encoded)?;
		assert_eq!(encoded, [0x30, 0x00]);
		assert_eq!(decoded, BudgetProbe { budget: BUDGET_DEFAULT });
		Ok(())
	}

	/// A field that differs from its default travels on the wire and decodes
	/// back.
	#[test]
	fn non_default_field_round_trips() {
		let original = BudgetProbe { budget: 5 };
		assert_eq!(der_round_trip(&original), original);
	}

	/// A field present with the value of its default is refused as
	/// non-canonical.
	#[test]
	fn present_default_value_is_refused_as_noncanonical() {
		// SEQUENCE { INTEGER 7 }: an encoder that breaks ITU-T X.690 § 11.5
		// writes the schema default in place of an omitted field. The module
		// `# Sources` links the recommendation.
		let encoded = [0x30, 0x03, 0x02, 0x01, 0x07];
		let refused = BudgetProbe::from_der(&encoded);
		assert_eq!(der_refusal(refused), Some(ErrorKind::Noncanonical { tag: Tag::Integer }));
	}

	/// One real `DEFAULT` field of a wire type, which the type holds as its
	/// last field.
	struct DefaultField {
		/// Each value that the field holds.
		values: RangeInclusive<u8>,
		/// The default that the schema gives the field.
		default: u8,
		/// The DER of the type with a value in the field.
		encode: fn(u8) -> Result<Vec<u8>>,
		/// The field of the type that a DER decodes to.
		decode: fn(&[u8]) -> Result<u8>,
		/// The tag and the contents octets of the field at its default, as an
		/// encoder that breaks ITU-T X.690 § 11.5 writes them.
		written_default: (Tag, &'static [u8]),
	}

	/// The DER of `GCMParameters` of a 12-octet nonce with `aes_icv_len`.
	fn gcm_parameters(aes_icv_len: u8) -> Result<Vec<u8>> {
		let aes_nonce = OctetString::new([0x00; 12])?;
		GcmParameters { aes_nonce, aes_icv_len }.to_der()
	}

	/// The `aes-ICVlen` of the `GCMParameters` that `der` encodes.
	fn icv_len_of(der: &[u8]) -> Result<u8> {
		let parameters = GcmParameters::from_der(der)?;
		Ok(parameters.aes_icv_len)
	}

	/// The DER of the borrowed `GCMParameters` of a 12-octet nonce with
	/// `aes_icv_len`.
	#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
	fn borrowed_gcm_parameters(aes_icv_len: u8) -> Result<Vec<u8>> {
		let aes_nonce = OctetStringRef::new(&[0x00; 12])?;
		GcmParametersRef { aes_nonce, aes_icv_len }.to_der()
	}

	/// The `aes-ICVlen` of the borrowed `GCMParameters` that `der` encodes.
	#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
	fn icv_len_of_borrowed(der: &[u8]) -> Result<u8> {
		let parameters = GcmParametersRef::from_der(der)?;
		Ok(parameters.aes_icv_len)
	}

	/// The DER of a work request of one octet to the ping servlet with
	/// `hops_remaining`.
	#[cfg(feature = "colony-wire")]
	fn work_request(hops_remaining: u8) -> Result<Vec<u8>> {
		let servlet_type = crate::urn!("tightbeam", "servlet:ping");
		let request = ClusterWorkRequest { servlet_type, payload: Vec::from([0x01]), hops_remaining };
		request.to_der()
	}

	/// The relay budget of the work request that `der` encodes.
	#[cfg(feature = "colony-wire")]
	fn hops_of_work_request(der: &[u8]) -> Result<u8> {
		let request = ClusterWorkRequest::from_der(der)?;
		Ok(request.hops_remaining)
	}

	/// The DER of an empty unrouted unary open with `hops_remaining`.
	#[cfg(feature = "transport-multiplex")]
	fn mux_open(hops_remaining: u8) -> Result<Vec<u8>> {
		let open = MuxOpenPackage::new(1, true, MuxStreamKind::Unary, Vec::new())?;
		open.with_route(None, hops_remaining).to_der()
	}

	/// The relay budget of the open that `der` encodes.
	#[cfg(feature = "transport-multiplex")]
	fn hops_of_mux_open(der: &[u8]) -> Result<u8> {
		let open = MuxOpenPackage::from_der(der)?;
		Ok(open.hops_remaining)
	}

	/// The DER of an empty rumor of the kind numbered `kind`.
	#[cfg(feature = "colony")]
	fn gossip_rumor(kind: u8) -> Result<Vec<u8>> {
		let kind = GossipRumorKind::try_from(kind)?;
		GossipRumor { payload: Vec::new(), kind }.to_der()
	}

	/// The number of the kind of the rumor that `der` encodes.
	#[cfg(feature = "colony")]
	fn kind_of_gossip_rumor(der: &[u8]) -> Result<u8> {
		let rumor = GossipRumor::from_der(der)?;
		Ok(rumor.kind as u8)
	}

	// Each real `DEFAULT` field of the wire types has one encoding
	// (ITU-T X.690 § 11.5):
	//
	// - Each value of the field decodes from its encoding to itself.
	// - The decode refuses the default written out as non-canonical, so the
	//   default round-trips only when the encoder omits it.
	crate::tb_cases! {
		fn a_real_default_field_has_one_encoding(field: DefaultField) -> TestResult {
			// 1. Each value round-trips.
			for value in field.values {
				let encoded = (field.encode)(value)?;
				let decoded = (field.decode)(&encoded)?;
				assert_eq!(decoded, value);
			}

			// 2. The default written after the other fields is refused.
			let omitted = (field.encode)(field.default)?;
			let fields = AnyRef::from_der(&omitted)?.value();
			let (tag, contents) = field.written_default;
			let written = tlv(Tag::Sequence, &[fields, &tlv(tag, contents)].concat());

			let refused = (field.decode)(&written);
			assert_eq!(der_refusal(refused), Some(ErrorKind::Noncanonical { tag }));
			Ok(())
		}
		cases {
			/// `aes-ICVlen` defaults to 12 (RFC 5084 §3.2).
			in_gcm_parameters => DefaultField {
				values: 0..=u8::MAX,
				default: 12,
				encode: gcm_parameters,
				decode: icv_len_of,
				written_default: (Tag::Integer, &[0x0C]),
			},
			/// The borrowed form of `GCMParameters` holds the same default.
			#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
			in_borrowed_gcm_parameters => DefaultField {
				values: 0..=u8::MAX,
				default: 12,
				encode: borrowed_gcm_parameters,
				decode: icv_len_of_borrowed,
				written_default: (Tag::Integer, &[0x0C]),
			},
			/// The relay budget defaults to the origin sentinel 255, which an
			/// INTEGER writes with a leading zero octet (ITU-T X.690 § 8.3.3).
			#[cfg(feature = "colony-wire")]
			in_a_work_request => DefaultField {
				values: 0..=u8::MAX,
				default: u8::MAX,
				encode: work_request,
				decode: hops_of_work_request,
				written_default: (Tag::Integer, &[0x00, 0xFF]),
			},
			/// The relay budget of an open holds the default of a work request.
			#[cfg(feature = "transport-multiplex")]
			in_a_mux_open => DefaultField {
				values: 0..=u8::MAX,
				default: u8::MAX,
				encode: mux_open,
				decode: hops_of_mux_open,
				written_default: (Tag::Integer, &[0x00, 0xFF]),
			},
			/// The kind of a rumor takes the values 0 and 1, and defaults to
			/// the application kind 0.
			#[cfg(feature = "colony")]
			in_a_gossip_rumor => DefaultField {
				values: 0..=1,
				default: 0,
				encode: gossip_rumor,
				decode: kind_of_gossip_rumor,
				written_default: (Tag::Enumerated, &[0x00]),
			},
		}
	}
}

/// Code proofs of the context-field guard and the `DEFAULT` field rule, which
/// `cargo kani` runs over every octet of one field.
#[cfg(kani)]
mod proofs {
	use super::*;
	use crate::der::SliceReader;

	/// The guard of a context field numbered `number` refuses a context field
	/// numbered below it, admits that field and each later one, admits the end
	/// of the input, and reads no octet.
	#[kani::proof]
	fn a_lower_context_field_is_refused_ahead_of_a_higher_one() {
		let octet: u8 = kani::any();
		let present: bool = kani::any();
		let number: u8 = kani::any_where(|number: &u8| *number <= 30);
		let constructed: bool = kani::any();

		let octets = [octet];
		let input = &octets[..usize::from(present)];
		let Ok(mut reader) = SliceReader::new(input) else {
			return;
		};

		kani::cover!(number == 30, "the highest field number of one octet");
		kani::cover!(number == 0, "the lowest field number");

		let verdict = refuse_lower_context(&mut reader, TagNumber::new(number), constructed);

		let context = present && octet & 0xC0 == 0x80;
		let field = octet & 0x1F;

		kani::cover!(verdict.is_ok(), "the guard admits");
		kani::cover!(verdict.is_err(), "the guard refuses");
		kani::cover!(context && field < number, "a lower context field is ahead");
		kani::cover!(context && number <= field && field <= 30, "the field or a later one is ahead");
		kani::cover!(!present, "the input is at its end");

		if context && field < number {
			assert!(verdict.is_err());
		}
		if context && number <= field && field <= 30 {
			assert!(verdict.is_ok());
		}
		if !present {
			assert!(verdict.is_ok());
		}

		assert!(reader.position() == crate::der::Length::ZERO);
	}

	/// A field whose encoding is its one octet.
	///
	/// The proof checks the `DEFAULT` rule on this field, apart from the
	/// INTEGER codec of `der`, because a proof of that decode passes the 12 GB
	/// cap of a run. The test table `a_real_default_field_has_one_encoding`
	/// runs that codec on each real `DEFAULT` field.
	#[derive(Clone, Copy, Debug, PartialEq, Eq)]
	struct Octet(u8);

	impl FixedTag for Octet {
		const TAG: Tag = Tag::Integer;
	}

	impl<'a> Decode<'a> for Octet {
		fn decode<R: Reader<'a>>(reader: &mut R) -> Result<Self> {
			reader.read_byte().map(Self)
		}
	}

	/// Decode one trailing `DEFAULT` field that holds `field`, or no field.
	fn decode_field(field: Option<Octet>, default: Octet) -> Result<Octet> {
		let octets = [field.map_or(0, |Octet(value)| value)];
		let input = &octets[..usize::from(field.is_some())];
		let mut reader = SliceReader::new(input)?;

		decode_or_default(&mut reader, default)
	}

	/// A trailing `DEFAULT` field decodes to the value its encoder wrote, and
	/// the decode refuses the present form of the default, so each value has
	/// one encoding.
	#[kani::proof]
	fn a_default_field_has_one_encoding() {
		let value = Octet(kani::any());
		let default = Octet(kani::any());

		let written = default_field(&value, default);

		kani::cover!(written.is_none(), "a value equal to the default is omitted");
		kani::cover!(written.is_some(), "a value apart from the default is written");

		assert!(decode_field(written, default) == Ok(value));
		assert!(decode_field(Some(default), default).is_err());
	}
}
