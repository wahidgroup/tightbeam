//! A frame read where it arrived.
//!
//! [`ArrivedFrame`] is the one decoder of a [`Frame`]. It borrows the message
//! from the octets that arrived, so a node that only checks a frame copies no
//! message. An owned [`Frame`] copies it once.

use crate::der::asn1::OctetStringRef;
use crate::der::{Decode, DecodeValue, FixedTag, Header, Reader, Result, SliceReader, Tag, TagNumber};
use crate::wire::{decode_ctx_explicit, decode_plain};

use super::Frame;

#[cfg(all(feature = "bpsec", feature = "signature"))]
mod binding;

#[cfg(all(feature = "bpsec", feature = "signature"))]
pub(crate) use binding::{BundleSignature, NamedBundle};

/// A frame whose message lies in the octets that arrived.
///
/// It passed each check that a decoded [`Frame`] passes: the fields that its
/// version allows, and the signer that its envelope names.
pub(crate) struct ArrivedFrame<'a> {
	/// The fields of the frame, with an empty message.
	fields: Frame,
	/// The message.
	message: &'a [u8],
	/// The octets of the fields before the signature.
	#[cfg(all(feature = "bpsec", feature = "signature"))]
	covered: &'a [u8],
}

impl FixedTag for ArrivedFrame<'_> {
	const TAG: Tag = Tag::Sequence;
}

impl<'a> DecodeValue<'a> for ArrivedFrame<'a> {
	fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> Result<Self> {
		let contents = reader.read_slice(header.length)?;
		let mut reader = SliceReader::new(contents)?;

		let version = decode_plain(&mut reader)?;
		let metadata = decode_plain(&mut reader)?;
		let message = OctetStringRef::decode(&mut reader)?.as_bytes();
		let integrity = decode_ctx_explicit(&mut reader, TagNumber::N0)?;

		#[cfg(all(feature = "bpsec", feature = "signature"))]
		let covered = SliceReader::new(contents)?.read_slice(reader.position())?;

		let nonrepudiation = decode_ctx_explicit(&mut reader, TagNumber::N1)?;
		let message_apart = Default::default();
		let fields = Frame { version, metadata, message: message_apart, integrity, nonrepudiation };
		let fields = reader.finish(fields)?;
		fields.refuse_inadmissible()?;

		Ok(Self {
			fields,
			message,
			#[cfg(all(feature = "bpsec", feature = "signature"))]
			covered,
		})
	}
}

impl From<ArrivedFrame<'_>> for Frame {
	fn from(arrived: ArrivedFrame<'_>) -> Self {
		let ArrivedFrame { mut fields, message, .. } = arrived;
		fields.replace_body(message.to_vec());
		fields
	}
}

/// Reads the frame where it arrived, and copies its message.
impl<'a> DecodeValue<'a> for Frame {
	fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> Result<Self> {
		ArrivedFrame::decode_value(reader, header).map(Self::from)
	}
}
