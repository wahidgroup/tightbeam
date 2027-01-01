#[cfg(all(feature = "signature", not(feature = "std")))]
use alloc::vec::Vec;

use crate::der::{Encode, Length, Tag};

#[cfg(feature = "signature")]
use crate::asn1::DigestInfo;
#[cfg(feature = "digest")]
use crate::asn1::Version;
#[cfg(feature = "signature")]
use crate::crypto::sign::SignedContent;
#[cfg(feature = "signature")]
use crate::der::asn1::ContextSpecificRef;
#[cfg(feature = "digest")]
use crate::der::{EncodeValue, FixedTag, Writer};
#[cfg(feature = "signature")]
use crate::der::{Header, TagMode, TagNumber};
#[cfg(feature = "signature")]
use crate::oids::DATA;
#[cfg(feature = "signature")]
use crate::Frame;
#[cfg(feature = "digest")]
use crate::Metadata;

/// The envelope view, the version and the metadata, that Frame Integrity
/// (FI) covers.
///
/// This view has no message field, so FI cannot cover the message.
/// It borrows the frame fields, so the builder and the verifier hash one
/// zero-copy encoding and the digest preimage cannot drift.
#[cfg(feature = "digest")]
pub(crate) struct FrameIntegrityScaffold<'a> {
	pub(crate) version: &'a Version,
	pub(crate) metadata: &'a Metadata,
}

#[cfg(feature = "digest")]
impl FixedTag for FrameIntegrityScaffold<'_> {
	const TAG: Tag = Tag::Sequence;
}

#[cfg(feature = "digest")]
impl EncodeValue for FrameIntegrityScaffold<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		self.version.encoded_len()? + self.metadata.encoded_len()?
	}

	fn encode_value(&self, encoder: &mut impl Writer) -> crate::der::Result<()> {
		self.version.encode(encoder)?;
		self.metadata.encode(encoder)?;
		Ok(())
	}
}

/// The to-be-signed (TBS) encoding of a frame: the DER of the frame without
/// `nonrepudiation`, in parts, so a signer digests the message in place.
///
/// The encoding leaves the signature out, so a signature cannot cover itself.
#[cfg(feature = "signature")]
pub(crate) struct TbsParts<'a> {
	/// The octets before `body`, which start with the header of the SEQUENCE.
	head: Vec<u8>,
	/// The octets that the frame lends.
	body: &'a [u8],
	/// The octets after `body`.
	tail: Vec<u8>,
}

#[cfg(feature = "signature")]
impl<'a> TbsParts<'a> {
	/// The encoding of `frame`, whose message is the lent part.
	///
	/// # Errors
	///
	/// - A field fails to encode, or the frame is longer than DER allows.
	pub(super) fn of(frame: &'a Frame) -> crate::der::Result<Self> {
		// The pattern names each field, so a new field does not compile until
		// this function encodes it or leaves it out.
		let Frame { version, metadata, message: body, integrity, nonrepudiation: _ } = frame;
		let tail = integrity.as_ref().map(Self::integrity).transpose()?.unwrap_or_default();

		let message = Header::new(Tag::OctetString, body.len())?;
		let before = (version.encoded_len()? + metadata.encoded_len()? + message.encoded_len()?)?;
		let fields = (before + Length::try_from(body.len())? + Length::try_from(tail.len())?)?;
		let sequence = Header::new(Tag::Sequence, fields)?;
		let head_len = (sequence.encoded_len()? + before)?;
		let mut head = Vec::with_capacity(usize::try_from(head_len)?);

		sequence.encode_to_vec(&mut head)?;
		version.encode_to_vec(&mut head)?;
		metadata.encode_to_vec(&mut head)?;
		message.encode_to_vec(&mut head)?;

		Ok(Self { head, body, tail })
	}

	/// The encoding of the field `integrity` that holds `value`.
	fn integrity(value: &DigestInfo) -> crate::der::Result<Vec<u8>> {
		ContextSpecificRef { tag_number: TagNumber::N0, tag_mode: TagMode::Explicit, value }.to_der()
	}

	/// The encoding of a frame that arrived with `fields` before its signature.
	///
	/// # Errors
	///
	/// - `fields` are longer than DER allows.
	#[cfg(feature = "bpsec")]
	pub(super) fn arrived(fields: &'a [u8]) -> crate::der::Result<Self> {
		let head = Header::new(Tag::Sequence, fields.len())?.to_der()?;
		Ok(Self { head, body: fields, tail: Vec::new() })
	}

	/// The parts, one after the other.
	pub(crate) fn as_slices(&self) -> [&[u8]; 3] {
		[&self.head, self.body, &self.tail]
	}

	/// The content of type `id-data` that the signature of the frame covers.
	pub(crate) fn content(&self) -> SignedContent<'_> {
		SignedContent::of_parts(DATA, self.as_slices())
	}
}
