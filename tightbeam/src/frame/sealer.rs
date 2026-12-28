//! The signer that the envelope of a sealed frame names.
//!
//! A signed frame that carries an envelope names its signer in the
//! authenticated attribute [`FRAME_SIGNER`] of that envelope, and the tag of
//! the body covers the attribute.
//!
//! - The decoder and the signature step refuse a signer that the envelope
//!   does not name, and the tag refuses an envelope that a party renames, so
//!   a sealed frame that opens names the party that sealed it.
//! - A plain frame carries no envelope, so it names no sealer.

use crate::asn1::admission::Comparing;
use crate::cms::cert::x509::attr::Attribute;
use crate::cms::signed_data::SignerIdentifier;
use crate::der::asn1::SetOfVec;
use crate::der::{Any, EncodeValue, Tag, Tagged};
use crate::error::Result;
use crate::oids::FRAME_SIGNER;

#[cfg(feature = "signature")]
use crate::TightBeamError;

use super::Frame;

/// The signer of a sealed frame, as the authenticated attribute
/// [`FRAME_SIGNER`] of its envelope names it.
///
/// A party that seals a frame with a cipher of its own gives
/// [`Sealer::attribute`] to the cipher as an authenticated attribute of the
/// envelope, then installs the envelope through
/// [`Frame::with_confidentiality`].
#[derive(Debug, Clone, Copy)]
pub struct Sealer<'a>(&'a SignerIdentifier);

impl<'a> Sealer<'a> {
	/// The sealer that `signer` names.
	pub fn new(signer: &'a SignerIdentifier) -> Self {
		Self(signer)
	}

	/// The authenticated attribute that names this sealer, whose one value is
	/// the `SignerIdentifier`.
	///
	/// # Errors
	///
	/// - [`TightBeamError::SerializationError`] -- the `SignerIdentifier` fails to encode.
	///
	/// [`TightBeamError::SerializationError`]: crate::TightBeamError::SerializationError
	pub fn attribute(&self) -> Result<Attribute> {
		let values = SetOfVec::try_from([Any::encode_from(self.0)?])?;
		Ok(Attribute { oid: FRAME_SIGNER, values })
	}
}

impl Frame {
	/// The value of the attribute that names the sealer in the envelope of
	/// this frame, or `None` when the frame is plain or its envelope names
	/// none.
	///
	/// # Errors
	///
	/// - The attributes carry [`FRAME_SIGNER`] twice, or the attribute holds other than one value.
	fn sealer(&self) -> crate::der::Result<Option<&Any>> {
		let envelope = self.metadata.confidentiality();
		let attributes = envelope.and_then(|envelope| envelope.auth_attrs.as_ref());
		let attributes = attributes.into_iter().flat_map(|attributes| attributes.iter());
		let mut named = attributes.filter(|attribute| attribute.oid == FRAME_SIGNER);

		let first = named.next();
		if named.next().is_some() {
			return Err(Tag::Set.value_error());
		}

		let Some(attribute) = first else {
			return Ok(None);
		};

		match attribute.values.as_slice() {
			[value] => Ok(Some(value)),
			_ => Err(Tag::Set.value_error()),
		}
	}

	/// Whether this frame is plain, or its envelope names `signer` as its
	/// sealer, and names none when `signer` is `None`. DER encodes each value
	/// one way, so the encodings agree when the identifiers do. The value of
	/// `signer` is compared as it encodes, against the value the attribute
	/// holds.
	///
	/// # Errors
	///
	/// - The errors of [`Frame::sealer`].
	/// - `signer` fails to encode.
	pub(super) fn sealed_by(&self, signer: Option<&SignerIdentifier>) -> crate::der::Result<bool> {
		if self.metadata.confidentiality.is_none() {
			return Ok(true);
		}

		let sealer = self.sealer()?;
		match (sealer, signer) {
			(None, None) => Ok(true),
			(Some(sealer), Some(signer)) if sealer.tag() == signer.tag() => {
				Comparing::is_written_by(sealer.value(), |writer| signer.encode_value(writer))
			}
			_ => Ok(false),
		}
	}

	/// Refuses a sealed frame whose envelope names another signer than
	/// `signer`, and names one when `signer` is `None`.
	///
	/// # Errors
	///
	/// - [`TightBeamError::SealerMismatch`] -- the envelope names another signer, or none.
	/// - [`TightBeamError::SerializationError`] -- the envelope carries the
	///   signer attribute twice or with other than one value, or `signer`
	///   fails to encode.
	#[cfg(feature = "signature")]
	pub(super) fn ensure_sealed_by(&self, signer: Option<&SignerIdentifier>) -> Result<()> {
		match self.sealed_by(signer)? {
			true => Ok(()),
			false => Err(TightBeamError::SealerMismatch),
		}
	}

	/// The decoder check that refuses a sealed frame whose envelope names
	/// another signer than the signature of the frame, or names one when the
	/// frame carries no signature.
	pub(super) fn refuse_other_sealer(&self) -> crate::der::Result<()> {
		let signer = self.nonrepudiation.as_ref().map(|signer_info| &signer_info.sid);
		match self.sealed_by(signer)? {
			true => Ok(()),
			false => Err(Tag::Sequence.value_error()),
		}
	}
}
