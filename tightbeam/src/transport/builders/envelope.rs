//! Envelope builder for constructing wire-level envelopes.

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, sync::Arc};

#[cfg(feature = "std")]
use std::sync::Arc;

use crate::asn1::{AuthEnvelopedData, Frame};
use crate::builder::TypeBuilder;
use crate::der::Encode;
use crate::transport::error::{TransportError, TransportFailure};
use crate::transport::{CheckedLimits, ResponsePackage, TransportEnvelope, TransportResult, WireEnvelope, WireMode};
use crate::TightBeamError;

use crate::crypto::aead::SendCipher;

#[derive(Debug)]
pub(crate) enum EnvelopePayload {
	Request { message: Box<Frame> },
	Response { package: ResponsePackage },
	Transport { envelope: TransportEnvelope },
}

impl EnvelopePayload {
	pub(crate) fn materialize(self) -> TransportEnvelope {
		match self {
			Self::Request { message } => TransportEnvelope::new_request(*message),
			Self::Response { package } => TransportEnvelope::from(package),
			Self::Transport { envelope } => envelope,
		}
	}
}

/// How an envelope leaves the builder: in the clear, or as one record under a
/// send cipher.
///
/// The encrypted form holds its cipher, so an encrypted envelope always names
/// the cipher that seals it.
#[derive(Clone, Copy)]
pub(crate) enum Sealing<'a> {
	/// The envelope travels in the clear.
	Cleartext,
	/// The envelope travels as one record that the cipher seals.
	Encrypted(&'a SendCipher),
}

impl Sealing<'_> {
	/// The wire mode of this sealing, whose ceiling the wire form must fit.
	const fn mode(&self) -> WireMode {
		match self {
			Self::Cleartext => WireMode::Cleartext,
			Self::Encrypted(_) => WireMode::Encrypted,
		}
	}
}

/// The builder of a [`WireEnvelope`], with shared size validation and
/// encryption.
pub struct EnvelopeBuilder<'a> {
	pub(crate) payload: EnvelopePayload,
	pub(crate) limits: CheckedLimits,
	sealing: Sealing<'a>,
}

impl<'a> EnvelopeBuilder<'a> {
	fn new(payload: EnvelopePayload) -> Self {
		Self { payload, limits: CheckedLimits::default(), sealing: Sealing::Cleartext }
	}

	/// Create a builder configured for a request frame.
	pub fn request(message: Frame) -> Self {
		Self::new(EnvelopePayload::Request { message: Box::new(message) })
	}

	/// Create a builder configured for a response package.
	pub fn response(package: ResponsePackage) -> Self {
		Self::new(EnvelopePayload::Response { package })
	}

	/// Create a builder around an existing transport envelope.
	pub fn transport(envelope: TransportEnvelope) -> Self {
		Self::new(EnvelopePayload::Transport { envelope })
	}

	/// Sends the envelope in the clear, which a builder does unless
	/// [`Self::sealed_by`] names a cipher.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::transport::{EnvelopeBuilder, WireEnvelope};
	///
	/// let wire = EnvelopeBuilder::request(TestFrame::v0(None, None)).cleartext().finish()?;
	/// assert!(matches!(wire, WireEnvelope::Cleartext(_)));
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn cleartext(self) -> Self {
		self.with_sealing(Sealing::Cleartext)
	}

	/// Seals the envelope under `cipher` as one record, which takes the next
	/// sequence number of the cipher.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::aead::{RecordDirection, RuntimeAead, SendCipher};
	/// use tightbeam::crypto::profiles::DefaultCryptoProvider;
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::transport::{EnvelopeBuilder, WireEnvelope};
	///
	/// let key = RuntimeAead::new::<DefaultCryptoProvider>(vec![0u8; 32])?;
	/// let cipher = SendCipher::new(key, 0, RecordDirection::ClientToServer);
	///
	/// let wire = EnvelopeBuilder::request(TestFrame::v0(None, None)).sealed_by(&cipher).finish()?;
	/// assert!(matches!(wire, WireEnvelope::Encrypted(_)));
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn sealed_by(self, cipher: &'a SendCipher) -> Self {
		self.with_sealing(Sealing::Encrypted(cipher))
	}

	/// Sends the envelope as `sealing` names.
	pub(crate) fn with_sealing(mut self, sealing: Sealing<'a>) -> Self {
		self.sealing = sealing;
		self
	}

	/// Replace every ceiling this envelope is measured against with `limits`,
	/// a set whose ceilings agree ([`TransportLimits::checked`]).
	///
	/// [`TransportLimits::checked`]: crate::transport::TransportLimits::checked
	pub fn with_limits(mut self, limits: CheckedLimits) -> Self {
		self.limits = limits;
		self
	}

	/// Finalize the builder into its wire form. A sealing under a cipher seals
	/// the envelope, and the call refuses a wire form past the envelope
	/// ceiling of its mode.
	///
	/// # Errors
	///
	/// - [`TransportError::MessageNotSent`] -- a request did not encode, seal,
	///   or fit its ceiling, and its frame travels with the error.
	/// - The error that the same failure of a response or a transport envelope converts into.
	pub fn finish(self) -> TransportResult<WireEnvelope> {
		let EnvelopeBuilder { payload, limits, sealing } = self;

		let envelope = payload.materialize();
		let request_frame = envelope.request_frame().map(Arc::clone);

		Self::wire_form(envelope, sealing, limits).map_err(|failure| Self::refusal(failure, request_frame))
	}

	/// The wire form of `envelope`, sealed as `sealing` names, within the
	/// envelope ceiling that `limits` sets for its mode.
	///
	/// A refusal drops the envelope and its wire form before the call returns,
	/// so the caller holds the last handle on the request frame.
	///
	/// # Errors
	///
	/// - [`TransportFailure::EncodingFailed`] -- the envelope does not encode.
	/// - [`TransportFailure::SizeExceeded`] -- the wire form passes the ceiling.
	/// - The failures of [`Self::encrypt`].
	fn wire_form(
		envelope: TransportEnvelope,
		sealing: Sealing<'_>,
		limits: CheckedLimits,
	) -> Result<WireEnvelope, TransportFailure> {
		let wire = match sealing {
			Sealing::Cleartext => WireEnvelope::Cleartext(envelope),
			Sealing::Encrypted(cipher) => WireEnvelope::Encrypted(Self::encrypt(envelope, cipher)?),
		};

		// The ceiling names the wire form, so the tag and wrapper are inside
		// the measurement. `encoded_len` computes it without building a
		// buffer.
		let ceiling = limits.envelope_ceiling(sealing.mode());
		let wire_len = u32::from(wire.encoded_len().map_err(|_| TransportFailure::EncodingFailed)?);
		if wire_len as usize > ceiling {
			return Err(TransportFailure::SizeExceeded);
		}

		Ok(wire)
	}

	/// The error of `failure`, which carries the frame of a refused request,
	/// so the caller need not reconstruct the request to retry it.
	fn refusal(failure: TransportFailure, request_frame: Option<Arc<Frame>>) -> TransportError {
		// The builder dropped its envelope, so the frame moves out of its
		// last handle unless the caller kept one of its own.
		let frame = request_frame.map(|arc| Arc::try_unwrap(arc).unwrap_or_else(|a| (*a).clone()));
		failure.with_optional_frame(frame)
	}

	/// Encode and seal one envelope with the session's send cipher.
	///
	/// The encoded envelope moves into the record, which encrypts it in place.
	///
	/// # Errors
	///
	/// - [`TransportFailure::EncodingFailed`] -- the envelope does not encode.
	/// - [`TransportFailure::RekeyRequired`] -- the cipher is at its record limit.
	/// - [`TransportFailure::EncryptionFailed`] -- the seal fails.
	fn encrypt(envelope: TransportEnvelope, cipher: &SendCipher) -> Result<AuthEnvelopedData, TransportFailure> {
		let encoded = envelope.to_der().map_err(|_| TransportFailure::EncodingFailed)?;
		// The send cipher owns the record sequence and draws each record's
		// content key.
		cipher.encrypt_next(encoded).map_err(|error| {
			// Rekey exhaustion stays distinguishable: the caller must
			// reestablish the session, not retry the write.
			match error {
				TightBeamError::RekeyRequired => TransportFailure::RekeyRequired,
				_ => TransportFailure::EncryptionFailed,
			}
		})
	}
}

impl<'a> TypeBuilder<WireEnvelope> for EnvelopeBuilder<'a> {
	type Error = TransportError;

	fn build(self) -> TransportResult<WireEnvelope> {
		self.finish()
	}
}
