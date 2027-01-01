#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::crypto::policy::VerificationPolicy;
use crate::crypto::profiles::SigningProvider;
use crate::crypto::sign::{
	CanonicalForm, CmsSigner, SignatureAlgorithmIdentifier, SignatureEncoding, Signed, SignerInfoDraft,
	SigningIdentity, VerifiedSignature,
};
use crate::crypto::x509::utils::CertificateExt;
use crate::crypto::x509::{ErasedSigning, PeerCertificate, Signing};
use crate::error::Result;
use crate::frame::TbsParts;
use crate::oids::FRAME_BUNDLE;
use crate::spki::SubjectPublicKeyInfoRef;
use crate::version::GatedField;
use crate::x509::Certificate;
use crate::{Frame, SignerInfo, TightBeamError};

impl Frame {
	/// Encode the frame as its to-be-signed (TBS) bytes for signature
	/// verification.
	///
	/// These bytes are the DER encoding of the frame with `nonrepudiation` set
	/// to `None`. The signer and the verifier read them in parts, so neither
	/// copies the message.
	pub fn to_tbs(&self) -> Result<Vec<u8>> {
		Ok(self.tbs_parts()?.as_slices().concat())
	}

	/// The bytes of [`Self::to_tbs`] in parts, one of which is the message in
	/// place.
	pub(crate) fn tbs_parts(&self) -> Result<TbsParts<'_>> {
		Ok(TbsParts::of(self)?)
	}

	/// Verify the signature of the TightBeam message under `signer`, a
	/// certificate admitted for signing under the provider `P`.
	///
	/// The `SignerInfo` signs the TBS encoding as content of type `id-data`, so
	/// the CMS signer checks it in this order (RFC 5652 §5.4):
	///
	/// 1. Its `sid` names `signer`.
	/// 2. Its signed attributes match those bytes. One [`FRAME_BUNDLE`] can stand
	///    beside them, with the digest of a bundle that this check does not read.
	/// 3. The signature verifies over the attributes.
	///
	/// It returns the signature in its canonical form, the replay key of the
	/// frame.
	///
	/// # Errors
	///
	/// - [`TightBeamError::MissingSignature`] -- the frame holds no signature.
	/// - [`TightBeamError::UnexpectedAlgorithm`] -- the SignerInfo names
	///   another signature algorithm than `P`'s, or another digest than the
	///   one it names.
	/// - [`TightBeamError::SerializationError`] -- the TBS or a signed attribute fails to encode.
	/// - [`TightBeamError::SignatureError`] -- the signature is no value of `P` or fails to verify.
	/// - [`TightBeamError::CertificateValidationError`] -- the key identifier of `signer` fails to decode.
	/// - [`TightBeamError::Signer`] -- the `sid` names another certificate, or
	///   the version or the signed attributes break the CMS rules.
	///
	/// # See also
	///
	/// - [`Frame::sign_with_provider`]: the signing counterpart under the same convention
	/// - [`Frame::to_tbs`]: the exact bytes the signature covers
	pub fn verify<P>(&self, signer: &PeerCertificate<Signing<P>>) -> Result<VerifiedSignature>
	where
		P: SigningProvider,
		P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error>,
	{
		let signer_info = self.nonrepudiation.as_ref().ok_or(TightBeamError::MissingSignature)?;
		let tbs = self.tbs_parts()?;
		let content = tbs.content().with_tolerated(FRAME_BUNDLE);
		Ok(CmsSigner::verify_signer::<P>(signer_info, signer, content)?)
	}

	/// Verify the signature of the TightBeam message under `signer`, a
	/// certificate admitted for signing, with the algorithms of `policy`.
	///
	/// A trust store verifies a frame this way once it resolved the signer's
	/// certificate. The `sid` must name `signer`. The signed attributes follow
	/// the rule of [`Self::verify`].
	///
	/// # Errors
	///
	/// - [`TightBeamError::MissingSignature`] -- the frame holds no signature.
	/// - [`TightBeamError::SerializationError`] -- the TBS or a signed attribute fails to encode.
	/// - [`TightBeamError::CertificateValidationError`] -- the policy refuses
	///   an algorithm, the key, or the signature.
	/// - [`TightBeamError::Signer`] -- the `sid`, version, or signed attributes break a CMS rule.
	pub fn verify_under(
		&self,
		signer: &PeerCertificate<ErasedSigning>,
		policy: &dyn VerificationPolicy,
	) -> Result<VerifiedSignature> {
		let signer_info = self.nonrepudiation.as_ref().ok_or(TightBeamError::MissingSignature)?;
		let tbs = self.tbs_parts()?;
		let content = tbs.content().with_tolerated(FRAME_BUNDLE);
		Ok(CmsSigner::verify_with_policy(signer_info, signer, policy, content)?)
	}

	/// Sign the frame under `identity`, whose key provider may be an HSM or a
	/// KMS, and store the signature in the `nonrepudiation` field.
	///
	/// - The digest the signature algorithm names covers the TBS and the signed attributes.
	/// - The `sid` names the identity's certificate (RFC 5652 §5.3).
	/// - On any error the frame is unchanged.
	///
	/// # Errors
	///
	/// - [`TightBeamError::UnsupportedField`] -- the frame version predates signatures.
	/// - [`TightBeamError::SealerMismatch`] -- the envelope of a sealed frame
	///   names another signer than `identity`, or names none.
	/// - [`TightBeamError::KeyError`] -- the provider fails to sign.
	/// - [`TightBeamError::SignatureError`] -- the provider returns no DER signature.
	/// - [`TightBeamError::SerializationError`] -- the TBS or a signed
	///   attribute fails to encode, or the envelope carries the signer
	///   attribute twice or with other than one value.
	///
	/// # See also
	///
	/// - [`Frame::verify`]: the verification counterpart under the same convention
	pub async fn sign_with_provider(&mut self, identity: &SigningIdentity) -> Result<()> {
		self.sign_for(identity, None).await
	}

	/// Sign the frame as [`Self::sign_with_provider`] does, for the bundle
	/// whose header is `bundle`, or for no bundle.
	///
	/// # Errors
	///
	/// - The errors of [`Self::sign_with_provider`].
	pub(crate) async fn sign_for(&mut self, identity: &SigningIdentity, bundle: Option<&[u8]>) -> Result<()> {
		self.ensure_allows(GatedField::Nonrepudiation)?;

		// The provider may be an HSM or a KMS, so a frame that the signature
		// step refuses never reaches it.
		self.ensure_sealed_by(Some(identity.signer_identifier()))?;

		let tbs = self.tbs_parts()?;
		let content = match bundle {
			Some(header) => tbs.content().with_digested(FRAME_BUNDLE, [header]),
			None => tbs.content(),
		};

		let signer_info = identity.sign(content).await?;
		self.attach_signer_info(signer_info)
	}

	/// Draft the `SignerInfo` that the key of `certificate` signs over this
	/// frame, under the signature type `S` and the digest it names.
	///
	/// This starts detached, two-phase signing, so the private key stays
	/// outside tightbeam:
	///
	/// 1. An external backend, such as an HSM or a KMS, signs [`SignerInfoDraft::prehash`].
	/// 2. [`SignerInfoDraft::complete`] yields the value for [`Frame::attach_signer_info`].
	///
	/// # Errors
	///
	/// - [`TightBeamError::CertificateValidationError`] -- the key identifier fails to decode.
	/// - [`TightBeamError::SerializationError`] -- the TBS or a signed attribute fails to encode.
	pub fn signing_draft<S>(&self, certificate: &Certificate) -> Result<SignerInfoDraft>
	where
		S: CanonicalForm + SignatureEncoding + SignatureAlgorithmIdentifier,
	{
		let sid = certificate.signer_identifier()?;
		let tbs = self.tbs_parts()?;
		Ok(CmsSigner::draft::<S>(sid, tbs.content())?)
	}

	/// Attach a signer's `SignerInfo` to the frame's `nonrepudiation` field.
	///
	/// The method completes detached, two-phase signing. Pair it with
	/// [`Frame::signing_draft`], which names the bytes an external backend
	/// signs.
	///
	/// On any error the frame is unchanged.
	///
	/// # Errors
	///
	/// - [`TightBeamError::UnsupportedField`] -- the frame version predates signatures.
	/// - [`TightBeamError::SealerMismatch`] -- the envelope of a sealed frame
	///   names another signer than the `sid` of `signer_info`, or names none.
	/// - [`TightBeamError::SerializationError`] -- the envelope carries the
	///   signer attribute twice or with other than one value, or the `sid`
	///   fails to encode.
	pub fn attach_signer_info(&mut self, signer_info: Signed<SignerInfo>) -> Result<()> {
		self.ensure_allows(GatedField::Nonrepudiation)?;
		self.ensure_sealed_by(Some(&signer_info.sid))?;
		self.nonrepudiation = Some(signer_info);
		Ok(())
	}
}

crate::impl_try_from!(Frame, tb => Signed<SignerInfo>: nonrepudiation, TightBeamError::MissingSignature);

#[cfg(all(test, feature = "builder"))]
mod tests;
