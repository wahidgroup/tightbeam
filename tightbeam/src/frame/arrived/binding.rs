//! The signature of a frame that names the bundle that carries the frame.

use crate::asn1::SignerInfo;
use crate::cms::signed_data::SignedAttributes;
use crate::crypto::cms::AttributesExt;
use crate::crypto::hash::{Digest, Sha3_256};
use crate::crypto::policy::{VerificationPolicy, VerifiedSignature};
use crate::crypto::sign::{CmsSigner, SignerError};
use crate::crypto::x509::utils::SignerIdentifierRef;
use crate::crypto::x509::{ErasedSigning, PeerCertificate};
use crate::der::asn1::OctetStringRef;
use crate::der::oid::AssociatedOid;
use crate::frame::{Signed, TbsParts};
use crate::oids::FRAME_BUNDLE;
use crate::x509::Certificate;
use crate::Metadata;

use super::ArrivedFrame;

/// What the signature of a frame says about the bundle that carries the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NamedBundle {
	/// The signature names this bundle.
	This,
	/// The signature names another bundle, or no bundle that can exist.
	Another,
	/// This node has no digest under the algorithm of the signature.
	Unknown,
}

/// A frame whose signature has the signed attribute [`FRAME_BUNDLE`].
///
/// The attribute is a claim until [`Self::verify`] returns.
pub(crate) struct BundleSignature<'a> {
	frame: &'a ArrivedFrame<'a>,
	signer_info: &'a Signed<SignerInfo>,
	attributes: &'a SignedAttributes,
}

impl<'a> ArrivedFrame<'a> {
	/// The signature of the frame, or `None` when the signature names no
	/// bundle or the frame has none.
	pub(crate) fn bundle_signature(&self) -> Option<BundleSignature<'_>> {
		let signer_info = self.fields.nonrepudiation.as_ref()?;
		let attributes = signer_info.signed_attrs.as_ref()?;
		let names_bundle = attributes.iter().any(|attribute| attribute.oid == FRAME_BUNDLE);
		names_bundle.then_some(BundleSignature { frame: self, signer_info, attributes })
	}
}

impl BundleSignature<'_> {
	/// The metadata of the frame.
	pub(crate) fn metadata(&self) -> &Metadata {
		&self.frame.fields.metadata
	}

	/// The structure that names the signer.
	pub(crate) fn signer_info(&self) -> &SignerInfo {
		self.signer_info
	}

	/// The digest in the attribute, or `None` when the set holds the attribute
	/// twice, or in another form than the signer writes.
	fn named_digest(&self) -> Option<&[u8]> {
		let attribute = self.attributes.single(FRAME_BUNDLE, ()).ok().flatten()?;
		let [value] = attribute.values.as_slice() else {
			return None;
		};

		value.decode_as::<OctetStringRef<'_>>().ok().map(|digest| digest.as_bytes())
	}

	/// Compares the attribute with `header`, the header of the bundle that
	/// carries the frame.
	///
	/// The digest is the one of the house under its algorithm, and the one of
	/// `policy` under each other algorithm.
	pub(crate) fn names(&self, header: &[u8], policy: Option<&dyn VerificationPolicy>) -> NamedBundle {
		let Some(named) = self.named_digest() else {
			return NamedBundle::Another;
		};

		let digest_oid = &self.signer_info.digest_alg.oid;
		let signature_oid = &self.signer_info.signature_algorithm.oid;
		let digest = if *digest_oid == Sha3_256::OID {
			Some(Sha3_256::digest(header).to_vec())
		} else {
			policy.and_then(|policy| policy.digest(signature_oid, digest_oid, header).ok())
		};
		match digest {
			None => NamedBundle::Unknown,
			Some(digest) if digest == named => NamedBundle::This,
			Some(_) => NamedBundle::Another,
		}
	}

	/// Verifies the signature under `signer` with the algorithms of `policy`,
	/// for the bundle whose header is `header`.
	///
	/// The signature does not cover each octet of its own structure. This check
	/// refuses the octets that another node can change under it, so one bundle
	/// has one payload that verifies.
	///
	/// # Errors
	///
	/// - [`SignerError::SignedAttributes`] -- the structure has an unsigned
	///   attribute, or its signed attributes differ from those of the frame in this bundle.
	/// - [`SignerError::SignerIdentifier`] -- the `sid` is not the one of the certificate of `signer`.
	/// - [`SignerError::Signature`] -- the signature is not in its canonical form.
	/// - The errors of [`CmsSigner::verify_with_policy`].
	pub(crate) fn verify(
		&self,
		header: &[u8],
		signer: &PeerCertificate<ErasedSigning>,
		policy: &dyn VerificationPolicy,
	) -> Result<VerifiedSignature, SignerError> {
		if self.signer_info.unsigned_attrs.is_some() {
			return Err(SignerError::SignedAttributes);
		}

		let certificate: &Certificate = signer.certificate();
		if !SignerIdentifierRef::names(certificate, &self.signer_info.sid) {
			return Err(SignerError::SignerIdentifier);
		}

		let tbs = TbsParts::arrived(self.frame.covered)?;
		let content = tbs.content().with_digested(FRAME_BUNDLE, [header]);
		let verified = CmsSigner::verify_with_policy(self.signer_info, signer, policy, content)?;
		if verified.as_bytes() != self.signer_info.signature.as_bytes() {
			return Err(SignerError::Signature(crate::crypto::sign::Error::new()));
		}

		Ok(verified)
	}
}

#[cfg(all(test, feature = "std", feature = "builder", feature = "secp256k1"))]
mod tests {
	use super::*;
	use crate::cms::cert::IssuerAndSerialNumber;
	use crate::cms::content_info::CmsVersion;
	use crate::cms::signed_data::SignerIdentifier;
	use crate::crypto::hash::Sha3_512;
	use crate::crypto::policy::Secp256k1Policy;
	use crate::crypto::x509::error::CertificateValidationError;
	use crate::der::asn1::{Any, ObjectIdentifier, SetOfVec};
	use crate::der::{Decode, Encode, Tag};
	use crate::oids::HASH_SHA3_512;
	use crate::runtime::rt;
	use crate::spki::SubjectPublicKeyInfoRef;
	use crate::testing::{TestFrame, TestIdentity, TestResult};
	use crate::x509::attr::Attribute;
	use crate::{Frame, TightBeamError};

	/// A frame that the fixed identity signed for the bundle of `header`.
	fn signed_for(header: &[u8]) -> crate::error::Result<Frame> {
		let mut frame = TestFrame::v1(None, Some("test-binding"));
		rt::block_on(frame.sign_for(&TestIdentity::insecure_fixed(), Some(header)))?;
		Ok(frame)
	}

	/// The store resolves no signer under the other name, and an outside trust
	/// can.
	#[test]
	fn a_signature_verifies_under_one_name_of_its_signer() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let refusal_of = |frame: &Frame| -> crate::error::Result<Option<SignerError>> {
			let der = frame.to_der()?;
			let arrived = ArrivedFrame::from_der(&der)?;
			let signature = arrived.bundle_signature().ok_or(TightBeamError::MissingSignature)?;

			let verified = signature.verify(b"header", identity.signing_certificate(), &Secp256k1Policy::default());
			Ok(verified.err())
		};

		let frame = signed_for(b"header")?;
		assert!(refusal_of(&frame)?.is_none());

		let named = identity.certificate().tbs_certificate.clone();
		let named = IssuerAndSerialNumber { issuer: named.issuer, serial_number: named.serial_number };
		let renamed = TestFrame::with_signer_info(&frame, |signer_info| {
			signer_info.sid = SignerIdentifier::IssuerAndSerialNumber(named);
			signer_info.version = CmsVersion::V1;
		});
		assert!(matches!(refusal_of(&renamed)?, Some(SignerError::SignerIdentifier)));
		Ok(())
	}

	/// A policy whose one digest is SHA3-512, and that verifies nothing.
	///
	/// The house policy has the digest of the house alone, so this one stands
	/// for a policy of an outside crate.
	#[derive(Debug)]
	struct LongDigest;

	impl VerificationPolicy for LongDigest {
		fn verify_signature(
			&self,
			algorithm: &ObjectIdentifier,
			_key: SubjectPublicKeyInfoRef<'_>,
			_message: &[u8],
			_signature: &[u8],
		) -> Result<VerifiedSignature, CertificateValidationError> {
			Err(CertificateValidationError::UnsupportedAlgorithm(*algorithm))
		}

		fn digest(
			&self,
			_signature_oid: &ObjectIdentifier,
			_digest_oid: &ObjectIdentifier,
			content: &[u8],
		) -> Result<Vec<u8>, CertificateValidationError> {
			Ok(Sha3_512::digest(content).to_vec())
		}
	}

	#[test]
	fn a_policy_gives_the_digest_of_another_algorithm() -> TestResult {
		let named = Any::new(Tag::OctetString, Sha3_512::digest(b"header").to_vec())?;
		let named = Attribute { oid: FRAME_BUNDLE, values: SetOfVec::try_from(vec![named])? };
		let named = SetOfVec::try_from(vec![named])?;
		let frame = TestFrame::with_signer_info(&signed_for(b"header")?, |signer_info| {
			signer_info.digest_alg.oid = HASH_SHA3_512;
			signer_info.signed_attrs = Some(named);
		});

		let der = frame.to_der()?;
		let arrived = ArrivedFrame::from_der(&der)?;
		let signature = arrived.bundle_signature().ok_or(TightBeamError::MissingSignature)?;
		assert_eq!(signature.names(b"header", None), NamedBundle::Unknown);
		assert_eq!(signature.names(b"header", Some(&LongDigest)), NamedBundle::This);
		assert_eq!(signature.names(b"headed", Some(&LongDigest)), NamedBundle::Another);
		Ok(())
	}
}
