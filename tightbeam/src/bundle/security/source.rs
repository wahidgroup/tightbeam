//! The check of a frame whose signature proves the source of its bundle.
//!
//! The signature of a frame can name the header of one bundle, in the signed
//! attribute [`FRAME_BUNDLE`](crate::oids::FRAME_BUNDLE). The frame then proves
//! the source, the header, and the payload of that bundle, and the bundle needs
//! no second signature.
//!
//! # Sources
//!
//! - RFC 9173 §3.7, the parts of a bundle beside a target:
//!   <https://datatracker.ietf.org/doc/html/rfc9173#section-3.7>
//! - RFC 9174 §4.4.1, the name of a node in a certificate:
//!   <https://datatracker.ietf.org/doc/html/rfc9174#section-4.4.1>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::security::admission::Handling;
use crate::bundle::security::SecurityRefusal;
use crate::bundle::{Bundle, BundleRefusal, EndpointId, Lifetime, NodeId};
use crate::crypto::policy::VerifiedSignature;
use crate::crypto::sign::SignerError;
use crate::crypto::x509::error::CertificateValidationError;
use crate::crypto::x509::store::CertificateTrust;
use crate::crypto::x509::utils::CertificateExt;
use crate::der::asn1::Ia5StringRef;
use crate::der::Decode;
use crate::frame::{ArrivedFrame, BundleSignature, NamedBundle};
use crate::oids::BUNDLE_EID;
use crate::x509::ext::pkix::name::GeneralName;
use crate::x509::ext::pkix::SubjectAltName;
use crate::x509::Certificate;

/// How this node checked that the source of a bundle made its payload.
///
/// A check that fails refuses the bundle, so an [`Admitted`] bundle has one of
/// these four results.
///
/// [`Admitted`]: crate::bundle::security::Admitted
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum SourceCheck {
	/// The payload is a frame that its source signed for this bundle, and the
	/// certificate of the signer names the node of the source.
	///
	/// The value is the signature in its canonical form, which is the replay
	/// key of the frame. This result alone meets [`Demand::signature`].
	///
	/// [`Demand::signature`]: crate::bundle::security::Demand::signature
	Frame(VerifiedSignature),
	/// A security operation of the source covers the payload, and binds it to
	/// this bundle.
	Block,
	/// The bundle states that its source signed or encrypted the payload, and
	/// this node has no context, no key, no certificate, or no algorithm to
	/// check it. An expired or a revoked certificate counts as none.
	UnknownSigner,
	/// The bundle has no proof of its source on the payload that this node can
	/// read. An encrypted payload can hide one, and so can a fragment.
	///
	/// An operation that does not bind the payload to this bundle counts as
	/// none, and so does a frame that is signed for no bundle.
	#[default]
	Unsigned,
}

/// What the security operations of a bundle say about its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BlockProof {
	/// This node verified an operation of the source that binds the payload to
	/// the bundle.
	Verified,
	/// The bundle names an operation of the source that this node cannot check.
	Unchecked,
	/// No operation counts for the source. The bundle names none on the
	/// payload, the tag leaves the bundle out, or the bundle has an extent,
	/// whose operations no node checks.
	Absent,
}

impl BlockProof {
	/// The source check of a payload whose frame gives `frame`.
	///
	/// - A verified block of the source proves a frame that this node cannot check.
	/// - A source can send the frame of another bundle on under a block of its
	///   own. Any node can write the name of the source into a block, so a node
	///   that cannot check the block leaves the frame to the next node, and
	///   delivers it to no application.
	pub(super) fn with_frame(self, frame: FrameProof, handling: Handling) -> Result<SourceCheck, SecurityRefusal> {
		match (frame, self) {
			(FrameProof::Verified(signature), _) => Ok(SourceCheck::Frame(signature)),
			(FrameProof::Foreign, Self::Absent) => Err(SecurityRefusal::ForeignFrame),
			(FrameProof::Foreign, Self::Unchecked) if handling == Handling::Deliver => {
				Err(SecurityRefusal::ForeignFrame)
			}
			(_, Self::Verified) => Ok(SourceCheck::Block),
			(_, Self::Unchecked) | (FrameProof::Unchecked, Self::Absent) => Ok(SourceCheck::UnknownSigner),
			(FrameProof::Absent, Self::Absent) => Ok(SourceCheck::Unsigned),
		}
	}
}

/// What the frame in the payload of a bundle says about its source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FrameProof {
	/// The source signed the frame for this bundle.
	Verified(VerifiedSignature),
	/// The frame is signed for a bundle, and this node cannot check for which
	/// one or by whom.
	Unchecked,
	/// The frame is signed for another bundle.
	Foreign,
	/// The payload holds no frame that is signed for a bundle, or it is
	/// encrypted.
	Absent,
}

impl Bundle {
	/// The octets that the signature of a frame covers for its bundle: the
	/// primary block in its canonical form, and after it the type, the number,
	/// and the flags of the payload block.
	///
	/// Both items end where their CBOR says, so no two canonical headers give
	/// the same octets.
	pub(super) fn frame_header(&self) -> Result<Vec<u8>, BundleRefusal> {
		let mut header = self.preamble.canonical_primary(self.octets.head())?;
		header.extend(self.preamble.payload_header.canonical());
		Ok(header)
	}

	/// Checks the frame in the payload, when its signature names a bundle.
	pub(super) fn check_frame(&self, trust: Option<&dyn CertificateTrust>) -> Result<FrameProof, SecurityRefusal> {
		if self.has_encrypted_payload() {
			return Ok(FrameProof::Absent);
		}
		// A payload that is no frame is data of another application.
		let Ok(frame) = ArrivedFrame::from_der(self.payload()) else {
			return Ok(FrameProof::Absent);
		};
		let Some(signature) = frame.bundle_signature() else {
			return Ok(FrameProof::Absent);
		};

		let header = self.frame_header()?;
		match signature.names(&header, trust.map(CertificateTrust::to_policy_ref)) {
			NamedBundle::Another => Ok(FrameProof::Foreign),
			NamedBundle::Unknown => Ok(FrameProof::Unchecked),
			NamedBundle::This => self.verify_frame(&signature, &header, trust),
		}
	}

	/// Verifies `signature`, which names this bundle by its `header`.
	fn verify_frame(
		&self,
		signature: &BundleSignature<'_>,
		header: &[u8],
		trust: Option<&dyn CertificateTrust>,
	) -> Result<FrameProof, SecurityRefusal> {
		if Lifetime::try_from(signature.metadata()) != Ok(self.lifetime()) {
			return Err(SecurityRefusal::FrameLifetime);
		}

		let resolved = trust.and_then(|trust| {
			let signer = trust.find_by_signer_info(signature.signer_info())?;
			Some((signer, trust.to_policy_ref()))
		});
		let Some((signer, policy)) = resolved else {
			return Ok(FrameProof::Unchecked);
		};

		let verified = match signature.verify(header, signer, policy) {
			Ok(verified) => verified,
			// The policy lacks the algorithm, or it cannot read the key of the
			// certificate, so no check ran.
			Err(SignerError::Certificate(
				CertificateValidationError::UnsupportedAlgorithm(_)
				| CertificateValidationError::SpkiError(_)
				| CertificateValidationError::PublicKeyError(_),
			)) => return Ok(FrameProof::Unchecked),
			// These octets are not the ones that the source signed, as with a
			// false tag of a block.
			Err(_) => return Err(SecurityRefusal::FailedCheck),
		};

		let source = self.source().node();
		if !source.is_some_and(|node| node.is_named_by(signer.certificate())) {
			return Err(SecurityRefusal::ForeignSigner);
		}

		Ok(FrameProof::Verified(verified))
	}
}

impl NodeId {
	/// Whether `certificate` names this node in an other name of the form
	/// [`BUNDLE_EID`] (RFC 9174 §4.4.1).
	///
	/// The name is the administrative endpoint of the node, so a certificate
	/// for `ipn:10.1` names no node. A certificate whose names do not decode
	/// names none either, because its issuer is then the one to ask.
	pub(super) fn is_named_by(&self, certificate: &Certificate) -> bool {
		let names = certificate.extension::<SubjectAltName>().ok().flatten();
		names.is_some_and(|SubjectAltName(names)| names.iter().any(|name| self.is(name)))
	}

	/// Whether `name` is the administrative endpoint of this node.
	///
	/// Two node names are equal when their characters are (RFC 3986 §6.2.1).
	fn is(&self, name: &GeneralName) -> bool {
		let GeneralName::OtherName(other) = name else {
			return false;
		};
		if other.type_id != BUNDLE_EID {
			return false;
		}

		let uri = other.value.decode_as::<Ia5StringRef<'_>>().ok();
		let endpoint = uri.and_then(|uri| uri.as_str().parse::<EndpointId>().ok());
		endpoint == Some(self.administrative_endpoint())
	}
}

#[cfg(all(test, feature = "std", feature = "builder", feature = "ecdh"))]
mod tests;
