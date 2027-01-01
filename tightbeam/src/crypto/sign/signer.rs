//! The CMS signer (RFC 5652 §5).
//!
//! [`CmsSigner`] builds every `SignerInfo` the crate emits, and every
//! `SignedData` that carries one, and verifies every one it reads. Each
//! `SignerInfo` carries signed attributes, so its signature covers the DER of
//! that set (RFC 5652 §5.4):
//!
//! - The content type (RFC 5652 §11.1).
//! - The message digest of the content (RFC 5652 §11.2).
//! - The algorithm protection of RFC 6211, which binds the digest and signature algorithms.
//! - The attributes of the caller's profile, such as the role of a receipt signer.
//!   One of them can be the digest of other octets under the digest of the signature.
//!
//! The content can lie in several parts, and each digest reads them in place.
//!
//! ## Identifier and version
//!
//! The `sid` is the `subjectKeyIdentifier` of the signer's certificate at
//! version 3, or its issuer and serial number at version 1 (RFC 5652 §5.3).
//! A `SignedData` takes the version that RFC 5652 §5.1 gives it.
//!
//! ## Algorithms
//!
//! The signature type names its digest, so a `SignerInfo` carries the digest
//! its signature algorithm names (RFC 5753 §2.1.1). The signer brings every
//! signature value to its canonical form before it attaches it.

use core::borrow::Borrow;

#[cfg(all(not(feature = "std"), any(feature = "transport-cms", feature = "transport-hpke")))]
use alloc::sync::Arc;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use core::ops::Range;
#[cfg(all(feature = "std", any(feature = "transport-cms", feature = "transport-hpke")))]
use std::sync::Arc;

use crate::asn1::admission::Comparing;
use crate::cms::cert::CertificateChoices;
use crate::cms::content_info::CmsVersion;
use crate::cms::revocation::{RevocationInfoChoice, RevocationInfoChoices};
use crate::cms::signed_data::{
	CertificateSet, EncapsulatedContentInfo, SignedAttributes, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
	UnsignedAttributes,
};
use crate::crypto::cms::AttributesExt;
use crate::crypto::hash::{Digest, DigestParts, DigestWriter};
use crate::crypto::policy::{CanonicalForm, ProviderPolicy, VerificationPolicy, VerifiedSignature};
use crate::crypto::profiles::SigningProvider;
use crate::crypto::sign::{
	CertifiedKey, PrehashSigner, PrehashVerifier, SignatureAlgorithmIdentifier, SignatureEncoding, SignerError,
};
use crate::crypto::x509::utils::CertificateExt;
use crate::crypto::x509::{ErasedSigning, PeerCertificate, Signing};
use crate::der::asn1::{ObjectIdentifier, OctetString, OctetStringRef, SetOfVec};
use crate::der::oid::AssociatedOid;
use crate::der::referenced::OwnedToRef;
use crate::der::{Any, Encode, EncodeValue, FixedTag, Sequence, Tag, Tagged};
use crate::error::ReceivedExpectedError;
use crate::frame::Signed;
use crate::oids::{ATTR_CMS_ALGORITHM_PROTECTION, ATTR_CONTENT_TYPE, ATTR_MESSAGE_DIGEST, DATA};
use crate::spki::{AlgorithmIdentifierOwned, AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
use crate::x509::attr::Attribute;
use crate::x509::Certificate;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::asn1::WireDer;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::sign::PresentedPath;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::frame::ArrivedCertificates;

/// The proof that the signer built a [`Signed`] value.
///
/// Its field is private to this module, so the signer alone holds one.
pub(crate) struct SignerSeal(());

/// `CMSAlgorithmProtection` (RFC 6211 §2), borrowed from the algorithms it
/// names. The signer leaves its MAC arm absent.
///
/// ```asn1
/// CMSAlgorithmProtection ::= SEQUENCE {
///     digestAlgorithm         DigestAlgorithmIdentifier,
///     signatureAlgorithm  [1] SignatureAlgorithmIdentifier OPTIONAL,
///     macAlgorithm        [2] MessageAuthenticationCodeAlgorithm OPTIONAL
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct CmsAlgorithmProtection<'a> {
	pub(crate) digest_algorithm: AlgorithmIdentifierRef<'a>,
	#[asn1(
		context_specific = "1",
		tag_mode = "IMPLICIT",
		constructed = "true",
		optional = "true"
	)]
	pub(crate) signature_algorithm: Option<AlgorithmIdentifierRef<'a>>,
	#[asn1(
		context_specific = "2",
		tag_mode = "IMPLICIT",
		constructed = "true",
		optional = "true"
	)]
	pub(crate) mac_algorithm: Option<AlgorithmIdentifierRef<'a>>,
}

impl<'a> CmsAlgorithmProtection<'a> {
	/// The protection of `digest_algorithm` beside `signature_algorithm`.
	fn of(digest_algorithm: &'a AlgorithmIdentifierOwned, signature_algorithm: &'a AlgorithmIdentifierOwned) -> Self {
		Self {
			digest_algorithm: digest_algorithm.owned_to_ref(),
			signature_algorithm: Some(signature_algorithm.owned_to_ref()),
			mac_algorithm: None,
		}
	}
}

/// An attribute that every signed set of the signer holds.
///
/// [`RequiredValues`] encodes the value of each for the build and checks it
/// where it arrived, so the build and the verify read one list.
#[derive(Clone, Copy, Debug)]
enum RequiredAttribute {
	/// The content type (RFC 5652 §11.1).
	ContentType,
	/// The message digest of the content (RFC 5652 §11.2).
	MessageDigest,
	/// The algorithm protection of RFC 6211, which binds the digest and
	/// signature algorithms.
	AlgorithmProtection,
}

impl RequiredAttribute {
	/// Each required attribute, in the order the verify checks them.
	const ALL: [Self; 3] = [Self::ContentType, Self::MessageDigest, Self::AlgorithmProtection];

	/// The OID of the attribute.
	fn oid(self) -> ObjectIdentifier {
		match self {
			Self::ContentType => ATTR_CONTENT_TYPE,
			Self::MessageDigest => ATTR_MESSAGE_DIGEST,
			Self::AlgorithmProtection => ATTR_CMS_ALGORITHM_PROTECTION,
		}
	}
}

/// The values of the required attributes of one signature: the content
/// type, the message digest, and the algorithm protection.
#[derive(Clone, Copy, Debug)]
struct RequiredValues<'a> {
	/// The type of the content the signature covers.
	content_type: ObjectIdentifier,
	/// The digest of the content.
	digest: OctetStringRef<'a>,
	/// The digest and signature algorithms of the signature.
	protection: CmsAlgorithmProtection<'a>,
}

impl<'a> RequiredValues<'a> {
	/// The values of a signature over content of `content_type` whose digest
	/// is `message_digest` under the two algorithms.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- `message_digest` is too long for an OCTET STRING.
	fn new(
		content_type: ObjectIdentifier,
		message_digest: &'a [u8],
		digest_algorithm: &'a AlgorithmIdentifierOwned,
		signature_algorithm: &'a AlgorithmIdentifierOwned,
	) -> Result<Self, SignerError> {
		let digest = OctetStringRef::new(message_digest)?;
		let protection = CmsAlgorithmProtection::of(digest_algorithm, signature_algorithm);
		Ok(Self { content_type, digest, protection })
	}

	/// The value of `attribute` that the build signs.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the value fails to encode.
	fn encoded(&self, attribute: RequiredAttribute) -> Result<Any, SignerError> {
		let value = match attribute {
			RequiredAttribute::ContentType => Any::encode_from(&self.content_type)?,
			RequiredAttribute::MessageDigest => Any::encode_from(&self.digest)?,
			RequiredAttribute::AlgorithmProtection => Any::encode_from(&self.protection)?,
		};

		Ok(value)
	}

	/// Whether `arrived` is the value of `attribute`, read where it arrived.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the value fails to encode.
	fn is_value(&self, attribute: RequiredAttribute, arrived: &Any) -> Result<bool, SignerError> {
		match attribute {
			RequiredAttribute::ContentType => is_encoding_of(arrived, &self.content_type),
			RequiredAttribute::MessageDigest => is_encoding_of(arrived, &self.digest),
			RequiredAttribute::AlgorithmProtection => is_encoding_of(arrived, &self.protection),
		}
	}
}

/// The content one `SignerInfo` signs: its type, its octets, and the signed
/// attributes the caller's profile adds.
///
/// The octets lie in one part or in several, which the signature covers one
/// after the other. A signer takes the content by value, so each attribute
/// moves into the signed set.
#[derive(Clone, Debug)]
pub struct SignedContent<'a> {
	content_type: ObjectIdentifier,
	parts: Vec<&'a [u8]>,
	attributes: Vec<Attribute>,
	digested: Vec<DigestedValue<'a>>,
	/// The attribute that an arrived set can hold beside the required ones and
	/// those of the profile.
	tolerated: Option<ObjectIdentifier>,
}

/// A signed attribute whose value is the digest of octets, under the digest
/// algorithm of the signature.
#[derive(Clone, Debug)]
struct DigestedValue<'a> {
	oid: ObjectIdentifier,
	parts: Vec<&'a [u8]>,
}

impl<'a> SignedContent<'a> {
	/// Content of `content_type`, to which a profile adds its attributes.
	pub fn new(content_type: ObjectIdentifier, content: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
		Self::of_parts(content_type, [content.as_ref()])
	}

	/// Content of `content_type` whose octets are `parts`, one after the other.
	/// The signature is the one over their concatenation, and no part is
	/// copied.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::sign::ecdsa::Secp256k1Signature;
	/// use tightbeam::crypto::sign::{CertifiedKey, CmsSigner, SignedContent};
	/// use tightbeam::oids::DATA;
	/// use tightbeam::testing::{TestCertificate, TestKey};
	///
	/// let key = TestKey::insecure_fixed_signing();
	/// let verifier = *key.verifying_key();
	/// let signer = CertifiedKey::new(&TestCertificate::self_signed(&key), key)?;
	///
	/// let parts = SignedContent::of_parts(DATA, [b"head".as_slice(), b"body"]);
	/// let signer_info = CmsSigner::sign_with::<Secp256k1Signature, _>(&signer, parts)?;
	///
	/// let whole = SignedContent::data(b"headbody");
	/// CmsSigner::verify::<Secp256k1Signature, _>(&signer_info, &verifier, whole)?;
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn of_parts(content_type: ObjectIdentifier, parts: impl IntoIterator<Item = &'a [u8]>) -> Self {
		Self {
			content_type,
			parts: parts.into_iter().collect(),
			attributes: Vec::new(),
			digested: Vec::new(),
			tolerated: None,
		}
	}

	/// Opaque octets of `id-data` (RFC 5652 §4).
	pub fn data(content: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
		Self::new(DATA, content)
	}

	/// Add a signed attribute of the caller's profile.
	#[must_use]
	pub fn with_attribute(mut self, attribute: Attribute) -> Self {
		self.attributes.push(attribute);
		self
	}

	/// Add a signed attribute under `oid` whose value SET holds `value`
	/// alone.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the value SET fails to build.
	pub fn with_single_valued(mut self, oid: ObjectIdentifier, value: Any) -> Result<Self, SignerError> {
		let values = SetOfVec::try_from(vec![value])?;
		self.attributes.push(Attribute { oid, values });
		Ok(self)
	}

	/// Add a signed attribute under `oid` whose one value is an OCTET STRING:
	/// the digest of `parts`, one after the other, under the digest algorithm
	/// of the signature.
	///
	/// The signer and the verifier each compute the value, so a verifier that
	/// holds other octets refuses the signature.
	#[must_use]
	pub fn with_digested(mut self, oid: ObjectIdentifier, parts: impl IntoIterator<Item = &'a [u8]>) -> Self {
		self.digested.push(DigestedValue { oid, parts: parts.into_iter().collect() });
		self
	}

	/// Let a verified set hold the attribute `oid` once, as
	/// [`Self::with_digested`] writes it. The verifier holds no octets to
	/// compare the value with, so it checks the form of the value alone.
	#[must_use]
	pub(crate) fn with_tolerated(mut self, oid: ObjectIdentifier) -> Self {
		self.tolerated = Some(oid);
		self
	}

	/// The content type the content-type attribute names.
	pub fn content_type(&self) -> ObjectIdentifier {
		self.content_type
	}

	/// The octets the message-digest attribute covers, one part after the
	/// other.
	pub fn parts(&self) -> &[&'a [u8]] {
		&self.parts
	}

	/// This content under `digest`, the digest of its signature, which gives
	/// the message digest and the value of each digested attribute.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the value of an attribute fails to build.
	/// - The errors of `digest`.
	fn digested(
		self,
		digest: impl Fn(&[&[u8]]) -> Result<Vec<u8>, SignerError>,
	) -> Result<DigestedContent, SignerError> {
		let message_digest = digest(&self.parts)?;
		let mut attributes = self.attributes;
		for DigestedValue { oid, parts } in self.digested {
			let value = Any::new(Tag::OctetString, digest(&parts)?)?;
			attributes.push(Attribute { oid, values: SetOfVec::try_from(vec![value])? });
		}

		Ok(DigestedContent {
			content_type: self.content_type,
			message_digest,
			attributes,
			tolerated: self.tolerated,
		})
	}
}

/// A [`SignedContent`] under the digest of one signature.
#[derive(Debug)]
struct DigestedContent {
	content_type: ObjectIdentifier,
	message_digest: Vec<u8>,
	/// The attributes of the profile, the digested ones included.
	attributes: Vec<Attribute>,
	tolerated: Option<ObjectIdentifier>,
}

impl DigestedContent {
	/// The signed attributes of this content under the two algorithms.
	///
	/// The set holds each [`RequiredAttribute`] of the message digest and the
	/// two algorithms, and the attributes of the profile, which move into it.
	/// Each OID occurs once (RFC 5652 §11.1, §11.2, RFC 6211 §2). `SetOfVec`
	/// sorts the set into DER order.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	fn signed_attributes(
		self,
		digest_algorithm: &AlgorithmIdentifierOwned,
		signature_algorithm: &AlgorithmIdentifierOwned,
	) -> Result<SignedAttributes, SignerError> {
		self.refuse_repeated()?;

		let values = self.required_values(digest_algorithm, signature_algorithm)?;
		let required = RequiredAttribute::ALL.into_iter().map(|attribute| {
			let values = SetOfVec::try_from(vec![values.encoded(attribute)?])?;
			Ok(Attribute { oid: attribute.oid(), values })
		});

		let mut attributes = required.collect::<Result<Vec<_>, SignerError>>()?;
		attributes.extend(self.attributes);

		Ok(SignedAttributes::try_from(attributes)?)
	}

	/// The values of the required attributes of this content under the two
	/// algorithms.
	///
	/// # Errors
	///
	/// - The errors of [`RequiredValues::new`].
	fn required_values<'v>(
		&'v self,
		digest_algorithm: &'v AlgorithmIdentifierOwned,
		signature_algorithm: &'v AlgorithmIdentifierOwned,
	) -> Result<RequiredValues<'v>, SignerError> {
		RequiredValues::new(self.content_type, &self.message_digest, digest_algorithm, signature_algorithm)
	}

	/// Refuse `received` unless it is the set that [`Self::signed_attributes`]
	/// builds for this content under the two algorithms, beside the tolerated
	/// attribute. Each attribute reads where it arrived.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the digest or the algorithm protection fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	/// - [`SignerError::SignedAttributes`] -- `received` differs from that set.
	fn expect_signed_attributes(
		&self,
		received: &SignedAttributes,
		digest_algorithm: &AlgorithmIdentifierOwned,
		signature_algorithm: &AlgorithmIdentifierOwned,
	) -> Result<(), SignerError> {
		let values = self.required_values(digest_algorithm, signature_algorithm)?;
		self.refuse_repeated()?;

		// 1. The set holds the required attributes, those of the profile, the
		//    tolerated one or not, and no other.
		let tolerated = self.has_tolerated(received)?;
		let beside_required = self.attributes.len().saturating_add(usize::from(tolerated));
		if received.len().checked_sub(RequiredAttribute::ALL.len()) != Some(beside_required) {
			return Err(SignerError::SignedAttributes);
		}

		// 2. Each required attribute holds the one value of this content.
		for attribute in RequiredAttribute::ALL {
			let arrived = received.single(attribute.oid(), SignerError::SignedAttributes)?;
			let arrived = sole_value(arrived.ok_or(SignerError::SignedAttributes)?)?;
			if !values.is_value(attribute, arrived)? {
				return Err(SignerError::SignedAttributes);
			}
		}

		// 3. Each attribute of the profile arrived as the profile holds it.
		for attribute in &self.attributes {
			let arrived = received.single(attribute.oid, SignerError::SignedAttributes)?;
			if arrived != Some(attribute) {
				return Err(SignerError::SignedAttributes);
			}
		}

		Ok(())
	}

	/// Whether `received` holds the tolerated attribute.
	///
	/// # Errors
	///
	/// - [`SignerError::SignedAttributes`] -- `received` holds it twice, or its
	///   value is not one OCTET STRING of the length of the digest.
	fn has_tolerated(&self, received: &SignedAttributes) -> Result<bool, SignerError> {
		let Some(oid) = self.tolerated else {
			return Ok(false);
		};
		let Some(attribute) = received.single(oid, SignerError::SignedAttributes)? else {
			return Ok(false);
		};

		let value = sole_value(attribute)?;
		let is_digest = value.tag() == Tag::OctetString && value.value().len() == self.message_digest.len();
		is_digest.then_some(true).ok_or(SignerError::SignedAttributes)
	}

	/// Refuse a profile attribute under the OID of a required attribute or of
	/// an earlier profile attribute, so each OID of the signed set occurs once
	/// (RFC 5652 §11.1, §11.2, RFC 6211 §2).
	///
	/// # Errors
	///
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	fn refuse_repeated(&self) -> Result<(), SignerError> {
		for (position, attribute) in self.attributes.iter().enumerate() {
			let earlier = self.attributes.iter().take(position).map(|held| held.oid);
			let mut held = RequiredAttribute::ALL.into_iter().map(RequiredAttribute::oid).chain(earlier);
			if held.any(|oid| oid == attribute.oid) {
				return Err(SignerError::DuplicateAttribute(attribute.oid));
			}
		}

		Ok(())
	}
}

/// The one value of `attribute`.
///
/// # Errors
///
/// - [`SignerError::SignedAttributes`] -- it holds another number of values.
fn sole_value(attribute: &Attribute) -> Result<&Any, SignerError> {
	let [value] = attribute.values.as_slice() else {
		return Err(SignerError::SignedAttributes);
	};

	Ok(value)
}

/// Whether `arrived` is the DER of `value`, read in place: its tag is
/// `V::TAG`, and `value` writes its contents.
///
/// # Errors
///
/// - [`SignerError::Encoding`] -- `value` fails to encode.
fn is_encoding_of<V: EncodeValue + FixedTag>(arrived: &Any, value: &V) -> Result<bool, SignerError> {
	if arrived.tag() != V::TAG {
		return Ok(false);
	}

	Ok(Comparing::is_written_by(arrived.value(), |writer| value.encode_value(writer))?)
}

/// The `SignerInfo` version its `sid` demands (RFC 5652 §5.3).
fn signer_version(sid: &SignerIdentifier) -> CmsVersion {
	match sid {
		SignerIdentifier::IssuerAndSerialNumber(_) => CmsVersion::V1,
		SignerIdentifier::SubjectKeyIdentifier(_) => CmsVersion::V3,
	}
}

/// The four parts of a `SignedData` that decide its version (RFC 5652 §5.1).
///
/// `CertificateChoices` decodes an X.509 certificate or an `other` format.
/// An attribute certificate, the version 4 case and one version 3 case of the
/// rule, decodes as neither, so a `SignedData` that holds one fails to decode,
/// and the four parts cover each `SignedData` that decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VersionParts {
	/// A certificate of type `other` is present.
	pub(super) other_certificate: bool,
	/// A revocation entry of type `other` is present.
	pub(super) other_revocation: bool,
	/// A `SignerInfo` is version 3.
	pub(super) version_3_signer: bool,
	/// The `eContentType` is other than `id-data`.
	pub(super) other_content: bool,
}

impl VersionParts {
	/// The `SignedData` version that RFC 5652 §5.1 gives these parts.
	///
	/// - 5 for a certificate or a revocation entry of type `other`.
	/// - 3 for a version 3 signer or a content other than `id-data`.
	/// - 1 otherwise.
	pub(super) fn version(self) -> CmsVersion {
		if self.other_certificate || self.other_revocation {
			return CmsVersion::V5;
		}
		if self.version_3_signer || self.other_content {
			return CmsVersion::V3;
		}

		CmsVersion::V1
	}
}

/// The `SignedData` version that RFC 5652 §5.1 gives these fields, as
/// [`VersionParts::version`] decides it.
fn signed_data_version(
	certificates: Option<&CertificateSet>,
	crls: Option<&RevocationInfoChoices>,
	signer_infos: &SignerInfos,
	content_type: ObjectIdentifier,
) -> CmsVersion {
	let mut certificate_choices = certificates.iter().flat_map(|set| set.0.iter());
	let mut revocation_choices = crls.iter().flat_map(|set| set.0.iter());

	let other_certificate = certificate_choices.any(|choice| matches!(choice, CertificateChoices::Other(_)));
	let other_revocation = revocation_choices.any(|choice| matches!(choice, RevocationInfoChoice::Other(_)));
	let version_3_signer = signer_infos.0.iter().any(|signer| signer.version == CmsVersion::V3);
	let other_content = content_type != DATA;

	let parts = VersionParts { other_certificate, other_revocation, version_3_signer, other_content };
	parts.version()
}

/// Refuse `received` unless it names `expected`.
///
/// # Errors
///
/// - [`SignerError::UnexpectedAlgorithm`] -- the OIDs differ.
fn expect_algorithm(received: &AlgorithmIdentifierOwned, expected: ObjectIdentifier) -> Result<(), SignerError> {
	if received.oid != expected {
		return Err(SignerError::UnexpectedAlgorithm(ReceivedExpectedError::from((
			received.oid,
			expected,
		))));
	}

	Ok(())
}

/// The first of `candidates` whose certificate `signer_info` names by its
/// `sid`, beside what travels with that certificate.
///
/// Every reader of a signer's certificate selects through this one scan, so
/// the decoded set and the received bytes name the same element.
///
/// # Errors
///
/// - [`SignerError::Certificate`] -- a certificate's key identifier fails to decode.
fn first_named<C, T>(
	signer_info: &SignerInfo,
	candidates: impl IntoIterator<Item = (C, T)>,
) -> Result<Option<(C, T)>, SignerError>
where
	C: Borrow<Certificate>,
{
	for (certificate, carried) in candidates {
		if certificate.borrow().is_named_by(&signer_info.sid)? {
			return Ok(Some((certificate, carried)));
		}
	}

	Ok(None)
}

/// The certificate `choice` carries, or `None` for a choice of another
/// format, which names no certificate (RFC 5652 § 10.2.2).
fn named(choice: &CertificateChoices) -> Option<&Certificate> {
	match choice {
		CertificateChoices::Certificate(certificate) => Some(certificate),
		CertificateChoices::Other(_) => None,
	}
}

/// Move each certificate out of `certificates`, and leave in the set each
/// choice of another format, or `None` when the set holds no such choice.
///
/// A choice of another format decides the `SignedData` version (RFC 5652
/// §5.1), so the version check of [`SignedDataExt::content`] reads the same
/// choices after the move.
///
/// # Errors
///
/// - [`SignerError::Encoding`] -- the choices of another format form no SET.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
fn take_named(certificates: &mut Option<CertificateSet>) -> Result<Vec<Certificate>, SignerError> {
	let choices = certificates.take().map(|set| set.0.into_vec()).unwrap_or_default();
	let mut held = Vec::with_capacity(choices.len());
	let mut others = Vec::new();
	for choice in choices {
		match choice {
			CertificateChoices::Certificate(certificate) => held.push(certificate),
			other @ CertificateChoices::Other(_) => others.push(other),
		}
	}

	if !others.is_empty() {
		*certificates = Some(CertificateSet(SetOfVec::from_iter(others)?));
	}

	Ok(held)
}

/// The path of the certificate of `certificates` that `signer_info` names by
/// its `sid`, under each issuer above it that the rest hold, or `None` when
/// it names none of them.
///
/// The named certificate moves out by its position, and
/// [`PresentedPath::walk`] takes each issuer by name, so the order of the
/// rest is free.
///
/// # Errors
///
/// - [`SignerError::Certificate`] -- a certificate's key identifier fails to
///   decode, or the walk refuses the path.
/// - [`SignerError::SignerIdentifier`] -- the scan names a position outside `certificates`.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
fn path_among(
	signer_info: &SignerInfo,
	mut certificates: Vec<Certificate>,
) -> Result<Option<PresentedPath>, SignerError> {
	let candidates = certificates.iter().enumerate().map(|(index, held)| (held, index));
	let Some((_, position)) = first_named(signer_info, candidates)? else {
		return Ok(None);
	};

	let leaf = (position < certificates.len()).then(|| certificates.swap_remove(position));
	let leaf = leaf.ok_or(SignerError::SignerIdentifier)?;
	Ok(Some(PresentedPath::walk(leaf, certificates)?))
}

/// The canonical encoding of a signature value under one signature type.
type Canonicalize = fn(&[u8]) -> Result<Vec<u8>, SignerError>;

/// Parse `encoded` as `S` alone, and return the encoding of its canonical
/// form: for ECDSA, the DER `ECDSA-Sig-Value` with `s` in the low half.
///
/// # Errors
///
/// - [`SignerError::Signature`] -- `encoded` is no `S` encoding, or holds a value out of range.
pub(crate) fn canonical_bytes<S>(encoded: &[u8]) -> Result<Vec<u8>, SignerError>
where
	S: CanonicalForm + SignatureEncoding,
{
	let canonical = S::canonical(encoded)?;
	Ok(canonical.to_vec())
}

/// A function that drafts the `SignerInfo` a `sid` signs over a content
/// under one signature type.
type Draft = fn(SignerIdentifier, SignedContent<'_>) -> Result<SignerInfoDraft, SignerError>;

/// The signature scheme of an identity, as the functions of one
/// [`SigningProvider`]: its draft, the canonical form of each value its key
/// returns, its algorithm, and the policy that verifies its own signatures.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scheme {
	draft: Draft,
	canonicalize: Canonicalize,
	algorithm: ObjectIdentifier,
	policy: &'static dyn VerificationPolicy,
}

impl Scheme {
	/// The scheme of the provider `P`.
	pub(crate) fn of<P>() -> Self
	where
		P: SigningProvider + 'static,
		P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error>,
	{
		Self {
			draft: CmsSigner::draft::<P::Signature>,
			canonicalize: canonical_bytes::<P::Signature>,
			algorithm: P::Signature::ALGORITHM_OID,
			policy: &const { ProviderPolicy::<P>::new() },
		}
	}

	/// The OID of the scheme's signature algorithm.
	pub(crate) fn algorithm(self) -> ObjectIdentifier {
		self.algorithm
	}

	/// The policy that verifies a signature of the scheme.
	pub(crate) fn policy(self) -> &'static dyn VerificationPolicy {
		self.policy
	}

	/// Draft the `SignerInfo` that `sid` signs over `content` under this
	/// scheme.
	///
	/// # Errors
	///
	/// - The errors of [`CmsSigner::draft`].
	pub(crate) fn draft(
		self,
		sid: SignerIdentifier,
		content: SignedContent<'_>,
	) -> Result<SignerInfoDraft, SignerError> {
		(self.draft)(sid, content)
	}

	/// The canonical form of `signature` under this scheme.
	///
	/// # Errors
	///
	/// - [`SignerError::Signature`] -- `signature` is no encoding of the scheme's signature type.
	pub(crate) fn canonical(self, signature: &[u8]) -> Result<Vec<u8>, SignerError> {
		(self.canonicalize)(signature)
	}
}

/// A `SignerInfo` complete up to its signature.
///
/// [`Self::prehash`] is what the key signs: the digest of the DER of the
/// signed attributes (RFC 5652 §5.4). [`Self::complete`] attaches the
/// signature in the canonical form of the draft's signature type.
#[derive(Clone, Debug)]
pub struct SignerInfoDraft {
	sid: SignerIdentifier,
	digest_algorithm: AlgorithmIdentifierOwned,
	signature_algorithm: AlgorithmIdentifierOwned,
	signed_attrs: SignedAttributes,
	prehash: Vec<u8>,
	canonicalize: Canonicalize,
}

impl SignerInfoDraft {
	/// The digest the signer's key signs.
	pub fn prehash(&self) -> &[u8] {
		&self.prehash
	}

	/// Attach `signature` and any `unsigned_attrs` of the caller's profile.
	///
	/// The draft parses `signature` as its signature type alone and attaches
	/// the canonical form: for ECDSA, the DER `ECDSA-Sig-Value` (RFC 5753
	/// §2.1.1) with `s` in the low half. A key provider's bytes reach the
	/// `SignerInfo` only in that form.
	///
	/// # Errors
	///
	/// - [`SignerError::Signature`] -- `signature` is not the encoding of the signature type.
	/// - [`SignerError::Encoding`] -- the signature fails to wrap in an OCTET STRING.
	pub fn complete(
		self,
		signature: impl AsRef<[u8]>,
		unsigned_attrs: Option<UnsignedAttributes>,
	) -> Result<Signed<SignerInfo>, SignerError> {
		let Self { sid, digest_algorithm, signature_algorithm, signed_attrs, canonicalize, .. } = self;
		let canonical = canonicalize(signature.as_ref())?;
		let signer_info = SignerInfo {
			version: signer_version(&sid),
			sid,
			digest_alg: digest_algorithm,
			signed_attrs: Some(signed_attrs),
			signature_algorithm,
			signature: OctetString::new(canonical)?,
			unsigned_attrs,
		};

		Ok(Signed::new(signer_info, SignerSeal(())))
	}
}

/// The one builder and verifier of the crate's CMS signatures.
///
/// Every `SignerInfo` carries the content type, the message digest, and the
/// algorithm protection of RFC 6211 as signed attributes. Its `sid` and
/// version follow RFC 5652 §5.3, and a `SignedData` takes the version that
/// RFC 5652 §5.1 gives it.
pub struct CmsSigner;

impl CmsSigner {
	/// Draft the `SignerInfo` that `sid` signs over `content` under the
	/// signature type `S`.
	///
	/// `S` names the signature algorithm and the digest it names (RFC 5753
	/// §2.1.1), so the draft cannot pair the two otherwise.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	pub fn draft<S>(sid: SignerIdentifier, content: SignedContent<'_>) -> Result<SignerInfoDraft, SignerError>
	where
		S: CanonicalForm + SignatureEncoding + SignatureAlgorithmIdentifier,
	{
		let digest_algorithm = AlgorithmIdentifierOwned { oid: <S::Digest as AssociatedOid>::OID, parameters: None };
		let signature_algorithm = AlgorithmIdentifierOwned { oid: S::ALGORITHM_OID, parameters: None };
		let content = content.digested(|parts| Ok(S::Digest::digest_parts(parts).to_vec()))?;
		let signed_attrs = content.signed_attributes(&digest_algorithm, &signature_algorithm)?;
		let mut writer = DigestWriter(S::Digest::new());

		signed_attrs.encode(&mut writer)?;

		let prehash = writer.0.finalize().to_vec();
		let canonicalize: Canonicalize = canonical_bytes::<S>;

		Ok(SignerInfoDraft { sid, digest_algorithm, signature_algorithm, signed_attrs, prehash, canonicalize })
	}

	/// Sign `content` with `key`, a key that signs in place under the
	/// certificate it was paired with.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	/// - [`SignerError::Signature`] -- the key refuses the prehash.
	pub fn sign_with<S, K>(key: &CertifiedKey<K>, content: SignedContent<'_>) -> Result<Signed<SignerInfo>, SignerError>
	where
		S: CanonicalForm + SignatureEncoding + SignatureAlgorithmIdentifier,
		K: PrehashSigner<S>,
	{
		let sid = key.signer_identifier().clone();
		let draft = Self::draft::<S>(sid, content)?;
		let signature: S = key.key().sign_prehash(draft.prehash())?;

		draft.complete(signature.to_bytes(), None)
	}

	/// Verify `signer_info` over `content` under `key`.
	///
	/// The check follows RFC 5652 §5.4 and RFC 6211 §3:
	///
	/// 1. The digest and signature algorithms are the pair that `S` names (RFC 5753 §2.1.1).
	/// 2. The version matches the `sid` (RFC 5652 §5.3).
	/// 3. The signed attributes are present and equal the set that `content` requires.
	/// 4. The signature, in its canonical form, verifies over the DER of those attributes.
	///
	/// # Errors
	///
	/// - [`SignerError::UnexpectedAlgorithm`] -- the digest or signature algorithm is another.
	/// - [`SignerError::SignerInfoVersion`] -- the version differs from the one the `sid` demands.
	/// - [`SignerError::SignedAttributes`] -- the signed attributes differ from the required set.
	/// - [`SignerError::DuplicateAttribute`] -- `content` repeats an OID of the set.
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::Signature`] -- the signature is not an `S` encoding, or it fails to verify.
	pub fn verify<S, V>(
		signer_info: &SignerInfo,
		key: &V,
		content: SignedContent<'_>,
	) -> Result<VerifiedSignature, SignerError>
	where
		S: CanonicalForm + SignatureEncoding + SignatureAlgorithmIdentifier,
		V: PrehashVerifier<S> + ?Sized,
	{
		expect_algorithm(&signer_info.digest_alg, <S::Digest as AssociatedOid>::OID)?;
		expect_algorithm(&signer_info.signature_algorithm, S::ALGORITHM_OID)?;

		let content = content.digested(|parts| Ok(S::Digest::digest_parts(parts).to_vec()))?;
		let signed_attrs = Self::required_attributes(signer_info, &content)?;
		let mut writer = DigestWriter(S::Digest::new());

		signed_attrs.encode(&mut writer)?;

		let prehash = writer.0.finalize();
		Ok(VerifiedSignature::verify::<S, V>(
			key,
			prehash,
			signer_info.signature.as_bytes(),
		)?)
	}

	/// Verify that `signer_info` names `signer`, a certificate admitted for
	/// signing under `P`, and verify it over `content` under the key of that
	/// certificate.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- the certificate's key identifier fails to decode.
	/// - [`SignerError::SignerIdentifier`] -- the `sid` names another certificate.
	/// - The errors of [`Self::verify`].
	pub fn verify_signer<P>(
		signer_info: &SignerInfo,
		signer: &PeerCertificate<Signing<P>>,
		content: SignedContent<'_>,
	) -> Result<VerifiedSignature, SignerError>
	where
		P: SigningProvider,
		P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error>,
	{
		Self::expect_signer(signer_info, signer.certificate())?;
		Self::verify::<P::Signature, _>(signer_info, &signer.key, content)
	}

	/// Verify the one `SignerInfo` of `signed_data` over `content` under the
	/// key of `signer`, which its `sid` must name.
	///
	/// A handshake message carries exactly one signer, so every handshake
	/// signature verifies here.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- `signed_data` does not have
	///   exactly one signer, or its `sid` names another certificate.
	/// - The errors of [`Self::verify_signer`].
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn verify_sole_signer<P>(
		signed_data: &SignedData,
		signer: &PeerCertificate<Signing<P>>,
		content: SignedContent<'_>,
	) -> Result<VerifiedSignature, SignerError>
	where
		P: SigningProvider,
		P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error>,
	{
		let signer_info = signed_data.sole_signer()?;
		Self::verify_signer::<P>(signer_info, signer, content)
	}

	/// Verify `signer_info` over `content` under `signer`, a certificate
	/// admitted for signing, with the algorithms of `policy`.
	///
	/// The verifier names the algorithms at run time, so the policy digests
	/// the content and verifies the signature by the pair the `SignerInfo`
	/// names, and refuses a pair it does not hold. It reads the key from the
	/// certificate's SPKI at each verify, which is the cost of the erasure.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- the key identifier fails to decode,
	///   or the policy refuses the algorithm pair, the key, or the signature.
	/// - [`SignerError::SignerIdentifier`] -- the `sid` names another certificate.
	/// - [`SignerError::SignerInfoVersion`] -- the version differs from the one the `sid` demands.
	/// - [`SignerError::SignedAttributes`] -- the signed attributes differ from the required set.
	/// - [`SignerError::DuplicateAttribute`] -- `content` repeats an OID of the set.
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	pub fn verify_with_policy(
		signer_info: &SignerInfo,
		signer: &PeerCertificate<ErasedSigning>,
		policy: &dyn VerificationPolicy,
		content: SignedContent<'_>,
	) -> Result<VerifiedSignature, SignerError> {
		let certificate = signer.certificate();
		Self::expect_signer(signer_info, certificate)?;

		let signature_oid = signer_info.signature_algorithm.oid;
		let digest_oid = signer_info.digest_alg.oid;
		let content = content.digested(|parts| Ok(policy.digest_parts(&signature_oid, &digest_oid, parts)?))?;
		let signed_attrs = Self::required_attributes(signer_info, &content)?;
		let message = signed_attrs.to_der()?;
		let public_key = certificate.tbs_certificate.subject_public_key_info.owned_to_ref();
		let signature = signer_info.signature.as_bytes();

		Ok(policy.verify_signature(&signature_oid, public_key, &message, signature)?)
	}

	/// Assemble the `SignedData` that carries `content` and its one signer.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- the content or a SET fails to encode.
	pub fn signed_data(
		content: SignedContent<'_>,
		signer: Signed<SignerInfo>,
		certificates: Option<CertificateSet>,
	) -> Result<Signed<SignedData>, SignerError> {
		let signer = signer.into_inner();
		let digest_algorithms = SetOfVec::try_from(vec![signer.digest_alg.clone()])?;
		let econtent = Any::new(Tag::OctetString, content.parts.concat())?;
		let encap_content_info =
			EncapsulatedContentInfo { econtent_type: content.content_type, econtent: Some(econtent) };

		let signer_infos = SignerInfos(SetOfVec::try_from(vec![signer])?);
		let version = signed_data_version(certificates.as_ref(), None, &signer_infos, content.content_type);

		let signed_data = SignedData {
			version,
			digest_algorithms,
			encap_content_info,
			certificates,
			crls: None,
			signer_infos,
		};
		Ok(Signed::new(signed_data, SignerSeal(())))
	}

	/// Refuse `signer_info` unless its `sid` names `certificate`.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- the certificate's key identifier fails to decode.
	/// - [`SignerError::SignerIdentifier`] -- the `sid` names another certificate.
	fn expect_signer(signer_info: &SignerInfo, certificate: &Certificate) -> Result<(), SignerError> {
		if !certificate.is_named_by(&signer_info.sid)? {
			return Err(SignerError::SignerIdentifier);
		}

		Ok(())
	}

	/// The signed attributes of `signer_info`, once they equal the set that
	/// `content` requires.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerInfoVersion`] -- the version differs from the one the `sid` demands.
	/// - [`SignerError::SignedAttributes`] -- the signed attributes differ from the required set.
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	fn required_attributes<'s>(
		signer_info: &'s SignerInfo,
		content: &DigestedContent,
	) -> Result<&'s SignedAttributes, SignerError> {
		let expected_version = signer_version(&signer_info.sid);
		if signer_info.version != expected_version {
			let versions = ReceivedExpectedError::from((signer_info.version, expected_version));
			return Err(SignerError::SignerInfoVersion(versions));
		}

		let received = signer_info.signed_attrs.as_ref();
		let received = received.ok_or(SignerError::SignedAttributes)?;
		let digest_algorithm = &signer_info.digest_alg;
		let signature_algorithm = &signer_info.signature_algorithm;
		content.expect_signed_attributes(received, digest_algorithm, signature_algorithm)?;

		Ok(received)
	}
}

mod sealed {
	pub trait Sealed {}
}

impl sealed::Sealed for SignedData {}

/// The reads of a `SignedData` (RFC 5652 §5.1) under the RFC 5652 rules of
/// its fields: the content it carries, and the certificate its signer names.
///
/// The trait is sealed, so `SignedData` is its one implementor, and each rule
/// of a read has this one home.
///
/// # Examples
///
/// ```
/// use tightbeam::cms::cert::CertificateChoices;
/// use tightbeam::cms::signed_data::CertificateSet;
/// use tightbeam::crypto::sign::ecdsa::Secp256k1Signature;
/// use tightbeam::crypto::sign::{CertifiedKey, CmsSigner, SignedContent, SignedDataExt};
/// use tightbeam::der::asn1::SetOfVec;
/// use tightbeam::oids::DATA;
/// use tightbeam::testing::{TestCertificate, TestKey};
///
/// let key = TestKey::insecure_fixed_signing();
/// let certificate = TestCertificate::self_signed(&key);
/// let signer = CertifiedKey::new(&certificate, key)?;
/// let content = SignedContent::data(b"ping");
/// let signer_info = CmsSigner::sign_with::<Secp256k1Signature, _>(&signer, content.clone())?;
///
/// let carried = vec![CertificateChoices::Certificate(certificate.clone())];
/// let certificates = CertificateSet(SetOfVec::try_from(carried)?);
/// let signed = CmsSigner::signed_data(content, signer_info, Some(certificates))?;
///
/// assert_eq!(signed.content(DATA)?, b"ping");
/// assert_eq!(signed.signer_certificate()?, Some(&certificate));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub trait SignedDataExt: sealed::Sealed {
	/// The encapsulated content, of type `content_type`.
	///
	/// The read checks the `SignedData` version against RFC 5652 §5.1 and
	/// each signer's digest algorithm against `digestAlgorithms`.
	///
	/// # Errors
	///
	/// - [`SignerError::SignedDataVersion`] -- the version differs from the RFC 5652 §5.1 rule.
	/// - [`SignerError::DigestAlgorithms`] -- `digestAlgorithms` lacks the digest of a signer.
	/// - [`SignerError::Content`] -- the content is absent, of another type, or no OCTET STRING.
	fn content(&self, content_type: ObjectIdentifier) -> Result<&[u8], SignerError>;

	/// The certificate of `certificates` that the one signer names by its
	/// `sid`, wherever it sorts in the SET (RFC 5652 §5.3), or `None` when the
	/// set holds no such certificate.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `SignedData` does not have exactly one signer.
	/// - [`SignerError::Certificate`] -- a certificate's key identifier fails to decode.
	fn signer_certificate(&self) -> Result<Option<&Certificate>, SignerError>;
}

/// The crate-internal reads of the signers of a `SignedData`, and the take of
/// its one signer, beside the public reads of [`SignedDataExt`].
pub(crate) trait SignedDataSigners {
	/// The one `SignerInfo`.
	///
	/// RFC 5652 §5.1 admits any number of signers, and a handshake message
	/// carries exactly one, so every reader of a signer takes it here.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `SignedData` does not have exactly one signer.
	fn sole_signer(&self) -> Result<&SignerInfo, SignerError>;

	/// Take the one `SignerInfo` out of its set, under the rule and the
	/// refusal of [`Self::sole_signer`]. The set is empty after the call,
	/// whatever it returns.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `SignedData` does not have exactly one signer.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn take_sole_signer(&mut self) -> Result<SignerInfo, SignerError>;

	/// The certificate of `certificates` that `signer_info`, one of the
	/// signers, names by its `sid` (RFC 5652 §5.3), or `None` when the set
	/// holds no such certificate.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- a certificate's key identifier fails to decode.
	fn named_certificate(&self, signer_info: &SignerInfo) -> Result<Option<&Certificate>, SignerError>;
}

impl SignedDataExt for SignedData {
	fn content(&self, content_type: ObjectIdentifier) -> Result<&[u8], SignerError> {
		let econtent_type = self.encap_content_info.econtent_type;
		let certificates = self.certificates.as_ref();
		let crls = self.crls.as_ref();
		let signer_infos = &self.signer_infos;
		let expected_version = signed_data_version(certificates, crls, signer_infos, econtent_type);
		if self.version != expected_version {
			let versions = ReceivedExpectedError::from((self.version, expected_version));
			return Err(SignerError::SignedDataVersion(versions));
		}

		let digest_algorithms = self.digest_algorithms.as_ref();
		let mut signers = signer_infos.0.iter();
		let declared = signers.all(|signer| digest_algorithms.contains(&signer.digest_alg));
		if !declared {
			return Err(SignerError::DigestAlgorithms);
		}

		if econtent_type != content_type {
			return Err(SignerError::Content);
		}

		let econtent = self.encap_content_info.econtent.as_ref();
		let econtent = econtent.ok_or(SignerError::Content)?;
		if econtent.tag() != Tag::OctetString {
			return Err(SignerError::Content);
		}

		Ok(econtent.value())
	}

	fn signer_certificate(&self) -> Result<Option<&Certificate>, SignerError> {
		let signer_info = self.sole_signer()?;
		self.named_certificate(signer_info)
	}
}

impl SignedDataSigners for SignedData {
	fn sole_signer(&self) -> Result<&SignerInfo, SignerError> {
		match self.signer_infos.0.as_ref() {
			[signer_info] => Ok(signer_info),
			_ => Err(SignerError::SignerIdentifier),
		}
	}

	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn take_sole_signer(&mut self) -> Result<SignerInfo, SignerError> {
		let signers = core::mem::take(&mut self.signer_infos.0).into_vec();
		let [signer_info] = <[SignerInfo; 1]>::try_from(signers).map_err(|_| SignerError::SignerIdentifier)?;
		Ok(signer_info)
	}

	fn named_certificate(&self, signer_info: &SignerInfo) -> Result<Option<&Certificate>, SignerError> {
		let choices = self.certificates.iter().flat_map(|set| set.0.iter());
		let certificates = choices.filter_map(named);
		let certificates = certificates.map(|certificate| (certificate, ()));

		let found = first_named(signer_info, certificates)?;
		Ok(found.map(|(certificate, ())| certificate))
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl WireDer<SignedData> {
	/// Take out of the `certificates` the certification path the one signer
	/// presents, beside the `SignedData` and the DER it arrived as. It is
	/// `None` when the set holds no certificate the signer names.
	///
	/// - The leaf is the certificate the `sid` names (RFC 5652 §5.3), and
	///   [`PresentedPath::walk`] takes each issuer above it by name.
	/// - [`take_named`] moves each certificate out of the decoded set, so it parses once.
	/// - A [`WireDer`] holds its value to its bytes, so every certificate of
	///   the path is the DER it arrived as. A reader that binds the field binds
	///   the path it keeps, and no byte the binding covers names another
	///   certificate (CWE-345).
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `SignedData` does not have exactly one signer.
	/// - [`SignerError::Certificate`] -- the set holds more than
	///   [`MAX_PRESENTED_PATH`](crate::constants::MAX_PRESENTED_PATH)
	///   certificates, refused before any walk or signature check, a
	///   certificate's key identifier fails to decode, or the walk refuses the
	///   path.
	/// - [`SignerError::Encoding`] -- the choices of another format form no
	///   SET, or the read of the `certificates` field of the bytes fails.
	pub(crate) fn signer_path(self) -> Result<Option<ReceivedPath>, SignerError> {
		let (der, mut signed_data) = self.into_parts();
		let held = take_named(&mut signed_data.certificates)?;
		let signer_info = signed_data.sole_signer()?;

		// 1. Find the `certificates` field as it arrived, and refuse a set past the cap.
		let Some(arrived) = ArrivedCertificates::read(&der)? else {
			return Ok(None);
		};
		PresentedPath::bound(arrived.count())?;
		let certificates = arrived.field_range();

		// 2. Walk the path of the certificate the `sid` names.
		let Some(path) = path_among(signer_info, held)? else {
			return Ok(None);
		};

		Ok(Some(ReceivedPath { der, certificates, signed_data, path }))
	}
}

/// The certification path the one signer of a received `SignedData`
/// presents, beside the `SignedData` whose `certificates` it moved out of and
/// the DER that `SignedData` arrived as.
///
/// [`WireDer::signer_path`] is its one constructor, and it reads the range of
/// the field from these same bytes.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub(crate) struct ReceivedPath {
	/// The DER the `SignedData` arrived as.
	der: Vec<u8>,
	/// Where the `certificates` field lies in `der`, from its `[0]` tag on.
	certificates: Range<usize>,
	/// The `SignedData`, as [`take_named`] leaves it.
	signed_data: SignedData,
	/// The path of the certificate the `sid` names.
	path: PresentedPath,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl ReceivedPath {
	/// The `certificates` field as it arrived, from its `[0]` tag on, which a
	/// handshake transcript binds.
	pub(crate) fn certificates(&self) -> &[u8] {
		self.der.get(self.certificates.clone()).unwrap_or_default()
	}

	/// Take the path and the `SignedData` apart, and drop the DER.
	pub(crate) fn into_parts(self) -> (PresentedPath, SignedData) {
		(self.path, self.signed_data)
	}
}

impl Signed<SignedData> {
	/// Attach `attribute` to the unsigned attributes of the one `SignerInfo`
	/// of this `SignedData`.
	///
	/// The signature covers the signed attributes alone (RFC 5652 §5.3), so the
	/// value stays the signer's. A server Finished joins the HPKE reply this
	/// way, after the signature it covers exists.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- this `SignedData` does not have exactly one signer.
	/// - [`SignerError::Encoding`] -- a SET refuses the attribute.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn with_unsigned_attribute(self, attribute: Attribute) -> Result<Self, SignerError> {
		let mut signed_data = self.into_inner();
		let mut signer = signed_data.take_sole_signer()?;

		let mut unsigned_attrs = signer.unsigned_attrs.take().unwrap_or_default();
		unsigned_attrs.insert(attribute)?;
		signer.unsigned_attrs = Some(unsigned_attrs);
		signed_data.signer_infos = SignerInfos(SetOfVec::try_from(vec![signer])?);

		Ok(Signed::new(signed_data, SignerSeal(())))
	}

	/// Add `signer` to this `SignedData` beside the certificate its `sid`
	/// names, and take the version that the joined signers give it (RFC 5652
	/// §5.1). A set that holds the certificate already keeps its one copy.
	///
	/// A receipt countersignature joins the server's `SignedData` this way, so
	/// the artifact carries the certificate of each of its signers.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- a SET of the `SignedData` refuses the insertion.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn with_certified_signer(self, signer: CertifiedSigner) -> Result<Self, SignerError> {
		let mut signed_data = self.into_inner();
		let CertifiedSigner { signer, certificate } = signer;
		let signer = signer.into_inner();

		let digest_present = signed_data.digest_algorithms.as_ref().contains(&signer.digest_alg);
		if !digest_present {
			signed_data.digest_algorithms.insert(signer.digest_alg.clone())?;
		}

		signed_data.signer_infos.0.insert(signer)?;

		// A `CertificateSet` owns each certificate it holds. The client's
		// identity, or the server's record of its peer, keeps a handle for the
		// session, so a certificate the set lacks joins as a deep clone.
		let set = signed_data.certificates.get_or_insert_with(|| CertificateSet(SetOfVec::new()));
		let mut held_certificates = set.0.iter().filter_map(named);
		let held = held_certificates.any(|held| *held == *certificate);
		if !held {
			let choice = CertificateChoices::Certificate(Arc::unwrap_or_clone(certificate));
			set.0.insert(choice)?;
		}

		let certificates = signed_data.certificates.as_ref();
		let crls = signed_data.crls.as_ref();
		let content_type = signed_data.encap_content_info.econtent_type;

		signed_data.version = signed_data_version(certificates, crls, &signed_data.signer_infos, content_type);

		Ok(Signed::new(signed_data, SignerSeal(())))
	}

	/// Take out of the `certificates` the certification path the one signer
	/// presents, beside the `SignedData`, or `None` for the path when the set
	/// holds no certificate the signer names.
	///
	/// A mutual server reads the path a client Finished presents here:
	///
	/// - The leaf is the certificate the `sid` names (RFC 5652 §5.3), and
	///   [`PresentedPath::walk`] takes each issuer above it by name.
	/// - [`take_named`] moves each certificate out of the decoded set, so it parses once.
	/// - The decode of the Finished held each certificate to the bytes it arrived as.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `SignedData` does not have exactly one signer.
	/// - [`SignerError::Certificate`] -- the set holds more than
	///   [`MAX_PRESENTED_PATH`](crate::constants::MAX_PRESENTED_PATH)
	///   certificates, refused before any walk or signature check, a
	///   certificate's key identifier fails to decode, or the walk refuses the
	///   path.
	/// - [`SignerError::Encoding`] -- the choices of another format form no SET.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn take_signer_path(self) -> Result<(SignedData, Option<PresentedPath>), SignerError> {
		// 1. Take the certificates out, and refuse a set past the cap.
		let mut signed_data = self.into_inner();
		let arrived = signed_data.certificates.as_ref().map_or(0, |set| set.0.len());
		let certificates = take_named(&mut signed_data.certificates)?;
		let signer_info = signed_data.sole_signer()?;
		PresentedPath::bound(arrived)?;

		// 2. Walk the path of the certificate the `sid` names.
		let path = path_among(signer_info, certificates)?;
		Ok((signed_data, path))
	}
}

/// A `SignerInfo` beside the certificate its `sid` names (RFC 5652 §5.3), the
/// form in which a signer joins a `SignedData` that carries the certificate
/// of each of its signers.
///
/// [`Self::new`] is its one constructor, and it admits only the certificate
/// the `sid` names, so [`Signed::with_certified_signer`] joins each signer
/// beside its own certificate.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub(crate) struct CertifiedSigner {
	/// The `SignerInfo` that joins a `SignedData`.
	signer: Signed<SignerInfo>,
	/// The certificate the `sid` of the signer names.
	certificate: Arc<Certificate>,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl CertifiedSigner {
	/// `signer` beside `certificate`, the certificate its `sid` names.
	///
	/// # Errors
	///
	/// - [`SignerError::SignerIdentifier`] -- the `sid` names another certificate.
	/// - [`SignerError::Certificate`] -- the certificate's key identifier fails to decode.
	pub(crate) fn new(signer: Signed<SignerInfo>, certificate: Arc<Certificate>) -> Result<Self, SignerError> {
		CmsSigner::expect_signer(&signer, &certificate)?;
		Ok(Self { signer, certificate })
	}

	/// The signer, which a message also carries apart from the `SignedData`
	/// it joins.
	pub(crate) fn signer(&self) -> &Signed<SignerInfo> {
		&self.signer
	}
}
