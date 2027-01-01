//! X.509 certificate fingerprints, SubjectKeyIdentifiers, and certificate
//! checks.

#[cfg(not(feature = "std"))]
use alloc::collections::BTreeSet;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(feature = "std")]
use std::collections::BTreeSet;
#[cfg(feature = "std")]
use std::sync::Arc;

use core::fmt::{self, Debug, Formatter};
use core::hash::{Hash, Hasher};
use core::time::Duration;

use crate::asn1::admission::DerAdmission;
use crate::clock::Clock;
use crate::cms::cert::IssuerAndSerialNumber;
use crate::cms::enveloped_data::RecipientIdentifier;
use crate::cms::signed_data::SignerIdentifier;
use crate::crypto::common::Output;
use crate::crypto::hash::{Digest, DigestWriter, OutputSizeUser};
use crate::crypto::x509::error::CertificateValidationError;
use crate::crypto::x509::ext::pkix::{
	BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, NameConstraints, SubjectAltName, SubjectKeyIdentifier,
};
use crate::crypto::x509::name::Name;
use crate::crypto::x509::time::Validity;
use crate::crypto::x509::Certificate;
use crate::der::asn1::{IntRef, ObjectIdentifier, OctetString, OctetStringRef};
use crate::der::flagset::FlagSet;
use crate::der::oid::db::rfc5280::ANY_EXTENDED_KEY_USAGE;
use crate::der::oid::AssociatedOid;
use crate::der::{
	DateTime, Decode, DecodeValue, Encode, EncodeValue, ErrorKind, Header, Length, Reader, SliceReader, Tag, TagNumber,
	Tagged, Writer,
};
use crate::error::ReceivedExpectedError;
use crate::x509::certificate::{CertificateInner, Profile, Rfc5280};
use crate::x509::serial_number::SerialNumber;

#[cfg(any(host_clock, feature = "time"))]
use crate::clock::UnixMillis;
#[cfg(feature = "secp256k1")]
use crate::spki::SubjectPublicKeyInfoOwned;

/// A certificate fingerprint bound to the digest that produced it, as wide
/// as the output of that digest.
///
/// [`Fingerprint::from_certificate`] digests the certificate DER under `D`.
/// [`Fingerprint::try_from`] reads a fingerprint an operator configured, and
/// refuses one of another width, so a list under SHA-384 or SHA-512 names
/// its entries at the width of its digest.
///
/// # Examples
///
/// ```
/// use tightbeam::crypto::hash::Sha3_256;
/// use tightbeam::crypto::x509::error::CertificateValidationError;
/// use tightbeam::crypto::x509::utils::Fingerprint;
/// use tightbeam::testing::{TestCertificate, TestKey};
///
/// let certificate = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
/// let fingerprint = Fingerprint::<Sha3_256>::from_certificate(&certificate)?;
///
/// let configured = Fingerprint::<Sha3_256>::try_from(fingerprint.as_slice())?;
/// assert_eq!(configured, fingerprint);
///
/// let short = Fingerprint::<Sha3_256>::try_from(&[0u8; 31][..]);
/// assert!(matches!(short, Err(CertificateValidationError::FingerprintLength(_))));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
pub struct Fingerprint<D: OutputSizeUser> {
	bytes: Output<D>,
}

/// A fingerprint copies wherever its digest output copies, which holds for
/// the output of every digest.
impl<D: OutputSizeUser> Copy for Fingerprint<D> where Output<D>: Copy {}

impl<D: OutputSizeUser> Clone for Fingerprint<D> {
	fn clone(&self) -> Self {
		Self { bytes: self.bytes.clone() }
	}
}

impl<D: OutputSizeUser> Debug for Fingerprint<D> {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_struct("Fingerprint").field("bytes", &self.bytes).finish()
	}
}

impl<D: OutputSizeUser> PartialEq for Fingerprint<D> {
	fn eq(&self, other: &Self) -> bool {
		self.bytes == other.bytes
	}
}

impl<D: OutputSizeUser> Eq for Fingerprint<D> {}

impl<D: OutputSizeUser> Hash for Fingerprint<D> {
	fn hash<H: Hasher>(&self, state: &mut H) {
		self.bytes.as_slice().hash(state);
	}
}

impl<D: OutputSizeUser> Fingerprint<D> {
	/// Return the fingerprint bytes.
	pub fn as_slice(&self) -> &[u8] {
		&self.bytes
	}
}

impl<D: Digest> Fingerprint<D> {
	/// Digest the certificate DER and bind the result to `D`.
	///
	/// The encoder streams the certificate DER into the digest as it writes.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::EncodingError`] -- the certificate fails to DER-encode.
	pub fn from_certificate(cert: &Certificate) -> Result<Self, CertificateValidationError> {
		Ok(Self::of_encoding(cert)?)
	}

	/// Digest the DER of `value` under `D`, streamed as
	/// [`Self::from_certificate`] streams a certificate.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- `value` fails to DER-encode.
	pub(crate) fn of_encoding(value: &(impl Encode + ?Sized)) -> crate::der::Result<Self> {
		let mut digest = DigestWriter(D::new());
		value.encode(&mut digest)?;

		let bytes = digest.0.finalize();
		Ok(Self { bytes })
	}
}

impl<D: OutputSizeUser> TryFrom<&[u8]> for Fingerprint<D> {
	type Error = CertificateValidationError;

	/// Read `bytes` as a fingerprint under `D`.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::FingerprintLength`] -- `bytes` differs
	///   in width from the output of `D`, so it names no certificate.
	fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
		let width = ReceivedExpectedError { received: bytes.len(), expected: D::output_size() };
		let read = Output::<D>::from_exact_iter(bytes.iter().copied());

		let bytes = read.ok_or(CertificateValidationError::FingerprintLength(width))?;
		Ok(Self { bytes })
	}
}

/// A 20-octet key identifier by RFC 7093 §2 method 1: the leftmost 160 bits
/// of the SHA-256 hash of the `subjectPublicKey` BIT STRING value.
///
/// Every certificate the crate creates carries its key's identifier as its
/// `subjectKeyIdentifier`, and an issued one carries its issuer's as its
/// `authorityKeyIdentifier`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Skid([u8; 20]);

impl Skid {
	/// Returns the RFC 7093 §2 method 1 identifier of `spki`'s public key.
	///
	/// The hash input is the BIT STRING value alone, without the tag, the
	/// length, and the unused-bits octet.
	#[cfg(feature = "secp256k1")]
	pub fn of_public_key(spki: &SubjectPublicKeyInfoOwned) -> Self {
		use k256::sha2::Sha256;

		let digest: [u8; 32] = Sha256::digest(spki.subject_public_key.raw_bytes()).into();
		let mut bytes = [0u8; 20];
		bytes.copy_from_slice(&digest[..20]);

		Self(bytes)
	}

	/// Read `bytes` as a SKID, or return `None` unless they are exactly 20
	/// octets.
	pub fn parse(bytes: impl AsRef<[u8]>) -> Option<Self> {
		let bytes: &[u8; 20] = bytes.as_ref().try_into().ok()?;
		Some(Self(*bytes))
	}

	/// Return the SKID bytes.
	pub fn as_bytes(&self) -> &[u8; 20] {
		&self.0
	}
}

/// A SKID as the `subjectKeyIdentifier` extension value (RFC 5280 §4.2.1.2).
///
/// # Errors
///
/// - [`der::Error`] -- the 20 SKID bytes do not fit an `OCTET STRING`, which
///   the `der` length rules make unreachable here.
impl TryFrom<Skid> for SubjectKeyIdentifier {
	type Error = crate::der::Error;

	fn try_from(skid: Skid) -> Result<Self, Self::Error> {
		let octets = OctetString::new(skid.as_bytes().as_slice())?;
		Ok(SubjectKeyIdentifier::from(octets))
	}
}

/// The `subjectKeyIdentifier` extension (RFC 5280 §4.2.1.2), read in place.
///
/// [`CertificateExt::is_named_by`] and the trust store each read the value
/// through it, so a reader of the identifier borrows the certificate.
pub(crate) struct SubjectKeyIdentifierRef<'a>(pub(crate) OctetStringRef<'a>);

impl AssociatedOid for SubjectKeyIdentifierRef<'_> {
	const OID: ObjectIdentifier = SubjectKeyIdentifier::OID;
}

impl<'a> Decode<'a> for SubjectKeyIdentifierRef<'a> {
	fn decode<R: Reader<'a>>(reader: &mut R) -> crate::der::Result<Self> {
		OctetStringRef::decode(reader).map(Self)
	}
}

/// The CMS `SignerIdentifier` of a certificate (RFC 5652 §5.3), read in place.
///
/// RFC 5652 lets a signer name its certificate by either arm. The conversion
/// from a certificate holds the rule of [`CertificateExt::signer_identifier`],
/// which picks one arm, so the owned identifier and a check of a received one
/// agree on it.
pub(crate) enum SignerIdentifierRef<'a> {
	/// The value of the `subjectKeyIdentifier` extension.
	SubjectKeyIdentifier(SubjectKeyIdentifierRef<'a>),
	/// The issuer and the serial number.
	IssuerAndSerialNumber {
		/// The issuer name.
		issuer: &'a Name,
		/// The content octets of the serial number.
		serial_number: &'a [u8],
	},
}

impl<'a> SignerIdentifierRef<'a> {
	/// Whether `sid` is the identifier that
	/// [`CertificateExt::signer_identifier`] gives `certificate`.
	///
	/// A certificate whose identifier fails to decode answers to no `sid`, so
	/// the check fails closed.
	pub(crate) fn names<P: Profile>(certificate: &'a CertificateInner<P>, sid: &SignerIdentifier) -> bool {
		Self::try_from(certificate).is_ok_and(|own| own == *sid)
	}

	/// The issuer-and-serial arm of `certificate`, whatever extensions it
	/// carries.
	fn issuer_and_serial_number<P: Profile>(certificate: &'a CertificateInner<P>) -> Self {
		let tbs = &certificate.tbs_certificate;
		let serial_number = tbs.serial_number.as_bytes();
		Self::IssuerAndSerialNumber { issuer: &tbs.issuer, serial_number }
	}

	/// The `INTEGER` whose content octets are `serial_number`, of at most
	/// `SerialNumber::MAX_LEN` octets.
	///
	/// A negative serial number keeps its sign, so the identifier names the
	/// one certificate that holds it. A non-conforming CA issues such a
	/// serial number, and a certificate user handles it (RFC 5280 §4.1.2.2).
	///
	/// # Errors
	///
	/// - [`ErrorKind::Overlength`] -- the `INTEGER` is longer than `SerialNumber::MAX_LEN` octets.
	fn serial(serial_number: &[u8]) -> crate::der::Result<IntRef<'_>> {
		let serial = IntRef::new(serial_number)?;
		if serial.value_len()? > SerialNumber::<Rfc5280>::MAX_LEN {
			return Err(ErrorKind::Overlength.into());
		}

		Ok(serial)
	}
}

impl<'a, P: Profile> TryFrom<&'a CertificateInner<P>> for SignerIdentifierRef<'a> {
	type Error = CertificateValidationError;

	/// Read the identifier that names `certificate`: its
	/// `subjectKeyIdentifier` when it carries one, and its issuer and serial
	/// number when it carries none. It refuses the serial number that
	/// [`CertificateExt::signer_identifier`] refuses.
	fn try_from(certificate: &'a CertificateInner<P>) -> Result<Self, Self::Error> {
		if let Some(key_identifier) = certificate.extension::<SubjectKeyIdentifierRef<'a>>()? {
			return Ok(Self::SubjectKeyIdentifier(key_identifier));
		}

		let serial_number = certificate.tbs_certificate.serial_number.as_bytes();
		Self::serial(serial_number)?;
		Ok(Self::issuer_and_serial_number(certificate))
	}
}

impl PartialEq<SignerIdentifier> for SignerIdentifierRef<'_> {
	/// Whether `sid` names the same value under the same arm.
	fn eq(&self, sid: &SignerIdentifier) -> bool {
		match (self, sid) {
			(Self::SubjectKeyIdentifier(own), SignerIdentifier::SubjectKeyIdentifier(named)) => {
				own.0.as_bytes() == named.0.as_bytes()
			}
			(Self::IssuerAndSerialNumber { issuer, serial_number }, SignerIdentifier::IssuerAndSerialNumber(named)) => {
				**issuer == named.issuer && *serial_number == named.serial_number.as_bytes()
			}
			(Self::SubjectKeyIdentifier(_), SignerIdentifier::IssuerAndSerialNumber(_))
			| (Self::IssuerAndSerialNumber { .. }, SignerIdentifier::SubjectKeyIdentifier(_)) => false,
		}
	}
}

/// The identifier encodes the DER of the [`SignerIdentifier`] that
/// `SignerIdentifier::try_from` makes of it, and refuses what that conversion
/// refuses. The key identifier takes the `[0] IMPLICIT` tag of its arm.
impl EncodeValue for SignerIdentifierRef<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		match self {
			Self::SubjectKeyIdentifier(key_identifier) => key_identifier.0.value_len(),
			Self::IssuerAndSerialNumber { issuer, serial_number } => {
				let serial_number = Self::serial(serial_number)?;
				issuer.encoded_len()? + serial_number.encoded_len()?
			}
		}
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		match self {
			Self::SubjectKeyIdentifier(key_identifier) => key_identifier.0.encode_value(writer),
			Self::IssuerAndSerialNumber { issuer, serial_number } => {
				let serial_number = Self::serial(serial_number)?;
				issuer.encode(writer)?;
				serial_number.encode(writer)
			}
		}
	}
}

impl Tagged for SignerIdentifierRef<'_> {
	fn tag(&self) -> Tag {
		match self {
			Self::SubjectKeyIdentifier(_) => Tag::ContextSpecific { constructed: false, number: TagNumber::N0 },
			Self::IssuerAndSerialNumber { .. } => Tag::Sequence,
		}
	}
}

impl TryFrom<SignerIdentifierRef<'_>> for SignerIdentifier {
	type Error = crate::der::Error;

	/// Copy the identifier out of the certificate that it borrows.
	fn try_from(own: SignerIdentifierRef<'_>) -> Result<Self, Self::Error> {
		match own {
			SignerIdentifierRef::SubjectKeyIdentifier(key_identifier) => {
				let octets = OctetString::new(key_identifier.0.as_bytes())?;
				Ok(Self::SubjectKeyIdentifier(SubjectKeyIdentifier::from(octets)))
			}
			SignerIdentifierRef::IssuerAndSerialNumber { issuer, serial_number } => {
				let serial = SignerIdentifierRef::serial(serial_number)?;
				let header = Header::new(Tag::Integer, serial.value_len()?)?;
				let mut reader = SliceReader::new(serial.as_bytes())?;
				let serial_number = SerialNumber::decode_value(&mut reader, header)?;
				let named = IssuerAndSerialNumber { issuer: issuer.clone(), serial_number };
				Ok(Self::IssuerAndSerialNumber(named))
			}
		}
	}
}

#[macro_export]
macro_rules! pem {
	(
		$pem:literal
	) => {{
		use $crate::der::DecodePem;
		let cleaned_pem = $pem.lines().map(|line| line.trim()).collect::<Vec<_>>().join("\n");
		$crate::crypto::x509::Certificate::from_pem(cleaned_pem.as_bytes())
	}};
}

/// The certificate checks this crate runs before it trusts a peer.
///
/// The `x509-cert` crate defines `Certificate`, so the checks are trait
/// methods that a caller calls on the certificate itself.
pub trait CertificateExt {
	/// Validate certificate expiry (`not_before <= now <= not_after`).
	///
	/// It runs the validity-period check of RFC 5280 §6.1.3(a)(2) over the
	/// `Validity` field (§4.1.2.5) and covers temporal validity alone.
	/// Signature and trust chains belong to the
	/// [`CertificateValidation`](super::policy::CertificateValidation) trait.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::NotYetValid`] -- the current time is before `not_before`.
	/// - [`CertificateValidationError::Expired`] -- the current time is after `not_after`.
	/// - [`CertificateValidationError::InvalidTimestamp`] -- the build carries
	///   no clock, so a higher layer owns temporal validation, or the clock
	///   reading is past 9999-12-31T23:59:59Z, the last instant that a
	///   certificate time names.
	///
	/// # Sources
	///
	/// - RFC 5280 §6.1.3, basic certificate processing:
	///   <https://datatracker.ietf.org/doc/html/rfc5280#section-6.1.3>
	fn validate_expiry(&self) -> Result<(), CertificateValidationError>;

	/// Validate expiry against a caller-supplied Unix timestamp.
	///
	/// It runs the comparison of [`CertificateExt::validate_expiry`] with
	/// `now_unix` in place of the local clock. A path that already knows the
	/// time, such as receipt verification, uses it so the two cannot diverge.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::NotYetValid`] -- `now_unix` is before `not_before`.
	/// - [`CertificateValidationError::Expired`] -- `now_unix` is after `not_after`.
	/// - [`CertificateValidationError::InvalidTimestamp`] -- `now_unix` is past
	///   9999-12-31T23:59:59Z, the last instant that a certificate time names.
	fn validate_expiry_at(&self, now_unix: u64) -> Result<(), CertificateValidationError>;

	/// Enforce algorithm-identifier consistency within the certificate.
	///
	/// Per RFC 5280 §4.1.1.2, the outer `signatureAlgorithm` field MUST carry
	/// the same algorithm identifier (OID and parameters) as
	/// `tbsCertificate.signature` (§4.1.2.3).
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::AlgorithmMismatch`] -- the two identifiers disagree.
	///
	/// # Sources
	///
	/// - RFC 5280 §4.1.1.2, signatureAlgorithm:
	///   <https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.1.2>
	fn ensure_signature_algorithm_consistency(&self) -> Result<(), CertificateValidationError>;

	/// Decode a typed X.509 extension by its associated OID, if present.
	///
	/// It decodes the `extnValue` of the extension (RFC 5280 §4.2) whose
	/// `extnID` is the [`AssociatedOid`] of `T`, or returns `Ok(None)` when the
	/// certificate carries none. A type that borrows, such as one over
	/// `OctetStringRef`, reads the value in place.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::DuplicateExtension`] -- the certificate carries the extension twice.
	/// - [`CertificateValidationError::EncodingError`] -- the extension's
	///   `extnValue` fails to decode, or a SET in it holds its elements out of
	///   DER order.
	///
	/// # Sources
	///
	/// - RFC 5280 §4.2, certificate extensions: <https://datatracker.ietf.org/doc/html/rfc5280#section-4.2>
	fn extension<'a, T>(&'a self) -> Result<Option<T>, CertificateValidationError>
	where
		T: AssociatedOid + Decode<'a>;

	/// The CMS `SignerIdentifier` that names this certificate
	/// (RFC 5652 §5.3).
	///
	/// It is the `subjectKeyIdentifier` extension value when the certificate
	/// carries one, and the issuer and serial number when it carries none.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::EncodingError`] -- the extension value
	///   or the serial number fails to decode, or the serial number is longer
	///   than 20 octets.
	fn signer_identifier(&self) -> Result<SignerIdentifier, CertificateValidationError>;

	/// The CMS `RecipientIdentifier` that names this certificate
	/// (RFC 9629 §3), under the rule of [`Self::signer_identifier`].
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::EncodingError`] -- the extension value
	///   or the serial number fails to decode, or the serial number is longer
	///   than 20 octets.
	fn recipient_identifier(&self) -> Result<RecipientIdentifier, CertificateValidationError>;

	/// Whether `sid` names this certificate: a `subjectKeyIdentifier` form by
	/// the value of this certificate's extension, an issuer-and-serial form
	/// by its issuer and serial number (RFC 5652 §5.3). It compares the
	/// extension value in place.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::EncodingError`] -- the extension value fails to decode.
	fn is_named_by(&self, sid: &SignerIdentifier) -> Result<bool, CertificateValidationError>;

	/// Refuse this certificate unless its `keyUsage` extension is present and
	/// asserts `usage` (RFC 5280 §4.2.1.3). For `keyAgreement`, the
	/// extension must also leave out `decipherOnly`, which restricts the key
	/// to decipherment.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::MissingKeyUsage`] -- the extension is absent, or it lacks `usage`.
	/// - [`CertificateValidationError::ExcludedKeyUsage`] -- `usage` is
	///   `keyAgreement`, and `decipherOnly` is asserted.
	/// - [`CertificateValidationError::DuplicateExtension`] -- the extension repeats.
	/// - [`CertificateValidationError::EncodingError`] -- the extension value fails to decode.
	fn require_key_usage(&self, usage: KeyUsages) -> Result<(), CertificateValidationError>;

	/// Refuse this certificate when it carries more than one instance of an
	/// extension, which RFC 5280 §4.2 forbids.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::DuplicateExtension`] -- an extension repeats.
	fn ensure_unique_extensions(&self) -> Result<(), CertificateValidationError>;

	/// Refuse this certificate when it bears a critical extension the crate
	/// does not process (RFC 5280 §4.2, §6.1.3(f)).
	///
	/// The processed extensions are `basicConstraints` (§4.2.1.9), `keyUsage`
	/// (§4.2.1.3), `extendedKeyUsage` (§4.2.1.12), and `subjectAltName`
	/// (§4.2.1.6). Colony membership reads the URI of a `subjectAltName`,
	/// which §4.1.2.6 marks critical when the subject is empty.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::UnprocessedCriticalExtension`] -- a
	///   critical extension is outside the processed set.
	fn ensure_critical_extensions_processed(&self) -> Result<(), CertificateValidationError>;

	/// Refuse this certificate when it carries a `nameConstraints` extension
	/// (RFC 5280 §4.2.1.10), critical or not.
	///
	/// RFC 5280 §6.1.4(g) applies the extension whatever its criticality,
	/// and name constraints stay out of the scope of the store's path
	/// validation, so a certificate that states one fails closed.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::NameConstraintsUnapplied`] -- the
	///   certificate carries a `nameConstraints` extension.
	fn ensure_no_name_constraints(&self) -> Result<(), CertificateValidationError>;

	/// Refuse this certificate for a use whose `keyUsage` bit is `usage`. Every
	/// admission of a certificate for a use runs these checks, in order:
	///
	/// 1. No extension repeats, and every critical extension is processed (RFC 5280 §4.2).
	/// 2. The `keyUsage` extension is present and admits `usage` (RFC 5280 §4.2.1.3).
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::DuplicateExtension`] -- an extension repeats.
	/// - [`CertificateValidationError::UnprocessedCriticalExtension`] -- a
	///   critical extension is outside the processed set.
	/// - The errors of [`CertificateExt::require_key_usage`].
	fn require_use(&self, usage: KeyUsages) -> Result<(), CertificateValidationError>;

	/// Refuse this certificate for a role whose key purpose is `purpose`
	/// (RFC 5280 §4.2.1.12). A certificate with no `extendedKeyUsage`, or one
	/// that names `anyExtendedKeyUsage`, serves every role.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::ExcludedKeyPurpose`] --
	///   `extendedKeyUsage` names neither `purpose` nor `anyExtendedKeyUsage`.
	/// - [`CertificateValidationError::DuplicateExtension`] -- the extension repeats.
	/// - [`CertificateValidationError::EncodingError`] -- the extension value fails to decode.
	fn require_purpose(&self, purpose: ObjectIdentifier) -> Result<(), CertificateValidationError>;
}

impl<P: Profile> CertificateExt for CertificateInner<P> {
	fn validate_expiry_at(&self, now_unix: u64) -> Result<(), CertificateValidationError> {
		let period = ValidityPeriod::from(&self.tbs_certificate.validity);
		Ok(period.admit(now_unix)?)
	}

	/// Runs the check at the reading of [`UnixMillis::now`], so certificate
	/// validity reads the same clock as every other time decision in the
	/// crate, on each target that has one.
	#[cfg(any(host_clock, feature = "time"))]
	fn validate_expiry(&self) -> Result<(), CertificateValidationError> {
		let now = UnixMillis::now();
		let now_unix = Duration::from_millis(now.get()).as_secs();
		self.validate_expiry_at(now_unix)
	}

	/// A build with no clock has no current time, so every certificate fails
	/// closed with [`CertificateValidationError::InvalidTimestamp`].
	#[cfg(all(not(feature = "time"), not(host_clock)))]
	fn validate_expiry(&self) -> Result<(), CertificateValidationError> {
		Err(CertificateValidationError::InvalidTimestamp)
	}

	/// Enforce algorithm-identifier consistency within a certificate.
	///
	/// [`CertificateExt::ensure_signature_algorithm_consistency`] owns the
	/// RFC 5280 §4.1.1.2 contract.
	fn ensure_signature_algorithm_consistency(&self) -> Result<(), CertificateValidationError> {
		if self.signature_algorithm != self.tbs_certificate.signature {
			return Err(CertificateValidationError::AlgorithmMismatch);
		}

		Ok(())
	}

	/// Decode a typed X.509 extension by its associated OID, if present.
	///
	/// [`CertificateExt::extension`] owns the RFC 5280 §4.2 contract.
	fn extension<'a, T>(&'a self) -> Result<Option<T>, CertificateValidationError>
	where
		T: AssociatedOid + Decode<'a>,
	{
		let Some(extensions) = self.tbs_certificate.extensions.as_ref() else {
			return Ok(None);
		};

		let mut matching = extensions.iter().filter(|extension| extension.extn_id == T::OID);
		let Some(extension) = matching.next() else {
			return Ok(None);
		};
		if matching.next().is_some() {
			return Err(CertificateValidationError::DuplicateExtension(T::OID));
		}

		let value = extension.extn_value.as_bytes();
		Ok(Some(DerAdmission::SetOrder.decode(value)?))
	}

	/// Name this certificate as a CMS signer.
	///
	/// [`CertificateExt::signer_identifier`] owns the RFC 5652 §5.3 contract.
	fn signer_identifier(&self) -> Result<SignerIdentifier, CertificateValidationError> {
		let own = SignerIdentifierRef::try_from(self)?;
		Ok(SignerIdentifier::try_from(own)?)
	}

	/// Name this certificate as a CMS recipient.
	///
	/// [`CertificateExt::recipient_identifier`] owns the RFC 9629 §3 contract.
	fn recipient_identifier(&self) -> Result<RecipientIdentifier, CertificateValidationError> {
		let sid = self.signer_identifier()?;
		Ok(recipient_identifier_of(sid))
	}

	/// Match `sid` against this certificate.
	///
	/// [`CertificateExt::is_named_by`] owns the RFC 5652 §5.3 contract.
	fn is_named_by(&self, sid: &SignerIdentifier) -> Result<bool, CertificateValidationError> {
		let own = match sid {
			SignerIdentifier::IssuerAndSerialNumber(_) => SignerIdentifierRef::issuer_and_serial_number(self),
			SignerIdentifier::SubjectKeyIdentifier(_) => match self.extension::<SubjectKeyIdentifierRef<'_>>()? {
				Some(key_identifier) => SignerIdentifierRef::SubjectKeyIdentifier(key_identifier),
				None => return Ok(false),
			},
		};
		Ok(own == *sid)
	}

	/// Check `usage` against the `keyUsage` this certificate asserts.
	///
	/// [`CertificateExt::require_key_usage`] owns the RFC 5280 §4.2.1.3
	/// contract.
	fn require_key_usage(&self, usage: KeyUsages) -> Result<(), CertificateValidationError> {
		let Some(KeyUsage(asserted)) = self.extension::<KeyUsage>()? else {
			return Err(CertificateValidationError::MissingKeyUsage(usage));
		};

		Ok(AssertedUsages(asserted).admit(usage)?)
	}

	/// Find the first extension that an earlier one repeats, in O(n log n)
	/// over the extension count, which the certificate's sender chooses.
	///
	/// [`CertificateExt::ensure_unique_extensions`] owns the RFC 5280 §4.2
	/// contract.
	fn ensure_unique_extensions(&self) -> Result<(), CertificateValidationError> {
		let Some(extensions) = self.tbs_certificate.extensions.as_ref() else {
			return Ok(());
		};

		let mut seen = BTreeSet::new();
		let repeated = extensions.iter().find(|extension| !seen.insert(extension.extn_id));
		match repeated {
			Some(extension) => Err(CertificateValidationError::DuplicateExtension(extension.extn_id)),
			None => Ok(()),
		}
	}

	/// Find the first critical extension outside the processed set.
	///
	/// [`CertificateExt::ensure_critical_extensions_processed`] owns the
	/// RFC 5280 §4.2 contract.
	fn ensure_critical_extensions_processed(&self) -> Result<(), CertificateValidationError> {
		let Some(extensions) = self.tbs_certificate.extensions.as_ref() else {
			return Ok(());
		};

		let processed = [BasicConstraints::OID, KeyUsage::OID, ExtendedKeyUsage::OID, SubjectAltName::OID];
		let unprocessed = extensions
			.iter()
			.find(|extension| extension.critical && !processed.contains(&extension.extn_id));
		match unprocessed {
			Some(extension) => Err(CertificateValidationError::UnprocessedCriticalExtension(extension.extn_id)),
			None => Ok(()),
		}
	}

	/// Find a `nameConstraints` extension of either criticality.
	///
	/// [`CertificateExt::ensure_no_name_constraints`] owns the
	/// RFC 5280 §6.1.4(g) contract.
	fn ensure_no_name_constraints(&self) -> Result<(), CertificateValidationError> {
		let Some(extensions) = self.tbs_certificate.extensions.as_ref() else {
			return Ok(());
		};

		let constrained = extensions.iter().any(|extension| extension.extn_id == NameConstraints::OID);
		if constrained {
			return Err(CertificateValidationError::NameConstraintsUnapplied);
		}

		Ok(())
	}

	/// Run the checks of one use, in the order the contract lists them.
	///
	/// [`CertificateExt::require_use`] owns the RFC 5280 §4.2 and §4.2.1.3
	/// contract.
	fn require_use(&self, usage: KeyUsages) -> Result<(), CertificateValidationError> {
		self.ensure_unique_extensions()?;
		self.ensure_critical_extensions_processed()?;
		self.require_key_usage(usage)
	}

	/// Check `purpose` against the key purposes this certificate names.
	///
	/// [`CertificateExt::require_purpose`] owns the RFC 5280 §4.2.1.12
	/// contract.
	fn require_purpose(&self, purpose: ObjectIdentifier) -> Result<(), CertificateValidationError> {
		let Some(ExtendedKeyUsage(named)) = self.extension::<ExtendedKeyUsage>()? else {
			return Ok(());
		};

		let admitted = named.iter().any(|named| *named == purpose || *named == ANY_EXTENDED_KEY_USAGE);
		if !admitted {
			return Err(CertificateValidationError::ExcludedKeyPurpose);
		}

		Ok(())
	}
}

/// The validity period of a certificate, in whole seconds since the Unix
/// epoch. Both bounds are inclusive (RFC 5280 §4.1.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValidityPeriod {
	/// The first second of the period, `notBefore`.
	not_before: u64,
	/// The last second of the period, `notAfter`.
	not_after: u64,
}

impl From<&Validity> for ValidityPeriod {
	/// Read both bounds from the instant that each certificate time stores as
	/// a field.
	fn from(validity: &Validity) -> Self {
		let not_before = validity.not_before.to_unix_duration().as_secs();
		let not_after = validity.not_after.to_unix_duration().as_secs();
		Self { not_before, not_after }
	}
}

impl ValidityPeriod {
	/// Refuse `now`, in seconds since the Unix epoch, when it lies outside
	/// this period, or past the last instant that a certificate time names.
	///
	/// # Errors
	///
	/// - [`ValidityRefusal::OutOfRange`] -- `now` is past 9999-12-31T23:59:59Z.
	/// - [`ValidityRefusal::NotYetValid`] -- `now` is before `notBefore`.
	/// - [`ValidityRefusal::Expired`] -- `now` is after `notAfter`.
	fn admit(self, now: u64) -> Result<(), ValidityRefusal> {
		let last_instant = DateTime::INFINITY.unix_duration().as_secs();
		if now > last_instant {
			return Err(ValidityRefusal::OutOfRange);
		}
		if now < self.not_before {
			return Err(ValidityRefusal::NotYetValid);
		}
		if now > self.not_after {
			return Err(ValidityRefusal::Expired);
		}

		Ok(())
	}
}

/// Why a validity period refuses an instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValidityRefusal {
	/// The instant is past 9999-12-31T23:59:59Z, the last instant that a
	/// certificate time names (RFC 5280 §4.1.2.5).
	OutOfRange,
	/// The instant is before `notBefore`.
	NotYetValid,
	/// The instant is after `notAfter`.
	Expired,
}

impl From<ValidityRefusal> for CertificateValidationError {
	fn from(refusal: ValidityRefusal) -> Self {
		match refusal {
			ValidityRefusal::OutOfRange => Self::InvalidTimestamp,
			ValidityRefusal::NotYetValid => Self::NotYetValid,
			ValidityRefusal::Expired => Self::Expired,
		}
	}
}

/// The bits of the `keyUsage` extension that a certificate asserts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AssertedUsages(FlagSet<KeyUsages>);

impl AssertedUsages {
	/// Refuse `usage` unless these bits admit it (RFC 5280 §4.2.1.3).
	///
	/// # Errors
	///
	/// - [`UsageRefusal::Missing`] -- the bits leave out `usage`.
	/// - [`UsageRefusal::Excluded`] -- `usage` is `keyAgreement`, and `decipherOnly` is asserted.
	fn admit(self, usage: KeyUsages) -> Result<(), UsageRefusal> {
		let Self(asserted) = self;
		if !asserted.contains(usage) {
			return Err(UsageRefusal::Missing(usage));
		}
		if usage == KeyUsages::KeyAgreement && asserted.contains(KeyUsages::DecipherOnly) {
			return Err(UsageRefusal::Excluded(KeyUsages::DecipherOnly));
		}

		Ok(())
	}
}

/// Why the bits of a `keyUsage` extension refuse a use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UsageRefusal {
	/// The bits leave out the use.
	Missing(KeyUsages),
	/// A bit that the certificate asserts excludes the use.
	Excluded(KeyUsages),
}

impl From<UsageRefusal> for CertificateValidationError {
	fn from(refusal: UsageRefusal) -> Self {
		match refusal {
			UsageRefusal::Missing(usage) => Self::MissingKeyUsage(usage),
			UsageRefusal::Excluded(usage) => Self::ExcludedKeyUsage(usage),
		}
	}
}

/// The clock that a validity check reads: the clock its owner sets, or the
/// crate clock ([`UnixMillis::now`]) when the owner sets none.
///
/// `C` is the clock as its owner holds it:
///
/// - A validator and a trust store are `Send + Sync`, so each holds `dyn Clock + Send + Sync`.
/// - A handshake holds the clock of its endpoint, `dyn Clock`.
///
/// [`UnixMillis::now`]: crate::clock::UnixMillis::now
pub(crate) struct ValidityClock<C: ?Sized = dyn Clock + Send + Sync>(Option<Arc<C>>);

impl<C: ?Sized> ValidityClock<C> {
	/// The checks on the crate clock, which an owner that sets no clock reads.
	pub(crate) const CRATE: Self = Self(None);
}

impl<C: Clock + ?Sized> ValidityClock<C> {
	/// The checks on `clock`.
	pub(crate) fn new(clock: Arc<C>) -> Self {
		Self(Some(clock))
	}

	/// Refuse `cert` outside its validity period at the reading of this clock
	/// (RFC 5280 §6.1.3(a)(2)).
	///
	/// # Errors
	///
	/// - The errors of [`CertificateExt::validate_expiry_at`], or of
	///   [`CertificateExt::validate_expiry`] when no clock is set.
	pub(crate) fn admits(&self, cert: &Certificate) -> Result<(), CertificateValidationError> {
		let Some(clock) = self.0.as_ref() else {
			return cert.validate_expiry();
		};

		let now = Duration::from_millis(clock.unix().get()).as_secs();
		cert.validate_expiry_at(now)
	}
}

impl<C: ?Sized> Clone for ValidityClock<C> {
	fn clone(&self) -> Self {
		Self(self.0.as_ref().map(Arc::clone))
	}
}

impl<C: ?Sized> Default for ValidityClock<C> {
	fn default() -> Self {
		Self::CRATE
	}
}

impl<C: Clock + ?Sized> Debug for ValidityClock<C> {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("ValidityClock").field(&self.0).finish()
	}
}

/// The CMS `RecipientIdentifier` that names the certificate `sid` names.
///
/// A `rid` and a `sid` share their two arms (RFC 9629 §3, RFC 5652 §5.3), so
/// one rule names a certificate as a signer and as a recipient.
pub(crate) fn recipient_identifier_of(sid: SignerIdentifier) -> RecipientIdentifier {
	match sid {
		SignerIdentifier::SubjectKeyIdentifier(skid) => RecipientIdentifier::SubjectKeyIdentifier(skid),
		SignerIdentifier::IssuerAndSerialNumber(issuer) => RecipientIdentifier::IssuerAndSerialNumber(issuer),
	}
}

#[cfg(test)]
mod tests {
	use crate::asn1::admission::fixtures::{tlv, DESCENDING_LEN};
	use crate::crypto::hash::{Digest, Sha3_256};
	use crate::crypto::x509::error::CertificateValidationError::{EncodingError, InvalidTimestamp};
	use crate::crypto::x509::fixtures::Verdict;
	use crate::crypto::x509::time::Time;
	use crate::crypto::x509::Certificate;
	use crate::der::asn1::OctetString;
	use crate::der::oid::AssociatedOid;
	use crate::der::{Decode, Encode, ErrorKind, Tag, TagNumber};
	use crate::testing::{TestCertificate, TestResult};
	use crate::x509::ext::pkix::{IssuerAltName, SubjectKeyIdentifier};
	use crate::x509::ext::Extension;
	use crate::x509::serial_number::SerialNumber;

	use super::{CertificateExt, Fingerprint, SignerIdentifierRef, Skid};

	/// The fixed test certificate with an `issuerAltName` extension around
	/// `value`. The lookup of an extension reads the extensions alone, so the
	/// stale signature leaves the lookup as it is.
	fn with_issuer_alt_name(value: impl Into<Vec<u8>>) -> Certificate {
		let extn_value = OctetString::new(value).expect("a test value fits an OCTET STRING");
		let extension = Extension { extn_id: IssuerAltName::OID, critical: false, extn_value };
		TestCertificate::with_extension(TestCertificate::insecure_fixed(), extension)
	}

	/// The `GeneralNames` of one `directoryName` whose one RDN holds
	/// [`DESCENDING_LEN`] common names in descending order, which `der`
	/// decodes and sorts.
	fn descending_general_names() -> Vec<u8> {
		let common_name = tlv(Tag::ObjectIdentifier, &[0x55, 0x04, 0x03]);
		let entries = (0..DESCENDING_LEN).rev().map(|value| {
			let value = tlv(Tag::OctetString, &value.to_be_bytes());
			tlv(Tag::Sequence, &[common_name.as_slice(), &value].concat())
		});

		let rdn = tlv(Tag::Set, &entries.collect::<Vec<_>>().concat());
		let directory_name = Tag::ContextSpecific { constructed: true, number: TagNumber::N4 };
		tlv(Tag::Sequence, &tlv(directory_name, &tlv(Tag::Sequence, &rdn)))
	}

	/// The one decoder of extension values runs the DER admission on the
	/// value before the name in it decodes and sorts its RDN, so it refuses a
	/// SET out of DER order.
	#[test]
	fn an_extension_of_a_descending_set_is_refused() {
		let certificate = with_issuer_alt_name(descending_general_names());

		let refused = certificate.extension::<IssuerAltName>();
		let set_ordering = matches!(refused, Err(EncodingError(error)) if error.kind() == ErrorKind::SetOrdering);
		assert!(set_ordering);
	}

	/// A fingerprint that the encoder streams into the digest equals the
	/// digest of the whole DER, which the encoder writes outside the code
	/// under test.
	#[test]
	fn a_fingerprint_is_the_digest_of_the_certificate_der() -> TestResult {
		let certificate = TestCertificate::insecure_fixed();
		let expected = Sha3_256::digest(certificate.to_der()?);

		let fingerprint = Fingerprint::<Sha3_256>::from_certificate(&certificate)?;
		assert_eq!(fingerprint.as_slice(), expected.as_slice());
		Ok(())
	}

	/// The extension value a SKID converts to carries the SKID bytes whole,
	/// so a certificate the crate creates holds the 20 bytes its key names.
	#[test]
	fn a_skid_converts_to_the_extension_value_that_carries_it() -> TestResult {
		let skid = Skid::parse([0x5au8; 20]).ok_or(crate::der::Tag::OctetString.value_error())?;
		let identifier = SubjectKeyIdentifier::try_from(skid)?;
		assert_eq!(identifier.0.as_bytes(), skid.as_bytes());
		Ok(())
	}

	/// The fixed certificate with no extensions, so it names itself by its
	/// issuer and serial number, under the serial number that `content`
	/// spells.
	fn named_by_serial(content: &[u8]) -> Result<Certificate, crate::der::Error> {
		let mut certificate = TestCertificate::without_extensions(TestCertificate::insecure_fixed());
		certificate.tbs_certificate.serial_number = SerialNumber::from_der(&tlv(Tag::Integer, content))?;
		Ok(certificate)
	}

	// The identifier of a certificate, read in place, encodes the owned
	// identifier under each arm. A serial number whose high bit is set keeps
	// its leading zero in both, and a negative one keeps its sign.
	crate::tb_cases! {
		fn a_lent_signer_identifier_encodes_the_owned_one(certificate: Certificate) -> TestResult {
			let lent = SignerIdentifierRef::try_from(&certificate)?.to_der()?;
			assert_eq!(lent, certificate.signer_identifier()?.to_der()?);
			Ok(())
		}
		cases {
			of_a_key_identifier => TestCertificate::insecure_fixed(),
			of_an_issuer_and_serial_number => named_by_serial(&[0x01]).expect("a one-octet serial number decodes"),
			of_a_serial_number_with_its_high_bit_set => {
				named_by_serial(&[0x00, 0x80]).expect("a serial number with its leading zero decodes")
			},
			of_a_negative_serial_number => named_by_serial(&[0x80]).expect("a negative serial number decodes"),
		}
	}

	// A certificate is named by its own identifier, whatever the sign of its
	// serial number.
	crate::tb_cases! {
		fn a_certificate_is_named_by_its_own_identifier(content: &[u8]) -> TestResult {
			let certificate = named_by_serial(content)?;
			let sid = certificate.signer_identifier()?;
			assert!(certificate.is_named_by(&sid)?);
			Ok(())
		}
		cases {
			of_a_positive_serial_number => &[0x01],
			of_a_serial_number_with_its_high_bit_set => &[0x00, 0x80],
			of_a_negative_serial_number => &[0x80],
		}
	}

	/// The serial numbers -128 and 128 of one issuer name two certificates,
	/// so the two identifiers differ.
	#[test]
	fn opposite_serial_numbers_name_two_certificates() -> TestResult {
		let negative = named_by_serial(&[0x80])?.signer_identifier()?;
		let positive = named_by_serial(&[0x00, 0x80])?.signer_identifier()?;
		assert_ne!(negative, positive);
		Ok(())
	}

	/// A serial number of 20 octets whose high bit is set encodes in 21, past
	/// `SerialNumber::MAX_LEN`, so the read of the identifier in place refuses
	/// it as the owned identifier does.
	#[test]
	fn a_lent_signer_identifier_refuses_what_the_owned_one_refuses() -> TestResult {
		let content = [[0x00].as_slice(), &[0x80; 20]].concat();
		let certificate = named_by_serial(&content)?;

		let lent = match SignerIdentifierRef::try_from(&certificate) {
			Err(EncodingError(error)) => Some(error.kind()),
			_ => None,
		};
		let owned = match certificate.signer_identifier() {
			Err(EncodingError(error)) => Some(error.kind()),
			_ => None,
		};
		assert_eq!((lent, owned), (Some(ErrorKind::Overlength), Some(ErrorKind::Overlength)));
		Ok(())
	}

	// A certificate time names each second through 9999-12-31T23:59:59Z, the
	// `notAfter` of a certificate with no expiry (RFC 5280 §4.1.2.5), and
	// `der` refuses the next second as a date. The check of a certificate
	// valid through that second admits it, and refuses the next second as a
	// time that no certificate names.
	crate::tb_cases! {
		fn the_last_certificate_second((now, verdict): (u64, Verdict)) {
			let mut certificate = TestCertificate::insecure_fixed();
			certificate.tbs_certificate.validity.not_after = Time::INFINITY;

			let checked = certificate.validate_expiry_at(now);
			assert!(verdict(&checked));
		}
		cases {
			// 253402300799 is 9999-12-31T23:59:59Z.
			is_admitted => (253_402_300_799, Result::is_ok),
			is_followed_by_a_second_that_no_certificate_names => (
				253_402_300_800,
				|r| matches!(r, Err(InvalidTimestamp)),
			),
		}
	}

	/// The `pem!` macro trims the indent of each line of an inline PEM block,
	/// so it parses the ssl.com certificate whose serial number
	/// `openssl x509 -serial` reads as `799DEE3BAA70B56D0184D20EB0CC4BD3`.
	#[test]
	fn the_pem_macro_parses_a_certificate() -> TestResult {
		let certificate = pem! {"
			-----BEGIN CERTIFICATE-----
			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
			-----END CERTIFICATE-----
		"}?;

		let serial = [
			0x79, 0x9d, 0xee, 0x3b, 0xaa, 0x70, 0xb5, 0x6d, 0x01, 0x84, 0xd2, 0x0e, 0xb0, 0xcc, 0x4b, 0xd3,
		];
		assert_eq!(certificate.tbs_certificate.serial_number.as_bytes(), serial);
		Ok(())
	}

	#[cfg(all(feature = "secp256k1", feature = "signature", feature = "x509", feature = "std"))]
	mod certificate_extension {
		use crate::crypto::x509::error::CertificateValidationError;
		use crate::crypto::x509::error::CertificateValidationError::{
			DuplicateExtension, UnprocessedCriticalExtension,
		};
		use crate::crypto::x509::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
		use crate::crypto::x509::fixtures::Verdict;
		use crate::crypto::x509::KeyPurposes;
		use crate::der::asn1::ObjectIdentifier;
		use crate::der::flagset::FlagSet;
		use crate::der::oid::db::rfc5280::{
			ANY_EXTENDED_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS, ID_KP_CLIENT_AUTH, ID_KP_TIME_STAMPING,
		};
		use crate::testing::fixtures::TestCertificateChain;

		use super::*;

		/// The fixed test certificate with `extensions` in place of the
		/// extensions it carries.
		fn carrying(extensions: impl IntoIterator<Item = Extension>) -> Certificate {
			let mut certificate = TestCertificate::insecure_fixed();
			certificate.tbs_certificate.extensions = Some(extensions.into_iter().collect());
			certificate
		}

		/// The fixed test certificate with `usages` as the bits of its
		/// `keyUsage`.
		fn with_usages(usages: impl Into<FlagSet<KeyUsages>>) -> Certificate {
			TestCertificate::with_key_usage(TestCertificate::insecure_fixed(), KeyUsage(usages.into()))
		}

		/// The fixed test certificate with an `extendedKeyUsage` of `purposes`
		/// alone.
		fn with_purposes(purposes: impl IntoIterator<Item = ObjectIdentifier>) -> Certificate {
			TestCertificate::with_key_purposes(TestCertificate::insecure_fixed(), purposes)
		}

		/// The fixed test chain, in which a root signs an intermediate and the
		/// intermediate signs a leaf.
		fn chain() -> TestCertificateChain {
			TestCertificate::insecure_fixed_chain().expect("the fixed test chain builds")
		}

		// The critical-extension check refuses a critical extension that the
		// crate does not process, and admits a processed or a noncritical one
		// (RFC 5280 §4.2).
		crate::tb_cases! {
			fn the_critical_extension_check((certificate, verdict): (Certificate, Verdict)) {
				let checked = certificate.ensure_critical_extensions_processed();
				assert!(verdict(&checked));
			}
			cases {
				/// `nameConstraints` (2.5.29.30) sits outside the processed
				/// set.
				refuses_an_unknown_critical_extension => (
					carrying([TestCertificate::opaque_extension("2.5.29.30", true)]),
					|r| matches!(r, Err(UnprocessedCriticalExtension(oid)) if *oid == ID_CE_NAME_CONSTRAINTS),
				),
				admits_an_unknown_noncritical_extension => (
					carrying([TestCertificate::opaque_extension("2.5.29.30", false)]),
					Result::is_ok,
				),
				admits_processed_critical_extensions => (
					carrying(TestCertificate::ca_extensions(true, true, None)),
					Result::is_ok,
				),
				/// The crate processes `extendedKeyUsage`, so it admits a
				/// critical one (RFC 5280 §4.2.1.12).
				admits_a_critical_extended_key_usage => (
					TestCertificate::with_extension(
						TestCertificate::insecure_fixed(),
						TestCertificate::extension(&ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]), true),
					),
					Result::is_ok,
				),
				/// Colony membership reads subjectAltName (2.5.29.17), which
				/// RFC 5280 §4.1.2.6 marks critical when the subject DN is
				/// empty.
				admits_a_critical_subject_alt_name => (
					carrying([TestCertificate::opaque_extension("2.5.29.17", true)]),
					Result::is_ok,
				),
			}
		}

		// The uniqueness check refuses a certificate that carries one extension
		// twice (RFC 5280 §4.2).
		crate::tb_cases! {
			fn the_uniqueness_check((certificate, verdict): (Certificate, Verdict)) {
				let checked = certificate.ensure_unique_extensions();
				assert!(verdict(&checked));
			}
			cases {
				/// The check refuses a certificate with two `keyUsage`
				/// extensions.
				refuses_a_repeated_extension => (
					carrying(vec![TestCertificate::opaque_extension("2.5.29.15", true); 2]),
					|r| matches!(r, Err(DuplicateExtension(oid)) if *oid == ID_CE_KEY_USAGE),
				),
				admits_one_instance_of_each_extension => (TestCertificate::insecure_fixed(), Result::is_ok),
			}
		}

		/// The read of one extension refuses a certificate that carries it
		/// twice, so no reader takes the first of two values (RFC 5280 §4.2).
		#[test]
		fn reading_an_extension_carried_twice_is_refused() {
			let key_usage = KeyUsage(KeyUsages::DigitalSignature.into());
			let extension = TestCertificate::extension(&key_usage, true);
			let cert = TestCertificate::with_extension(TestCertificate::insecure_fixed(), extension);

			let refused = cert.extension::<KeyUsage>();
			assert!(matches!(refused, Err(DuplicateExtension(oid)) if oid == KeyUsage::OID));
		}

		// A use admits a certificate whose `keyUsage` carries its bit, after
		// the extension rules of RFC 5280 §4.2 pass.
		crate::tb_cases! {
			fn the_use_check((certificate, usage, verdict): (Certificate, KeyUsages, Verdict)) {
				let checked = certificate.require_use(usage);
				assert!(verdict(&checked));
			}
			cases {
				/// Each use admits a certificate whose `keyUsage` carries both
				/// bits.
				admits_both_bits_for_signing => (
					TestCertificate::insecure_fixed(),
					KeyUsages::DigitalSignature,
					Result::is_ok,
				),
				admits_both_bits_for_key_agreement => (
					TestCertificate::insecure_fixed(),
					KeyUsages::KeyAgreement,
					Result::is_ok,
				),
				/// The signing use refuses a certificate whose `keyUsage`
				/// carries `keyAgreement` alone.
				refuses_a_key_agreement_certificate_for_signing => (
					with_usages(KeyUsages::KeyAgreement),
					KeyUsages::DigitalSignature,
					|r| matches!(r, Err(CertificateValidationError::MissingKeyUsage(KeyUsages::DigitalSignature))),
				),
				/// The key-agreement use refuses a certificate whose `keyUsage`
				/// carries `digitalSignature` alone.
				refuses_a_signing_certificate_for_key_agreement => (
					with_usages(KeyUsages::DigitalSignature),
					KeyUsages::KeyAgreement,
					|r| matches!(r, Err(CertificateValidationError::MissingKeyUsage(KeyUsages::KeyAgreement))),
				),
				/// The use refuses a repeated extension before it reads
				/// `keyUsage`, so it refuses a certificate with no `keyUsage`
				/// for the repeat.
				refuses_a_repeated_extension => (
					TestCertificate::with_repeated_extension(
						TestCertificate::without_extension(TestCertificate::insecure_fixed(), KeyUsage::OID),
						"2.5.29.30",
					),
					KeyUsages::DigitalSignature,
					|r| matches!(r, Err(DuplicateExtension(oid)) if *oid == ID_CE_NAME_CONSTRAINTS),
				),
				/// The use refuses a critical extension the crate does not
				/// process.
				refuses_an_unknown_critical_extension => (
					TestCertificate::with_unknown_critical_extension(TestCertificate::insecure_fixed()),
					KeyUsages::KeyAgreement,
					|r| matches!(r, Err(UnprocessedCriticalExtension(oid)) if *oid == ID_CE_NAME_CONSTRAINTS),
				),
			}
		}

		/// The house purpose of the server role.
		const SERVER: ObjectIdentifier = KeyPurposes::HOUSE.server;

		/// The house purpose of the client role.
		const CLIENT: ObjectIdentifier = KeyPurposes::HOUSE.client;

		/// The house purpose of the signer role.
		const SIGNER: ObjectIdentifier = KeyPurposes::HOUSE.signer;

		/// The fixed test certificate with no `extendedKeyUsage`.
		fn without_purposes() -> Certificate {
			TestCertificate::without_extension(TestCertificate::insecure_fixed(), ExtendedKeyUsage::OID)
		}

		/// The fixed test certificate with two `extendedKeyUsage` extensions,
		/// each of which names `purpose` alone.
		fn with_repeated_purposes(purpose: ObjectIdentifier) -> Certificate {
			let repeat = TestCertificate::extension(&ExtendedKeyUsage(vec![purpose]), false);
			TestCertificate::with_extension(with_purposes([purpose]), repeat)
		}

		// The purpose check of RFC 5280 §4.2.1.12, for the purpose of each
		// role:
		//
		// - A certificate with no `extendedKeyUsage` serves every role.
		// - An `extendedKeyUsage` admits the role whose purpose it names, at any place in its list.
		// - An `extendedKeyUsage` that names `anyExtendedKeyUsage` admits every role.
		// - An `extendedKeyUsage` that names neither refuses the role, and so
		//   does an empty one, which the `SIZE (1..MAX)` of `ExtKeyUsageSyntax`
		//   forbids.
		// - A repeated `extendedKeyUsage` refuses every role (RFC 5280 §4.2).
		crate::tb_cases! {
			fn the_purpose_check((certificate, purpose, verdict): (Certificate, ObjectIdentifier, Verdict)) {
				let checked = certificate.require_purpose(purpose);
				assert!(verdict(&checked));
			}
			cases {
				an_absent_extended_key_usage_for_the_server => (without_purposes(), SERVER, Result::is_ok),
				an_absent_extended_key_usage_for_the_client => (without_purposes(), CLIENT, Result::is_ok),
				an_absent_extended_key_usage_for_the_signer => (without_purposes(), SIGNER, Result::is_ok),
				/// A certificate with no `extensions` field carries no
				/// `extendedKeyUsage`.
				no_extensions_for_the_client => (
					TestCertificate::without_extensions(TestCertificate::insecure_fixed()),
					CLIENT,
					Result::is_ok,
				),
				an_empty_extended_key_usage_for_the_client => (
					with_purposes(Vec::<ObjectIdentifier>::new()),
					CLIENT,
					|r| matches!(r, Err(CertificateValidationError::ExcludedKeyPurpose)),
				),
				a_repeated_extended_key_usage_for_the_client => (
					with_repeated_purposes(CLIENT),
					CLIENT,
					|r| matches!(r, Err(DuplicateExtension(oid)) if *oid == ExtendedKeyUsage::OID),
				),
				the_server_purpose_for_the_server => (with_purposes([SERVER]), SERVER, Result::is_ok),
				the_client_purpose_for_the_client => (with_purposes([CLIENT]), CLIENT, Result::is_ok),
				the_signer_purpose_for_the_signer => (with_purposes([SIGNER]), SIGNER, Result::is_ok),
				the_client_purpose_among_others_for_the_client => (
					with_purposes([ID_KP_TIME_STAMPING, CLIENT]),
					CLIENT,
					Result::is_ok,
				),
				the_server_purpose_for_the_client => (
					with_purposes([SERVER]),
					CLIENT,
					|r| matches!(r, Err(CertificateValidationError::ExcludedKeyPurpose)),
				),
				the_client_purpose_for_the_signer => (
					with_purposes([CLIENT]),
					SIGNER,
					|r| matches!(r, Err(CertificateValidationError::ExcludedKeyPurpose)),
				),
				the_signer_purpose_for_the_server => (
					with_purposes([SIGNER]),
					SERVER,
					|r| matches!(r, Err(CertificateValidationError::ExcludedKeyPurpose)),
				),
				the_time_stamping_purpose_for_the_client => (
					with_purposes([ID_KP_TIME_STAMPING]),
					CLIENT,
					|r| matches!(r, Err(CertificateValidationError::ExcludedKeyPurpose)),
				),
				any_extended_key_usage_for_the_server => (
					with_purposes([ANY_EXTENDED_KEY_USAGE]),
					SERVER,
					Result::is_ok,
				),
				any_extended_key_usage_for_the_client => (
					with_purposes([ANY_EXTENDED_KEY_USAGE]),
					CLIENT,
					Result::is_ok,
				),
				any_extended_key_usage_for_the_signer => (
					with_purposes([ANY_EXTENDED_KEY_USAGE]),
					SIGNER,
					Result::is_ok,
				),
				any_extended_key_usage_among_others_for_the_client => (
					with_purposes([ID_KP_TIME_STAMPING, ANY_EXTENDED_KEY_USAGE]),
					CLIENT,
					Result::is_ok,
				),
			}
		}

		// The read of `basicConstraints` returns the extension a certificate
		// carries, and `None` for a certificate that carries none.
		crate::tb_cases! {
			fn the_basic_constraints_of((certificate, expected): (Certificate, Option<BasicConstraints>))
				-> TestResult
			{
				let constraints = certificate.extension::<BasicConstraints>()?;
				assert_eq!(constraints, expected);
				Ok(())
			}
			cases {
				/// The fixed test chain names its root a CA with no path
				/// length.
				a_root_name_a_ca => (chain().root, Some(BasicConstraints { ca: true, path_len_constraint: None })),
				/// The fixed test chain gives its leaf no `basicConstraints`.
				a_leaf_are_absent => (chain().leaf, None),
			}
		}
	}
}

/// Code proofs of the checks a certificate passes for one use, which
/// `cargo kani` runs over every instant and every set of `keyUsage` bits.
#[cfg(kani)]
mod proofs {
	use crate::crypto::x509::time::Time;
	use crate::der::asn1::{GeneralizedTime, UtcTime};

	use super::*;

	/// Every use of `keyUsage`, at the place of its bit number (RFC 5280
	/// §4.2.1.3).
	const USAGES: [KeyUsages; 9] = [
		KeyUsages::DigitalSignature,
		KeyUsages::NonRepudiation,
		KeyUsages::KeyEncipherment,
		KeyUsages::DataEncipherment,
		KeyUsages::KeyAgreement,
		KeyUsages::KeyCertSign,
		KeyUsages::CRLSign,
		KeyUsages::EncipherOnly,
		KeyUsages::DecipherOnly,
	];

	/// The last second that a certificate time names, 9999-12-31T23:59:59Z,
	/// which is the `notAfter` of a certificate with no expiry (RFC 5280
	/// §4.1.2.5).
	const LAST_SECOND: u64 = 253_402_300_799;

	/// The last second that a UTCTime names, 2049-12-31T23:59:59Z (RFC 5280
	/// §4.1.2.5.1).
	const LAST_UTC_SECOND: u64 = 2_524_607_999;

	/// Any certificate time in either form of RFC 5280 §4.1.2.5, beside the
	/// second that its date names, or `None` for parts that name no date.
	fn any_time() -> Option<(Time, u64)> {
		let parts = DateTime::new(kani::any(), kani::any(), kani::any(), kani::any(), kani::any(), kani::any());
		let date = parts.ok()?;
		let second = date.unix_duration().as_secs();

		let utc: bool = kani::any();
		let time = if utc {
			Time::UtcTime(UtcTime::from_date_time(date).ok()?)
		} else {
			Time::GeneralTime(GeneralizedTime::from_date_time(date))
		};

		Some((time, second))
	}

	/// The rule of the validity check, from the times that a certificate
	/// stores to the answer (RFC 5280 §4.1.2.5, §6.1.3(a)(2)):
	///
	/// - A second passes exactly when it is at or after `notBefore`, at or
	///   before `notAfter`, and at or before [`LAST_SECOND`].
	/// - A refusal names a bound that the second breaks, and the check refuses
	///   a second past [`LAST_SECOND`] as out of range whatever the period.
	///
	/// The rule reads each bound from the date that the proof draws, and the
	/// check reads it from the certificate time that holds that date.
	fn a_second_passes_inside_its_period_alone(admit: impl Fn(&Validity, u64) -> Result<(), ValidityRefusal>) {
		let Some((not_before, first)) = any_time() else {
			return;
		};
		let Some((not_after, last)) = any_time() else {
			return;
		};
		let validity = Validity { not_before, not_after };
		let now: u64 = kani::any();

		kani::cover!(matches!(not_before, Time::UtcTime(_)), "a notBefore in UTCTime");
		kani::cover!(
			matches!(not_before, Time::UtcTime(_)) && first == LAST_UTC_SECOND,
			"the last second that a UTCTime names"
		);
		kani::cover!(matches!(not_after, Time::GeneralTime(_)), "a notAfter in GeneralizedTime");
		kani::cover!(first == 0, "the first second that a certificate time names");
		kani::cover!(last == LAST_SECOND, "the notAfter of a certificate with no expiry");
		kani::cover!(now == first, "the first second of the period");
		kani::cover!(now == last, "the last second of the period");
		kani::cover!(now == LAST_SECOND, "the last second that a certificate time names");
		kani::cover!(now == LAST_SECOND + 1, "the second after the last certificate time");

		let named = now <= LAST_SECOND;
		let inside = first <= now && now <= last && named;

		kani::cover!(inside, "a second inside the period");
		kani::cover!(named && now < first, "a second before the period");
		kani::cover!(named && last < now, "a second after the period");
		kani::cover!(!named, "a second past the last certificate time");

		let admission = admit(&validity, now);
		assert!(admission.is_ok() == inside);
		match admission {
			Ok(()) => {}
			Err(ValidityRefusal::OutOfRange) => assert!(!named),
			Err(ValidityRefusal::NotYetValid) => assert!(named && now < first),
			Err(ValidityRefusal::Expired) => assert!(named && last < now),
		}
	}

	/// The validity check of a certificate holds the rule of
	/// [`a_second_passes_inside_its_period_alone`].
	#[kani::proof]
	fn a_certificate_admits_each_second_of_its_period_through_9999() {
		a_second_passes_inside_its_period_alone(|validity: &Validity, now: u64| {
			ValidityPeriod::from(validity).admit(now)
		});
	}

	/// The control: a check with no last second refuses a second past it as
	/// expired, which breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_check_with_no_last_second_breaks_the_rule() {
		a_second_passes_inside_its_period_alone(|validity: &Validity, now: u64| {
			let period = ValidityPeriod::from(validity);
			if now < period.not_before {
				return Err(ValidityRefusal::NotYetValid);
			}
			if now > period.not_after {
				return Err(ValidityRefusal::Expired);
			}

			Ok(())
		});
	}

	/// A use is admitted exactly when the certificate asserts its bit and,
	/// for `keyAgreement` (bit 4), leaves out `decipherOnly` (bit 8). A
	/// refusal names the use whose bit is missing, or `decipherOnly`.
	#[kani::proof]
	#[kani::unwind(18)]
	fn a_use_is_admitted_when_its_bit_is_asserted_and_nothing_excludes_it() {
		let bits: u16 = kani::any();
		let bit = kani::any_where(|bit: &usize| *bit < USAGES.len());
		let usage = USAGES[bit];
		let named = bits & (1 << bit) != 0;
		let excluded = bit == 4 && bits & (1 << 8) != 0;

		kani::cover!(bit == 0, "the bit of digitalSignature");
		kani::cover!(bit == USAGES.len() - 1, "the bit of decipherOnly");

		let asserted = FlagSet::<KeyUsages>::new_truncated(bits);
		let admission = AssertedUsages(asserted).admit(usage);

		kani::cover!(admission.is_ok(), "an asserted use is admitted");
		kani::cover!(
			matches!(admission, Err(UsageRefusal::Missing(_))),
			"a use whose bit is missing is refused"
		);
		kani::cover!(
			matches!(admission, Err(UsageRefusal::Excluded(_))),
			"keyAgreement beside decipherOnly is refused"
		);

		match admission {
			Ok(()) => assert!(named && !excluded),
			Err(UsageRefusal::Missing(missing)) => assert!(!named && missing == usage),
			Err(UsageRefusal::Excluded(bit)) => assert!(named && excluded && bit == KeyUsages::DecipherOnly),
		}
	}
}
