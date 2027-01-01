//! Cryptographic verification policies.
//!
//! This module provides traits for algorithm-agnostic signature verification,
//! and [`VerifiedSignature`], the one value a successful verification returns.

#[cfg(all(feature = "x509", not(feature = "std")))]
use alloc::{boxed::Box, vec::Vec};

#[cfg(feature = "x509")]
use core::fmt::Debug;
#[cfg(feature = "signature")]
use core::marker::PhantomData;

#[cfg(feature = "x509")]
use ecdsa::signature::hazmat::PrehashVerifier;
#[cfg(feature = "x509")]
use ecdsa::signature::{Error, SignatureEncoding};

#[cfg(feature = "signature")]
use crate::crypto::profiles::SigningProvider;
#[cfg(feature = "x509")]
use crate::crypto::x509::error::CertificateValidationError;
#[cfg(feature = "signature")]
use crate::crypto::x509::EllipticCurvePoint;
#[cfg(feature = "x509")]
use crate::der::oid::ObjectIdentifier;
#[cfg(feature = "x509")]
use crate::spki::SubjectPublicKeyInfoRef;

/// A signature encoding that has one canonical form for each signature.
///
/// ECDSA verifies `(r, s)` and `(r, n - s)` alike (SEC 1 v2.0 §4.1.4), so a
/// verifier accepts both and brings each to one form before it verifies.
#[cfg(feature = "x509")]
pub trait CanonicalForm: Sized {
	/// Parse `encoded` as this encoding alone, and return its canonical form.
	///
	/// # Errors
	///
	/// - [`Error`] -- `encoded` is not this encoding, or a value in it is out of range.
	fn canonical(encoded: &[u8]) -> Result<Self, Error>;
}

/// An ECDSA-Sig-Value in DER (RFC 3279 §2.2.3) with `s` in the low half of
/// the curve order.
///
/// The parse accepts DER alone, so a raw `r || s` value is refused.
#[cfg(all(feature = "x509", feature = "secp256k1"))]
impl CanonicalForm for ecdsa::der::Signature<k256::Secp256k1> {
	fn canonical(encoded: &[u8]) -> Result<Self, Error> {
		let parsed = Self::from_bytes(encoded)?;
		let scalars = ecdsa::Signature::<k256::Secp256k1>::try_from(parsed)?;
		let low = scalars.normalize_s().unwrap_or(scalars);
		Ok(low.to_der())
	}
}

/// A signature that verified, in its canonical form.
///
/// [`Self::verify`] is the one producer. A replay guard or a ledger keys on
/// this value, so a signature and its `(r, n - s)` twin are one key.
#[cfg(feature = "x509")]
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct VerifiedSignature(Box<[u8]>);

#[cfg(feature = "x509")]
impl VerifiedSignature {
	/// Parse `encoded` as `S`, bring it to its canonical form, and verify it
	/// over `prehash` under `verifier`.
	///
	/// # Errors
	///
	/// - [`Error`] -- `encoded` is not an `S` encoding, or the signature fails to verify.
	pub fn verify<S, V>(verifier: &V, prehash: impl AsRef<[u8]>, encoded: impl AsRef<[u8]>) -> Result<Self, Error>
	where
		S: CanonicalForm + SignatureEncoding,
		V: PrehashVerifier<S> + ?Sized,
	{
		let canonical = S::canonical(encoded.as_ref())?;
		verifier.verify_prehash(prehash.as_ref(), &canonical)?;

		Ok(Self(canonical.to_vec().into_boxed_slice()))
	}

	/// The canonical encoding of the signature.
	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

/// Trait for cryptographic verification policies.
///
/// This trait defines how to verify signatures in an object-safe manner.
/// Implementations handle algorithm-specific parsing and verification
/// internally, allowing callers to remain algorithm-agnostic.
///
/// # Object Safety
///
/// This trait is object-safe and can be used with `Arc<dyn VerificationPolicy>`.
#[cfg(feature = "x509")]
pub trait VerificationPolicy: Send + Sync + Debug {
	/// Verify a signature given algorithm OID, public key, message, and
	/// signature bytes.
	///
	/// The implementation handles all algorithm-specific logic internally:
	/// - Reading `public_key` as the appropriate key type, which MUST refuse a
	///   second SubjectPublicKeyInfo of a key, other than the second SEC 1
	///   form of a point, so each trust store signer has one [`CanonicalKey`]
	/// - Parsing signature bytes into the appropriate signature type
	/// - Performing the cryptographic verification
	///
	/// It returns the signature in its canonical form, as
	/// [`VerifiedSignature::verify`] produces it.
	///
	/// # Arguments
	/// * `algorithm_oid` - The signature algorithm OID from the certificate
	/// * `public_key` - The SubjectPublicKeyInfo of the signer, borrowed from its certificate
	/// * `message` - The message that was signed (e.g., TBS certificate DER)
	/// * `signature` - Encoded signature bytes
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::UnsupportedAlgorithm`] -- the policy does not have the algorithm.
	/// - [`CertificateValidationError::SpkiError`] or
	///   [`CertificateValidationError::PublicKeyError`] -- the policy cannot read `public_key`.
	/// - Each other [`CertificateValidationError`] -- the signature or the verification fails.
	///
	/// No check ran for the first three, and a bundle admission counts none of
	/// them as a failed check. A policy MUST NOT return them for a signature
	/// that fails.
	///
	/// [`CanonicalKey`]: crate::crypto::x509::CanonicalKey
	fn verify_signature(
		&self,
		algorithm_oid: &ObjectIdentifier,
		public_key: SubjectPublicKeyInfoRef<'_>,
		message: &[u8],
		signature: &[u8],
	) -> Result<VerifiedSignature, CertificateValidationError>;

	/// Digest `content` under `digest_oid`, the digest algorithm of a CMS
	/// signer whose signature algorithm is `signature_oid`.
	///
	/// A CMS signer digests its content under its `digestAlgorithm` (RFC 5652
	/// §5.4), which MUST be the digest its signature algorithm names (RFC 5753
	/// §2.1.1). A verifier of the message-digest attribute asks the policy.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::UnsupportedAlgorithm`] -- the policy holds no such pair.
	fn digest(
		&self,
		signature_oid: &ObjectIdentifier,
		digest_oid: &ObjectIdentifier,
		content: &[u8],
	) -> Result<Vec<u8>, CertificateValidationError>;

	/// Digest `parts`, one after the other, as [`Self::digest`] digests their
	/// concatenation.
	///
	/// The default copies two parts or more into one buffer. A policy whose
	/// hash takes its input in steps overrides it, so a large content stays in
	/// place.
	///
	/// # Errors
	///
	/// - The errors of [`Self::digest`].
	fn digest_parts(
		&self,
		signature_oid: &ObjectIdentifier,
		digest_oid: &ObjectIdentifier,
		parts: &[&[u8]],
	) -> Result<Vec<u8>, CertificateValidationError> {
		match parts {
			[whole] => self.digest(signature_oid, digest_oid, whole),
			parts => self.digest(signature_oid, digest_oid, &parts.concat()),
		}
	}
}

// ============================================================================
// Secp256k1 Policy Implementation
// ============================================================================

/// The house verification policy: ECDSA with SHA3-256 on secp256k1, the
/// policy of [`DefaultCryptoProvider`].
///
/// [`DefaultCryptoProvider`]: crate::crypto::profiles::DefaultCryptoProvider
#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
pub type Secp256k1Policy = ProviderPolicy<crate::crypto::profiles::DefaultCryptoProvider>;

/// The verification policy of a [`SigningProvider`] `P`: it verifies the
/// signature type of `P` under the verifying key of `P`, decoded from a
/// SubjectPublicKeyInfo, and digests under the digest that signature names.
///
/// It is the one policy, so an implementor's provider verifies as the house
/// provider does, and a signing identity keeps a `'static` one.
#[cfg(feature = "signature")]
pub struct ProviderPolicy<P>(PhantomData<fn() -> P>);

#[cfg(feature = "signature")]
impl<P> ProviderPolicy<P> {
	/// The policy of `P`.
	pub const fn new() -> Self {
		Self(PhantomData)
	}
}

#[cfg(feature = "signature")]
impl<P> Default for ProviderPolicy<P> {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(feature = "signature")]
impl<P> Clone for ProviderPolicy<P> {
	fn clone(&self) -> Self {
		*self
	}
}

#[cfg(feature = "signature")]
impl<P> Copy for ProviderPolicy<P> {}

/// The provider names the policy, since the type holds no value.
#[cfg(feature = "signature")]
impl<P> Debug for ProviderPolicy<P> {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_tuple("ProviderPolicy").field(&core::any::type_name::<P>()).finish()
	}
}

#[cfg(feature = "signature")]
impl<P> VerificationPolicy for ProviderPolicy<P>
where
	P: SigningProvider,
	P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error>,
{
	/// The policy refuses a point in a form that RFC 5480 §2.2 refuses before
	/// `P` reads the key, as the parse of [`Signing`] does.
	///
	/// [`Signing`]: crate::crypto::x509::Signing
	fn verify_signature(
		&self,
		algorithm_oid: &ObjectIdentifier,
		public_key: SubjectPublicKeyInfoRef<'_>,
		content: &[u8],
		signature: &[u8],
	) -> Result<VerifiedSignature, CertificateValidationError> {
		use crate::crypto::hash::Digest;
		use crate::crypto::sign::SignatureAlgorithmIdentifier;

		type SignatureDigest<P> = <<P as SigningProvider>::Signature as SignatureAlgorithmIdentifier>::Digest;

		// The policy implements exactly one algorithm, so it refuses any
		// other advertised OID.
		if *algorithm_oid != P::Signature::ALGORITHM_OID {
			return Err(CertificateValidationError::UnsupportedAlgorithm(*algorithm_oid));
		}

		// RFC 5280 §6.1.3(a)(1): cryptographic signature verification primitive
		// under the canonical convention (the prehash of the named digest).
		public_key.require_point_form()?;

		let verifier = P::VerifyingKey::try_from(public_key)?;
		let prehash = SignatureDigest::<P>::digest(content);
		Ok(VerifiedSignature::verify::<P::Signature, _>(&verifier, prehash, signature)?)
	}

	fn digest(
		&self,
		signature_oid: &ObjectIdentifier,
		digest_oid: &ObjectIdentifier,
		content: &[u8],
	) -> Result<Vec<u8>, CertificateValidationError> {
		self.digest_parts(signature_oid, digest_oid, &[content])
	}

	/// The policy holds one pair: its signature algorithm and the digest that
	/// algorithm names. It hashes each part in place.
	fn digest_parts(
		&self,
		signature_oid: &ObjectIdentifier,
		digest_oid: &ObjectIdentifier,
		parts: &[&[u8]],
	) -> Result<Vec<u8>, CertificateValidationError> {
		use crate::crypto::hash::DigestParts;
		use crate::crypto::sign::SignatureAlgorithmIdentifier;
		use crate::der::oid::AssociatedOid;

		type SignatureDigest<P> = <<P as SigningProvider>::Signature as SignatureAlgorithmIdentifier>::Digest;

		if *signature_oid != P::Signature::ALGORITHM_OID {
			return Err(CertificateValidationError::UnsupportedAlgorithm(*signature_oid));
		}
		if *digest_oid != SignatureDigest::<P>::OID {
			return Err(CertificateValidationError::UnsupportedAlgorithm(*digest_oid));
		}

		Ok(SignatureDigest::<P>::digest_parts(parts).to_vec())
	}
}

#[cfg(all(
	test,
	feature = "secp256k1",
	feature = "signature",
	feature = "x509",
	feature = "sha3"
))]
mod tests {
	use super::{CanonicalForm, Secp256k1Policy, VerificationPolicy, VerifiedSignature};
	use crate::crypto::hash::{Digest, Sha3_256};
	use crate::crypto::k256::ecdsa::SigningKey;
	use crate::crypto::sign::ecdsa::{Secp256k1, Secp256k1Signature, Signature};
	use crate::crypto::sign::{CanonicalSigner, PrehashSigner};
	use crate::crypto::x509::error::CertificateValidationError;
	use crate::der::asn1::{Any, Null, ObjectIdentifier};
	use crate::der::referenced::OwnedToRef;
	use crate::oids::{HASH_SHA3_256, HASH_SHA3_512, SIGNER_ECDSA_WITH_SHA256, SIGNER_ECDSA_WITH_SHA3_256};
	use crate::spki::{EncodePublicKey, SubjectPublicKeyInfoRef};
	use crate::testing::{TestCertificate, TestKey, TestResult};
	use crate::x509::Certificate;

	/// The low-s signature the fixed test key makes over
	/// [`TestKey::HIGH_S_CONTENT`].
	fn low() -> Signature<Secp256k1> {
		low_by(&TestKey::insecure_fixed_signing())
	}

	/// The low-s signature `signer` makes over [`TestKey::HIGH_S_CONTENT`].
	fn low_by(signer: &SigningKey) -> Signature<Secp256k1> {
		let low = signer.sign_canonical::<Sha3_256>(TestKey::HIGH_S_CONTENT);
		let low: Secp256k1Signature = low.expect("the test key signs");
		Signature::<Secp256k1>::try_from(low).expect("a DER signature holds two scalars")
	}

	/// The signing key of the negation of the fixed point, which the compact
	/// form of the fixed key decompacts to.
	fn negation() -> SigningKey {
		TestKey::negation_of(&TestKey::insecure_fixed_signing())
	}

	/// The self-signed certificate of the fixed key, with `NULL` parameters.
	fn with_null_parameters() -> Certificate {
		let mut certificate = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
		let algorithm = &mut certificate.tbs_certificate.subject_public_key_info.algorithm;
		algorithm.parameters = Some(Any::from(Null));
		certificate
	}

	/// Verify the signature of `signer` over [`TestKey::HIGH_S_CONTENT`] under
	/// the key of `key`.
	fn verify(key: &Certificate, signer: &SigningKey) -> Result<VerifiedSignature, CertificateValidationError> {
		let signature = low_by(signer).to_der();
		let spki = key.tbs_certificate.subject_public_key_info.owned_to_ref();
		let content = TestKey::HIGH_S_CONTENT;
		Secp256k1Policy::default().verify_signature(&SIGNER_ECDSA_WITH_SHA3_256, spki, content, signature.as_bytes())
	}

	/// The house policy with the default digest of parts, as an outside policy
	/// that overrides nothing has it.
	#[derive(Debug, Default)]
	struct JoiningPolicy(Secp256k1Policy);

	impl VerificationPolicy for JoiningPolicy {
		fn verify_signature(
			&self,
			algorithm: &ObjectIdentifier,
			key: SubjectPublicKeyInfoRef<'_>,
			message: &[u8],
			signature: &[u8],
		) -> Result<VerifiedSignature, CertificateValidationError> {
			self.0.verify_signature(algorithm, key, message, signature)
		}

		fn digest(
			&self,
			signature_oid: &ObjectIdentifier,
			digest_oid: &ObjectIdentifier,
			content: &[u8],
		) -> Result<Vec<u8>, CertificateValidationError> {
			self.0.digest(signature_oid, digest_oid, content)
		}
	}

	crate::tb_cases! {
		fn parts_digest_as_their_concatenation(
			(policy, parts): (Box<dyn VerificationPolicy>, &[&[u8]])
		) -> TestResult {
			let (signature, digest) = (SIGNER_ECDSA_WITH_SHA3_256, HASH_SHA3_256);
			let whole = Sha3_256::digest(parts.concat()).to_vec();
			assert_eq!(policy.digest_parts(&signature, &digest, parts)?, whole);
			assert_eq!(policy.digest(&signature, &digest, &parts.concat())?, whole);
			Ok(())
		}
		cases {
			of_no_part => (Box::new(Secp256k1Policy::default()), &[]),
			of_one_part => (Box::new(Secp256k1Policy::default()), &[b"content"]),
			of_several_parts => (
				Box::new(Secp256k1Policy::default()),
				&[b"head", b"", b"body", b"tail"],
			),
			of_no_part_that_a_policy_joins => (Box::new(JoiningPolicy::default()), &[]),
			of_one_part_that_a_policy_joins => (Box::new(JoiningPolicy::default()), &[b"content"]),
			of_several_parts_that_a_policy_joins => (
				Box::new(JoiningPolicy::default()),
				&[b"head", b"", b"body", b"tail"],
			),
		}
	}

	/// Interop: a signature from the `ecdsa` crate's own prehash signer over
	/// the SHA3-256 digest, apart from this crate's `sign_canonical`,
	/// verifies under the advertised ecdsa-with-SHA3-256 OID.
	#[test]
	fn verifies_independent_sha3_ecdsa_signature() -> TestResult {
		let signing_key = TestKey::insecure_fixed_signing();
		let message = b"independent sha3-ecdsa interop";
		let signature: Signature<Secp256k1> = signing_key.sign_prehash(&Sha3_256::digest(message))?;
		let public_key_der = signing_key.verifying_key().to_public_key_der()?;
		let key = SubjectPublicKeyInfoRef::try_from(public_key_der.as_bytes())?;
		let signature = signature.to_der();
		let policy = Secp256k1Policy::default();
		policy.verify_signature(&SIGNER_ECDSA_WITH_SHA3_256, key, message, signature.as_bytes())?;

		Ok(())
	}

	// The policy reads a key in either SEC 1 form of its point.
	crate::tb_cases! {
		fn the_policy_verifies_a_key((key, signer): (Certificate, SigningKey)) -> TestResult {
			verify(&key, &signer)?;
			Ok(())
		}
		cases {
			in_its_uncompressed_form => (
				TestCertificate::self_signed(&TestKey::insecure_fixed_signing()),
				TestKey::insecure_fixed_signing(),
			),
			/// The negated point verifies in its compressed form, so its
			/// signature verifies under each form the policy admits.
			in_its_compressed_form => (
				TestCertificate::with_compressed_key(TestCertificate::insecure_fixed_negation()),
				negation(),
			),
		}
	}

	// The policy refuses a second SubjectPublicKeyInfo of a key, other than the
	// second SEC 1 form of its point, under a signature of that key.
	crate::tb_cases! {
		fn the_policy_refuses((key, signer): (Certificate, SigningKey)) {
			let refused = verify(&key, &signer);
			assert!(matches!(refused, Err(CertificateValidationError::SpkiError(_))));
		}
		cases {
			/// `NULL` parameters, the `implicitCurve` of RFC 5480 §2.1.1.
			a_key_with_null_parameters => (with_null_parameters(), TestKey::insecure_fixed_signing()),
			/// The compact form, which RFC 5480 §2.2 refuses, of the point
			/// that it decompacts to.
			a_key_in_the_compact_form => (
				TestCertificate::with_compact_key(TestCertificate::insecure_fixed_negation()),
				negation(),
			),
		}
	}

	/// The crate signs with `s` in the low half of the curve order.
	#[test]
	fn the_crate_signs_low_s() {
		assert!(low().normalize_s().is_none());
	}

	/// A high-s value from an external signer verifies (SEC 1 v2.0 §4.1.4).
	#[test]
	fn a_high_s_signature_verifies() -> TestResult {
		let signing_key = TestKey::insecure_fixed_signing();
		let prehash = Sha3_256::digest(TestKey::HIGH_S_CONTENT);
		let encoded = TestKey::high_s_twin(low()).to_der();
		VerifiedSignature::verify::<Secp256k1Signature, _>(signing_key.verifying_key(), prehash, encoded)?;
		Ok(())
	}

	/// A signature and its `(r, n - s)` twin verify to one canonical value, so
	/// a ledger that keys on it keys the two as one.
	#[test]
	fn a_signature_and_its_high_s_twin_verify_to_one_value() -> TestResult {
		let signing_key = TestKey::insecure_fixed_signing();
		let high = TestKey::high_s_twin(low());
		let prehash = Sha3_256::digest(TestKey::HIGH_S_CONTENT);
		let verifier = signing_key.verifying_key();

		let from_low = VerifiedSignature::verify::<Secp256k1Signature, _>(verifier, prehash, low().to_der())?;
		let from_high = VerifiedSignature::verify::<Secp256k1Signature, _>(verifier, prehash, high.to_der())?;
		assert_eq!(from_low, from_high);
		Ok(())
	}

	/// A raw `r || s` value is no ECDSA-Sig-Value, so the parse refuses it.
	/// The error of the `signature` crate is opaque, so the refusal is the
	/// whole contract.
	#[test]
	fn a_raw_r_s_value_is_refused() {
		let raw = low().to_bytes();
		let parsed = Secp256k1Signature::canonical(&raw);
		assert!(parsed.is_err());
	}

	/// The DER of a high-s value comes back as the DER of its low-s twin.
	#[test]
	fn the_canonical_form_of_a_high_s_value_is_its_low_s_twin() -> TestResult {
		let high = TestKey::high_s_twin(low());
		let canonical = Secp256k1Signature::canonical(high.to_der().as_bytes())?;
		assert_eq!(canonical.as_bytes(), low().to_der().as_bytes());
		Ok(())
	}

	/// RFC 6979 known answer: the fixed test key signs
	/// [`TestKey::HIGH_S_CONTENT`] under the SHA3-256 prehash to one DER value
	/// with a low `s`.
	///
	/// NIST CAVP publishes no secp256k1 vector, and RFC 6979 Appendix A holds
	/// none for this curve. An independent computation gives the value, and
	/// its raw `s` lies in the high half, so the value pins the low-s rule:
	///
	/// - RFC 6979 §3.2 with HMAC-SHA-256 over the SHA3-256 prehash.
	/// - The ECDSA equations of SEC 1 v2.0 §4.1.3, and the low-s rule.
	/// - The DER of RFC 3279 §2.2.3.
	#[test]
	fn the_signature_matches_its_rfc_6979_known_answer() -> TestResult {
		const EXPECTED: [u8; 71] = [
			0x30, 0x45, 0x02, 0x21, 0x00, 0xf5, 0x73, 0x23, 0xf4, 0x99, 0xab, 0x6c, 0xc6, 0x03, 0x60, 0x2a, 0x78, 0x93,
			0x5d, 0x50, 0x54, 0x2c, 0xa8, 0x73, 0xdf, 0x00, 0x8b, 0xd7, 0xd6, 0x87, 0x08, 0x0d, 0xe7, 0x25, 0xb9, 0x6a,
			0xc9, 0x02, 0x20, 0x7d, 0x29, 0x30, 0x29, 0xd0, 0x3d, 0xac, 0x47, 0x14, 0x03, 0xc3, 0xae, 0x27, 0x66, 0xd0,
			0x12, 0x30, 0x08, 0xad, 0xbd, 0x2b, 0x66, 0x97, 0xba, 0xdf, 0x78, 0x72, 0xc2, 0xd6, 0xac, 0x1b, 0x61,
		];

		let signing_key = TestKey::insecure_fixed_signing();
		let signature: Secp256k1Signature = signing_key.sign_canonical::<Sha3_256>(TestKey::HIGH_S_CONTENT)?;
		assert_eq!(signature.as_bytes(), EXPECTED.as_slice());
		Ok(())
	}

	// The policy refuses a pair it does not hold and names the identifier it
	// refused: a digest its signature algorithm does not name (RFC 5753
	// §2.1.1), or a signature algorithm other than its own, even beside the
	// digest it implements.
	crate::tb_cases! {
		fn the_policy_refuses_an_algorithm_pair(
			(signature, digest, refused): (ObjectIdentifier, ObjectIdentifier, ObjectIdentifier)
		) {
			let digested = Secp256k1Policy::default().digest(&signature, &digest, TestKey::HIGH_S_CONTENT);
			assert!(matches!(digested, Err(CertificateValidationError::UnsupportedAlgorithm(oid)) if oid == refused));
		}
		cases {
			digest_not_named => (SIGNER_ECDSA_WITH_SHA3_256, HASH_SHA3_512, HASH_SHA3_512),
			signature_not_held => (SIGNER_ECDSA_WITH_SHA256, HASH_SHA3_256, SIGNER_ECDSA_WITH_SHA256),
		}
	}
}
