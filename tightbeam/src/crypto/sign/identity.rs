//! The signing identities: a certificate beside the key that proves it.

use core::fmt;

#[cfg(not(feature = "std"))]
use alloc::{sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::sync::Arc;

use crate::cms::signed_data::{SignerIdentifier, SignerInfo};
use crate::crypto::key::SigningKeyProvider;
use crate::crypto::policy::VerificationPolicy;
use crate::crypto::profiles::SigningProvider;
use crate::crypto::sign::signer::Scheme;
use crate::crypto::sign::{Keypair, SignedContent, SignerError, SignerInfoDraft};
use crate::crypto::x509::utils::CertificateExt;
use crate::crypto::x509::{CertificateUse, ErasedSigning, PeerCertificate};
use crate::der::Encode;
use crate::frame::Signed;
use crate::spki::{DecodePublicKey, SubjectPublicKeyInfoRef};
use crate::x509::Certificate;

#[cfg(all(feature = "aead", feature = "kdf", feature = "ecdh"))]
use crate::crypto::profiles::DefaultCryptoProvider;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::sign::PresentedCertificates;
#[cfg(all(feature = "aead", feature = "kdf", feature = "ecdh"))]
use crate::crypto::x509::CertificateSpec;

/// A signing certificate and the key provider that holds its private key.
///
/// [`Self::new`] pairs them under the house provider, and
/// [`Self::with_provider`] under any [`SigningProvider`]. Each one:
///
/// - admits the certificate for signing,
/// - refuses a key whose public half differs from the certificate's SubjectPublicKeyInfo, and
/// - brings each value the provider returns to its canonical form.
///
/// Every clone shares the one checked value and the `certificates` field
/// that the identity presents, which encodes once at construction.
#[derive(Clone)]
pub struct SigningIdentity {
	parts: Arc<SigningParts>,
	/// The certificate and the issuers above it that a handshake reply and a
	/// client Finished present in `certificates`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	presented: PresentedCertificates,
}

/// What a [`SigningIdentity`] holds, checked against each other once.
struct SigningParts {
	/// The certificate, as the signing use admitted it.
	certificate: PeerCertificate<ErasedSigning>,
	/// The provider of the certificate's private key.
	key: Arc<dyn SigningKeyProvider>,
	/// The `SignerIdentifier` that names the certificate.
	sid: SignerIdentifier,
	/// The scheme of the provider that the constructor named.
	scheme: Scheme,
}

impl SigningIdentity {
	/// Pair `certificate` with `key` under the house provider, ECDSA with
	/// SHA3-256 on secp256k1.
	///
	/// `certificate` accepts an owned certificate or a handle to a shared one.
	///
	/// # Errors
	///
	/// - The errors of [`Self::with_provider`].
	#[cfg(all(feature = "aead", feature = "kdf", feature = "ecdh"))]
	pub fn new(
		certificate: impl Into<Arc<Certificate>>,
		key: Arc<dyn SigningKeyProvider>,
	) -> Result<Self, SignerError> {
		Self::with_provider::<DefaultCryptoProvider>(certificate, key)
	}

	/// Pair `certificate` with `key` under the algorithm of the provider `P`.
	///
	/// An implementor brings its own algorithm as a [`SigningProvider`] whose
	/// signature type implements `CanonicalForm`, `SignatureEncoding`, and
	/// `SignatureAlgorithmIdentifier`, and whose verifying key implements
	/// `PrehashVerifier`, `TryFrom<SubjectPublicKeyInfoRef>`, and `PartialEq`.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- the certificate is refused for
	///   signing, or its key identifier extension fails to decode.
	/// - [`SignerError::UnsupportedAlgorithm`] -- the key declares another
	///   algorithm than `P`, or its public half is no key of `P`.
	/// - [`SignerError::Key`] -- the provider fails to return its public key.
	/// - [`SignerError::Encoding`] -- the `certificates` field or the
	///   certificate's SubjectPublicKeyInfo fails to encode.
	/// - [`SignerError::PublicKey`] -- the certificate's key is no key of `P`.
	/// - [`SignerError::KeyMismatch`] -- the key's public half differs from the certificate's.
	pub fn with_provider<P>(
		certificate: impl Into<Arc<Certificate>>,
		key: Arc<dyn SigningKeyProvider>,
	) -> Result<Self, SignerError>
	where
		P: SigningProvider + 'static,
		P::VerifyingKey: for<'a> TryFrom<SubjectPublicKeyInfoRef<'a>, Error = crate::spki::Error> + PartialEq,
	{
		let certificate = PeerCertificate::<ErasedSigning>::own(certificate)?;
		let scheme = Scheme::of::<P>();
		let algorithm = key.algorithm().oid;
		if algorithm != scheme.algorithm() {
			return Err(SignerError::UnsupportedAlgorithm(algorithm));
		}

		// A public half that is no key of `P` holds no signature the scheme
		// verifies, so its decode error is the refusal of the algorithm.
		let public_key_der = key.to_public_key_bytes()?;
		let scheme_key = P::VerifyingKey::from_public_key_der(&public_key_der);
		let scheme_key = scheme_key.map_err(|_| SignerError::UnsupportedAlgorithm(algorithm))?;

		let sid = signer_identifier_of(certificate.certificate(), &scheme_key)?;
		#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
		let presented = PresentedCertificates::chain(certificate.certificate(), &[])?;

		Ok(Self {
			parts: Arc::new(SigningParts { certificate, key, sid, scheme }),
			#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
			presented,
		})
	}

	/// Present `intermediates` beside the certificate of this identity: the
	/// issuers of its path below the trust anchor of its peers, nearest
	/// first, so each certificate names the next one as its issuer.
	///
	/// - A server's reply and a mutual client's Finished carry them in `certificates` (RFC 5652 §5.1).
	/// - A peer whose store holds the trust anchor alone then builds the path.
	/// - The chain replaces a chain this identity presented before.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- a certificate does not name the next
	///   one as its issuer, a self-issued certificate sits below another, the
	///   chain repeats a subject or returns to a certificate it holds, or it
	///   holds more than
	///   [`MAX_PRESENTED_PATH`](crate::constants::MAX_PRESENTED_PATH)
	///   certificates with the certificate of this identity.
	/// - [`SignerError::Encoding`] -- the set or the field fails to encode.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::crypto::key::Secp256k1KeyProvider;
	/// use tightbeam::crypto::sign::SigningIdentity;
	/// use tightbeam::testing::fixtures::{TestCertificate, TestCertificateChain};
	///
	/// // The leaf of the fixture chain, which its intermediate issued.
	/// let TestCertificateChain { intermediate, leaf, leaf_key, .. } = TestCertificate::insecure_fixed_chain()?;
	/// let identity = SigningIdentity::new(leaf, Arc::new(Secp256k1KeyProvider::from(leaf_key)))?;
	///
	/// // A reply of the identity carries the intermediate beside the leaf.
	/// let _identity = identity.with_chain([intermediate])?;
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub fn with_chain(
		self,
		intermediates: impl IntoIterator<Item = impl Into<Arc<Certificate>>>,
	) -> Result<Self, SignerError> {
		let intermediates: Vec<Arc<Certificate>> = intermediates.into_iter().map(Into::into).collect();
		let presented = PresentedCertificates::chain(self.certificate(), &intermediates)?;
		Ok(Self { presented, ..self })
	}

	/// Decode `certificate` and pair it with `key`.
	///
	/// It is the one place a [`CertificateSpec`] becomes an endpoint identity,
	/// so every builder that accepts one decodes it the same way.
	///
	/// # Errors
	///
	/// - [`crate::TightBeamError::SerializationError`] -- `certificate` holds
	///   PEM or DER that does not decode as a certificate.
	/// - [`crate::TightBeamError`] -- the errors of [`Self::new`], as their conversion names them.
	#[cfg(all(feature = "aead", feature = "kdf", feature = "ecdh"))]
	pub fn from_spec(
		certificate: CertificateSpec,
		key: Arc<dyn SigningKeyProvider>,
	) -> Result<Self, crate::TightBeamError> {
		let certificate = Certificate::try_from(certificate)?;
		Ok(Self::new(certificate, key)?)
	}

	/// The certificate this identity presents.
	pub fn certificate(&self) -> &Certificate {
		self.parts.certificate.certificate()
	}

	/// Shared handle to the certificate this identity presents.
	pub fn certificate_arc(&self) -> Arc<Certificate> {
		Arc::clone(self.parts.certificate.certificate())
	}

	/// The `certificates` field a handshake message of this identity
	/// presents: its certificate and the chain [`Self::with_chain`] set.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn presented(&self) -> &PresentedCertificates {
		&self.presented
	}

	/// The certificate this identity presents, as the signing use admitted
	/// it, which verifies the identity's own signatures under
	/// [`Self::policy`].
	pub fn signing_certificate(&self) -> &PeerCertificate<ErasedSigning> {
		&self.parts.certificate
	}

	/// The key provider behind this identity, which signs for it.
	pub fn provider(&self) -> &dyn SigningKeyProvider {
		self.parts.key.as_ref()
	}

	/// Shared handle to the key provider behind this identity.
	pub fn provider_arc(&self) -> Arc<dyn SigningKeyProvider> {
		Arc::clone(&self.parts.key)
	}

	/// The `SignerIdentifier` that names this identity's certificate (RFC
	/// 5652 §5.3).
	pub fn signer_identifier(&self) -> &SignerIdentifier {
		&self.parts.sid
	}

	/// The policy that verifies a signature of this identity's scheme, under
	/// the scheme's key type.
	pub fn policy(&self) -> &'static dyn VerificationPolicy {
		self.parts.scheme.policy()
	}

	/// Draft the `SignerInfo` this identity signs over `content`, under the
	/// digest its signature algorithm names.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- an attribute fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	pub fn draft(&self, content: SignedContent<'_>) -> Result<SignerInfoDraft, SignerError> {
		self.parts.scheme.draft(self.parts.sid.clone(), content)
	}

	/// Sign `prehash` with this identity's key, and return the signature in
	/// its canonical form: for ECDSA, the DER ECDSA-Sig-Value with `s` in the
	/// low half.
	///
	/// # Errors
	///
	/// - [`SignerError::Key`] -- the provider fails to sign.
	/// - [`SignerError::Signature`] -- the provider returns another encoding than its algorithm's.
	pub async fn sign_prehash(&self, prehash: &[u8]) -> Result<Vec<u8>, SignerError> {
		let signature = self.parts.key.sign_prehash(prehash).await?;
		self.parts.scheme.canonical(&signature)
	}

	/// Sign `content` under the digest its signature algorithm names, and
	/// return the `SignerInfo`.
	///
	/// # Errors
	///
	/// - [`SignerError::Encoding`] -- an attribute or the signature fails to encode.
	/// - [`SignerError::DuplicateAttribute`] -- a profile attribute repeats an OID of the set.
	/// - [`SignerError::Key`] -- the provider fails to sign.
	/// - [`SignerError::Signature`] -- the provider returns another encoding than its algorithm's.
	pub async fn sign(&self, content: SignedContent<'_>) -> Result<Signed<SignerInfo>, SignerError> {
		let draft = self.draft(content)?;
		let signature = self.sign_prehash(draft.prehash()).await?;
		draft.complete(signature, None)
	}
}

/// Shows the subject and the signer identifier alone, so the key stays behind
/// its provider.
impl fmt::Debug for SigningIdentity {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SigningIdentity")
			.field("subject", &self.certificate().tbs_certificate.subject)
			.field("sid", &self.parts.sid)
			.finish_non_exhaustive()
	}
}

/// A key that signs in place, beside the certificate that names it.
///
/// [`Self::new`] admits the certificate for signing and refuses a key whose
/// public half differs from the certificate's SubjectPublicKeyInfo, as
/// [`SigningIdentity::new`] does, and reads the `sid` from the certificate. A
/// builder that signs synchronously, such as `FrameBuilder::with_signer`,
/// signs with one.
#[derive(Clone, Debug)]
pub struct CertifiedKey<K> {
	key: K,
	sid: SignerIdentifier,
}

impl<K> CertifiedKey<K> {
	/// Pair `certificate` with `key`.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- the certificate is refused for
	///   signing, or its key identifier extension fails to decode.
	/// - [`SignerError::Encoding`] -- the certificate's SubjectPublicKeyInfo fails to encode.
	/// - [`SignerError::PublicKey`] -- the certificate's key is no key of the verifying key's type.
	/// - [`SignerError::KeyMismatch`] -- the key's public half differs from the certificate's.
	pub fn new(certificate: &Certificate, key: K) -> Result<Self, SignerError>
	where
		K: Keypair,
		K::VerifyingKey: DecodePublicKey + PartialEq,
	{
		ErasedSigning::parse_key(certificate)?;
		let sid = signer_identifier_of(certificate, &key.verifying_key())?;
		Ok(Self { key, sid })
	}

	/// The key that signs.
	pub fn key(&self) -> &K {
		&self.key
	}

	/// The `SignerIdentifier` that names the key's certificate (RFC 5652
	/// §5.3).
	pub fn signer_identifier(&self) -> &SignerIdentifier {
		&self.sid
	}
}

/// The `sid` of `certificate`, once `public_key` proves the certificate: the
/// certificate's SubjectPublicKeyInfo decodes as the key `public_key` is.
///
/// Both identity constructors call it, so the check and the read are one.
/// The check compares decoded keys, so one point in either SEC 1 form (RFC
/// 5480 §2.2) is one key.
///
/// # Errors
///
/// - [`SignerError::Encoding`] -- the certificate's SubjectPublicKeyInfo fails to encode.
/// - [`SignerError::PublicKey`] -- the certificate's key is no key of the type of `public_key`.
/// - [`SignerError::KeyMismatch`] -- the key's public half differs from the certificate's.
/// - [`SignerError::Certificate`] -- the key identifier extension fails to decode.
fn signer_identifier_of<V>(certificate: &Certificate, public_key: &V) -> Result<SignerIdentifier, SignerError>
where
	V: DecodePublicKey + PartialEq,
{
	let certified_der = certificate.tbs_certificate.subject_public_key_info.to_der()?;
	let certified = V::from_public_key_der(&certified_der)?;
	if *public_key != certified {
		return Err(SignerError::KeyMismatch);
	}

	Ok(certificate.signer_identifier()?)
}
