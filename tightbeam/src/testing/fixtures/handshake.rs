//! The parties of one handshake, which the handshake tests and the handshake
//! model drive, and the fixed secrets that the key schedule tests and the rekey
//! fixtures derive from.

use core::time::Duration;
use std::error::Error;

use crate::asn1::OctetString;
use crate::cms::signed_data::SignedData;
use crate::crypto::hash::Digest;
use crate::crypto::kdf::KdfSalt;
use crate::crypto::profiles::{DefaultCryptoProvider, SecurityProfileDesc};
use crate::crypto::secret::SecretSlice;
use crate::crypto::sign::ecdsa::{Secp256k1Signature, Secp256k1SigningKey};
use crate::crypto::sign::{CmsSigner, SignedContent, SigningIdentity};
use crate::crypto::x509::utils::Skid;
use crate::crypto::x509::KeyPurposes;
use crate::der::asn1::{BitString, GeneralizedTime};
use crate::der::oid::AssociatedOid;
use crate::der::{Decode, Encode};
use crate::oids::SIGNER_ECDSA_WITH_SHA256;
use crate::spki::{AlgorithmIdentifierOwned, EncodePublicKey, SubjectPublicKeyInfoOwned};
use crate::testing::{TestCmsServer, TestIdentity, TestKey};
use crate::transport::handshake::negotiation::{RunnableProfile, SupportedProfiles};
use crate::transport::handshake::primitives::TranscriptHash;
use crate::transport::handshake::{
	BaseSecret, Client, ClientConfig, ClientFlow, Cms, CmsClientSettings, CmsIdentityPair, CmsServerSettings,
	ExchangeSecret, Handshake, HandshakeError, HandshakeSecret, PeerAuthentication, Server, ServerConfig, ServerFlow,
};
use crate::x509::ext::pkix::{KeyUsage, KeyUsages, SubjectKeyIdentifier};
use crate::x509::ext::Extension;
use crate::x509::name::RdnSequence;
use crate::x509::serial_number::SerialNumber;
use crate::x509::time::{Time, Validity};
use crate::x509::{Certificate, TbsCertificate, Version};

#[cfg(feature = "transport-hpke")]
use crate::crypto::x509::policy::DirectTrustValidator;
#[cfg(feature = "transport-hpke")]
use crate::transport::handshake::{Hpke, HpkeClientSettings, HpkeServerSettings, LearnedTrust};

/// The default test profile, the one [`DefaultCryptoProvider`] runs.
pub fn create_default_test_profile() -> SecurityProfileDesc {
	RunnableProfile::<DefaultCryptoProvider>::native().descriptor()
}

/// A test certificate beside its signing key, so every test creates
/// certificates the same way.
#[derive(Debug, Clone)]
pub struct HandshakeCertificate {
	/// The signing key whose public key the certificate carries.
	pub signing_key: Secp256k1SigningKey,
	/// The certificate over the public key of `signing_key`.
	pub certificate: Certificate,
}

impl HandshakeCertificate {
	/// The signing certificate of `server` beside its key.
	pub fn signing_of(server: &TestCmsServer) -> Self {
		let (signing_key, certificate) = (server.signing_key.to_owned(), server.signing.to_owned());
		HandshakeCertificate { signing_key, certificate }
	}

	/// The signing identity of this certificate beside the key that proves
	/// it.
	pub fn signing_identity(&self) -> SigningIdentity {
		TestIdentity::presenting(self.certificate.to_owned(), &self.signing_key)
	}
}

/// Create a test certificate of the fixed secp256k1 key of `seed`.
///
/// Every handshake test creates its certificate this way. The certificate
/// uses minimal valid data and a long validity period. Two seeds give two
/// keys, and one seed gives one certificate.
pub fn create_test_certificate(seed: u8) -> HandshakeCertificate {
	let signing_key = TestKey::fixed(seed);
	let certificate = create_test_certificate_inner(&signing_key).expect("Test certificate creation should succeed");
	HandshakeCertificate { signing_key, certificate }
}

/// Create a self-signed certificate whose public key matches `signing_key`.
///
/// It carries the `subjectKeyIdentifier` of RFC 7093 §2 method 1, as every
/// certificate the crate creates does, so a CMS signer names it by that value.
fn create_test_certificate_inner(signing_key: &Secp256k1SigningKey) -> Result<Certificate, Box<dyn Error>> {
	let verifying_key = *signing_key.verifying_key();
	let public_key_der = verifying_key.to_public_key_der()?;
	let subject_public_key_info = SubjectPublicKeyInfoOwned::from_der(public_key_der.as_bytes())?;
	let key_identifier = SubjectKeyIdentifier::try_from(Skid::of_public_key(&subject_public_key_info))?;
	let key_identifier = Extension {
		extn_id: SubjectKeyIdentifier::OID,
		critical: false,
		extn_value: OctetString::new(key_identifier.to_der()?)?,
	};

	// The certificate signs a client Finished or an HPKE reply, so its
	// `keyUsage` asserts the signing use alone (RFC 5280 §4.2.1.3).
	let key_usage = KeyUsage(KeyUsages::DigitalSignature.into());
	let extn_value = OctetString::new(key_usage.to_der()?)?;
	let key_usage = Extension { extn_id: KeyUsage::OID, critical: true, extn_value };

	let tbs_cert = TbsCertificate {
		version: Version::V3,
		serial_number: SerialNumber::new(&[1])?,
		signature: AlgorithmIdentifierOwned { oid: SIGNER_ECDSA_WITH_SHA256, parameters: None },
		issuer: RdnSequence::default(),
		validity: Validity {
			not_before: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(0))?),
			not_after: Time::GeneralTime(GeneralizedTime::from_unix_duration(Duration::from_secs(u32::MAX as u64))?),
		},
		subject: RdnSequence::default(),
		subject_public_key_info,
		issuer_unique_id: None,
		subject_unique_id: None,
		extensions: Some(vec![key_identifier, key_usage]),
	};

	Ok(Certificate {
		tbs_certificate: tbs_cert,
		signature_algorithm: AlgorithmIdentifierOwned { oid: SIGNER_ECDSA_WITH_SHA256, parameters: None },
		signature: BitString::new(0, vec![0; 64])?,
	})
}

/// A `SignedData` over `content` of type `id-data` by the fixed test key of
/// seed `0x0d`.
pub fn create_test_signed_data(content: impl AsRef<[u8]>) -> SignedData {
	let signing_key = TestIdentity::certified(TestKey::fixed(0x0d));
	let content = content.as_ref();
	let signer = CmsSigner::sign_with::<Secp256k1Signature, _>(&signing_key, SignedContent::data(content));
	let signer = signer.expect("the test key signs");

	let signed_data = CmsSigner::signed_data(SignedContent::data(content), signer, None);
	let signed_data = signed_data.expect("the SignedData assembles");
	signed_data.into_inner()
}

/// The handshake secret of `shared`, followed by `base` when the flow
/// carries one, under `salt`, through the production derivation.
pub fn derive_handshake_secret(
	shared: &ExchangeSecret,
	base: Option<&BaseSecret>,
	salt: KdfSalt<'_>,
) -> Result<HandshakeSecret, HandshakeError> {
	match base {
		Some(base) => HandshakeSecret::hybrid::<DefaultCryptoProvider>(shared, base, salt),
		None => HandshakeSecret::ephemeral::<DefaultCryptoProvider>(shared, salt),
	}
}

/// An exchange secret of 32 `fill` bytes, in place of the secret of an
/// exchange on secp256k1.
pub fn fixture_agreement(fill: u8) -> ExchangeSecret {
	ExchangeSecret::fixture(vec![fill; 32])
}

/// The salt of the fixture derivations, 32 octets of `0x99`.
pub const FIXTURE_SALT: &[u8] = &[0x99u8; 32];

/// [`FIXTURE_SALT`] as the salt a derivation takes.
pub fn fixture_salt() -> KdfSalt<'static> {
	KdfSalt::try_from(FIXTURE_SALT).expect("the fixture salt meets the floor")
}

/// A base secret of 32 `fill` bytes.
pub fn fixture_base_secret(fill: u8) -> BaseSecret {
	BaseSecret::try_from(SecretSlice::from(vec![fill; 32])).expect("32 bytes make a base secret")
}

/// A handshake secret derived from a fixture ephemeral-ephemeral secret, a
/// fixture base secret of `fill` bytes, and [`FIXTURE_SALT`].
pub fn fixture_handshake_secret(fill: u8) -> HandshakeSecret {
	let base = fixture_base_secret(fill);
	let shared = fixture_agreement(0x11);
	derive_handshake_secret(&shared, Some(&base), fixture_salt()).expect("fixture inputs derive a handshake secret")
}

/// `output` as the transcript hash digest `D` gave.
pub fn fixture_transcript<D: Digest + AssociatedOid>(output: impl AsRef<[u8]>) -> TranscriptHash {
	let output = digest::Output::<D>::from_exact_iter(output.as_ref().iter().copied());
	let output = output.expect("the output is as wide as the output of `D`");
	let transcript = TranscriptHash::from_output::<D>(output);
	transcript.expect("the output is as wide as a digest output")
}

/// The test server of the fixed keys of seeds `0xec` (signing) and `0xed`
/// (key agreement), which no other handshake fixture holds.
pub fn create_test_server() -> TestCmsServer {
	TestCmsServer::of("tightbeam test server", TestKey::fixed(0xec), TestKey::fixed(0xed))
}

/// The settings of an HPKE client that admits `server` and presents
/// `identity`, when it holds one.
#[cfg(feature = "transport-hpke")]
pub fn hpke_client_settings(server: &Certificate, identity: Option<SigningIdentity>) -> HpkeClientSettings {
	let validator = DirectTrustValidator::default().with_trust_chain(vec![server.to_owned()]);
	let validator = validator.expect("a test certificate encodes");
	let mut settings = HpkeClientSettings::new(LearnedTrust::new(validator));
	settings.identity = identity;
	settings
}

/// The configuration of an HPKE client that admits `server` and presents
/// `identity`, when it holds one.
#[cfg(feature = "transport-hpke")]
pub fn hpke_client(server: &Certificate, identity: Option<SigningIdentity>) -> TestClientConfig<Hpke> {
	let config = ClientConfig::new(hpke_client_settings(server, identity), KeyPurposes::HOUSE);
	config.expect("a test client identity serves the client role")
}

/// A flow and the configurations of its two endpoints, which the handshake
/// tests and the handshake model build their parties from.
pub trait FlowEndpoints: ClientFlow<DefaultCryptoProvider> + ServerFlow<DefaultCryptoProvider> {
	/// The configuration of a client that admits `server` and presents
	/// `identity`.
	fn client(server: &TestCmsServer, identity: &HandshakeCertificate) -> TestClientConfig<Self> {
		Self::client_presenting(server, identity.signing_identity())
	}

	/// The configuration of a client that admits `server` and presents
	/// `identity`, whose key may sit behind any provider.
	fn client_presenting(server: &TestCmsServer, identity: SigningIdentity) -> TestClientConfig<Self>;

	/// The configuration of a server that holds `identity`, demands no client
	/// certificate, and runs the default test profile.
	fn server(identity: &TestCmsServer) -> TestServerConfig<Self> {
		Self::server_presenting(identity, identity.signing_identity())
	}

	/// The configuration of a server that holds `identity` and signs under
	/// `signing`, demands no client certificate, and runs the default test
	/// profile.
	fn server_presenting(identity: &TestCmsServer, signing: SigningIdentity) -> TestServerConfig<Self>;
}

#[cfg(feature = "transport-hpke")]
impl FlowEndpoints for Hpke {
	fn client_presenting(server: &TestCmsServer, identity: SigningIdentity) -> TestClientConfig<Self> {
		hpke_client(&server.signing, Some(identity))
	}

	fn server_presenting(_identity: &TestCmsServer, signing: SigningIdentity) -> TestServerConfig<Self> {
		let profiles = SupportedProfiles::from(create_default_test_profile());
		let config = ServerConfig::new(HpkeServerSettings::new(), signing, profiles, KeyPurposes::HOUSE);
		config.expect("a test server identity serves the server role")
	}
}

impl FlowEndpoints for Cms {
	fn client_presenting(server: &TestCmsServer, identity: SigningIdentity) -> TestClientConfig<Self> {
		let settings = CmsClientSettings { trust: server.trust(), identity };
		let config = ClientConfig::new(settings, KeyPurposes::HOUSE);
		config.expect("a test client identity serves the client role")
	}

	fn server_presenting(identity: &TestCmsServer, signing: SigningIdentity) -> TestServerConfig<Self> {
		let profiles = SupportedProfiles::from(create_default_test_profile());
		let pair = CmsIdentityPair::new(signing, identity.key_agreement_identity());
		let pair = pair.expect("the two test certificates name one subject with two keys");
		let config = ServerConfig::new(CmsServerSettings, pair, profiles, KeyPurposes::HOUSE);
		config.expect("a test server pair serves the server role")
	}
}

/// A client configuration under the default provider.
pub type TestClientConfig<F> = ClientConfig<F, DefaultCryptoProvider>;

/// A server configuration under the default provider.
pub type TestServerConfig<F> = ServerConfig<F, DefaultCryptoProvider>;

/// A client handshake under the default provider.
pub type TestClient<F> = Handshake<Client, F, DefaultCryptoProvider>;

/// A server handshake under the default provider.
pub type TestServer<F> = Handshake<Server, F, DefaultCryptoProvider>;

/// The identities and the configurations of the two endpoints of one
/// handshake.
pub struct Parties<F: FlowEndpoints> {
	/// The identity the server holds.
	pub server_identity: TestCmsServer,
	/// The identity the client presents.
	pub client_identity: HandshakeCertificate,
	/// The client configuration, which admits the server.
	pub client: TestClientConfig<F>,
	/// The server configuration.
	pub server: TestServerConfig<F>,
}

/// Two endpoints of flow `F` under `peer_authentication`, where the client
/// admits the server and presents the test certificate of seed `0xa0`.
pub fn parties<F: FlowEndpoints>(peer_authentication: PeerAuthentication) -> Parties<F> {
	let server_identity = create_test_server();
	let client_identity = create_test_certificate(0xa0);
	let client = F::client(&server_identity, &client_identity);

	let mut server = F::server(&server_identity);
	server.peer_authentication = peer_authentication;

	Parties { server_identity, client_identity, client, server }
}

/// A fresh client and a fresh server of flow `F` under `peer_authentication`,
/// where the client admits the server and presents the identity of
/// [`parties`].
pub fn pair<F: FlowEndpoints>(peer_authentication: PeerAuthentication) -> (TestClient<F>, TestServer<F>) {
	let Parties { client, server, .. } = parties::<F>(peer_authentication);
	(Handshake::client(client), Handshake::server(server))
}

/// Run each named test body once per flow, as a test of each flow's module.
///
/// Each body is an `async fn` generic over a flow that implements
/// [`FlowEndpoints`], and returns a boxed error on a failure. The attributes of
/// an entry, such as a `#[cfg(..)]`, go on both of its tests.
#[macro_export]
#[doc(hidden)]
macro_rules! over_each_flow {
	($($(#[$attr:meta])* $test:ident),* $(,)?) => {
		#[cfg(feature = "transport-hpke")]
		mod hpke {
			$(
				$(#[$attr])*
				#[tokio::test]
				async fn $test() -> $crate::testing::TestResult {
					super::$test::<$crate::transport::handshake::Hpke>().await
				}
			)*
		}

		#[cfg(feature = "transport-cms")]
		mod cms {
			$(
				$(#[$attr])*
				#[tokio::test]
				async fn $test() -> $crate::testing::TestResult {
					super::$test::<$crate::transport::handshake::Cms>().await
				}
			)*
		}
	};
}
