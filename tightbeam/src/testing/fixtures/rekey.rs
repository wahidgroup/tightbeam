//! The parties of one rekey, which the rekey tests and the rekey model drive.
//!
//! Each party holds epoch 0 of one sample handshake and the receipt of that
//! handshake, so a client and a server of `ClientRekey::fixture_pair` renew
//! with each other from the first call.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use crate::asn1::{AlgorithmIdentifier, DigestInfo};
use crate::crypto::hash::Sha3_256;
use crate::crypto::profiles::DefaultCryptoProvider;
use crate::crypto::sign::ecdsa::k256::Secp256k1;
use crate::crypto::sign::elliptic_curve::PublicKey;
use crate::crypto::sign::SigningIdentity;
use crate::crypto::x509::KeyPurposes;
use crate::der::asn1::OctetString;
use crate::oids::HASH_SHA3_256;
use crate::runtime::rt;
use crate::testing::fixtures::handshake::{fixture_handshake_secret, fixture_salt, fixture_transcript};
use crate::testing::{TestIdentity, TestKey};
use crate::transport::envelopes::{MuxRekeyRequestPackage, MuxRekeyResponsePackage};
use crate::transport::handshake::negotiation::MuxBudgets;
use crate::transport::handshake::primitives::TranscriptHash;
use crate::transport::handshake::receipt::{ReceiptArtifact, SessionObserver, SessionReceipt, StoredReceipt};
use crate::transport::handshake::{EpochMaterials, HandshakeError, SessionPeer};
use crate::transport::rekey::{
	ClientRekey, EpochInstall, RekeyMaterials, RekeyPeer, RequestAnswer, ServerAckOutcome, ServerRekey,
};
use crate::x509::Certificate;

#[cfg(feature = "testing-fdr")]
use std::sync::OnceLock;

#[cfg(feature = "testing-fdr")]
use crate::transport::multiplex::MuxRekeyContext;
#[cfg(feature = "testing-fdr")]
use crate::transport::rekey::RekeyDriver;

/// The base-secret fill of the handshake that each sample epoch derives from.
pub const SAMPLE_BASE: u8 = 0x42;

/// The chain hash that each sample epoch holds.
pub const SAMPLE_CHAIN_ROOT: [u8; 32] = [0x07u8; 32];

/// The budgets of the receipt of the sample handshake.
pub const SAMPLE_BUDGETS: MuxBudgets = MuxBudgets { client_to_server: 64, server_to_client: 1024 };

/// The credit unit of the receipt of the sample handshake.
pub const SAMPLE_CREDIT_UNIT: u32 = 1024;

/// The seed of the static key of the client of [`rekey_parties_with`].
pub const CLIENT_SEED: u8 = 0x21;

/// The seed of the static key of the server of [`rekey_parties_with`].
pub const SERVER_SEED: u8 = 0x22;

/// One party of a rekey: its signing identity and its static key.
#[derive(Clone)]
pub struct Identity {
	/// The identity that the party signs under.
	pub signing: SigningIdentity,
	/// The public key of the static key of the party.
	pub public_key: PublicKey<Secp256k1>,
}

impl Identity {
	/// The party as its peer's session records it, by the certificate it
	/// presents.
	pub fn peer(&self) -> SessionPeer {
		let peer = SessionPeer::try_from(self.signing.certificate_arc());
		peer.expect("a test certificate records its peer")
	}
}

/// The party whose static key is the fixed key of `seed`. Each seed builds its
/// party once, because the rekey model builds both parties again on each path
/// that it replays.
pub fn test_identity(seed: u8) -> Identity {
	static BUILT: Mutex<BTreeMap<u8, Identity>> = Mutex::new(BTreeMap::new());
	let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
	let identity = built.entry(seed).or_insert_with(|| {
		let signing_key = TestKey::fixed(seed);
		let verifying_key = *signing_key.verifying_key();
		let signing = TestIdentity::of(&signing_key);
		Identity { signing, public_key: PublicKey::from(verifying_key) }
	});

	identity.clone()
}

/// [`SAMPLE_CHAIN_ROOT`] as the chain hash an epoch holds.
pub fn sample_chain_root() -> TranscriptHash {
	fixture_transcript::<Sha3_256>(SAMPLE_CHAIN_ROOT)
}

/// Epoch 0 of a handshake whose base secret is `fill` bytes, rooted at the
/// sample chain root.
pub fn sample_epoch_from(fill: u8) -> EpochMaterials {
	let secret = fixture_handshake_secret(fill);
	let salt = fixture_salt();
	let epoch = EpochMaterials::derive::<DefaultCryptoProvider>(&secret, salt, sample_chain_root());
	epoch.expect("the sample secret derives an epoch")
}

/// Epoch 0 of the handshake of the sample base secret.
pub fn sample_epoch() -> EpochMaterials {
	sample_epoch_from(SAMPLE_BASE)
}

/// The SHA3-256 `DigestInfo` a receipt carries for `hash`.
pub fn sha3_digest_info(hash: [u8; 32]) -> DigestInfo {
	let algorithm = AlgorithmIdentifier { oid: HASH_SHA3_256, parameters: None };
	let digest = OctetString::new(hash).expect("32 octets fit an OCTET STRING");
	DigestInfo { algorithm, digest }
}

/// The dual-signed receipt of the sample handshake under `credit_unit`, which
/// the server of [`SERVER_SEED`] signs and the client of [`CLIENT_SEED`]
/// countersigns. Each credit unit builds its receipt once, as
/// [`test_identity`] builds each party once.
pub fn sample_reference(credit_unit: u32) -> Arc<StoredReceipt> {
	static BUILT: Mutex<BTreeMap<u32, Arc<StoredReceipt>>> = Mutex::new(BTreeMap::new());
	let mut built = BUILT.lock().unwrap_or_else(PoisonError::into_inner);
	let receipt = built.entry(credit_unit).or_insert_with(|| {
		let (server, client) = (test_identity(SERVER_SEED).signing, test_identity(CLIENT_SEED).signing);
		let issuing = SessionReceipt::issue(sample_chain_root(), SAMPLE_BUDGETS, credit_unit, None, &server);
		let (_, artifact) = rt::block_on(issuing).expect("the server signs the receipt").into_parts();
		let body = artifact.body().expect("the artifact carries the receipt body");
		let countersignature = rt::block_on(body.countersign(None, &client)).expect("the client countersigns");

		let completed = artifact.with_certified_signer(countersignature).expect("the receipt joins");
		Arc::new(StoredReceipt::try_from(completed).expect("the receipt is complete"))
	});

	Arc::clone(receipt)
}

/// A client and a server that hold matched epoch materials, with the identity
/// each one signs under.
pub struct Parties {
	/// The client half.
	pub client: ClientRekey<DefaultCryptoProvider>,
	/// The server half.
	pub server: ServerRekey<DefaultCryptoProvider>,
	/// The identity that the client signs under.
	pub client_identity: Identity,
	/// The identity that the server signs under.
	pub server_identity: Identity,
}

/// The parties of [`rekey_parties_with`] whose client renews with the server's
/// signing certificate.
pub fn rekey_parties() -> Parties {
	rekey_parties_with(SessionPeer::try_from, None)
}

/// The parties of [`rekey_parties`], whose client renews with the peer `server`
/// makes of the server's signing certificate, as a CMS client renews with the
/// server's key-agreement certificate beside it, and whose server reports each
/// outcome to `observer`.
pub fn rekey_parties_with(
	server: impl FnOnce(Arc<Certificate>) -> Result<SessionPeer, HandshakeError>,
	observer: Option<Arc<dyn SessionObserver>>,
) -> Parties {
	let client_identity = test_identity(CLIENT_SEED);
	let server_identity = test_identity(SERVER_SEED);
	let reference = sample_reference(SAMPLE_CREDIT_UNIT);

	let server_peer =
		server(server_identity.signing.certificate_arc()).expect("the server certificate records its peer");
	let server_peer = RekeyPeer::admit(&server_peer, KeyPurposes::HOUSE.server).expect("the server may renew");
	let client_peer =
		RekeyPeer::admit(&client_identity.peer(), KeyPurposes::HOUSE.client).expect("the client may renew");
	let client_materials = RekeyMaterials::new(
		sample_epoch(),
		Arc::clone(&reference),
		client_identity.signing.clone(),
		server_peer,
	);
	let server_materials = RekeyMaterials::new(sample_epoch(), reference, server_identity.signing.clone(), client_peer);

	let client = ClientRekey::new(client_materials, None);
	let server = ServerRekey::new(server_materials, None, observer);
	Parties { client, server, client_identity, server_identity }
}

impl ClientRekey<DefaultCryptoProvider> {
	/// A client and a server that hold matched epoch materials, ready to renew.
	pub fn fixture_pair() -> (Self, ServerRekey<DefaultCryptoProvider>) {
		let Parties { client, server, .. } = rekey_parties();
		(client, server)
	}

	/// Run one renewal with `server` to completion, and return the install of
	/// this client beside what the server made of its ack.
	pub async fn exchange_with(
		&mut self,
		server: &mut ServerRekey<DefaultCryptoProvider>,
	) -> (EpochInstall, ServerAckOutcome) {
		let request = self.start_renewal().expect("a client with no exchange in flight starts one");
		let response = issued(server, &request).await;
		let answered = self.process_response(response).await;
		let (ack, client_install) = answered.expect("the client admits the response its server signed");

		let outcome = server.process_ack(ack).await;
		(client_install, outcome.expect("the server admits the ack of its own response"))
	}
}

/// The epoch receipt `server` issues for `request`, with no exchange of
/// `server` in flight.
pub async fn issued(
	server: &mut ServerRekey<DefaultCryptoProvider>,
	request: &MuxRekeyRequestPackage,
) -> MuxRekeyResponsePackage {
	let answer = server
		.process_request(request)
		.await
		.expect("a server admits a request of its own client");
	match answer {
		RequestAnswer::Issued(response) => response,
		RequestAnswer::InFlight => panic!("a server with no exchange in flight answers a request"),
	}
}

/// The rekey contexts of one session, the client's first: each holds its half
/// of a fresh `ClientRekey::fixture_pair` and the receipt that one renewal of a
/// fixture pair settles.
#[cfg(feature = "testing-fdr")]
pub fn contexts() -> (MuxRekeyContext, MuxRekeyContext) {
	let (client, server) = ClientRekey::fixture_pair();
	let receipt = settled_receipt();
	let client = MuxRekeyContext { driver: RekeyDriver::client(client), receipt: Arc::clone(&receipt) };
	let server = MuxRekeyContext { driver: RekeyDriver::server(server), receipt };
	(client, server)
}

/// The receipt that one renewal of a fixture pair settles. The renewal runs
/// once, and every caller shares its receipt.
#[cfg(feature = "testing-fdr")]
fn settled_receipt() -> Arc<StoredReceipt> {
	static RECEIPT: OnceLock<Arc<StoredReceipt>> = OnceLock::new();
	let receipt = RECEIPT.get_or_init(|| {
		let (mut client, mut server) = ClientRekey::fixture_pair();
		let (install, _) = rt::block_on(client.exchange_with(&mut server));
		Arc::new(install.receipt)
	});

	Arc::clone(receipt)
}
