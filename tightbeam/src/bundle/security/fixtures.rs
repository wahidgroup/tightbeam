//! The keys, the policy, and the blocks of the security tests.
//!
//! The security blocks come from an encoder that shares no code with this
//! crate. They protect the bundle of [`RawPrimary::DATA`] and
//! [`RawBlock::PAYLOAD`].

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::sync::Arc;

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::bundle::cbor::Reader;
use crate::bundle::fixtures::{node, RawBlock};
use crate::bundle::octets::HeldOctets;
use crate::bundle::primary::ArrivedPrimary;
use crate::bundle::security::admission::Blocks;
use crate::bundle::security::{
	BcbAesGcm, BibHmacSha2, ConfidentialityKey, ContextKeys, Destinations, IntegrityKey, KeyRing, RulePolicy,
	SecurityOperation, SecurityRefusal, SecurityScope,
};
use crate::bundle::{Birth, Bundle, BundleRefusal, Extensions, NodeId, Preamble};
use crate::crypto::aead::aes_kw;
use crate::crypto::key::{EncryptingKeyProvider, KeyError};
use crate::crypto::profiles::{Aes256Wrap, Kek, KeyWrapAlgorithm};
use crate::crypto::secret::SecretSlice;
use crate::der::asn1::ObjectIdentifier;
use crate::oids::AES_256_WRAP;
use crate::spki::AlgorithmIdentifierOwned;

/// The HMAC key of [`source`].
pub(super) const HMAC_KEY: [u8; 48] = [0x42; 48];

/// The AES key of [`source`].
pub(super) const AES_KEY: [u8; 32] = [0x24; 32];

/// The AES key of [`gateway`].
pub(super) const GATEWAY_KEY: [u8; 32] = [0x26; 32];

/// The node of the bundle source.
pub(super) fn source() -> NodeId {
	node("ipn:10.0")
}

/// A node on the path.
pub(super) fn gateway() -> NodeId {
	node("ipn:15.0")
}

/// The keys of [`source`] and [`gateway`].
pub(super) fn keys() -> Result<KeyRing, SecurityRefusal> {
	let mut keys = KeyRing::default();
	keys.add_integrity_key(source(), Destinations::Each, IntegrityKey::shared(HMAC_KEY)?)?;
	keys.add_confidentiality_key(source(), Destinations::Each, ConfidentialityKey::shared(AES_KEY)?)?;
	keys.add_confidentiality_key(gateway(), Destinations::Each, ConfidentialityKey::shared(GATEWAY_KEY)?)?;
	Ok(keys)
}

/// The policy `demands` with both contexts under `keys`.
pub(super) fn policy(demands: RulePolicy, keys: KeyRing) -> RulePolicy {
	let keys: Arc<dyn ContextKeys> = Arc::new(keys);
	demands
		.with_integrity_context(BibHmacSha2::new(Arc::clone(&keys)))
		.with_confidentiality_context(BcbAesGcm::new(keys))
}

/// The wrapping key of a [`KeyModule`].
pub(super) const MODULE_KEY: [u8; 32] = [0x28; 32];

/// A hardware module that keeps [`MODULE_KEY`].
///
/// The house provider always answers. This one can be down, and it counts how
/// often it uses the key.
#[derive(Debug)]
pub(super) struct KeyModule {
	pub(super) identifier: &'static [u8],
	pub(super) algorithm: ObjectIdentifier,
	/// The error of each call, for a module that is down.
	pub(super) outage: Option<fn() -> KeyError>,
	pub(super) uses: AtomicUsize,
}

impl Default for KeyModule {
	fn default() -> Self {
		Self {
			identifier: b"module",
			algorithm: AES_256_WRAP,
			outage: None,
			uses: AtomicUsize::new(0),
		}
	}
}

impl KeyModule {
	/// The key of the module, or the error of a module that gives no answer.
	fn kek(&self) -> Result<Kek<'_, Aes256Wrap>, KeyError> {
		self.uses.fetch_add(1, Ordering::Relaxed);
		match self.outage {
			Some(error) => Err(error()),
			None => Kek::try_from(&MODULE_KEY[..]),
		}
	}

	/// An error that says nothing about the wrapped key.
	pub(super) fn no_answer() -> KeyError {
		KeyError::WrapFailed(aes_kw::Error::InvalidDataSize)
	}
}

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyError>> + Send + 'a>>;

impl EncryptingKeyProvider for KeyModule {
	fn algorithm(&self) -> AlgorithmIdentifierOwned {
		AlgorithmIdentifierOwned { oid: self.algorithm, parameters: None }
	}

	fn key_identifier(&self) -> &[u8] {
		self.identifier
	}

	fn encrypt(&self, content_key: &[u8]) -> Answer<'_, Vec<u8>> {
		let wrapped = self.kek().and_then(|kek| Aes256Wrap::wrap(&kek, content_key));
		Box::pin(async move { wrapped })
	}

	fn decrypt(&self, encrypted_key: &[u8]) -> Answer<'_, SecretSlice<u8>> {
		let key = self.kek().and_then(|kek| Aes256Wrap::unwrap(&kek, encrypted_key));
		let key = key.map(|key| SecretSlice::from(key.to_vec()));
		Box::pin(async move { key })
	}
}

/// The octets of a published bundle that lacks what the codec demands, such as
/// a CRC on its primary block, read without the rules that join its blocks.
pub(super) fn unjoined(octets: Vec<u8>) -> Result<Bundle, BundleRefusal> {
	let mut reader = Reader::new(&octets);
	reader.open_bundle()?;
	let ArrivedPrimary { primary, timestamp, .. } = ArrivedPrimary::read(&mut reader)?;
	let primary_head = reader.span_from(0);
	let (extensions, payload) = Extensions::read(&mut reader, usize::MAX)?;
	let preamble = Preamble {
		primary,
		primary_head,
		birth: Birth::Unclocked { sequence: timestamp.sequence, age: Default::default() },
		extent: None,
		extensions,
		payload_head: payload.head(),
		payload_header: *payload.header(),
	};
	let payload = payload.close(&mut reader)?;
	Ok(Bundle { octets: HeldOctets::arrived(octets, payload), preamble })
}

/// Lends the operation `index` of `bundle` to `check`, with its scope and the
/// content of its target.
pub(super) async fn with_operation<T>(
	bundle: &Bundle,
	index: usize,
	check: impl AsyncFnOnce(&SecurityScope<'_>, &SecurityOperation<'_>, &[u8]) -> Result<T, SecurityRefusal>,
) -> Result<T, SecurityRefusal> {
	let blocks = Blocks::new(&bundle.preamble, bundle.octets.head())?;
	let operation = bundle.security_operations().nth(index);
	let operation = operation.ok_or(BundleRefusal::NoTarget)?;
	let scope = blocks.scope(&operation)?;
	check(&scope, &operation, blocks.content(operation.target(), bundle.payload())).await
}

/// The payload `01020304` with no CRC.
pub(super) const PAYLOAD: RawBlock = RawBlock { checksum: None, ..RawBlock::PAYLOAD };

/// The payload encrypted for [`BCB_OF_PAYLOAD`].
pub(super) const CIPHERTEXT: RawBlock = RawBlock { data: "f655497d", ..PAYLOAD };

/// The payload encrypted for [`GATEWAY_BCB_OF_PAYLOAD`].
pub(super) const GATEWAY_CIPHERTEXT: RawBlock = RawBlock { data: "465592fe", ..PAYLOAD };

/// The operation of [`source`] that signs the payload.
pub(super) const BIB_OF_PAYLOAD: RawBlock = RawBlock::new(
	11,
	5,
	"810101018202820a00828201068203078181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e0125182783b29e40\
	1330840b4f10b1fc27ffb00e7d40b4d28c96",
);

/// The operation of [`source`] that signs the primary block.
pub(super) const BIB_OF_PRIMARY: RawBlock = RawBlock::new(
	11,
	5,
	"810001018202820a008282010682030781818201583081e71cb172978a9d862c3f6d8bd5e9f88eecce506485100bfda69ae78fed\
	bdb8dc35910d863e3fb9a04a60f117f76417",
);

/// The operation of [`source`] that encrypts the payload.
pub(super) const BCB_OF_PAYLOAD: RawBlock = replicated(RawBlock::new(
	12,
	6,
	"810102018202820a008382014c000102030405060708090a0b820203820407818182015007062a91d6aea572a0b8ac6687e8b166",
));

/// The operation of [`gateway`] that encrypts the payload.
pub(super) const GATEWAY_BCB_OF_PAYLOAD: RawBlock = replicated(RawBlock::new(
	12,
	7,
	"810102018202820f008382014c0c0d0e0f10111213141516178202038204078181820150af9c958ee2f27c3415226560ebb4c087",
));

/// The operation of [`gateway`] that encrypts [`BIB_OF_PAYLOAD`].
pub(super) const GATEWAY_BCB_OF_BIB: RawBlock = replicated(RawBlock::new(
	12,
	6,
	"810502018202820f008382014c000102030405060708090a0b82020382040781818201503a7b1afdea2c0d15557e59c62187fef9",
));

/// [`BIB_OF_PAYLOAD`] encrypted for [`GATEWAY_BCB_OF_BIB`].
pub(super) const ENCRYPTED_BIB_OF_PAYLOAD: RawBlock = RawBlock::new(
	11,
	5,
	"c2356b178fd1c583fbbd06eea370af16a865f0dc909e7d610b89c7fa28ad5b5dd476609baee1cfbc9b0ea0621a8e5bfc46fafc53\
	cb78f6ab0caa02744888379aaafe77df3751",
);

/// An age of 300 ms.
pub(super) const AGE: RawBlock = RawBlock::new(7, 3, "19012c");

/// The operation of [`source`] that encrypts [`AGE`].
pub(super) const BCB_OF_AGE: RawBlock = replicated(RawBlock::new(
	12,
	8,
	"810302018202820a008382014c18191a1b1c1d1e1f2021222382020382040781818201503156161777e4cb6c3552f743bcb25ef3",
));

/// [`AGE`] encrypted for [`BCB_OF_AGE`].
pub(super) const ENCRYPTED_AGE: RawBlock = RawBlock::new(7, 3, "794f98");

const fn replicated(block: RawBlock) -> RawBlock {
	RawBlock { flags: 1, ..block }
}
