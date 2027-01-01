//! The keys of the contexts of RFC 9173, and the store that finds them.
//!
//! # Sources
//!
//! - RFC 9173 §3.5, §4.5, and §6: <https://datatracker.ietf.org/doc/html/rfc9173#section-6>

#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
#[cfg(feature = "std")]
use std::{collections::BTreeMap, sync::Arc};

use core::mem;

use crate::bundle::security::{gcm, hmac, SecurityRefusal};
use crate::bundle::{EndpointId, NodeId};
use crate::crypto::aead::aes_kw;
use crate::crypto::common::typenum::Unsigned;
use crate::crypto::key::{EncryptingKeyProvider, KeyError};
use crate::crypto::profiles::{Aes128Wrap, Aes192Wrap, Aes256Wrap, Kek, KeyWrapAlgorithm};
use crate::crypto::secret::SecretSlice;
use crate::crypto::subtle::ConstantTimeEq;
use crate::der::asn1::ObjectIdentifier;
use crate::der::oid::AssociatedOid;
use crate::random::{generate_random_bytes, CryptoRngCore};
use crate::ZeroizingBytes;

/// AES key wrap (RFC 3394), by the length of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyWrap {
	Aes128,
	Aes192,
	Aes256,
}

impl KeyWrap {
	const ALL: [Self; 3] = [Self::Aes128, Self::Aes192, Self::Aes256];

	/// The count of octets that a wrap adds to a key (RFC 3394 §2.2.1).
	const OVERHEAD: usize = aes_kw::IV_LEN;

	/// The length in octets of the wrapping key.
	const fn key_len(self) -> usize {
		match self {
			Self::Aes128 => <Aes128Wrap as KeyWrapAlgorithm>::KekSize::USIZE,
			Self::Aes192 => <Aes192Wrap as KeyWrapAlgorithm>::KekSize::USIZE,
			Self::Aes256 => <Aes256Wrap as KeyWrapAlgorithm>::KekSize::USIZE,
		}
	}

	const fn algorithm(self) -> ObjectIdentifier {
		match self {
			Self::Aes128 => Aes128Wrap::OID,
			Self::Aes192 => Aes192Wrap::OID,
			Self::Aes256 => Aes256Wrap::OID,
		}
	}

	/// The wrap whose key has `len` octets.
	fn of_key(len: usize) -> Result<Self, SecurityRefusal> {
		let mut wraps = Self::ALL.into_iter();
		wraps.find(|wrap| wrap.key_len() == len).ok_or(SecurityRefusal::KeyLength(len))
	}

	/// The wrap that `algorithm` names.
	fn of_algorithm(algorithm: ObjectIdentifier) -> Result<Self, SecurityRefusal> {
		let mut wraps = Self::ALL.into_iter();
		wraps
			.find(|wrap| wrap.algorithm() == algorithm)
			.ok_or(SecurityRefusal::KeyAlgorithm)
	}

	fn wrap(self, kek: &[u8], key: &[u8]) -> Result<Vec<u8>, KeyError> {
		match self {
			Self::Aes128 => Aes128Wrap::wrap(&Kek::try_from(kek)?, key),
			Self::Aes192 => Aes192Wrap::wrap(&Kek::try_from(kek)?, key),
			Self::Aes256 => Aes256Wrap::wrap(&Kek::try_from(kek)?, key),
		}
	}

	fn unwrap(self, kek: &[u8], wrapped: &[u8]) -> Result<ZeroizingBytes, KeyError> {
		match self {
			Self::Aes128 => Aes128Wrap::unwrap(&Kek::try_from(kek)?, wrapped),
			Self::Aes192 => Aes192Wrap::unwrap(&Kek::try_from(kek)?, wrapped),
			Self::Aes256 => Aes256Wrap::unwrap(&Kek::try_from(kek)?, wrapped),
		}
	}
}

/// Where a wrapping key is.
#[derive(Debug)]
enum KeyHolder {
	/// The octets of the key are in the memory of this node.
	Memory(SecretSlice<u8>),
	/// The provider keeps the octets of the key to itself.
	Provider(Arc<dyn EncryptingKeyProvider>),
}

/// A key that wraps a fresh key for each operation.
#[derive(Debug)]
struct WrappingKey {
	wrap: KeyWrap,
	holder: KeyHolder,
}

impl WrappingKey {
	async fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, SecurityRefusal> {
		let wrapped = match &self.holder {
			KeyHolder::Memory(kek) => kek.with(|kek| self.wrap.wrap(kek, key)),
			KeyHolder::Provider(provider) => provider.encrypt(key).await,
		};
		wrapped.map_err(|_| SecurityRefusal::KeyProvider)
	}

	/// Unwraps a key of `len` octets.
	async fn unwrap(&self, wrapped: &[u8], len: usize) -> Result<ZeroizingBytes, SecurityRefusal> {
		let key = match &self.holder {
			KeyHolder::Memory(kek) => kek.with(|kek| self.wrap.unwrap(kek, wrapped)),
			KeyHolder::Provider(provider) => {
				let mut key = ZeroizingBytes::new(vec![0; len]);
				provider.decrypt_into(wrapped, &mut key).await.map(|()| key)
			}
		};
		key.map_err(|error| match error {
			KeyError::WrapFailed(aes_kw::Error::IntegrityCheckFailed) => SecurityRefusal::FailedCheck,
			_ => SecurityRefusal::KeyProvider,
		})
	}
}

/// A symmetric key, and how a context uses it.
#[derive(Debug)]
enum ContextKey {
	/// The key authenticates or encrypts the target itself.
	Shared(SecretSlice<u8>),
	/// The key wraps a fresh key for each operation.
	Wrapping(WrappingKey),
}

impl ContextKey {
	fn shared(octets: &[u8]) -> Self {
		Self::Shared(SecretSlice::from(octets.to_vec()))
	}

	fn wrapping(octets: &[u8]) -> Result<Self, SecurityRefusal> {
		let wrap = KeyWrap::of_key(octets.len())?;
		let holder = KeyHolder::Memory(SecretSlice::from(octets.to_vec()));
		Ok(Self::Wrapping(WrappingKey { wrap, holder }))
	}

	fn wrapping_with_provider(provider: impl EncryptingKeyProvider + 'static) -> Result<Self, SecurityRefusal> {
		let wrap = KeyWrap::of_algorithm(provider.algorithm().oid)?;
		let holder = KeyHolder::Provider(Arc::new(provider));
		Ok(Self::Wrapping(WrappingKey { wrap, holder }))
	}

	/// The octets of a key in memory.
	fn octets(&self) -> Option<&SecretSlice<u8>> {
		match self {
			Self::Shared(octets) | Self::Wrapping(WrappingKey { holder: KeyHolder::Memory(octets), .. }) => {
				Some(octets)
			}
			Self::Wrapping(_) => None,
		}
	}

	/// The identifier of a key that a provider keeps.
	fn identifier(&self) -> Option<&[u8]> {
		match self {
			Self::Wrapping(WrappingKey { holder: KeyHolder::Provider(provider), .. }) => {
				Some(provider.key_identifier())
			}
			_ => None,
		}
	}

	/// Whether both are one key. The keys of two providers are one when their
	/// identifiers are equal. A key of a provider differs from each key in
	/// memory, because nothing here can compare the two.
	fn equals(&self, other: &Self) -> bool {
		match (self.octets(), other.octets()) {
			(Some(own), Some(other)) => own.with(|own| other.with(|other| own.as_slice().ct_eq(other).into())),
			(None, None) => self.identifier() == other.identifier(),
			_ => false,
		}
	}

	/// Whether `other`, a key of the same context, is the same key for another
	/// node or for another algorithm (RFC 9173 §6.2).
	fn conflicts_with(&self, other: &Self, is_of_one_node: bool) -> bool {
		let has_one_use = is_of_one_node && mem::discriminant(self) == mem::discriminant(other);
		!has_one_use && self.equals(other)
	}

	/// Lends the key of a new operation to `run`, with its wrapped form.
	///
	/// A shared key is the key of each operation, and has no wrapped form. A
	/// wrapping key wraps a fresh key, and `fresh_len` gives its length in
	/// octets for the length of the wrapping key.
	async fn with_new_key<T>(
		&self,
		fresh_len: impl FnOnce(usize) -> usize,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
		run: impl FnOnce(&[u8], Option<&[u8]>) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		let kek = match self {
			Self::Shared(key) => return key.with(|key| run(key, None)),
			Self::Wrapping(kek) => kek,
		};

		let mut key = ZeroizingBytes::new(vec![0; fresh_len(kek.wrap.key_len())]);
		let rng = rng.map(|rng| rng as &mut dyn CryptoRngCore);
		generate_random_bytes(&mut key, rng).map_err(|_| SecurityRefusal::RandomSource)?;

		let wrapped = kek.wrap(&key).await?;
		run(&key, Some(&wrapped))
	}

	/// Lends the key of `len` octets that an operation runs under to `run`.
	///
	/// `wrapped` is the wrapped key that the operation carries, and its length
	/// is wrong or right for each node. A shared key takes none, and a wrapping
	/// key needs one, so nobody can choose the kind of key by a change of the
	/// operation. An operation for a key of another kind or length does not
	/// match this one, as after a key change.
	async fn with_content_key<T>(
		&self,
		wrapped: Option<&[u8]>,
		len: usize,
		run: impl FnOnce(&[u8]) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		let wrapped_len = len.saturating_add(KeyWrap::OVERHEAD);
		if wrapped.is_some_and(|wrapped| wrapped.len() != wrapped_len) {
			return Err(SecurityRefusal::InvalidOperation);
		}

		match (self, wrapped) {
			(Self::Shared(key), None) if key.with(Vec::len) == len => key.with(|key| run(key)),
			(Self::Wrapping(kek), Some(wrapped)) => run(&kek.unwrap(wrapped, len).await?),
			_ => Err(SecurityRefusal::FailedCheck),
		}
	}
}

/// A key of [`BibHmacSha2`](crate::bundle::security::BibHmacSha2).
///
/// The length of a shared key selects the hash, whose output is as long as the
/// key (RFC 9173 §3.5).
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::{IntegrityKey, SecurityRefusal};
///
/// // Use octets of a cryptographic random source.
/// let key = IntegrityKey::shared([0x42; 48])?;
///
/// let refused = IntegrityKey::shared([0x42; 16]);
/// assert_eq!(refused.err(), Some(SecurityRefusal::KeyLength(16)));
/// # Ok::<(), SecurityRefusal>(())
/// ```
#[derive(Debug)]
pub struct IntegrityKey(ContextKey);

impl IntegrityKey {
	/// A key of 32, 48, or 64 octets, for HMAC with SHA-256, SHA-384, or
	/// SHA-512.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyLength`] -- `octets` have another length.
	pub fn shared(octets: impl AsRef<[u8]>) -> Result<Self, SecurityRefusal> {
		let octets = octets.as_ref();
		hmac::Variant::of_key(octets.len())?;
		Ok(Self(ContextKey::shared(octets)))
	}

	/// A key of 16, 24, or 32 octets that wraps a fresh key for HMAC with
	/// SHA-384 for each operation.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyLength`] -- `octets` have another length.
	pub fn wrapping(octets: impl AsRef<[u8]>) -> Result<Self, SecurityRefusal> {
		ContextKey::wrapping(octets.as_ref()).map(Self)
	}

	/// A wrapping key that `provider` keeps, such as the key of a hardware
	/// security module (HSM). The provider wraps with AES key wrap, whose key
	/// has 16, 24, or 32 octets.
	///
	/// - The key of each operation is still in the memory of this node, which runs the operation.
	/// - An unwrap that fails with
	///   [`IntegrityCheckFailed`](aes_kw::Error::IntegrityCheckFailed) says that
	///   the wrapped key is false, and gives [`SecurityRefusal::FailedCheck`].
	/// - Each other error of `provider` is an outage, and gives [`SecurityRefusal::KeyProvider`].
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyAlgorithm`] -- `provider` wraps with another algorithm.
	pub fn wrapping_with_provider(provider: impl EncryptingKeyProvider + 'static) -> Result<Self, SecurityRefusal> {
		ContextKey::wrapping_with_provider(provider).map(Self)
	}

	/// See [`ContextKey::with_new_key`].
	pub(super) async fn with_new_key<T>(
		&self,
		fresh_len: usize,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
		run: impl FnOnce(&[u8], Option<&[u8]>) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		self.0.with_new_key(|_| fresh_len, rng, run).await
	}

	/// See [`ContextKey::with_content_key`].
	pub(super) async fn with_content_key<T>(
		&self,
		wrapped: Option<&[u8]>,
		len: usize,
		run: impl FnOnce(&[u8]) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		self.0.with_content_key(wrapped, len, run).await
	}
}

/// A key of [`BcbAesGcm`](crate::bundle::security::BcbAesGcm).
///
/// Only a wrapping key encrypts, because each operation then has a fresh key,
/// and no initialization vector can repeat under one key (RFC 9173 §4.6). A
/// shared key opens the bundles of a node that wraps no key.
#[derive(Debug)]
pub struct ConfidentialityKey(ContextKey);

impl ConfidentialityKey {
	/// A key of 16 or 32 octets, for AES-128-GCM or AES-256-GCM, which verifies
	/// and opens alone.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyLength`] -- `octets` have another length.
	pub fn shared(octets: impl AsRef<[u8]>) -> Result<Self, SecurityRefusal> {
		let octets = octets.as_ref();
		gcm::Variant::of_key(octets.len())?;
		Ok(Self(ContextKey::shared(octets)))
	}

	/// A key of 16, 24, or 32 octets that wraps a fresh AES key for each
	/// operation. A key of 32 octets gives AES-256-GCM, and a shorter one gives
	/// AES-128-GCM.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyLength`] -- `octets` have another length.
	pub fn wrapping(octets: impl AsRef<[u8]>) -> Result<Self, SecurityRefusal> {
		ContextKey::wrapping(octets.as_ref()).map(Self)
	}

	/// A wrapping key that `provider` keeps, such as the key of a hardware
	/// security module (HSM). The provider wraps with AES key wrap, whose key
	/// has 16, 24, or 32 octets.
	///
	/// - The key of each operation is still in the memory of this node, which runs the operation.
	/// - An unwrap that fails with
	///   [`IntegrityCheckFailed`](aes_kw::Error::IntegrityCheckFailed) says that
	///   the wrapped key is false, and gives [`SecurityRefusal::FailedCheck`].
	/// - Each other error of `provider` is an outage, and gives [`SecurityRefusal::KeyProvider`].
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::KeyAlgorithm`] -- `provider` wraps with another algorithm.
	pub fn wrapping_with_provider(provider: impl EncryptingKeyProvider + 'static) -> Result<Self, SecurityRefusal> {
		ContextKey::wrapping_with_provider(provider).map(Self)
	}

	/// Lends a fresh AES key and its wrapped form to `run`, as
	/// [`ContextKey::with_new_key`] does. A shared key gives none, so no
	/// initialization vector repeats under one key.
	pub(super) async fn with_fresh_key<T>(
		&self,
		fresh_len: impl FnOnce(usize) -> usize,
		rng: Option<&mut (dyn CryptoRngCore + Send)>,
		run: impl FnOnce(&[u8], &[u8]) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		let run = |key: &[u8], wrapped: Option<&[u8]>| run(key, wrapped.ok_or(SecurityRefusal::UnknownKey)?);
		self.0.with_new_key(fresh_len, rng, run).await
	}

	/// See [`ContextKey::with_content_key`].
	pub(super) async fn with_content_key<T>(
		&self,
		wrapped: Option<&[u8]>,
		len: usize,
		run: impl FnOnce(&[u8]) -> Result<T, SecurityRefusal>,
	) -> Result<T, SecurityRefusal> {
		self.0.with_content_key(wrapped, len, run).await
	}
}

/// Finds the keys of the contexts of RFC 9173.
///
/// The key is the one proof of the security source, because no tag covers the
/// name of that node. An implementation therefore gives two nodes two keys, and
/// two contexts or two algorithms two keys (RFC 9173 §6.2).
pub trait ContextKeys: Send + Sync {
	/// The key that authenticates the operations that `source` adds to a bundle
	/// for `destination`.
	fn integrity_key(&self, source: &NodeId, destination: &EndpointId) -> Option<Arc<IntegrityKey>>;

	/// The key that encrypts the targets of the operations that `source` adds
	/// to a bundle for `destination`.
	fn confidentiality_key(&self, source: &NodeId, destination: &EndpointId) -> Option<Arc<ConfidentialityKey>>;
}

/// The destinations that a key of a [`KeyRing`] is for.
///
/// A node that holds a key can forge what the source of the key sends to each
/// other destination of the key. Destinations that do not trust each other
/// therefore need one key each.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Destinations {
	/// Each destination that has no key of its own.
	Each,
	/// The endpoints of one node.
	One(NodeId),
}

/// The node that a key belongs to, and the destinations that it is for.
type Route = (NodeId, Destinations);

/// The keys of the nodes that this node exchanges bundles with, its own keys
/// included.
///
/// - A bundle that is on its way when its key is replaced fails its check on arrival.
/// - A clone shares the keys, so a node changes one key of a clone and needs
///   the octets of no other key.
/// - The ring compares the keys of two providers by their identifiers. It
///   cannot compare the key of a provider with a key in memory, so the operator
///   keeps those two apart.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::{Destinations, IntegrityKey, KeyRing, SecurityRefusal};
///
/// let mut keys = KeyRing::default();
/// keys.add_integrity_key("ipn:10.0".parse()?, Destinations::Each, IntegrityKey::shared([0x01; 48])?)?;
///
/// // A key that two nodes share does not say which one of them signed.
/// let refused = keys.add_integrity_key("ipn:20.0".parse()?, Destinations::Each, IntegrityKey::shared([0x01; 48])?);
/// assert_eq!(refused, Err(SecurityRefusal::SharedKey));
/// # Ok::<(), SecurityRefusal>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct KeyRing {
	integrity: BTreeMap<Route, Arc<IntegrityKey>>,
	confidentiality: BTreeMap<Route, Arc<ConfidentialityKey>>,
}

impl KeyRing {
	/// Adds the key that authenticates the operations of the node `source` on
	/// the bundles to `destinations`, in place of the one for the same nodes.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::SharedKey`] -- the ring has the same key for another node, context, or algorithm.
	pub fn add_integrity_key(
		&mut self,
		source: NodeId,
		destinations: Destinations,
		key: IntegrityKey,
	) -> Result<(), SecurityRefusal> {
		let mut of_context = self.integrity.iter();
		let conflicts = of_context.any(|((node, _), other)| other.0.conflicts_with(&key.0, *node == source));
		let is_of_other_context = self.confidentiality.values().any(|other| other.0.equals(&key.0));
		if conflicts || is_of_other_context {
			return Err(SecurityRefusal::SharedKey);
		}

		self.integrity.insert((source, destinations), Arc::new(key));
		Ok(())
	}

	/// Adds the key that encrypts the targets of the operations of the node
	/// `source` in the bundles to `destinations`, in place of the one for the
	/// same nodes.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::SharedKey`] -- the ring has the same key for another node, context, or algorithm.
	pub fn add_confidentiality_key(
		&mut self,
		source: NodeId,
		destinations: Destinations,
		key: ConfidentialityKey,
	) -> Result<(), SecurityRefusal> {
		let mut of_context = self.confidentiality.iter();
		let conflicts = of_context.any(|((node, _), other)| other.0.conflicts_with(&key.0, *node == source));
		let is_of_other_context = self.integrity.values().any(|other| other.0.equals(&key.0));
		if conflicts || is_of_other_context {
			return Err(SecurityRefusal::SharedKey);
		}

		self.confidentiality.insert((source, destinations), Arc::new(key));
		Ok(())
	}

	/// Removes each key of the node `source`, of both contexts, and tells
	/// whether the ring had one.
	///
	/// The operations of that node then prove nothing to a context with this
	/// ring. To bar a node, the operator does the rest:
	///
	/// - Take the keys out of the ring of each policy in use, and give each new
	///   ring to both contexts of its policy. A context with an earlier clone
	///   still takes the operations.
	/// - Replace each key of another node that the barred one also holds, such
	///   as a key for [`Destinations::Each`].
	/// - Take the certificate of the node out of the trust of each policy that checks signed frames.
	/// - Admit each stored bundle again, because an [`Admitted`] bundle keeps its proofs.
	///
	/// [`Admitted`]: crate::bundle::security::Admitted
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::bundle::security::{
	///     BcbAesGcm, BibHmacSha2, ContextKeys, Demand, Destinations, IntegrityKey, KeyRing, RulePolicy,
	///     SecurityRefusal,
	/// };
	/// use tightbeam::bundle::NodeId;
	///
	/// let station: NodeId = "ipn:10.0".parse()?;
	///
	/// let mut keys = KeyRing::default();
	/// keys.add_integrity_key(station.clone(), Destinations::Each, IntegrityKey::shared([0x42; 48])?)?;
	///
	/// let mut next = keys.clone();
	/// assert!(next.remove_source(&station));
	///
	/// let next: Arc<dyn ContextKeys> = Arc::new(next);
	/// let policy = RulePolicy::new()
	///     .with_demand(Demand::integrity())
	///     .with_integrity_context(BibHmacSha2::new(Arc::clone(&next)))
	///     .with_confidentiality_context(BcbAesGcm::new(next));
	/// # Ok::<(), SecurityRefusal>(())
	/// ```
	pub fn remove_source(&mut self, source: &NodeId) -> bool {
		let count = self.integrity.len().saturating_add(self.confidentiality.len());
		self.integrity.retain(|(node, _), _| node != source);
		self.confidentiality.retain(|(node, _), _| node != source);
		self.integrity.len().saturating_add(self.confidentiality.len()) != count
	}

	/// The key of `source` for `destination`, or else for each destination.
	fn find<K>(keys: &BTreeMap<Route, Arc<K>>, source: &NodeId, destination: &EndpointId) -> Option<Arc<K>> {
		let key_for = |destinations| keys.get(&(source.clone(), destinations));
		let for_one = destination.node().and_then(|node| key_for(Destinations::One(node)));
		for_one.or_else(|| key_for(Destinations::Each)).cloned()
	}
}

impl ContextKeys for KeyRing {
	fn integrity_key(&self, source: &NodeId, destination: &EndpointId) -> Option<Arc<IntegrityKey>> {
		Self::find(&self.integrity, source, destination)
	}

	fn confidentiality_key(&self, source: &NodeId, destination: &EndpointId) -> Option<Arc<ConfidentialityKey>> {
		Self::find(&self.confidentiality, source, destination)
	}
}

#[cfg(test)]
mod tests {
	use core::sync::atomic::Ordering;

	use super::*;
	use crate::bundle::fixtures::{endpoint, node};
	use crate::bundle::security::fixtures::{KeyModule, MODULE_KEY};
	use crate::crypto::key::KeyError;
	use crate::oids::{AES_128_WRAP, AES_192_WRAP, AES_256_GCM, AES_256_WRAP};
	use crate::tb_cases;

	/// One key of either context, by its length.
	type MakeKey = fn(&[u8]) -> Option<SecurityRefusal>;

	fn shared_integrity(octets: &[u8]) -> Option<SecurityRefusal> {
		IntegrityKey::shared(octets).err()
	}

	fn wrapping_integrity(octets: &[u8]) -> Option<SecurityRefusal> {
		IntegrityKey::wrapping(octets).err()
	}

	fn shared_confidentiality(octets: &[u8]) -> Option<SecurityRefusal> {
		ConfidentialityKey::shared(octets).err()
	}

	fn wrapping_confidentiality(octets: &[u8]) -> Option<SecurityRefusal> {
		ConfidentialityKey::wrapping(octets).err()
	}

	tb_cases! {
		fn a_key_has_the_lengths_of_its_use((make, lengths): (MakeKey, &[usize])) {
			let accepted: Vec<usize> = (0..=130).filter(|len| make(&vec![0x42; *len]).is_none()).collect();
			assert_eq!(accepted, lengths);
			assert_eq!(make(&[0x42; 33]), Some(SecurityRefusal::KeyLength(33)));
		}
		cases {
			to_sign => (shared_integrity, &[32, 48, 64]),
			to_wrap_an_hmac_key => (wrapping_integrity, &[16, 24, 32]),
			to_encrypt => (shared_confidentiality, &[16, 32]),
			to_wrap_an_aes_key => (wrapping_confidentiality, &[16, 24, 32]),
		}
	}

	const ONE: [u8; 32] = [0x01; 32];
	const TWO: [u8; 32] = [0x02; 32];

	/// Adds the integrity key `first` for `ipn:1.0`, and then `second` for the
	/// node `uri`.
	fn add_integrity_keys(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(first)?)?;
		keys.add_integrity_key(node(uri), Destinations::One(node("ipn:9.0")), IntegrityKey::shared(second)?)
	}

	/// Adds the integrity key `first` for `ipn:1.0`, and then the wrapping key
	/// `second` for the node `uri`.
	fn add_integrity_then_wrapping(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(first)?)?;
		keys.add_integrity_key(node(uri), Destinations::One(node("ipn:9.0")), IntegrityKey::wrapping(second)?)
	}

	/// Adds the confidentiality key `first` for `ipn:1.0`, and then `second`
	/// for the node `uri`.
	fn add_confidentiality_keys(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared(first)?)?;
		keys.add_confidentiality_key(
			node(uri),
			Destinations::One(node("ipn:9.0")),
			ConfidentialityKey::shared(second)?,
		)
	}

	/// Adds the confidentiality key `first` for `ipn:1.0`, and then the
	/// wrapping key `second` for the node `uri`.
	fn add_confidentiality_then_wrapping(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared(first)?)?;
		keys.add_confidentiality_key(
			node(uri),
			Destinations::One(node("ipn:9.0")),
			ConfidentialityKey::wrapping(second)?,
		)
	}

	/// Adds the integrity key `first` for `ipn:1.0`, and then the
	/// confidentiality key `second` for the node `uri`.
	fn add_integrity_then_confidentiality(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(first)?)?;
		keys.add_confidentiality_key(node(uri), Destinations::Each, ConfidentialityKey::shared(second)?)
	}

	/// Adds the confidentiality key `first` for `ipn:1.0`, and then the
	/// integrity key `second` for the node `uri`.
	fn add_confidentiality_then_integrity(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared(first)?)?;
		keys.add_integrity_key(node(uri), Destinations::Each, IntegrityKey::shared(second)?)
	}

	/// Adds the wrapping key `first` for `ipn:1.0`, and then the wrapping key
	/// `second` of the same context for the node `uri`.
	fn add_wrapping_keys(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::wrapping(first)?)?;
		keys.add_confidentiality_key(
			node(uri),
			Destinations::One(node("ipn:9.0")),
			ConfidentialityKey::wrapping(second)?,
		)
	}

	/// Adds the integrity key `first` for `ipn:1.0`, and then the wrapping key
	/// `second` of the other context for the node `uri`.
	fn add_integrity_then_wrapping_of_another(
		first: [u8; 32],
		second: [u8; 32],
		uri: &str,
	) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(first)?)?;
		keys.add_confidentiality_key(node(uri), Destinations::Each, ConfidentialityKey::wrapping(second)?)
	}

	/// Adds the wrapping key `first` for `ipn:1.0`, and then the integrity key
	/// `second` for the node `uri`.
	fn add_wrapping_then_integrity(first: [u8; 32], second: [u8; 32], uri: &str) -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::wrapping(first)?)?;
		keys.add_integrity_key(node(uri), Destinations::Each, IntegrityKey::shared(second)?)
	}

	type AddKeys = fn([u8; 32], [u8; 32], &str) -> Result<(), SecurityRefusal>;

	// Each row says whether one node can have the same key again.
	tb_cases! {
		fn a_key_belongs_to_one_node_and_one_algorithm((add, again): (AddKeys, Result<(), SecurityRefusal>)) {
			assert_eq!(add(ONE, ONE, "ipn:2.0"), Err(SecurityRefusal::SharedKey));
			assert_eq!(add(ONE, ONE, "ipn:1.0"), again);
			assert_eq!(add(ONE, TWO, "ipn:2.0"), Ok(()));
		}
		cases {
			of_integrity => (add_integrity_keys, Ok(())),
			of_integrity_and_then_a_wrap => (add_integrity_then_wrapping, Err(SecurityRefusal::SharedKey)),
			of_confidentiality => (add_confidentiality_keys, Ok(())),
			of_confidentiality_and_then_a_wrap => (
				add_confidentiality_then_wrapping,
				Err(SecurityRefusal::SharedKey),
			),
			of_a_wrap => (add_wrapping_keys, Ok(())),
			of_integrity_and_then_a_wrap_of_the_other_context => (
				add_integrity_then_wrapping_of_another,
				Err(SecurityRefusal::SharedKey),
			),
			of_a_wrap_and_then_integrity => (add_wrapping_then_integrity, Err(SecurityRefusal::SharedKey)),
			of_integrity_and_then_confidentiality => (
				add_integrity_then_confidentiality,
				Err(SecurityRefusal::SharedKey),
			),
			of_confidentiality_and_then_integrity => (
				add_confidentiality_then_integrity,
				Err(SecurityRefusal::SharedKey),
			),
		}
	}

	#[test]
	fn a_refused_key_leaves_the_ring_as_it_was() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(ONE)?)?;

		let refused = keys.add_integrity_key(node("ipn:2.0"), Destinations::Each, IntegrityKey::shared(ONE)?);
		assert_eq!(refused, Err(SecurityRefusal::SharedKey));
		assert!(keys.integrity_key(&node("ipn:2.0"), &endpoint("ipn:9.1")).is_none());

		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared(ONE)?)?;

		let refused =
			keys.add_confidentiality_key(node("ipn:2.0"), Destinations::Each, ConfidentialityKey::shared(ONE)?);
		assert_eq!(refused, Err(SecurityRefusal::SharedKey));
		assert!(keys.confidentiality_key(&node("ipn:2.0"), &endpoint("ipn:9.1")).is_none());
		Ok(())
	}

	/// The first octet of a key.
	fn first_octet(key: &ContextKey) -> Option<u8> {
		key.octets()?.with(|octets| octets.first().copied())
	}

	// The ring has a key of `ipn:1.0` for each destination, and one for
	// `ipn:9.0`.
	tb_cases! {
		fn a_ring_finds_the_key_of_a_route(
			(source, destination, octet): (&str, &str, Option<u8>)
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared([0x01; 32])?)?;
			keys.add_integrity_key(node("ipn:1.0"), Destinations::One(node("ipn:9.0")), IntegrityKey::shared([0x02; 32])?)?;
			keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared([0x11; 32])?)?;
			keys.add_confidentiality_key(
				node("ipn:1.0"),
				Destinations::One(node("ipn:9.0")),
				ConfidentialityKey::shared([0x12; 32])?,
			)?;

			let (source, destination) = (node(source), endpoint(destination));
			let integrity = keys.integrity_key(&source, &destination);
			let confidentiality = keys.confidentiality_key(&source, &destination);
			assert_eq!(integrity.and_then(|key| first_octet(&key.0)), octet);
			assert_eq!(
				confidentiality.and_then(|key| first_octet(&key.0)),
				octet.map(|octet| octet + 0x10)
			);
			Ok(())
		}
		cases {
			with_a_key_of_its_own => ("ipn:1.0", "ipn:9.1", Some(0x02)),
			with_the_key_of_each_destination => ("ipn:1.0", "ipn:8.1", Some(0x01)),
			to_a_group => ("ipn:1.0", "dtn://n1/~all", Some(0x01)),
			of_an_unknown_node => ("ipn:9.0", "ipn:1.1", None),
		}
	}

	#[test]
	fn a_key_for_one_destination_serves_no_other() -> Result<(), SecurityRefusal> {
		let (source, destination) = (node("ipn:1.0"), node("ipn:9.0"));
		let mut keys = KeyRing::default();
		keys.add_integrity_key(
			source.clone(),
			Destinations::One(destination.clone()),
			IntegrityKey::shared(ONE)?,
		)?;
		keys.add_confidentiality_key(source.clone(), Destinations::One(destination), ConfidentialityKey::shared(TWO)?)?;
		assert!(keys.integrity_key(&source, &endpoint("ipn:8.1")).is_none());
		assert!(keys.confidentiality_key(&source, &endpoint("ipn:8.1")).is_none());
		Ok(())
	}

	#[test]
	fn a_key_for_the_same_route_replaces_the_first() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared([0x01; 32])?)?;
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared([0x02; 32])?)?;
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared([0x11; 32])?)?;
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared([0x12; 32])?)?;

		let integrity = keys.integrity_key(&node("ipn:1.0"), &endpoint("ipn:9.1"));
		let confidentiality = keys.confidentiality_key(&node("ipn:1.0"), &endpoint("ipn:9.1"));
		assert_eq!(integrity.and_then(|key| first_octet(&key.0)), Some(0x02));
		assert_eq!(confidentiality.and_then(|key| first_octet(&key.0)), Some(0x12));
		Ok(())
	}

	#[test]
	fn a_removed_source_has_no_key() -> Result<(), SecurityRefusal> {
		let (barred, other) = (node("ipn:1.0"), node("ipn:2.0"));
		let mut keys = KeyRing::default();
		keys.add_integrity_key(barred.clone(), Destinations::Each, IntegrityKey::shared([0x01; 32])?)?;
		keys.add_integrity_key(
			barred.clone(),
			Destinations::One(node("ipn:9.0")),
			IntegrityKey::shared([0x02; 32])?,
		)?;
		keys.add_integrity_key(other.clone(), Destinations::Each, IntegrityKey::shared([0x03; 32])?)?;
		keys.add_confidentiality_key(barred.clone(), Destinations::Each, ConfidentialityKey::shared([0x11; 32])?)?;
		keys.add_confidentiality_key(
			barred.clone(),
			Destinations::One(node("ipn:9.0")),
			ConfidentialityKey::shared([0x12; 32])?,
		)?;
		keys.add_confidentiality_key(other.clone(), Destinations::Each, ConfidentialityKey::shared([0x13; 32])?)?;
		assert!(keys.remove_source(&barred));
		assert!(!keys.remove_source(&barred));
		assert!(keys.integrity_key(&barred, &endpoint("ipn:9.1")).is_none());
		assert!(keys.integrity_key(&barred, &endpoint("ipn:8.1")).is_none());
		assert!(keys.confidentiality_key(&barred, &endpoint("ipn:9.1")).is_none());
		assert!(keys.confidentiality_key(&barred, &endpoint("ipn:8.1")).is_none());
		assert!(keys.integrity_key(&other, &endpoint("ipn:9.1")).is_some());
		assert!(keys.confidentiality_key(&other, &endpoint("ipn:9.1")).is_some());
		Ok(())
	}

	#[test]
	fn a_source_with_a_key_of_one_context_is_removed() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, ConfidentialityKey::shared(ONE)?)?;
		assert!(keys.remove_source(&node("ipn:1.0")));
		Ok(())
	}

	#[test]
	fn a_clone_takes_a_new_key_and_keeps_the_others() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared(ONE)?)?;

		let mut next = keys.clone();
		next.add_integrity_key(node("ipn:2.0"), Destinations::Each, IntegrityKey::shared(TWO)?)?;

		let find = |keys: &KeyRing, uri| keys.integrity_key(&node(uri), &endpoint("ipn:9.1"));
		assert!(find(&next, "ipn:1.0").is_some());
		assert!(find(&next, "ipn:2.0").is_some());
		assert!(find(&keys, "ipn:2.0").is_none());
		Ok(())
	}

	#[test]
	fn the_debug_text_shows_no_key() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		keys.add_integrity_key(node("ipn:1.0"), Destinations::Each, IntegrityKey::shared([0xab; 32])?)?;

		let text = format!("{keys:?}");
		assert!(text.contains("REDACTED"));
		assert!(!text.contains("171"));
		Ok(())
	}

	/// Lends the content key of `len` octets out of `wrapped` to a copy.
	async fn content_key(key: &ContextKey, wrapped: Option<&[u8]>, len: usize) -> Result<Vec<u8>, SecurityRefusal> {
		key.with_content_key(wrapped, len, |key| Ok(key.to_vec())).await
	}

	/// A new key of 48 octets, and its wrapped form.
	async fn new_key(key: &ContextKey) -> Result<(Vec<u8>, Option<Vec<u8>>), SecurityRefusal> {
		let copy = |key: &[u8], wrapped: Option<&[u8]>| Ok((key.to_vec(), wrapped.map(<[u8]>::to_vec)));
		key.with_new_key(|_| 48, None, copy).await
	}

	tb_cases! {
		async fn a_wrapping_key_gives_the_key_that_it_wrapped(kek_len: usize) -> Result<(), SecurityRefusal> {
			let key = ContextKey::wrapping(&vec![0x42; kek_len])?;
			let (fresh, wrapped) = new_key(&key).await?;
			let mut wrapped = wrapped.ok_or(SecurityRefusal::UnknownKey)?;
			assert_eq!(content_key(&key, Some(&wrapped), 48).await?, fresh);
			assert_eq!(content_key(&key, Some(&wrapped), 32).await, Err(SecurityRefusal::InvalidOperation));

			wrapped[0] ^= 1;
			assert_eq!(content_key(&key, Some(&wrapped), 48).await, Err(SecurityRefusal::FailedCheck));
			Ok(())
		}
		cases {
			of_16_octets => 16,
			of_24_octets => 24,
			of_32_octets => 32,
		}
	}

	fn in_memory() -> Result<ContextKey, SecurityRefusal> {
		ContextKey::wrapping(&MODULE_KEY)
	}

	fn in_a_module() -> Result<ContextKey, SecurityRefusal> {
		ContextKey::wrapping_with_provider(KeyModule::default())
	}

	type MakeWrapping = fn() -> Result<ContextKey, SecurityRefusal>;

	// Both keys have the same octets.
	tb_cases! {
		async fn a_provider_wraps_as_a_key_in_memory_does(
			(wrapping, unwrapping): (MakeWrapping, MakeWrapping)
		) -> Result<(), SecurityRefusal> {
			let (fresh, wrapped) = new_key(&wrapping()?).await?;
			assert_eq!(content_key(&unwrapping()?, wrapped.as_deref(), 48).await?, fresh);
			Ok(())
		}
		cases {
			from_the_provider => (in_a_module, in_memory),
			to_the_provider => (in_memory, in_a_module),
		}
	}

	#[tokio::test]
	async fn a_provider_checks_the_wrapped_key() -> Result<(), SecurityRefusal> {
		let refused = content_key(&in_a_module()?, Some(&[0; 40]), 32).await;
		assert_eq!(refused, Err(SecurityRefusal::FailedCheck));
		Ok(())
	}

	/// The length says that no unwrap can succeed.
	#[tokio::test]
	async fn a_wrapped_key_of_another_length_reaches_no_provider() -> Result<(), SecurityRefusal> {
		let module = Arc::new(KeyModule::default());
		let key = ContextKey::wrapping_with_provider(Arc::clone(&module))?;
		let refused = content_key(&key, Some(&[0; 48]), 32).await;
		assert_eq!(refused, Err(SecurityRefusal::InvalidOperation));
		assert_eq!(module.uses.load(Ordering::Relaxed), 0);
		Ok(())
	}

	// An outage says nothing about the bundle, so it is no failed check.
	tb_cases! {
		async fn a_provider_that_gives_no_answer_has_its_own_refusal(outage: fn() -> KeyError) -> Result<(), SecurityRefusal> {
			let key = ContextKey::wrapping_with_provider(KeyModule { outage: Some(outage), ..KeyModule::default() })?;
			assert_eq!(new_key(&key).await, Err(SecurityRefusal::KeyProvider));
			assert_eq!(content_key(&key, Some(&[0; 40]), 32).await, Err(SecurityRefusal::KeyProvider));
			Ok(())
		}
		cases {
			with_another_error_of_the_unwrap => KeyModule::no_answer,
			with_an_error_of_its_own => || KeyError::SpkiError(crate::spki::Error::KeyMalformed),
			with_a_key_of_another_length => || KeyError::WrapLength((32, 16).into()),
		}
	}

	/// The length of the fresh key that a provider of `algorithm` wraps, for a
	/// fresh key as long as the wrapping key.
	fn key_len_under(algorithm: ObjectIdentifier) -> Result<usize, SecurityRefusal> {
		let provider = KeyModule { algorithm, ..KeyModule::default() };
		match ContextKey::wrapping_with_provider(provider)? {
			ContextKey::Wrapping(kek) => Ok(kek.wrap.key_len()),
			ContextKey::Shared(_) => Err(SecurityRefusal::UnknownKey),
		}
	}

	tb_cases! {
		fn the_algorithm_of_a_provider_gives_the_length_of_its_key(
			(algorithm, len): (ObjectIdentifier, Result<usize, SecurityRefusal>)
		) {
			assert_eq!(key_len_under(algorithm), len);
		}
		cases {
			of_aes_128_key_wrap => (AES_128_WRAP, Ok(16)),
			of_aes_192_key_wrap => (AES_192_WRAP, Ok(24)),
			of_aes_256_key_wrap => (AES_256_WRAP, Ok(32)),
			and_refuses_another_algorithm => (AES_256_GCM, Err(SecurityRefusal::KeyAlgorithm)),
		}
	}

	/// The key of a module with `identifier`.
	fn key_with(identifier: &'static [u8]) -> Result<ConfidentialityKey, SecurityRefusal> {
		ConfidentialityKey::wrapping_with_provider(KeyModule { identifier, ..KeyModule::default() })
	}

	// `ipn:1.0` has the key `one` of a provider.
	tb_cases! {
		fn a_key_of_a_provider_belongs_to_one_node(
			(uri, key, added): (&str, Result<ConfidentialityKey, SecurityRefusal>, Result<(), SecurityRefusal>)
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			keys.add_confidentiality_key(node("ipn:1.0"), Destinations::Each, key_with(b"one")?)?;
			assert_eq!(keys.add_confidentiality_key(node(uri), Destinations::Each, key?), added);
			Ok(())
		}
		cases {
			and_not_to_another_one => ("ipn:2.0", key_with(b"one"), Err(SecurityRefusal::SharedKey)),
			and_can_replace_itself => ("ipn:1.0", key_with(b"one"), Ok(())),
			beside_another_key_of_a_provider => ("ipn:2.0", key_with(b"two"), Ok(())),
			beside_a_key_in_memory => ("ipn:2.0", ConfidentialityKey::wrapping(MODULE_KEY), Ok(())),
		}
	}

	/// Adds the key of one module for the node `uri`.
	type AddModule = fn(&mut KeyRing, &str) -> Result<(), SecurityRefusal>;

	fn module_that_signs(keys: &mut KeyRing, uri: &str) -> Result<(), SecurityRefusal> {
		let key = IntegrityKey::wrapping_with_provider(KeyModule::default())?;
		keys.add_integrity_key(node(uri), Destinations::Each, key)
	}

	fn module_that_encrypts(keys: &mut KeyRing, uri: &str) -> Result<(), SecurityRefusal> {
		let key = ConfidentialityKey::wrapping_with_provider(KeyModule::default())?;
		keys.add_confidentiality_key(node(uri), Destinations::Each, key)
	}

	// Each row says whether one node can have the key of the module again.
	tb_cases! {
		fn a_key_of_a_provider_belongs_to_one_context(
			(first, second, again): (AddModule, AddModule, Result<(), SecurityRefusal>)
		) -> Result<(), SecurityRefusal> {
			let mut keys = KeyRing::default();
			first(&mut keys, "ipn:1.0")?;
			assert_eq!(second(&mut keys, "ipn:2.0"), Err(SecurityRefusal::SharedKey));
			assert_eq!(second(&mut keys, "ipn:1.0"), again);
			Ok(())
		}
		cases {
			of_integrity => (module_that_signs, module_that_signs, Ok(())),
			of_integrity_and_then_confidentiality => (
				module_that_signs,
				module_that_encrypts,
				Err(SecurityRefusal::SharedKey),
			),
			of_confidentiality_and_then_integrity => (
				module_that_encrypts,
				module_that_signs,
				Err(SecurityRefusal::SharedKey),
			),
		}
	}

	#[tokio::test]
	async fn a_key_serves_its_own_use_alone() -> Result<(), SecurityRefusal> {
		let wrapping = ContextKey::wrapping(&ONE)?;
		let shared = ContextKey::shared(&ONE);
		assert_eq!(content_key(&wrapping, None, 32).await, Err(SecurityRefusal::FailedCheck));
		assert_eq!(
			content_key(&shared, Some(&[0; 40]), 32).await,
			Err(SecurityRefusal::FailedCheck)
		);
		assert_eq!(content_key(&shared, None, 48).await, Err(SecurityRefusal::FailedCheck));
		assert_eq!(content_key(&shared, None, 32).await?, ONE);
		Ok(())
	}

	// An unwrap of other octets fails its check, and a shared key takes no
	// wrapped key. The refusal therefore shows that the length alone decides,
	// for each kind of key.
	tb_cases! {
		async fn a_wrapped_key_has_the_length_of_its_use(octets: &[u8]) -> Result<(), SecurityRefusal> {
			let (wrapping, shared) = (ContextKey::wrapping(&ONE)?, ContextKey::shared(&ONE));
			assert_eq!(content_key(&wrapping, Some(octets), 32).await, Err(SecurityRefusal::InvalidOperation));
			assert_eq!(content_key(&shared, Some(octets), 32).await, Err(SecurityRefusal::InvalidOperation));
			assert_eq!(content_key(&wrapping, Some(&[0; 40]), 32).await, Err(SecurityRefusal::FailedCheck));
			Ok(())
		}
		cases {
			and_not_part_of_a_block => &[0; 23],
			and_no_block_less => &[0; 32],
			and_no_block_more => &[0; 48],
		}
	}
}
