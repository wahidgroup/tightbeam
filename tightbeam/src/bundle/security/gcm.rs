//! The security context BCB-AES-GCM (RFC 9173 §4).
//!
//! # Sources
//!
//! - RFC 9173 §4: <https://datatracker.ietf.org/doc/html/rfc9173#section-4>
//! - NIST SP 800-38D §6.4 and §7, the GHASH function and the tag:
//!   <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf>

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, sync::Arc};
#[cfg(feature = "std")]
use std::sync::Arc;

use core::fmt;

use crate::bundle::security::scope_flags::{Once, ScopeFlags};
use crate::bundle::security::{
	ConfidentialityContext, ConfidentialityKey, ContextId, ContextKeys, Coverage, Protection, SecurityOperation,
	SecurityRefusal, SecurityScope, SecurityValue,
};
use crate::crypto::aead::aes::cipher::{BlockCipher, BlockEncrypt, BlockSizeUser};
use crate::crypto::aead::aes::{Aes128, Aes256};
use crate::crypto::aead::ghash::universal_hash::UniversalHash;
use crate::crypto::aead::ghash::GHash;
use crate::crypto::aead::{AeadInPlace, AesGcm, KeyInit, Nonce, Tag};
use crate::crypto::common::generic_array::{ArrayLength, GenericArray};
use crate::crypto::common::typenum::consts::{U10, U11, U12, U13, U14, U15, U16, U8, U9};
use crate::crypto::common::typenum::Unsigned;
use crate::crypto::common::KeySizeUser;
use crate::crypto::subtle::ConstantTimeEq;
use crate::marker::MaybeSendFuture;
use crate::random::{generate_random_bytes, CryptoRngCore};
use crate::zeroize::Zeroize;

/// The parameter that holds the initialization vector.
const IV: u64 = 1;

/// The parameter that names the length of the AES key.
const VARIANT: u64 = 2;

/// The parameter that holds the wrapped key.
const WRAPPED_KEY: u64 = 3;

/// The parameter that holds the scope flags.
const SCOPE_FLAGS: u64 = 4;

/// The result that holds the tag.
const TAG: u64 = 1;

/// The length in octets of a tag (RFC 9173 §4.4.1).
const TAG_LEN: usize = 16;

/// The length in octets of the initialization vector that this context writes.
const IV_LEN: usize = 12;

/// AES-GCM under one key and one initialization vector.
trait Gcm {
	/// Encrypts `data` in place, and returns the tag.
	fn encrypt(&self, covered: &[u8], data: &mut [u8]) -> Result<Block, SecurityRefusal>;

	/// Checks `tag` over `ciphertext`, which stays as it is.
	fn verify(&self, covered: &[u8], ciphertext: &[u8], tag: &[u8]) -> Result<(), SecurityRefusal>;

	/// Decrypts `ciphertext` in place, once `tag` matches.
	fn decrypt(&self, covered: &[u8], ciphertext: &mut [u8], tag: &[u8]) -> Result<(), SecurityRefusal>;
}

/// A block of AES, which is also the form of a tag.
type Block = GenericArray<u8, U16>;

/// The cipher `A` in GCM with an initialization vector of `N` octets.
struct Sealer<A: AesCipher, N: ArrayLength<u8>> {
	cipher: AesGcm<A, N>,
	/// GHASH under the key of the cipher.
	hash: GHash,
	iv: Nonce<AesGcm<A, N>>,
}

/// Makes a cipher under a key and an initialization vector.
type NewCipher = fn(&[u8], &[u8]) -> Result<Box<dyn Gcm>, SecurityRefusal>;

/// AES with one length of key.
trait AesCipher: BlockCipher + BlockEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit {}

impl<A: BlockCipher + BlockEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit> AesCipher for A {}

impl<A: AesCipher, N: ArrayLength<u8>> Sealer<A, N> {
	/// The cipher under `key`. `iv` has `N` octets.
	fn new(key: &[u8], iv: &[u8]) -> Result<Self, SecurityRefusal> {
		let aes = A::new_from_slice(key).map_err(|_| SecurityRefusal::InvalidOperation)?;
		let iv = Nonce::<AesGcm<A, N>>::from_exact_iter(iv.iter().copied());
		let iv = iv.ok_or(SecurityRefusal::InvalidOperation)?;

		// The key of GHASH is the encryption of a block of zeros.
		let mut hash_key = Block::default();
		aes.encrypt_block(&mut hash_key);
		let hash = GHash::new(&hash_key);
		hash_key.zeroize();

		Ok(Self { cipher: AesGcm::from(aes), hash, iv })
	}
}

impl<A: AesCipher + 'static, N: ArrayLength<u8> + 'static> Sealer<A, N> {
	/// See [`Self::new`].
	fn boxed(key: &[u8], iv: &[u8]) -> Result<Box<dyn Gcm>, SecurityRefusal> {
		Ok(Box::new(Self::new(key, iv)?))
	}
}

impl<A: AesCipher, N: ArrayLength<u8>> Gcm for Sealer<A, N> {
	fn encrypt(&self, covered: &[u8], data: &mut [u8]) -> Result<Block, SecurityRefusal> {
		let tag = self.cipher.encrypt_in_place_detached(&self.iv, covered, data);
		tag.map_err(|_| SecurityRefusal::TooLong)
	}

	fn verify(&self, covered: &[u8], ciphertext: &[u8], tag: &[u8]) -> Result<(), SecurityRefusal> {
		// The tag of no data is the encrypted counter block, which masks the
		// GHASH value of each other tag.
		let mut mask = self.encrypt(&[], &mut [])?;

		let bits = |octets: &[u8]| (octets.len() as u64).saturating_mul(8).to_be_bytes();
		let [a, b, c, d, e, f, g, h] = bits(covered);
		let [i, j, k, l, m, n, o, p] = bits(ciphertext);
		let lengths = Block::from([a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p]);

		let mut hash = self.hash.clone();
		hash.update_padded(covered);
		hash.update_padded(ciphertext);
		hash.update(&[lengths]);

		let mut expected = hash.finalize();
		expected.iter_mut().zip(&mask).for_each(|(octet, mask)| *octet ^= mask);
		let matches = bool::from(expected.as_slice().ct_eq(tag));
		expected.zeroize();
		mask.zeroize();
		if !matches {
			return Err(SecurityRefusal::FailedCheck);
		}

		Ok(())
	}

	fn decrypt(&self, covered: &[u8], ciphertext: &mut [u8], tag: &[u8]) -> Result<(), SecurityRefusal> {
		let tag = Tag::<AesGcm<A, N>>::from_exact_iter(tag.iter().copied());
		let tag = tag.ok_or(SecurityRefusal::InvalidOperation)?;
		let opened = self.cipher.decrypt_in_place_detached(&self.iv, covered, ciphertext, &tag);
		opened.map_err(|_| SecurityRefusal::FailedCheck)
	}
}

/// The length of the AES key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Variant {
	Aes128,
	#[default]
	Aes256,
}

impl Variant {
	const ALL: [Self; 2] = [Self::Aes128, Self::Aes256];

	fn read(value: SecurityValue<'_>) -> Result<Self, SecurityRefusal> {
		match value {
			SecurityValue::Unsigned(1) => Ok(Self::Aes128),
			SecurityValue::Unsigned(3) => Ok(Self::Aes256),
			_ => Err(SecurityRefusal::InvalidOperation),
		}
	}

	const fn value(self) -> SecurityValue<'static> {
		SecurityValue::Unsigned(match self {
			Self::Aes128 => 1,
			Self::Aes256 => 3,
		})
	}

	const fn key_len(self) -> usize {
		match self {
			Self::Aes128 => <Aes128 as KeySizeUser>::KeySize::USIZE,
			Self::Aes256 => <Aes256 as KeySizeUser>::KeySize::USIZE,
		}
	}

	/// The variant whose key has `len` octets.
	pub(super) fn of_key(len: usize) -> Result<Self, SecurityRefusal> {
		let mut variants = Self::ALL.into_iter();
		variants
			.find(|variant| variant.key_len() == len)
			.ok_or(SecurityRefusal::KeyLength(len))
	}

	/// The strongest variant whose key has `len` octets at most, the length of
	/// the key that wraps it. A wrap is no stronger than its own key (RFC 3565
	/// §2.3.2).
	const fn under(len: usize) -> Self {
		if len < Self::Aes256.key_len() {
			Self::Aes128
		} else {
			Self::Aes256
		}
	}

	/// The cipher under `key` and `iv`.
	fn cipher(self, key: &[u8], iv: &[u8]) -> Result<Box<dyn Gcm>, SecurityRefusal> {
		let new_cipher = self.new_cipher(iv.len())?;
		new_cipher(key, iv)
	}

	/// The cipher for an initialization vector of `iv_len` octets, which are 8
	/// to 16 (RFC 9173 §4.3.1).
	fn new_cipher(self, iv_len: usize) -> Result<NewCipher, SecurityRefusal> {
		match self {
			Self::Aes128 => Self::with_iv_len::<Aes128>(iv_len),
			Self::Aes256 => Self::with_iv_len::<Aes256>(iv_len),
		}
	}

	fn with_iv_len<A: AesCipher + 'static>(iv_len: usize) -> Result<NewCipher, SecurityRefusal> {
		match iv_len {
			8 => Ok(Sealer::<A, U8>::boxed),
			9 => Ok(Sealer::<A, U9>::boxed),
			10 => Ok(Sealer::<A, U10>::boxed),
			11 => Ok(Sealer::<A, U11>::boxed),
			12 => Ok(Sealer::<A, U12>::boxed),
			13 => Ok(Sealer::<A, U13>::boxed),
			14 => Ok(Sealer::<A, U14>::boxed),
			15 => Ok(Sealer::<A, U15>::boxed),
			16 => Ok(Sealer::<A, U16>::boxed),
			_ => Err(SecurityRefusal::InvalidOperation),
		}
	}
}

/// The parameters and the result of an operation.
struct Sealed<'a> {
	iv: &'a [u8],
	variant: Variant,
	/// The cipher of the variant and of the length of `iv`.
	new_cipher: NewCipher,
	wrapped_key: Option<&'a [u8]>,
	flags: ScopeFlags,
	/// The tag, or `None` when it ends the ciphertext (RFC 9173 §4.4).
	tag: Option<&'a [u8]>,
}

impl<'a> Sealed<'a> {
	/// Reads `operation`, and refuses each field that RFC 9173 §4 does not
	/// define.
	fn read(operation: &SecurityOperation<'a>) -> Result<Self, SecurityRefusal> {
		let mut iv = Once::default();
		let mut variant = Once::default();
		let mut wrapped_key = Once::default();
		let mut flags = Once::default();
		for parameter in operation.parameters() {
			match parameter {
				(IV, SecurityValue::Bytes(value)) => iv.set(value)?,
				(VARIANT, value) => variant.set(Variant::read(value)?)?,
				(WRAPPED_KEY, SecurityValue::Bytes(key)) => wrapped_key.set(key)?,
				(SCOPE_FLAGS, value) => flags.set(ScopeFlags::read(value)?)?,
				_ => return Err(SecurityRefusal::InvalidOperation),
			}
		}

		let mut tag = Once::default();
		for result in operation.results() {
			match result {
				(TAG, SecurityValue::Bytes(value)) if value.len() == TAG_LEN => tag.set(value)?,
				_ => return Err(SecurityRefusal::InvalidOperation),
			}
		}

		let iv = iv.get().ok_or(SecurityRefusal::InvalidOperation)?;
		let variant = variant.get().unwrap_or_default();
		Ok(Self {
			iv,
			variant,
			new_cipher: variant.new_cipher(iv.len())?,
			wrapped_key: wrapped_key.get(),
			flags: flags.get().unwrap_or_default(),
			tag: tag.get(),
		})
	}

	/// Encrypts `data` in place under the AES key `key`, whose wrapped form is
	/// `wrapped_key`, and gives the fields of the operation.
	fn write(
		key: &[u8],
		wrapped_key: &[u8],
		iv: &[u8],
		scope: &SecurityScope<'_>,
		data: &mut [u8],
	) -> Result<Protection, SecurityRefusal> {
		let variant = Variant::of_key(key.len())?;
		let flags = ScopeFlags::default();
		let tag = variant.cipher(key, iv)?.encrypt(&flags.covered(scope), data)?;
		Ok(Protection::default()
			.with_parameter(IV, SecurityValue::Bytes(iv))
			.with_parameter(VARIANT, variant.value())
			.with_parameter(WRAPPED_KEY, SecurityValue::Bytes(wrapped_key))
			.with_parameter(SCOPE_FLAGS, flags.value())
			.with_result(TAG, SecurityValue::Bytes(&tag)))
	}

	/// The length of the ciphertext in `data`, which can end with the tag.
	fn ciphertext_len(&self, data: &[u8]) -> Result<usize, SecurityRefusal> {
		match self.tag {
			Some(_) => Ok(data.len()),
			None => data.len().checked_sub(TAG_LEN).ok_or(SecurityRefusal::InvalidOperation),
		}
	}

	/// Lends the cipher of the operation under `key` to `run`.
	async fn with_cipher(
		&self,
		key: &ConfidentialityKey,
		run: impl FnOnce(&dyn Gcm) -> Result<(), SecurityRefusal>,
	) -> Result<(), SecurityRefusal> {
		let run = |key: &[u8]| run(&*(self.new_cipher)(key, self.iv)?);
		key.with_content_key(self.wrapped_key, self.variant.key_len(), run).await
	}

	/// Checks the operation over `data` under `key`.
	async fn verify(
		&self,
		key: &ConfidentialityKey,
		scope: &SecurityScope<'_>,
		data: &[u8],
	) -> Result<Coverage, SecurityRefusal> {
		let (ciphertext, end) = data.split_at(self.ciphertext_len(data)?);
		let tag = self.tag.unwrap_or(end);
		let covered = self.flags.covered(scope);
		self.with_cipher(key, |cipher| cipher.verify(&covered, ciphertext, tag)).await?;
		Ok(self.flags.coverage(scope))
	}

	/// Checks the operation, and decrypts `data` in place under `key`. The
	/// length is the one of the plaintext.
	async fn open(
		&self,
		key: &ConfidentialityKey,
		scope: &SecurityScope<'_>,
		data: &mut [u8],
	) -> Result<(usize, Coverage), SecurityRefusal> {
		let len = self.ciphertext_len(data)?;
		let (ciphertext, end) = data.split_at_mut(len);
		let tag = self.tag.unwrap_or(end);
		let covered = self.flags.covered(scope);
		self.with_cipher(key, |cipher| cipher.decrypt(&covered, ciphertext, tag))
			.await?;
		Ok((len, self.flags.coverage(scope)))
	}
}

/// The confidentiality context BCB-AES-GCM (RFC 9173 §4).
///
/// Each operation that this context makes has a fresh AES key, under AES key
/// wrap, and a fresh initialization vector. The tag covers the payload, the
/// primary block, and the headers of the payload block and the security block.
///
/// A security block that encrypts two targets repeats a vector, so a node that
/// has its key refuses it.
#[derive(Clone)]
pub struct BcbAesGcm {
	keys: Arc<dyn ContextKeys>,
}

impl BcbAesGcm {
	/// The context under the keys that `keys` finds.
	#[must_use]
	pub fn new(keys: Arc<dyn ContextKeys>) -> Self {
		Self { keys }
	}

	fn key(&self, scope: &SecurityScope<'_>) -> Option<Arc<ConfidentialityKey>> {
		self.keys.confidentiality_key(scope.source(), scope.destination())
	}

	/// Reads `operation`, whose block encrypts no other target. Another block
	/// can still repeat its key and its initialization vector.
	fn read<'a>(operation: &SecurityOperation<'a>) -> Result<Sealed<'a>, SecurityRefusal> {
		if operation.block_size() > 1 {
			return Err(SecurityRefusal::RepeatedIv);
		}

		Sealed::read(operation)
	}
}

impl ConfidentialityContext for BcbAesGcm {
	fn id(&self) -> ContextId {
		ContextId::BCB_AES_GCM
	}

	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a mut [u8],
		mut rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>> {
		Box::pin(async move {
			let key = self.key(scope).ok_or(SecurityRefusal::UnknownKey)?;

			let mut iv = [0; IV_LEN];
			let source = rng.as_deref_mut().map(|rng| rng as &mut dyn CryptoRngCore);
			generate_random_bytes(&mut iv, source).map_err(|_| SecurityRefusal::RandomSource)?;

			let fresh_len = |kek_len| Variant::under(kek_len).key_len();
			let encrypt = |key: &[u8], wrapped: &[u8]| Sealed::write(key, wrapped, &iv, scope, data);
			key.with_fresh_key(fresh_len, rng, encrypt).await
		})
	}

	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>> {
		Box::pin(async move {
			let Some(key) = self.key(scope) else {
				return Ok(None);
			};

			let coverage = Self::read(operation)?.verify(&key, scope, data).await?;
			Ok(Some(coverage))
		})
	}

	fn open<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a mut [u8],
	) -> MaybeSendFuture<'a, Result<Option<(usize, Coverage)>, SecurityRefusal>> {
		Box::pin(async move {
			let Some(key) = self.key(scope) else {
				return Ok(None);
			};

			let opened = Self::read(operation)?.open(&key, scope, data).await?;
			Ok(Some(opened))
		})
	}
}

/// Hides the keys.
impl fmt::Debug for BcbAesGcm {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("BcbAesGcm").finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::bundle::fixtures::{decode, node, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::{source, unjoined, with_operation, AES_KEY, PAYLOAD};
	use crate::bundle::security::{Destinations, KeyRing};
	use crate::tb_cases;
	use crate::testing::vectors::{patterned, rfc9173, unhex};

	/// What the check and the decryption of the operation `index` give, for the
	/// published bundle `example` under `key`.
	async fn open_published(
		example: usize,
		index: usize,
		key: &ConfidentialityKey,
	) -> Result<(Coverage, (Coverage, Vec<u8>)), SecurityRefusal> {
		let bundle = unjoined(unhex(rfc9173::BUNDLES[example - 1]))?;
		with_operation(&bundle, index, async |scope, operation, data| {
			let sealed = Sealed::read(operation)?;
			let coverage = sealed.verify(key, scope, data).await?;

			let mut plaintext = data.to_vec();
			let (len, opened) = sealed.open(key, scope, &mut plaintext).await?;
			plaintext.truncate(len);
			Ok((coverage, (opened, plaintext)))
		})
		.await
	}

	tb_cases! {
		async fn a_published_ciphertext_opens(
			(example, index, key, coverage, plaintext): (usize, usize, Result<ConfidentialityKey, SecurityRefusal>, Coverage, &str)
		) -> Result<(), SecurityRefusal> {
			let opened = (coverage, unhex(plaintext));
			assert_eq!(open_published(example, index, &key?).await?, (coverage, opened));
			Ok(())
		}
		cases {
			under_a_wrapped_key => (
				2,
				0,
				ConfidentialityKey::wrapping(unhex(rfc9173::WRAPPING_KEY)),
				Coverage::Target,
				rfc9173::PAYLOAD,
			),
			under_a_shared_key => (
				3,
				2,
				ConfidentialityKey::shared(unhex(rfc9173::AES_128_KEY)),
				Coverage::Target,
				rfc9173::PAYLOAD,
			),
			of_an_integrity_block => (
				4,
				0,
				ConfidentialityKey::shared(unhex(rfc9173::AES_256_KEY)),
				Coverage::Bundle,
				rfc9173::SIGNED_PAYLOAD,
			),
			of_the_payload_and_each_header => (
				4,
				1,
				ConfidentialityKey::shared(unhex(rfc9173::AES_256_KEY)),
				Coverage::Bundle,
				rfc9173::PAYLOAD,
			),
		}
	}

	/// Example 4 encrypts two targets under one key and one initialization
	/// vector.
	#[tokio::test]
	async fn two_targets_of_one_block_are_refused() -> Result<(), SecurityRefusal> {
		let mut keys = KeyRing::default();
		let key = ConfidentialityKey::shared(unhex(rfc9173::AES_256_KEY))?;
		keys.add_confidentiality_key(node("ipn:2.0"), Destinations::Each, key)?;
		let context = BcbAesGcm::new(Arc::new(keys));

		let bundle = unjoined(unhex(rfc9173::BUNDLES[3]))?;
		let verified = with_operation(&bundle, 1, async |scope, operation, data| {
			context.verify(scope, operation, data).await
		})
		.await;
		assert_eq!(verified, Err(SecurityRefusal::RepeatedIv));

		let opened = with_operation(&bundle, 1, async |scope, operation, data| {
			context.open(scope, operation, &mut data.to_vec()).await
		})
		.await;
		assert_eq!(opened, Err(SecurityRefusal::RepeatedIv));
		Ok(())
	}

	// The check of a ciphertext that stays in place, against the cipher of
	// `aes-gcm`, for each length of the initialization vector.
	tb_cases! {
		fn a_check_agrees_with_the_cipher((variant, iv_len): (Variant, usize)) -> Result<(), SecurityRefusal> {
			let key = patterned(variant.key_len());
			let cipher = variant.cipher(&key, &patterned(iv_len))?;
			let lengths = [0, 1, 15, 16, 17, 32, 1_000];
			let pairs = lengths.into_iter().flat_map(|covered| lengths.map(|data| (covered, data)));
			let disagreements: Vec<_> = pairs
				.filter(|(covered, data)| {
					let (covered, mut data) = (patterned(*covered), patterned(*data));
					let tag = cipher.encrypt(&covered, &mut data);
					let verified = tag.and_then(|tag| cipher.verify(&covered, &data, &tag));
					verified.is_err()
				})
				.collect();
			assert_eq!(disagreements, []);
			Ok(())
		}
		cases {
			with_a_key_of_16_octets_and_a_vector_of_8 => (Variant::Aes128, 8),
			with_a_key_of_16_octets_and_a_vector_of_12 => (Variant::Aes128, 12),
			with_a_key_of_32_octets_and_a_vector_of_8 => (Variant::Aes256, 8),
			with_a_key_of_32_octets_and_a_vector_of_9 => (Variant::Aes256, 9),
			with_a_key_of_32_octets_and_a_vector_of_10 => (Variant::Aes256, 10),
			with_a_key_of_32_octets_and_a_vector_of_11 => (Variant::Aes256, 11),
			with_a_key_of_32_octets_and_a_vector_of_12 => (Variant::Aes256, 12),
			with_a_key_of_32_octets_and_a_vector_of_13 => (Variant::Aes256, 13),
			with_a_key_of_32_octets_and_a_vector_of_14 => (Variant::Aes256, 14),
			with_a_key_of_32_octets_and_a_vector_of_15 => (Variant::Aes256, 15),
			with_a_key_of_32_octets_and_a_vector_of_16 => (Variant::Aes256, 16),
		}
	}

	/// The answer of a check, and the one of a decryption with its plaintext.
	type Answers = (
		Result<Option<Coverage>, SecurityRefusal>,
		Result<Option<(Coverage, Vec<u8>)>, SecurityRefusal>,
	);

	/// The answers on the confidentiality block 6 with `data` over the payload
	/// `ciphertext`, under the key `key` of the source.
	async fn check_under(
		key: Result<ConfidentialityKey, SecurityRefusal>,
		data: &'static str,
		ciphertext: &'static str,
	) -> Result<Answers, SecurityRefusal> {
		let bcb = RawBlock { flags: 1, ..RawBlock::new(12, 6, data) };
		let payload = RawBlock { data: ciphertext, ..PAYLOAD };
		let bundle = decode(raw_bundle(RawPrimary::DATA, &[bcb, payload]))?;

		let mut keys = KeyRing::default();
		keys.add_confidentiality_key(source(), Destinations::Each, key?)?;

		let context = BcbAesGcm::new(Arc::new(keys));
		with_operation(&bundle, 0, async |scope, operation, data| {
			let verified = context.verify(scope, operation, data).await;

			let mut plaintext = data.to_vec();
			let opened = context.open(scope, operation, &mut plaintext).await;
			let opened = opened.map(|opened| {
				opened.map(|(len, coverage)| {
					plaintext.truncate(len);
					(coverage, plaintext)
				})
			});
			Ok((verified, opened))
		})
		.await
	}

	async fn check(data: &'static str, ciphertext: &'static str) -> Result<Answers, SecurityRefusal> {
		check_under(ConfidentialityKey::shared(AES_KEY), data, ciphertext).await
	}

	// Each tag comes from an encoder that shares no code with this crate.
	tb_cases! {
		async fn the_scope_flags_say_what_a_tag_covers(
			(data, ciphertext, coverage): (&'static str, &'static str, Coverage)
		) -> Result<(), SecurityRefusal> {
			let opened = (coverage, vec![1, 2, 3, 4]);
			assert_eq!(check(data, ciphertext).await?, (Ok(Some(coverage)), Ok(Some(opened))));
			Ok(())
		}
		cases {
			of_the_payload_alone => (
				"810102018202820a008382014c000102030405060708090a0b8202038204008181820150667546fd59fd1a6eecbb50c7131e\
				3e75",
				"f655497d",
				Coverage::Target,
			),
			of_the_primary_block => (
				"810102018202820a008382014c000102030405060708090a0b82020382040181818201506c7c5e2bb8419a230bc15610a606\
				4a3e",
				"f655497d",
				Coverage::Target,
			),
			of_the_payload_header => (
				"810102018202820a008382014c000102030405060708090a0b82020382040281818201509c2a08d428b5efcbda352a71acf0\
				f8bf",
				"f655497d",
				Coverage::Target,
			),
			of_the_primary_block_and_the_payload_header => (
				"810102018202820a008382014c000102030405060708090a0b8202038204038181820150ccb448c3382f03f07b1d1be4729e\
				0696",
				"f655497d",
				Coverage::Bundle,
			),
			of_the_security_header => (
				"810102018202820a008382014c000102030405060708090a0b82020382040481818201509324c4bfa586f2f55965e5be65ae\
				a472",
				"f655497d",
				Coverage::Target,
			),
			of_the_primary_block_and_the_security_header => (
				"810102018202820a008382014c000102030405060708090a0b820203820405818182015021ba2430c77b6ef09e8f5543aff0\
				be5c",
				"f655497d",
				Coverage::Target,
			),
			of_both_block_headers => (
				"810102018202820a008382014c000102030405060708090a0b82020382040681818201505135975631098203d99dc422817f\
				7819",
				"f655497d",
				Coverage::Target,
			),
			of_each_part => (
				"810102018202820a008382014c000102030405060708090a0b820203820407818182015007062a91d6aea572a0b8ac6687e8\
				b166",
				"f655497d",
				Coverage::Bundle,
			),
			of_each_part_with_the_least_parameters => (
				"810102018202820a008182014c000102030405060708090a0b818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				Coverage::Bundle,
			),
			of_each_part_under_a_vector_of_8_octets => (
				"810102018202820a00838201480001020304050607820203820407818182015\
				03b1dedd39471e224ac18d1942bf9ac30",
				"644cd876",
				Coverage::Bundle,
			),
			of_each_part_under_a_vector_of_16_octets => (
				"810102018202820a0083820150000102030405060708090a0b0c0d0e0f8202038204078181820150f6e732fd8a7cfdc9fa10\
				e8bf8647b421",
				"d8af8f1c",
				Coverage::Bundle,
			),
			of_each_part_with_the_tag_in_the_ciphertext => (
				"810102018202820a008382014c000102030405060708090a0b8202038204078180",
				"f655497d07062a91d6aea572a0b8ac6687e8b166",
				Coverage::Bundle,
			),
		}
	}

	tb_cases! {
		async fn a_changed_operation_is_refused(
			(data, ciphertext, refusal): (&'static str, &'static str, SecurityRefusal)
		) -> Result<(), SecurityRefusal> {
			assert_eq!(check(data, ciphertext).await?, (Err(refusal), Err(refusal)));
			Ok(())
		}
		cases {
			with_another_ciphertext => (
				"810102018202820a008182014c000102030405060708090a0b818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497c",
				SecurityRefusal::FailedCheck,
			),
			with_another_tag => (
				"810102018202820a008182014c000102030405060708090a0b818182015007062a91d6aea572a0b8ac6687e8b167",
				"f655497d",
				SecurityRefusal::FailedCheck,
			),
			with_another_vector => (
				"810102018202820a008182014c000102030405060708090a0c818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::FailedCheck,
			),
			with_no_vector => (
				"810102018202820a0081820203818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_vector_of_7_octets => (
				"810102018202820a008182014700010203040506818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_vector_of_17_octets => (
				"810102018202820a0081820151000102030405060708090a0b0c0d0e0f10818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_vector_twice => (
				"810102018202820a008282014c000102030405060708090a0b82014c000102030405060708090a0b818182015007062a91d6\
				aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_vector_that_is_no_byte_string => (
				"810102018202820a0081820107818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_variant_twice => (
				"810102018202820a008382014c000102030405060708090a0b820203820203818182015007062a91d6aea572a0b8ac6687e8\
				b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_wrapped_key_that_is_no_byte_string => (
				"810102018202820a008282014c000102030405060708090a0b820307818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_wrapped_key_twice => (
				"810102018202820a008382014c000102030405060708090a0b820341ff820341ff818182015007062a91d6aea572a0b8ac66\
				87e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_scope_flags_twice => (
				"810102018202820a008382014c000102030405060708090a0b820407820407818182015007062a91d6aea572a0b8ac6687e8\
				b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_variant_of_192_bits => (
				"810102018202820a008282014c000102030405060708090a0b820202818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_variant_of_another_key => (
				"810102018202820a008282014c000102030405060708090a0b820201818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::FailedCheck,
			),
			with_a_wrapped_key_under_a_shared_key => (
				"810102018202820a008282014c000102030405060708090a0b8203582856ae3b91e3c2a5453ec8e7f79e97dcbf7b2504ceace8\
				214d9710ed249c61562efd9d4bc312fccfb0818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::FailedCheck,
			),
			with_a_wrapped_key_of_one_octet => (
				"810102018202820a008282014c000102030405060708090a0b820341ff818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_scope_flags_that_are_no_number => (
				"810102018202820a008282014c000102030405060708090a0b82044107818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_an_unknown_parameter => (
				"810102018202820a008282014c000102030405060708090a0b820507818182015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_tag_of_15_octets => (
				"810102018202820a008182014c000102030405060708090a0b818182014f07062a91d6aea572a0b8ac6687e8b1",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_a_tag_twice => (
				"810102018202820a008182014c000102030405060708090a0b818282015007062a91d6aea572a0b8ac6687e8b16682015007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_an_unknown_result => (
				"810102018202820a008182014c000102030405060708090a0b818182025007062a91d6aea572a0b8ac6687e8b166",
				"f655497d",
				SecurityRefusal::InvalidOperation,
			),
			with_no_tag_and_a_ciphertext_below_its_length => (
				"810102018202820a008182014c000102030405060708090a0b8180",
				"f655497d07062a91d6aea572a0b8ac",
				SecurityRefusal::InvalidOperation,
			),
			with_no_tag_and_another_end_of_the_ciphertext => (
				"810102018202820a008182014c000102030405060708090a0b8180",
				"f655497d07062a91d6aea572a0b8ac6687e8b167",
				SecurityRefusal::FailedCheck,
			),
		}
	}

	/// Operations with a vector of 7 octets and with one of 17.
	const OTHER_VECTORS: [&str; 2] = [
		"810102018202820a008182014700010203040506818182015007062a91d6aea572a0b8ac6687e8b166",
		"810102018202820a0081820151000102030405060708090a0b0c0d0e0f10818182015007062a91d6aea572a0b8ac6687e8b166",
	];

	// Each operation has no wrapped key and the variant of 32 octets, so the
	// last two keys are not for it.
	tb_cases! {
		async fn a_vector_of_another_length_is_one_refusal_under_each_key(
			make_key: fn() -> Result<ConfidentialityKey, SecurityRefusal>
		) -> Result<(), SecurityRefusal> {
			let [short, long] = OTHER_VECTORS;
			let refused = (Err(SecurityRefusal::InvalidOperation), Err(SecurityRefusal::InvalidOperation));
			assert_eq!(check_under(make_key(), short, "f655497d").await?, refused);
			assert_eq!(check_under(make_key(), long, "f655497d").await?, refused);
			Ok(())
		}
		cases {
			of_its_length => || ConfidentialityKey::shared(AES_KEY),
			of_another_length => || ConfidentialityKey::shared([0x24; 16]),
			that_wraps => || ConfidentialityKey::wrapping(AES_KEY),
		}
	}

	#[test]
	fn the_debug_text_shows_no_key() {
		let context = BcbAesGcm::new(Arc::new(KeyRing::default()));
		assert_eq!(format!("{context:?}"), "BcbAesGcm { .. }");
	}
}
