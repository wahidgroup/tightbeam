//! Hiding message commitments.
//!
//! A bare `H(message)` digest is *binding* only. It is not *hiding*, because
//! an attacker can recover a low-entropy body by brute-forcing candidate
//! preimages against the digest that travels in cleartext metadata.
//!
//! A commitment salts the body with a secret blinding value, so the published
//! digest reveals nothing about the body until the opening `(salt, message)`
//! is disclosed.
//!
//! # Wire format
//!
//! The commitment value goes in the existing message integrity field, so the
//! wire format is unchanged. `CommitmentSalt::preimage` owns the preimage
//! layout and its mode byte.

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::constants::MIN_SALT_SIZE;
use crate::crypto::hash::{ConstantTimeDigest, Digest, DigestInfoExt};
use crate::crypto::secret::SecretSlice;
use crate::der::oid::AssociatedOid;
use crate::error::{Result, TightBeamError};
use crate::{DigestInfo, Message};

/// Preimage prefix of a commitment that only binds its body.
const PLAIN_MODE: u8 = 0x00;

/// Preimage prefix of a commitment that hides its body behind a salt.
const HIDING_MODE: u8 = 0x01;

/// A blinding salt carrying at least [`MIN_SALT_SIZE`] bytes.
///
/// The field is private and [`CommitmentSalt::parse`] is the only
/// constructor, so a salt too short to hide a body has no representation. A
/// public payload would repeat the length rule at every call site.
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
#[derive(Debug)]
pub struct HidingSalt(SecretSlice<u8>);

impl HidingSalt {
	/// Read the salt bytes for the duration of `read`.
	pub fn with<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
		self.0.with(|salt| read(salt))
	}
}

/// The blinding salt of a message commitment.
///
/// A commitment hides its body only when the salt carries enough entropy, so
/// only a salt of at least [`MIN_SALT_SIZE`] bytes becomes a hiding salt. An
/// empty salt names the plain-digest mode, which binds the body without
/// hiding it.
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
#[derive(Debug)]
pub enum CommitmentSalt {
	/// The commitment has no salt, so it binds the body and reveals a digest of
	/// it.
	Plain,
	/// A blinding salt of at least [`MIN_SALT_SIZE`] bytes.
	Hiding(HidingSalt),
}

impl CommitmentSalt {
	/// Read a caller's salt.
	///
	/// An empty salt selects [`CommitmentSalt::Plain`], and any other salt
	/// hides the body.
	///
	/// # Errors
	///
	/// - [`TightBeamError::InvalidSaltLength`] when a non-empty salt is shorter
	///   than [`MIN_SALT_SIZE`], which would not hide the body.
	pub fn parse(salt: impl AsRef<[u8]>) -> Result<Self> {
		let salt = salt.as_ref();
		if salt.is_empty() {
			return Ok(Self::Plain);
		}
		if salt.len() < MIN_SALT_SIZE {
			return Err(TightBeamError::InvalidSaltLength((salt.len(), MIN_SALT_SIZE).into()));
		}

		Ok(Self::Hiding(HidingSalt(SecretSlice::from(salt.to_vec()))))
	}

	/// Compute the commitment digest of `data` under this salt.
	///
	/// # Preimage
	///
	/// - [`CommitmentSalt::Plain`]: `H(mode || data)`.
	/// - Hiding salt: `H(mode || len(salt) || salt || data)`, where `len(salt)`
	///   is an 8-byte big-endian length.
	///
	/// The mode byte separates the two forms, so a hiding commitment and a
	/// plain digest of the same body are different values and neither verifies
	/// as the other. The length frame keeps distinct `(salt, data)` pairs from
	/// sharing a preimage. The preimage streams into the hasher, so prepending
	/// the prefix costs no copy of the body.
	pub(crate) fn commit<D>(&self, data: impl AsRef<[u8]>) -> Result<DigestInfo>
	where
		D: Digest + AssociatedOid,
	{
		let mut hasher = D::new();
		self.preimage(data, |part| hasher.update(part));

		DigestInfo::of_hasher(hasher)
	}

	/// Feed the preimage of the commitment digest of `data` under this salt
	/// to `sink`, part by part and in order, for a caller that hashes outside
	/// this crate. This is the one statement of the preimage layout.
	///
	/// Each part borrows the salt or `data` in place, so the salt stays in the
	/// [`SecretSlice`] that wipes it on drop.
	///
	/// # Examples
	///
	/// ```
	/// # #[cfg(feature = "sha3")]
	/// # {
	/// use tightbeam::crypto::commitment::CommitmentSalt;
	/// use tightbeam::crypto::hash::{Digest, Sha3_256};
	///
	/// let salt = CommitmentSalt::parse([0x5A; 16])?;
	/// let mut hasher = Sha3_256::new();
	/// salt.preimage(b"body", |part| hasher.update(part));
	///
	/// let commitment = hasher.finalize();
	/// assert_eq!(commitment.len(), 32);
	/// # }
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	pub fn preimage(&self, data: impl AsRef<[u8]>, mut sink: impl FnMut(&[u8])) {
		match self {
			CommitmentSalt::Plain => sink(&[PLAIN_MODE]),
			CommitmentSalt::Hiding(salt) => salt.with(|salt| {
				sink(&[HIDING_MODE]);
				sink(&(salt.len() as u64).to_be_bytes());
				sink(salt);
			}),
		}

		sink(data.as_ref());
	}
}

/// The opening of a message commitment: the secret blinding salt and the
/// committed message body.
///
/// Disclosing an `Opening` lets any holder of the commitment verify it via
/// [`Opening::verify`], realizing a disclose-then-verify proof.
#[derive(Debug)]
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
pub struct Opening {
	salt: CommitmentSalt,
	message: Vec<u8>,
}

impl Opening {
	/// Produce a commitment over `message` together with its opening.
	///
	/// The returned [`DigestInfo`] is the public commitment to publish, and
	/// the [`Opening`] is the secret proof to disclose during verification. A
	/// salt of at least [`MIN_SALT_SIZE`] bytes makes the commitment hiding,
	/// and an empty salt commits in plain-digest mode.
	///
	/// # Errors
	///
	/// - [`TightBeamError::InvalidSaltLength`] when the salt is too short to hide the body.
	pub fn prove<D, M>(message: &M, salt: impl AsRef<[u8]>) -> Result<(DigestInfo, Self)>
	where
		D: Digest + AssociatedOid,
		M: Message,
	{
		let message = crate::encode(message)?;
		let salt = CommitmentSalt::parse(salt)?;
		let commitment = salt.commit::<D>(&message)?;
		Ok((commitment, Self { salt, message }))
	}

	/// Verify this opening against a commitment in constant time.
	///
	/// Returns `false` when the commitment algorithm does not match `D` or when
	/// the recomputed digest differs.
	pub fn verify<D>(&self, commitment: &DigestInfo) -> Result<bool>
	where
		D: Digest + AssociatedOid,
	{
		if commitment.algorithm.oid != D::OID {
			return Ok(false);
		}

		let recomputed = self.salt.commit::<D>(&self.message)?;
		Ok(recomputed.digest_matches(commitment))
	}

	/// Return the blinding salt of this opening.
	pub fn salt(&self) -> &CommitmentSalt {
		&self.salt
	}

	/// The DER-encoded committed message body.
	pub fn message(&self) -> &[u8] {
		&self.message
	}
}

#[cfg(all(test, feature = "sha3"))]
mod tests {
	use super::*;
	use crate::crypto::hash::Sha3_256;
	use crate::der::Sequence;
	use crate::error::ReceivedExpectedError;
	use crate::testing::TestResult;

	#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
	struct Body {
		value: u8,
	}

	impl Message for Body {
		type Profile = crate::crypto::profiles::TightbeamProfile;
	}

	/// The preimage of `data` under `salt`, joined into one buffer.
	fn joined(salt: &CommitmentSalt, data: &[u8]) -> Vec<u8> {
		let mut preimage = Vec::new();
		salt.preimage(data, |part| preimage.extend_from_slice(part));

		preimage
	}

	#[test]
	fn a_plain_preimage_is_the_mode_then_the_data() -> TestResult {
		let preimage = joined(&CommitmentSalt::parse([])?, &[0xAA, 0xBB]);
		assert_eq!(preimage, [PLAIN_MODE, 0xAA, 0xBB]);
		Ok(())
	}

	#[test]
	fn a_hiding_preimage_frames_its_salt() -> TestResult {
		let salt = [0x11; MIN_SALT_SIZE];
		let preimage = joined(&CommitmentSalt::parse(salt)?, &[0xAA]);

		let mut expected = vec![HIDING_MODE];
		expected.extend_from_slice(&(MIN_SALT_SIZE as u64).to_be_bytes());
		expected.extend_from_slice(&salt);
		expected.push(0xAA);

		assert_eq!(preimage, expected);
		Ok(())
	}

	#[test]
	fn a_preimage_hashes_to_the_commitment() -> TestResult {
		let salt = CommitmentSalt::parse([0x22; MIN_SALT_SIZE])?;
		let commitment = salt.commit::<Sha3_256>(b"body")?;

		let mut hasher = Sha3_256::new();
		salt.preimage(b"body", |part| hasher.update(part));
		assert_eq!(commitment.digest.as_bytes(), hasher.finalize().as_slice());
		Ok(())
	}

	/// The salt part and the data part are the bytes that the salt and the
	/// caller hold.
	#[test]
	fn a_preimage_lends_its_salt_and_its_data_in_place() -> TestResult {
		let salt = CommitmentSalt::parse([0x33; MIN_SALT_SIZE])?;
		let data = [0xAA, 0xBB];

		let mut parts = Vec::new();
		salt.preimage(data.as_slice(), |part| parts.push(part.as_ptr()));

		assert_eq!(parts.get(2..), Some([salt_address(&salt), data.as_ptr()].as_slice()));
		Ok(())
	}

	/// The address of the bytes a hiding salt holds, and null for a plain one.
	fn salt_address(salt: &CommitmentSalt) -> *const u8 {
		match salt {
			CommitmentSalt::Hiding(hiding) => hiding.with(<[u8]>::as_ptr),
			CommitmentSalt::Plain => core::ptr::null(),
		}
	}

	/// The commitment and the opening of a body of `value` under `salt`.
	fn commit(value: u8, salt: &[u8]) -> (DigestInfo, Opening) {
		let proved = Opening::prove::<Sha3_256, _>(&Body { value }, salt);
		proved.expect("a test salt is empty or meets the floor")
	}

	/// The DER of a body of `value`.
	fn body(value: u8) -> Vec<u8> {
		crate::encode(&Body { value }).expect("a test body encodes")
	}

	/// The mode byte separates the two forms, so a plain digest of a body
	/// never doubles as a commitment over it.
	#[test]
	fn a_plain_commitment_is_not_the_digest_of_the_body() -> TestResult {
		let plain = crate::utils::digest::<Sha3_256>(body(1))?;
		let (commitment, _) = commit(1, &[]);
		assert_ne!(commitment.digest.as_bytes(), plain.digest.as_bytes());
		Ok(())
	}

	// The hasher reads the preimage in pieces, so the layout exists in no
	// single buffer. Each row pins the documented bytes of one mode against a
	// concatenation built by hand: the mode byte then the body, or the mode
	// byte, the length, the salt, then the body.
	crate::tb_cases! {
		fn a_commitment_digests_its_documented_preimage((salt, preimage): (Vec<u8>, Vec<u8>)) -> TestResult {
			let by_hand = crate::utils::digest::<Sha3_256>(&preimage)?;
			let (commitment, _) = commit(1, &salt);
			assert_eq!(commitment.digest.as_bytes(), by_hand.digest.as_bytes());
			Ok(())
		}
		cases {
			plain => (Vec::new(), [&[PLAIN_MODE][..], body(1).as_slice()].concat()),
			hiding => (
				vec![7; MIN_SALT_SIZE],
				[
					&[HIDING_MODE][..],
					&(MIN_SALT_SIZE as u64).to_be_bytes(),
					&[7; MIN_SALT_SIZE],
					body(1).as_slice(),
				]
				.concat(),
			),
		}
	}

	/// A salt changes the commitment of the same body.
	#[test]
	fn salt_hides_commitment() {
		let (unsalted, _) = commit(1, &[]);
		let (salted, _) = commit(1, &[7u8; 32]);
		assert_ne!(unsalted.digest.as_bytes(), salted.digest.as_bytes());
	}

	/// A salt below the floor hides nothing, so it never commits, and the
	/// refusal names both lengths.
	#[test]
	fn a_salt_below_the_floor_is_refused() {
		let result = Opening::prove::<Sha3_256, _>(&Body { value: 1 }, [7u8; MIN_SALT_SIZE - 1]);
		let lengths = ReceivedExpectedError { received: MIN_SALT_SIZE - 1, expected: MIN_SALT_SIZE };
		assert!(matches!(result, Err(TightBeamError::InvalidSaltLength(found)) if found == lengths));
	}

	/// A salt of `0x01` octets over `02 03` and a salt one `0x02` octet longer
	/// over `03` share one raw concatenation, and the length framing keeps
	/// their commitments apart.
	#[test]
	fn salt_framing_prevents_prefix_collision() -> TestResult {
		let mut longer_salt = [1u8; MIN_SALT_SIZE + 1];
		longer_salt[MIN_SALT_SIZE] = 2;

		let split_salt = CommitmentSalt::parse([1u8; MIN_SALT_SIZE])?.commit::<Sha3_256>([2, 3])?;
		let split_data = CommitmentSalt::parse(longer_salt)?.commit::<Sha3_256>([3])?;
		assert_ne!(split_salt.digest.as_bytes(), split_data.digest.as_bytes());
		Ok(())
	}

	// An opening verifies against the commitment of value 9 under a salt of
	// `0x03` octets when it opens that value under that salt, and an opening
	// of another value or another salt fails to verify against it.
	crate::tb_cases! {
		fn an_opening_verifies_for_its_own_input((value, salt, verifies): (u8, [u8; 32], bool)) -> TestResult {
			let (commitment, _) = commit(9, &[3; 32]);
			let (_, opening) = commit(value, &salt);

			let verified = opening.verify::<Sha3_256>(&commitment)?;
			assert_eq!(verified, verifies);
			Ok(())
		}
		cases {
			the_same_input => (9, [3; 32], true),
			another_salt => (9, [4; 32], false),
			another_value => (1, [3; 32], false),
		}
	}
}

/// Code proofs of the preimage layout, which `cargo kani` runs.
///
/// Each proof forgets its salts, because the zeroize drop of a salt runs
/// inline assembly, past the reach of Kani.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The salt lengths that a proof draws: the plain mode, the floor, and one
	/// octet past it.
	const SALT_LENS: [usize; 3] = [0, MIN_SALT_SIZE, MIN_SALT_SIZE + 1];

	/// The most octets of the data that a proof draws.
	const DATA: usize = 2;

	/// The most octets of a drawn preimage: the mode, the length of the salt,
	/// the salt, and the data.
	const PREIMAGE: usize = 1 + 8 + MIN_SALT_SIZE + 1 + DATA;

	/// The octets of a preimage, joined in the order they stream.
	struct Joined {
		/// The octets, of which the first `len` are written.
		octets: [u8; PREIMAGE],
		/// The count of the octets written.
		len: usize,
	}

	impl Joined {
		/// A preimage with no octet written.
		fn new() -> Self {
			Self { octets: [0; PREIMAGE], len: 0 }
		}

		/// Write `part` after the octets written.
		fn push(&mut self, part: &[u8]) {
			let end = self.len + part.len();
			self.octets[self.len..end].copy_from_slice(part);
			self.len = end;
		}

		/// The octets written.
		fn as_slice(&self) -> &[u8] {
			&self.octets[..self.len]
		}
	}

	/// A pair of a salt and data that a proof draws.
	struct DrawnPair {
		/// The salt, built in place, because [`CommitmentSalt::parse`] returns
		/// the crate error, past the reach of Kani.
		salt: CommitmentSalt,
		/// The drawn octets, of which the first `salt_len` form the salt.
		salt_octets: [u8; MIN_SALT_SIZE + 1],
		/// The length of the salt, one of [`SALT_LENS`].
		salt_len: usize,
		/// The drawn octets, of which the first `data_len` form the data.
		data_octets: [u8; DATA],
		/// The length of the data, at most [`DATA`].
		data_len: usize,
	}

	impl DrawnPair {
		/// A pair with a salt of one of [`SALT_LENS`] and data of at most
		/// [`DATA`] octets.
		fn draw() -> Self {
			let salt_octets: [u8; MIN_SALT_SIZE + 1] = kani::any();
			let salt_len = kani::any_where(|len: &usize| SALT_LENS.contains(len));
			let data_octets: [u8; DATA] = kani::any();
			let data_len = kani::any_where(|len: &usize| *len <= DATA);

			let salt = match salt_len {
				0 => CommitmentSalt::Plain,
				len => CommitmentSalt::Hiding(HidingSalt(SecretSlice::from(salt_octets[..len].to_vec()))),
			};

			Self { salt, salt_octets, salt_len, data_octets, data_len }
		}

		/// The octets of the salt, empty in the plain mode.
		fn raw_salt(&self) -> &[u8] {
			&self.salt_octets[..self.salt_len]
		}

		/// The octets of the data.
		fn data(&self) -> &[u8] {
			&self.data_octets[..self.data_len]
		}

		/// The salt and the data joined with no mode and no length between
		/// them.
		fn unframed(&self) -> Joined {
			let mut joined = Joined::new();
			joined.push(self.raw_salt());
			joined.push(self.data());
			joined
		}
	}

	/// A preimage with no length frame: the mode, the salt, and the data.
	fn without_the_length_frame(salt: &CommitmentSalt, data: &[u8], joined: &mut Joined) {
		match salt {
			CommitmentSalt::Plain => joined.push(&[PLAIN_MODE]),
			CommitmentSalt::Hiding(salt) => salt.with(|salt| {
				joined.push(&[HIDING_MODE]);
				joined.push(salt);
			}),
		}

		joined.push(data);
	}

	/// The rule of the preimage, as [`CommitmentSalt::preimage`] and its
	/// control stream it: two pairs of a salt and data stream the same octets
	/// exactly when the pairs are equal, so a digest of the preimage binds
	/// both the salt and the data. An empty salt names the plain mode.
	fn two_pairs_stream_one_preimage_only_when_equal(preimage: impl Fn(&CommitmentSalt, &[u8], &mut Joined)) {
		let first = DrawnPair::draw();
		let second = DrawnPair::draw();

		let mut first_preimage = Joined::new();
		preimage(&first.salt, first.data(), &mut first_preimage);

		let mut second_preimage = Joined::new();
		preimage(&second.salt, second.data(), &mut second_preimage);

		let same_pair = first.raw_salt() == second.raw_salt() && first.data() == second.data();
		let same_preimage = first_preimage.as_slice() == second_preimage.as_slice();
		let one_run = first.unframed().as_slice() == second.unframed().as_slice();

		kani::cover!(first.salt_len == 0, "a salt of the plain mode");
		kani::cover!(first.salt_len == MIN_SALT_SIZE, "a salt at the floor");
		kani::cover!(first.salt_len == MIN_SALT_SIZE + 1, "a salt one octet past the floor");
		kani::cover!(first.data_len == 0, "no data");
		kani::cover!(first.data_len == DATA, "the most data");
		kani::cover!(same_pair, "two equal pairs");
		kani::cover!(first.salt_len == 0 && second.salt_len != 0, "a plain pair beside a hiding pair");
		kani::cover!(
			!same_pair && one_run && first.salt_len != 0 && second.salt_len != 0,
			"two hiding pairs whose salt and data join to one run"
		);

		assert!(same_preimage == same_pair);

		core::mem::forget((first, second));
	}

	/// The preimage that [`CommitmentSalt::preimage`] streams holds the rule
	/// of [`two_pairs_stream_one_preimage_only_when_equal`]. The compare of
	/// two preimages loops over at most [`PREIMAGE`] octets, so the unwind
	/// bound is one more.
	#[kani::proof]
	#[kani::unwind(29)]
	fn each_pair_streams_its_own_preimage() {
		two_pairs_stream_one_preimage_only_when_equal(|salt: &CommitmentSalt, data: &[u8], joined: &mut Joined| {
			salt.preimage(data, |part| joined.push(part));
		});
	}

	/// The control: a preimage without the length of the salt breaks the
	/// rule, because a salt that ends in the first octet of the data and a
	/// salt one octet shorter join to one run.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(29)]
	fn a_preimage_without_the_length_frame_breaks_the_rule() {
		two_pairs_stream_one_preimage_only_when_equal(without_the_length_frame);
	}
}
