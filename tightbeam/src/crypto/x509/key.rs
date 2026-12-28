//! The identity of a public key, read in place from the SubjectPublicKeyInfo
//! that carries it.
//!
//! [`KeyIdentity`] is the one rule of "the same key" for a reader that holds
//! a key as its encoding alone: the trust store's key index and its collision
//! check, [`PublicKeyPinning`], [`PeerListGate`], and the peer key of a
//! session. [`CanonicalKey`] states the rule.
//!
//! The parts of the rule:
//!
//! - [`CurvePoints`] decodes the points of one curve, and its one effect is to refuse an off-curve encoding.
//! - [`KeyCurves`] holds the decoders of a reader.
//! - [`CanonicalKey`] holds one identity in its canonical form.
//! - [`KeyIndex`] finds a key in either SEC 1 form of its point.
//! - [`KeyListError`] names the entry a list of keys refuses, for a pin list and a peer list alike.
//!
//! ## Sources
//!
//! - RFC 5480 §2.1.1 and §2.2, the named curve and the first octet of an
//!   elliptic-curve key:
//!   <https://datatracker.ietf.org/doc/html/rfc5480#section-2.2>
//! - SEC 1 v2.0 §2.3.3 and §2.3.4, a point as an octet string and its decode:
//!   <https://www.secg.org/sec1-v2.pdf>
//! - SEC 2 v1.0 Appendix A and ANSI X9.62, the binary-field curves: <https://www.secg.org/SEC2-Ver-1.0.pdf>
//!
//! [`PeerListGate`]: crate::colony::hive::PeerListGate
//! [`PublicKeyPinning`]: crate::crypto::x509::policy::PublicKeyPinning

use core::fmt::{self, Debug, Formatter};
use core::marker::PhantomData;

use elliptic_curve::point::DecompressPoint;
use elliptic_curve::sec1::{FromEncodedPoint, ModulusSize, ToEncodedPoint};
use elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, PublicKey};

use crate::asn1::admission::Comparing;
use crate::crypto::common::Output;
use crate::crypto::hash::{Digest, DigestWriter, Sha3_256};
use crate::der::asn1::{BitStringRef, ObjectIdentifier};
use crate::der::oid::db::rfc5912::{ID_EC_DH, ID_EC_MQV, ID_EC_PUBLIC_KEY};
use crate::der::oid::AssociatedOid;
use crate::der::referenced::OwnedToRef;
use crate::der::{Decode, Encode, EncodeValue, FixedTag, Length, Tag, Writer};
use crate::oids::{BINARY_FIELD_CURVES, CURVE_X962_C_TWO};
use crate::spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use crate::Errorizable;

#[cfg(not(feature = "std"))]
use alloc::collections::BTreeMap;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(feature = "std")]
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "std")]
use std::sync::Arc;

#[cfg(feature = "secp256k1")]
use crate::crypto::k256::Secp256k1;

/// A point of an `id-ecPublicKey` key, read in place as its compressed SEC 1
/// form names it: the parity of its y-coordinate and its x-coordinate.
///
/// The compressed form `0x02` or `0x03` and the uncompressed form `0x04` of one
/// point read as one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sec1Point<'a> {
	/// Whether the y-coordinate is odd, which the first octet `0x03` names.
	odd: bool,
	/// The x-coordinate, as the point encodes it.
	x: &'a [u8],
}

impl<'a> Sec1Point<'a> {
	/// Read `point`, whose first octet names its form. It returns `None` for an
	/// empty point, for a form that RFC 5480 §2.2 refuses, or for an
	/// uncompressed point whose halves are uneven or empty.
	pub(crate) fn read(point: &'a [u8]) -> Option<Self> {
		let (form, coordinates) = point.split_first()?;
		match form {
			0x02 | 0x03 => Some(Self { odd: *form == 0x03, x: coordinates }),
			0x04 if coordinates.len().is_multiple_of(2) => {
				let (x, y) = coordinates.split_at_checked(coordinates.len() / 2)?;
				let odd = (y.last()? & 1) == 1;
				Some(Self { odd, x })
			}
			_ => None,
		}
	}

	/// The x-coordinate, as the point encodes it.
	#[cfg(feature = "signature")]
	pub(crate) fn x(&self) -> &'a [u8] {
		self.x
	}
}

/// The decoder of the points of one named curve, which refuses an encoding
/// that is no point of the curve (SEC 1 v2.0 §2.3.4).
///
/// - A reader of keys holds its decoders in a [`KeyCurves`].
/// - An implementation MUST accept every point of its curve in both SEC 1
///   forms, so a point it accepts reads as one key at every reader.
/// - An implementation MUST give one answer to one input on every call, so a key an index holds stays found.
/// - [`Sec1Curve`] decodes a curve that the `elliptic-curve` crate implements.
pub trait CurvePoints: Debug + Send + Sync {
	/// The `namedCurve` OID of the curve (RFC 5480 §2.1.1.1).
	fn curve(&self) -> ObjectIdentifier;

	/// Whether `point`, an SEC 1 octet string in the compressed or the
	/// uncompressed form, is a point of the curve.
	fn decodes(&self, point: &[u8]) -> bool;
}

/// The decoder of the curve `C`, which runs the range and curve checks of
/// SEC 1 v2.0 §2.3.4 through the arithmetic of `C`, on the stack.
///
/// # Examples
///
/// ```
/// use tightbeam::crypto::k256::Secp256k1;
/// use tightbeam::crypto::x509::{CurvePoints, Sec1Curve};
/// use tightbeam::oids::CURVE_SECP256K1;
///
/// let decoder = Sec1Curve::<Secp256k1>::new();
/// assert_eq!(decoder.curve(), CURVE_SECP256K1);
///
/// // The SEC 1 octet string of the point at infinity is no point of a curve.
/// assert!(!decoder.decodes(&[0x00]));
/// ```
pub struct Sec1Curve<C>(PhantomData<fn() -> C>);

impl<C> Sec1Curve<C> {
	/// The decoder of `C`.
	#[must_use]
	pub const fn new() -> Self {
		Self(PhantomData)
	}
}

impl<C> Default for Sec1Curve<C> {
	fn default() -> Self {
		Self::new()
	}
}

impl<C: AssociatedOid> Debug for Sec1Curve<C> {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("Sec1Curve").field(&C::OID).finish()
	}
}

/// The arithmetic of `C` decompresses a point, so the decoder reads both
/// SEC 1 forms that the contract of [`CurvePoints`] names.
impl<C> CurvePoints for Sec1Curve<C>
where
	C: CurveArithmetic + AssociatedOid,
	FieldBytesSize<C>: ModulusSize,
	AffinePoint<C>: DecompressPoint<C> + FromEncodedPoint<C> + ToEncodedPoint<C>,
{
	fn curve(&self) -> ObjectIdentifier {
		C::OID
	}

	fn decodes(&self, point: &[u8]) -> bool {
		PublicKey::<C>::from_sec1_bytes(point).is_ok()
	}
}

/// The decoders a reader of keys holds, one for each curve whose off-curve
/// encodings it refuses.
///
/// A set decides only which encodings read as bits. A valid point keeps its
/// identity under every set, so two readers that hold two sets agree on every
/// valid key. The first decoder of a curve decides.
///
/// # Examples
///
/// ```
/// use tightbeam::crypto::k256::Secp256k1;
/// use tightbeam::crypto::x509::{KeyCurves, Sec1Curve};
/// use tightbeam::testing::fixtures::{TestCertificate, TestKey};
///
/// // A set that holds the decoder of secp256k1, and a set that holds none.
/// const SECP256K1: KeyCurves = KeyCurves::new(&[&Sec1Curve::<Secp256k1>::new()]);
/// const NONE: KeyCurves = KeyCurves::new(&[]);
///
/// // A valid point has one canonical form under every set.
/// let certificate = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
/// let spki = &certificate.tbs_certificate.subject_public_key_info;
/// assert_eq!(SECP256K1.canonical(spki)?, NONE.canonical(spki)?);
/// # Ok::<(), tightbeam::der::Error>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct KeyCurves(&'static [&'static dyn CurvePoints]);

impl KeyCurves {
	/// The house set: the decoder of secp256k1 in a build with the `secp256k1`
	/// feature, and no decoder otherwise.
	#[cfg(feature = "secp256k1")]
	pub const HOUSE: Self = Self(&[&Sec1Curve::<Secp256k1>::new()]);

	/// The house set: the decoder of secp256k1 in a build with the `secp256k1`
	/// feature, and no decoder otherwise.
	#[cfg(not(feature = "secp256k1"))]
	pub const HOUSE: Self = Self(&[]);

	/// The set that holds `decoders`.
	#[must_use]
	pub const fn new(decoders: &'static [&'static dyn CurvePoints]) -> Self {
		Self(decoders)
	}

	/// The decoder this set holds for `curve`.
	fn decoder(self, curve: ObjectIdentifier) -> Option<&'static dyn CurvePoints> {
		self.0.iter().copied().find(|decoder| decoder.curve() == curve)
	}

	/// The canonical form of the key that `spki` holds, read under this set.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	pub fn canonical(self, spki: &SubjectPublicKeyInfoOwned) -> crate::der::Result<CanonicalKey> {
		KeyIdentity::of(spki, self).to_canonical()
	}
}

impl Default for KeyCurves {
	fn default() -> Self {
		Self::HOUSE
	}
}

/// The key a BIT STRING of a SubjectPublicKeyInfo holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyValue<'a> {
	/// The point of an `id-ecPublicKey` key on a named curve outside the
	/// binary-field curves, in the compressed or the uncompressed SEC 1 form.
	Point(Sec1Point<'a>),
	/// The bits of any other key.
	Bits(BitStringRef<'a>),
}

impl<'a> KeyValue<'a> {
	/// The key `bits` holds under `algorithm`, as `curves` reads it.
	fn read(algorithm: AlgorithmIdentifierRef<'a>, bits: BitStringRef<'a>, curves: KeyCurves) -> Self {
		let point = Self::point(algorithm, bits, curves);
		point.map_or(Self::Bits(bits), Self::Point)
	}

	/// The named curve of `algorithm` when it is `id-ecPublicKey` with a
	/// `namedCurve` parameter (RFC 5480 §2.1.1.1).
	fn named_curve(algorithm: AlgorithmIdentifierRef<'_>) -> Option<ObjectIdentifier> {
		if algorithm.oid != ID_EC_PUBLIC_KEY {
			return None;
		}

		algorithm.parameters?.decode_as::<ObjectIdentifier>().ok()
	}

	/// The point that `bits` holds under `algorithm`, read by its SEC 1 form.
	///
	/// The key is a point when all three hold:
	///
	/// 1. `algorithm` is `id-ecPublicKey` on a named curve that no binary-field list of SEC 2 or X9.62 names.
	/// 2. Its form is one that RFC 5480 §2.2 admits.
	/// 3. The decoder that `curves` holds for the curve, if any, accepts it.
	///
	/// The parity rule of SEC 1 v2.0 §2.3.3 holds over an odd prime field
	/// alone, so the field of the curve decides how a key reads:
	///
	/// - A key on a binary-field curve of SEC 2 or ANSI X9.62 reads as its bits.
	/// - A key on any other named curve reads by the parity rule.
	fn point(
		algorithm: AlgorithmIdentifierRef<'a>,
		bits: BitStringRef<'a>,
		curves: KeyCurves,
	) -> Option<Sec1Point<'a>> {
		let curve = Self::named_curve(algorithm)?;
		let binary = BINARY_FIELD_CURVES.contains(&curve) || curve.parent() == Some(CURVE_X962_C_TWO);
		if binary {
			return None;
		}

		let octets = bits.as_bytes()?;
		let point = Sec1Point::read(octets)?;
		let refused = curves.decoder(curve).is_some_and(|decoder| !decoder.decodes(octets));
		(!refused).then_some(point)
	}
}

impl FixedTag for KeyValue<'_> {
	const TAG: Tag = Tag::BitString;
}

/// The key as the BIT STRING of the canonical SubjectPublicKeyInfo: a point in
/// its compressed SEC 1 form, or the bits of any other key as they arrived.
impl EncodeValue for KeyValue<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		match self {
			// The octet of unused bits and the form octet precede the
			// x-coordinate.
			Self::Point(point) => Length::try_from(point.x.len())? + 2u8,
			Self::Bits(bits) => bits.value_len(),
		}
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		match self {
			Self::Point(point) => {
				// The form octet is `0x02` for an even y and `0x03` for an
				// odd y (SEC 1 v2.0 §2.3.3).
				let form = 0x02 | u8::from(point.odd);
				writer.write(&[0, form])?;
				writer.write(point.x)
			}
			Self::Bits(bits) => bits.encode_value(writer),
		}
	}
}

/// The identity of a public key: its algorithm, its key in one form, and the
/// decoders it was read under.
///
/// [`Self::of`] reads it in place, so a comparison borrows each key. A point
/// reads as a [`Sec1Point`], so its two SEC 1 forms are one key, and every
/// other key reads as its bits, by the rule that [`CanonicalKey`] states.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeyIdentity<'a> {
	/// The algorithm identifier, with its parameters, such as the named curve.
	algorithm: AlgorithmIdentifierRef<'a>,
	/// The key, with a point in one form.
	key: KeyValue<'a>,
	/// The decoders the key was read under, which read a pin too.
	curves: KeyCurves,
}

impl<'a> KeyIdentity<'a> {
	/// The identity of the key `spki` holds, as `curves` reads it.
	pub(crate) fn of(spki: &'a SubjectPublicKeyInfoOwned, curves: KeyCurves) -> Self {
		Self::read(spki.owned_to_ref(), curves)
	}

	/// The identity of the key that `spki`, a borrowed SubjectPublicKeyInfo,
	/// holds, as `curves` reads it.
	pub(crate) fn read(spki: SubjectPublicKeyInfoRef<'a>, curves: KeyCurves) -> Self {
		let key = KeyValue::read(spki.algorithm, spki.subject_public_key, curves);
		Self { algorithm: spki.algorithm, key, curves }
	}

	/// Whether this identity names an elliptic-curve key that reads as no
	/// point, by the rule that [`CanonicalKey`] states. The handshake refuses
	/// every peer that holds such a key, which is one of these:
	///
	/// - An `id-ecPublicKey` key that reads as its bits.
	/// - A key under `id-ecDH` or `id-ecMQV` (RFC 5480 §2.1.2), which each use refuses.
	pub(crate) fn names_no_point(&self) -> bool {
		let restricted = self.algorithm.oid == ID_EC_DH || self.algorithm.oid == ID_EC_MQV;
		let unread = self.algorithm.oid == ID_EC_PUBLIC_KEY && matches!(self.key, KeyValue::Bits(_));
		restricted || unread
	}

	/// Whether this identity names a point on a named curve that its curves
	/// hold no decoder for. Its reader reads an off-curve encoding with the x
	/// and the y parity of the point as that point.
	pub(crate) fn names_an_undecoded_curve(&self) -> bool {
		let point = matches!(self.key, KeyValue::Point(_));
		let curve = KeyValue::named_curve(self.algorithm);
		point && curve.is_some_and(|curve| self.curves.decoder(curve).is_none())
	}

	/// The canonical form of this identity, the key of a store's key index and
	/// of a session's peer.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	pub(crate) fn to_canonical(self) -> crate::der::Result<CanonicalKey> {
		self.lend(|der| CanonicalKey(Arc::from(der)))
	}

	/// Lend the canonical DER of this identity to `view`.
	///
	/// It writes the DER on the stack when it fits [`INLINE_SIZE`] octets, so
	/// the canonical form of a named-curve key builds from the stack. A longer
	/// canonical form goes on the heap.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	pub(crate) fn lend<R>(&self, view: impl FnOnce(&[u8]) -> R) -> crate::der::Result<R> {
		let length = usize::try_from(self.encoded_len()?)?;
		let mut inline = [0u8; INLINE_SIZE];
		match inline.get_mut(..length) {
			Some(buffer) => {
				let der = self.encode_to_slice(buffer)?;
				Ok(view(der))
			}
			None => {
				let der = self.to_der()?;
				Ok(view(&der))
			}
		}
	}

	/// The [`KeyDigest`] of this identity. The encoder streams the canonical
	/// DER into the digest as it writes.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	fn digest(&self) -> crate::der::Result<KeyDigest> {
		let mut writer = DigestWriter(Sha3_256::new());
		self.encode(&mut writer)?;
		Ok(writer.0.finalize())
	}

	/// Whether `der` is the canonical DER of this identity, compared as the
	/// encoder writes it.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	fn encodes_to(&self, der: &[u8]) -> crate::der::Result<bool> {
		Comparing::is_written_by(der, |writer| self.encode(writer))
	}
}

/// The digest under which a [`KeyList`] and a `KeyIndex` find a key: the
/// SHA3-256 digest of its canonical DER. Each holds the key beside the
/// digest, and holds a key it finds to that DER.
type KeyDigest = Output<Sha3_256>;

/// The size in octets of the stack buffer that [`KeyIdentity::lend`] writes a
/// canonical form into. It holds the canonical form of every named-curve key
/// up to P-521: 90 octets for a point, and 158 octets for an uncompressed
/// encoding that a decoder refuses.
const INLINE_SIZE: usize = 192;

impl FixedTag for KeyIdentity<'_> {
	const TAG: Tag = Tag::Sequence;
}

/// The identity as the canonical SubjectPublicKeyInfo: the algorithm with its
/// parameters as they arrived, then the key as [`KeyValue`] encodes it.
impl EncodeValue for KeyIdentity<'_> {
	fn value_len(&self) -> crate::der::Result<Length> {
		self.algorithm.encoded_len()? + self.key.encoded_len()?
	}

	fn encode_value(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		self.algorithm.encode(writer)?;
		self.key.encode(writer)
	}
}

/// A public key in its canonical form, the DER of a SubjectPublicKeyInfo that
/// holds each key in one form.
///
/// Two keys are one key exactly when their canonical forms are one, under the
/// [`KeyCurves`] of the reader:
///
/// - A point of a named curve outside the binary-field curves of SEC 2 and
///   ANSI X9.62, in either SEC 1 form, reads as its compressed form
///   (RFC 5480 §2.2), and its negation is another key.
/// - Every other key keeps its bits as they arrived:
///   - An encoding that the decoder of its curve refuses.
///   - A malformed point, or a form that RFC 5480 §2.2 refuses.
///   - An `id-ecPublicKey` key with no named curve.
///   - A key on a binary-field curve of SEC 2 or ANSI X9.62.
///   - A key of another algorithm.
/// - The parameters of the algorithm stay as they arrived.
///
/// A session proves its peer by this value, so a gate compares it with the
/// [`Self::of`] or [`KeyCurves::canonical`] of a key it lists.
///
/// # Sources
///
/// - RFC 5480 §2.1.1 and §2.2, the named curve and the first octet of an
///   elliptic-curve key:
///   <https://datatracker.ietf.org/doc/html/rfc5480#section-2.2>
/// - SEC 1 v2.0 §2.3.3 and §2.3.4, a point as an octet string and its decode:
///   <https://www.secg.org/sec1-v2.pdf>
/// - SEC 2 v1.0 Appendix A and ANSI X9.62, the binary-field curves: <https://www.secg.org/SEC2-Ver-1.0.pdf>
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalKey(Arc<[u8]>);

impl CanonicalKey {
	/// The canonical form of the key that `spki` holds, read under
	/// [`KeyCurves::HOUSE`].
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::x509::CanonicalKey;
	/// use tightbeam::testing::fixtures::{TestCertificate, TestKey};
	///
	/// // One key in its uncompressed and its compressed SEC 1 form.
	/// let uncompressed = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
	/// let compressed = TestCertificate::with_compressed_key(uncompressed.clone());
	///
	/// let first = CanonicalKey::of(&uncompressed.tbs_certificate.subject_public_key_info)?;
	/// let second = CanonicalKey::of(&compressed.tbs_certificate.subject_public_key_info)?;
	/// assert_eq!(first, second);
	/// # Ok::<(), tightbeam::der::Error>(())
	/// ```
	pub fn of(spki: &SubjectPublicKeyInfoOwned) -> crate::der::Result<Self> {
		KeyCurves::HOUSE.canonical(spki)
	}

	/// The DER of the canonical SubjectPublicKeyInfo.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::x509::CanonicalKey;
	/// use tightbeam::der::Encode;
	/// use tightbeam::testing::fixtures::{TestCertificate, TestKey};
	///
	/// // The compressed form of a secp256k1 key is its canonical form.
	/// let certificate = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
	/// let compressed = TestCertificate::with_compressed_key(certificate);
	/// let spki = &compressed.tbs_certificate.subject_public_key_info;
	///
	/// let canonical = CanonicalKey::of(spki)?;
	/// assert_eq!(canonical.as_der(), spki.to_der()?.as_slice());
	/// # Ok::<(), tightbeam::der::Error>(())
	/// ```
	#[must_use]
	pub fn as_der(&self) -> &[u8] {
		&self.0
	}

	/// Whether this is the canonical form of the key that `spki` holds, read
	/// under [`KeyCurves::HOUSE`] as [`Self::of`] reads it. The canonical DER
	/// of `spki` compares with this form as the encoder writes it.
	#[cfg(feature = "colony")]
	pub(crate) fn is_key_of(&self, spki: &SubjectPublicKeyInfoOwned) -> bool {
		let identity = KeyIdentity::of(spki, KeyCurves::HOUSE);
		let matched = identity.encodes_to(self.as_der());
		// A key whose canonical form the encoder refuses is no key of a
		// canonical form, so it matches none.
		matched.unwrap_or(false)
	}

	/// The [`KeyDigest`] of this canonical form.
	fn digest(&self) -> KeyDigest {
		Sha3_256::digest(self.as_der())
	}
}

/// A map keyed by canonical keys, which finds the key of a SubjectPublicKeyInfo
/// in either SEC 1 form of its point.
///
/// - The index reads each key it inserts, finds, or removes under its own [`KeyCurves`].
/// - A lookup streams the canonical DER of a key into its digest, and
///   compares the key it finds as it encodes.
/// - The built-in trust store indexes its keys with one, and an outside store gets the same lookup.
///
/// # Examples
///
/// ```
/// use tightbeam::crypto::x509::KeyIndex;
/// use tightbeam::testing::fixtures::{TestCertificate, TestKey};
///
/// let uncompressed = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
/// let compressed = TestCertificate::with_compressed_key(uncompressed.clone());
///
/// // Index the key in its uncompressed form, and find it in the other.
/// let mut index = KeyIndex::default();
/// let replaced = index.insert(&uncompressed.tbs_certificate.subject_public_key_info, "enrolled")?;
/// assert_eq!(replaced, None);
///
/// let found = index.find(&compressed.tbs_certificate.subject_public_key_info);
/// assert_eq!(found, Some(&"enrolled"));
/// # Ok::<(), tightbeam::der::Error>(())
/// ```
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct KeyIndex<V> {
	/// Each indexed value beside the canonical form of its key, under the
	/// digest of that form.
	keys: HashMap<KeyDigest, (CanonicalKey, V)>,
	/// The decoders the index reads each key under.
	curves: KeyCurves,
}

/// An empty index that reads each key under [`KeyCurves::HOUSE`].
#[cfg(feature = "std")]
impl<V> Default for KeyIndex<V> {
	fn default() -> Self {
		Self::new(KeyCurves::HOUSE)
	}
}

#[cfg(feature = "std")]
impl<V> KeyIndex<V> {
	/// An empty index that reads a key under `curves`.
	#[must_use]
	pub fn new(curves: KeyCurves) -> Self {
		Self { keys: HashMap::new(), curves }
	}

	/// The value indexed under the key that `spki` holds, in either SEC 1 form
	/// of its point.
	#[must_use]
	pub fn find(&self, spki: &SubjectPublicKeyInfoOwned) -> Option<&V> {
		let identity = KeyIdentity::of(spki, self.curves);
		// A key whose canonical form the encoder refuses names no indexed key,
		// so the lookup finds nothing.
		let (key, value) = self.keys.get(&identity.digest().ok()?)?;
		identity.encodes_to(key.as_der()).ok()?.then_some(value)
	}

	/// The value indexed under `key`, a canonical form, found by its DER as it
	/// stands with no decode.
	///
	/// `key` reads under [`KeyCurves::HOUSE`], so an index under other curves
	/// finds each key whose canonical form the two readers share.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::crypto::x509::{CanonicalKey, KeyIndex};
	/// use tightbeam::testing::fixtures::{TestCertificate, TestKey};
	///
	/// let uncompressed = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
	/// let compressed = TestCertificate::with_compressed_key(uncompressed.clone());
	///
	/// // A session holds the canonical form of the key it proved.
	/// let mut index = KeyIndex::default();
	/// index.insert(&uncompressed.tbs_certificate.subject_public_key_info, "enrolled")?;
	/// let key = CanonicalKey::of(&compressed.tbs_certificate.subject_public_key_info)?;
	///
	/// assert_eq!(index.get(&key), Some(&"enrolled"));
	/// # Ok::<(), tightbeam::der::Error>(())
	/// ```
	#[must_use]
	pub fn get(&self, key: &CanonicalKey) -> Option<&V> {
		let (held, value) = self.keys.get(&key.digest())?;
		(held == key).then_some(value)
	}

	/// Index `value` under the key that `spki` holds, and return the value
	/// that key held before, if any.
	///
	/// # Errors
	///
	/// - [`der::Error`](crate::der::Error) -- the canonical form is longer than the DER length cap.
	pub fn insert(&mut self, spki: &SubjectPublicKeyInfoOwned, value: V) -> crate::der::Result<Option<V>> {
		let key = self.curves.canonical(spki)?;
		let replaced = self.keys.insert(key.digest(), (key, value));
		Ok(replaced.map(|(_, value)| value))
	}

	/// Remove the value indexed under the key that `spki` holds, in either
	/// SEC 1 form of its point, and return it.
	pub fn remove(&mut self, spki: &SubjectPublicKeyInfoOwned) -> Option<V> {
		let identity = KeyIdentity::of(spki, self.curves);

		// A key whose canonical form the encoder refuses names no indexed key,
		// so the removal finds nothing.
		let digest = identity.digest().ok()?;
		let (key, _) = self.keys.get(&digest)?;
		if !identity.encodes_to(key.as_der()).ok()? {
			return None;
		}

		self.keys.remove(&digest).map(|(_, value)| value)
	}
}

/// Why a list of keys, each the DER of a SubjectPublicKeyInfo, is refused.
///
/// A pin list and a peer list read their entries through one parse, so both
/// refuse the same entries. Each variant names the entry by its position, so
/// the operator can find it. A key no certificate can match would let the
/// peer it meant to name pass a deny list, so the whole list is refused.
#[derive(Errorizable, Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyListError {
	/// The entry is no SubjectPublicKeyInfo DER, or its canonical form
	/// exceeds the DER length cap.
	#[error("Key list entry {index} is no SubjectPublicKeyInfo")]
	Unreadable {
		/// The position of the entry in the list.
		index: usize,
	},
	/// The entry names an elliptic-curve key that reads as no point, which is
	/// one of these:
	///
	/// - A malformed point, or a form that RFC 5480 §2.2 refuses.
	/// - An encoding that the decoder of its curve refuses.
	/// - A key with no named curve.
	/// - A key on a binary-field curve of SEC 2 or ANSI X9.62.
	/// - A key under `id-ecDH` or `id-ecMQV` (RFC 5480 §2.1.2).
	///
	/// The handshake refuses every peer that holds one.
	#[error("Key list entry {index} names an elliptic-curve key that is no point")]
	NoPoint {
		/// The position of the entry in the list.
		index: usize,
	},
	/// The entry names a point on a named curve that the [`KeyCurves`] of the
	/// list holds no decoder for, so the list cannot tell the point from an
	/// off-curve encoding of another key. A set that holds a decoder of the
	/// curve reads the entry.
	#[error("Key list entry {index} names a curve the list holds no decoder for")]
	NoDecoder {
		/// The position of the entry in the list.
		index: usize,
	},
}

/// A list of keys, each read once from the DER of a SubjectPublicKeyInfo by
/// the rule of [`CanonicalKey`], under the decoders of one [`KeyCurves`].
///
/// [`PublicKeyPinning`] and [`PeerListGate`] each hold one, so a pin and a
/// peer-list entry name a key with its algorithm and its curve. A lookup
/// streams the canonical DER of the key it looks for into its digest, and
/// compares the key it finds as it encodes.
///
/// [`PeerListGate`]: crate::colony::hive::PeerListGate
/// [`PublicKeyPinning`]: crate::crypto::x509::policy::PublicKeyPinning
#[derive(Clone, Debug)]
pub(crate) struct KeyList {
	/// Each listed key, under the digest of its canonical form.
	keys: BTreeMap<KeyDigest, CanonicalKey>,
	/// The decoders the list reads each entry and each looked-up key under.
	curves: KeyCurves,
}

impl KeyList {
	/// The list of `keys`, each the DER of a SubjectPublicKeyInfo, read in
	/// place under `curves`.
	///
	/// # Errors
	///
	/// - [`KeyListError::Unreadable`] -- an entry is no SubjectPublicKeyInfo
	///   DER, or its canonical form exceeds the DER length cap.
	/// - [`KeyListError::NoPoint`] -- an entry names an elliptic-curve key that reads as no point.
	/// - [`KeyListError::NoDecoder`] -- an entry names a point on a curve that `curves` holds no decoder for.
	pub(crate) fn read<I, K>(curves: KeyCurves, keys: I) -> Result<Self, KeyListError>
	where
		I: IntoIterator<Item = K>,
		K: AsRef<[u8]>,
	{
		let read = |(index, der): (usize, K)| Self::entry(index, der.as_ref(), curves);
		let keys = keys.into_iter().enumerate().map(read);
		let keys = keys.map(|entry| entry.map(|key| (key.digest(), key)));
		let keys = keys.collect::<Result<BTreeMap<_, _>, _>>()?;
		Ok(Self { keys, curves })
	}

	/// The canonical form of the key of `der`, the SubjectPublicKeyInfo DER at
	/// `index` of the list, read in place under `curves`.
	///
	/// # Errors
	///
	/// - The errors of [`Self::read`], for the entry at `index`.
	fn entry(index: usize, der: &[u8], curves: KeyCurves) -> Result<CanonicalKey, KeyListError> {
		let unreadable = KeyListError::Unreadable { index };
		let spki = SubjectPublicKeyInfoRef::from_der(der).map_err(|_| unreadable)?;
		let identity = KeyIdentity::read(spki, curves);
		if identity.names_no_point() {
			return Err(KeyListError::NoPoint { index });
		}
		if identity.names_an_undecoded_curve() {
			return Err(KeyListError::NoDecoder { index });
		}

		identity.to_canonical().map_err(|_| unreadable)
	}

	/// Whether the list holds `key`, a canonical form a session holds.
	#[cfg(feature = "colony")]
	pub(crate) fn contains(&self, key: &CanonicalKey) -> bool {
		self.keys.get(&key.digest()).is_some_and(|held| held == key)
	}

	/// Whether the list holds the key that `spki` holds, read under the curves
	/// of the list, in either SEC 1 form of its point.
	pub(crate) fn holds(&self, spki: &SubjectPublicKeyInfoOwned) -> bool {
		let identity = KeyIdentity::of(spki, self.curves);
		let found = identity.digest().and_then(|digest| match self.keys.get(&digest) {
			Some(key) => identity.encodes_to(key.as_der()),
			None => Ok(false),
		});

		// A key whose canonical form the encoder refuses names no listed key,
		// so the lookup finds nothing.
		found.unwrap_or(false)
	}
}

#[cfg(all(test, feature = "std", feature = "signature"))]
mod tests {
	use crate::der::asn1::{BitString, ObjectIdentifier};
	use crate::der::oid::db::rfc8410::{ID_ED_25519, ID_X_25519};
	use crate::oids::{CURVE_NIST_P256, CURVE_NIST_P384, CURVE_NIST_P521, CURVE_SECP256K1};
	use crate::testing::fixtures::{TestCertificate, TestKey, TestP256Points};
	use crate::testing::TestResult;
	use crate::x509::Certificate;

	use super::*;

	/// `sect233k1`, a SEC 2 curve over a binary field.
	const SECT233K1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.26");

	/// `c2pnb163v1`, an ANSI X9.62 curve over a binary field.
	const C2PNB163V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.0.1");

	/// A decoder of secp256k1 that accepts every encoding. It breaks the
	/// contract of [`CurvePoints`] on an off-curve encoding, the one input on
	/// which two decoders of one curve can disagree, so it shows which of two
	/// decoders decides.
	///
	/// No runnable decoder breaks that contract, because [`Sec1Curve`] and
	/// [`TestP256Points`] each refuse an off-curve encoding.
	#[derive(Debug)]
	struct PermissiveSecp256k1;

	impl CurvePoints for PermissiveSecp256k1 {
		fn curve(&self) -> ObjectIdentifier {
			CURVE_SECP256K1
		}

		fn decodes(&self, _point: &[u8]) -> bool {
			true
		}
	}

	/// The real decoder of secp256k1 ahead of the permissive one.
	const STRICT_FIRST: KeyCurves = KeyCurves::new(&[&Sec1Curve::<Secp256k1>::new(), &PermissiveSecp256k1]);

	/// The permissive decoder of secp256k1 ahead of the real one.
	const PERMISSIVE_FIRST: KeyCurves = KeyCurves::new(&[&PermissiveSecp256k1, &Sec1Curve::<Secp256k1>::new()]);

	/// The set that holds no decoder.
	const NO_DECODER: KeyCurves = KeyCurves::new(&[]);

	/// An entry that reads the canonical form of the key of a
	/// SubjectPublicKeyInfo.
	type Canonical = fn(&SubjectPublicKeyInfoOwned) -> crate::der::Result<CanonicalKey>;

	/// The canonical form of the key of `spki`, read through its
	/// [`KeyIdentity`] under [`KeyCurves::HOUSE`].
	fn house_identity(spki: &SubjectPublicKeyInfoOwned) -> crate::der::Result<CanonicalKey> {
		KeyIdentity::of(spki, KeyCurves::HOUSE).to_canonical()
	}

	/// The fixed test certificate with its key in the compressed SEC 1 form.
	fn compressed() -> Certificate {
		TestCertificate::with_compressed_key(TestCertificate::insecure_fixed())
	}

	/// The fixed test certificate with its y-coordinate changed off the curve,
	/// so the encoding keeps the x-coordinate and the y parity of the fixed
	/// key.
	fn off_curve_alias() -> Certificate {
		TestCertificate::with_off_curve_key(TestCertificate::insecure_fixed())
	}

	/// The fixed test certificate with `point` as its key on the named curve
	/// `curve`.
	fn point_on(curve: ObjectIdentifier, point: &[u8]) -> Certificate {
		TestCertificate::with_curve_point(TestCertificate::insecure_fixed(), curve, point)
	}

	/// The fixed test certificate with its key under `oid` and no parameters,
	/// so its algorithm OID alone names its kind.
	fn under(oid: ObjectIdentifier) -> Certificate {
		let mut certificate = TestCertificate::insecure_fixed();
		let algorithm = &mut certificate.tbs_certificate.subject_public_key_info.algorithm;
		algorithm.oid = oid;
		algorithm.parameters = None;
		certificate
	}

	/// The fixed test certificate with its key under `oid` and the named
	/// curve it held, so its BIT STRING keeps the octets of the point.
	fn with_algorithm(oid: ObjectIdentifier) -> Certificate {
		let mut certificate = TestCertificate::insecure_fixed();
		certificate.tbs_certificate.subject_public_key_info.algorithm.oid = oid;
		certificate
	}

	/// [`under`] Ed25519 with a key of `len` octets.
	fn ed25519_of_len(len: usize) -> Certificate {
		let mut certificate = under(ID_ED_25519);
		let bits = BitString::from_bytes(&vec![0x2a; len]).expect("a key of whole octets is a BIT STRING");
		certificate.tbs_certificate.subject_public_key_info.subject_public_key = bits;
		certificate
	}

	/// The SEC 1 point that `certificate` holds as its key.
	fn point_of(certificate: &Certificate) -> Vec<u8> {
		let spki = &certificate.tbs_certificate.subject_public_key_info;
		spki.subject_public_key.raw_bytes().to_vec()
	}

	/// The P-256 key of RFC 6979 §A.2.5 in the uncompressed form with the
	/// second-lowest bit of y flipped, which solves no curve equation.
	fn p256_off_curve_alias() -> Vec<u8> {
		let mut alias = TestKey::RFC6979_P256_UNCOMPRESSED;
		let low = alias.last_mut().expect("the point ends in its y-coordinate");
		*low ^= 0b10;
		alias.to_vec()
	}

	/// The P-256 key of RFC 6979 §A.2.5 in the compressed form with one added
	/// to its x-coordinate, which gives no square.
	fn p256_x_of_no_point() -> Vec<u8> {
		let mut point = TestKey::RFC6979_P256_COMPRESSED;
		let low = point.last_mut().expect("the point ends in its x-coordinate");
		*low += 1;
		point.to_vec()
	}

	/// `index`, an empty index, once it holds the key of `held` with `value`.
	fn index_of<V>(mut index: KeyIndex<V>, held: &Certificate, value: V) -> KeyIndex<V> {
		let held = &held.tbs_certificate.subject_public_key_info;
		// An empty index replaces no value, so the insert returns `None`.
		index.insert(held, value).expect("a test key has a canonical form");
		index
	}

	// The canonical form of a key is the DER of its SubjectPublicKeyInfo, with
	// a point its decoder reads in the compressed form. Each row reads it
	// through the entry it names, and the DER encoder writes the expected form
	// outside the code under test.
	crate::tb_cases! {
		fn the_canonical_form_of((canonical, presented, expected): (Canonical, Certificate, Certificate))
			-> TestResult
		{
			let expected = TestCertificate::spki_der(&expected);
			let canonical = canonical(&presented.tbs_certificate.subject_public_key_info)?;
			assert_eq!(canonical.as_der(), expected.as_slice());
			Ok(())
		}
		cases {
			/// The canonical form of the uncompressed fixed key is the DER of
			/// its compressed SubjectPublicKeyInfo, which k256 compresses
			/// outside the code under test.
			an_uncompressed_point_is_its_compressed_der => (
				CanonicalKey::of,
				TestCertificate::insecure_fixed(),
				compressed(),
			),
			/// A key that reads as its bits keeps its DER as its canonical
			/// form.
			a_key_read_as_its_bits_is_its_der => (CanonicalKey::of, under(ID_ED_25519), under(ID_ED_25519)),
			/// An encoding that the decoder of its curve refuses reads as its
			/// bits, so it keeps its DER (SEC 1 v2.0 §2.3.4).
			a_point_its_decoder_refuses_is_its_der => (
				|spki| KeyCurves::HOUSE.canonical(spki),
				off_curve_alias(),
				off_curve_alias(),
			),
			/// The first decoder of a curve decides, so the real decoder ahead
			/// of a permissive one reads an off-curve alias as its bits.
			an_alias_read_by_a_strict_first_decoder_is_its_der => (
				|spki| STRICT_FIRST.canonical(spki),
				off_curve_alias(),
				off_curve_alias(),
			),
			/// The first decoder of a curve decides, so a permissive decoder
			/// ahead of the real one reads an off-curve alias as the point it
			/// names.
			an_alias_read_by_a_permissive_first_decoder_is_the_point_it_names => (
				|spki| PERMISSIVE_FIRST.canonical(spki),
				off_curve_alias(),
				compressed(),
			),
			/// The canonical form of the published uncompressed generator holds
			/// the compressed generator that SEC 2 v2.0 §2.4.1 publishes.
			the_generator_is_its_published_compressed_form => (
				CanonicalKey::of,
				point_on(CURVE_SECP256K1, &TestKey::SEC2_SECP256K1_G_UNCOMPRESSED),
				point_on(CURVE_SECP256K1, &TestKey::SEC2_SECP256K1_G_COMPRESSED),
			),
			/// The canonical form of the P-521 key of RFC 6979 §A.2.7 holds its
			/// compressed form, read with no decoder of P-521.
			the_rfc6979_p521_key_is_its_compressed_form => (
				CanonicalKey::of,
				point_on(CURVE_NIST_P521, &TestKey::RFC6979_P521_UNCOMPRESSED),
				point_on(CURVE_NIST_P521, &TestKey::RFC6979_P521_COMPRESSED),
			),
			/// A key of 178 octets, whose canonical form fills the inline bound
			/// to its last octet, keeps its whole DER.
			a_key_at_the_inline_bound_is_its_der => (CanonicalKey::of, ed25519_of_len(178), ed25519_of_len(178)),
			/// A key of 300 octets, whose canonical form exceeds the inline
			/// bound, keeps its whole DER.
			a_key_past_the_inline_bound_is_its_der => (CanonicalKey::of, ed25519_of_len(300), ed25519_of_len(300)),
			/// RFC 5480 §2.2 refuses the compact form, the octet `0x05` before
			/// the x-coordinate alone, so a key in it reads as its bits and
			/// keeps its DER.
			a_compact_point_is_its_der => (
				CanonicalKey::of,
				TestCertificate::with_compact_key(TestCertificate::insecure_fixed()),
				TestCertificate::with_compact_key(TestCertificate::insecure_fixed()),
			),
		}
	}

	// One point in its two SEC 1 forms is one key, read through the entry each
	// row names.
	crate::tb_cases! {
		fn one_point((canonical, left, right): (Canonical, Certificate, Certificate)) -> TestResult {
			let left = canonical(&left.tbs_certificate.subject_public_key_info)?;
			let right = canonical(&right.tbs_certificate.subject_public_key_info)?;
			assert_eq!(left, right);
			Ok(())
		}
		cases {
			/// One secp256k1 point in its compressed and its uncompressed form
			/// is one key.
			in_both_forms_is_one_key => (house_identity, compressed(), TestCertificate::insecure_fixed()),
			/// The P-256 key of RFC 6979 §A.2.5 in its two SEC 1 forms is one
			/// key, read by its form with no decoder of P-256.
			of_a_curve_without_a_decoder_in_both_forms_is_one_key => (
				CanonicalKey::of,
				point_on(CURVE_NIST_P256, &TestKey::RFC6979_P256_COMPRESSED),
				point_on(CURVE_NIST_P256, &TestKey::RFC6979_P256_UNCOMPRESSED),
			),
		}
	}

	// Two keys keep two canonical forms, read through the entry each row names.
	crate::tb_cases! {
		fn two_keys_are((canonical, left, right): (Canonical, Certificate, Certificate)) -> TestResult {
			let left = canonical(&left.tbs_certificate.subject_public_key_info)?;
			let right = canonical(&right.tbs_certificate.subject_public_key_info)?;
			assert_ne!(left, right);
			Ok(())
		}
		cases {
			/// A key on a SEC 2 binary-field curve reads as its bits, so its
			/// two forms are two keys (SEC 1 v2.0 §2.3.3).
			the_two_forms_of_a_key_on_a_sec2_binary_curve => (
				CanonicalKey::of,
				TestCertificate::with_named_curve(TestCertificate::insecure_fixed(), SECT233K1),
				TestCertificate::with_named_curve(compressed(), SECT233K1),
			),
			/// A key on an X9.62 binary-field curve reads as its bits, so its
			/// two forms are two keys.
			the_two_forms_of_a_key_on_an_x962_binary_curve => (
				CanonicalKey::of,
				TestCertificate::with_named_curve(TestCertificate::insecure_fixed(), C2PNB163V1),
				TestCertificate::with_named_curve(compressed(), C2PNB163V1),
			),
			/// A point and its negation share an x-coordinate and are two keys.
			a_point_and_its_negation => (
				house_identity,
				TestCertificate::insecure_fixed_negation(),
				TestCertificate::insecure_fixed(),
			),
			/// One point encoding under P-256 and under P-384 reads by its form
			/// under each, so the named curve alone separates the two keys.
			one_encoding_on_two_curves => (
				house_identity,
				TestCertificate::with_named_curve(TestCertificate::insecure_fixed(), CURVE_NIST_P256),
				TestCertificate::with_named_curve(TestCertificate::insecure_fixed(), CURVE_NIST_P384),
			),
			/// An encoding of the x-coordinate and the y parity of the fixed
			/// key that is no point of its curve reads as its bits, so it is
			/// another key (SEC 1 v2.0 §2.3.4).
			an_off_curve_alias_and_its_point => (house_identity, off_curve_alias(), TestCertificate::insecure_fixed()),
			/// One bit string under Ed25519 and under X25519 is two keys, which
			/// the algorithm OID alone separates (RFC 8410 §3).
			one_bit_string_under_two_algorithms => (house_identity, under(ID_ED_25519), under(ID_X_25519)),
		}
	}

	// A decoder of a curve accepts each encoding of a point of its curve and
	// refuses each encoding of none.
	crate::tb_cases! {
		fn a_decoder((decoder, point, decodes): (&dyn CurvePoints, Vec<u8>, bool)) {
			let decoded = decoder.decodes(&point);
			assert_eq!(decoded, decodes);
		}
		cases {
			/// The decoder of secp256k1 accepts its generator in the
			/// uncompressed form that SEC 2 v2.0 §2.4.1 publishes.
			of_secp256k1_accepts_the_published_uncompressed_generator => (
				&Sec1Curve::<Secp256k1>::new(),
				TestKey::SEC2_SECP256K1_G_UNCOMPRESSED.to_vec(),
				true,
			),
			/// The decoder of secp256k1 accepts its generator in the compressed
			/// form that SEC 2 v2.0 §2.4.1 publishes.
			of_secp256k1_accepts_the_published_compressed_generator => (
				&Sec1Curve::<Secp256k1>::new(),
				TestKey::SEC2_SECP256K1_G_COMPRESSED.to_vec(),
				true,
			),
			/// The test decoder of P-256 accepts the key of RFC 6979 §A.2.5 in
			/// the uncompressed form, whose coordinates solve the curve
			/// equation.
			of_p256_accepts_the_rfc6979_key_uncompressed => (
				&TestP256Points,
				TestKey::RFC6979_P256_UNCOMPRESSED.to_vec(),
				true,
			),
			/// The test decoder of P-256 accepts the key of RFC 6979 §A.2.5 in
			/// the compressed form, whose x-coordinate gives a square.
			of_p256_accepts_the_rfc6979_key_compressed => (
				&TestP256Points,
				TestKey::RFC6979_P256_COMPRESSED.to_vec(),
				true,
			),
			/// The test decoder of P-256 refuses the RFC 6979 key with the
			/// second-lowest bit of y flipped, which solves no curve equation.
			of_p256_refuses_an_off_curve_alias => (&TestP256Points, p256_off_curve_alias(), false),
			/// The test decoder of P-256 refuses a compressed point whose
			/// x-coordinate, the one of the RFC 6979 key plus one, gives no
			/// square.
			of_p256_refuses_an_x_of_no_point => (&TestP256Points, p256_x_of_no_point(), false),
		}
	}

	// A SEC 1 read names no point in an encoding of uneven halves, or in a
	// form that RFC 5480 §2.2 refuses.
	crate::tb_cases! {
		fn no_point_is_read_from(point: Vec<u8>) {
			let read = Sec1Point::read(&point);
			assert_eq!(read, None);
		}
		cases {
			/// An uncompressed point whose two halves differ in length holds no
			/// x and y of one field, so it is no point.
			an_uncompressed_encoding_of_uneven_halves => {
				[point_of(&TestCertificate::insecure_fixed()), vec![0]].concat()
			},
			/// RFC 5480 §2.2 refuses the hybrid form, so its octet `0x06` names
			/// no point.
			a_hybrid_encoding_of_even_y => {
				point_of(&TestCertificate::with_key_form(TestCertificate::insecure_fixed(), 0x06))
			},
			/// RFC 5480 §2.2 refuses the hybrid form, so its octet `0x07` names
			/// no point.
			a_hybrid_encoding_of_odd_y => {
				point_of(&TestCertificate::with_key_form(TestCertificate::insecure_fixed(), 0x07))
			},
		}
	}

	// A key index finds the key it holds by the point in either SEC 1 form,
	// read under its own curves, and by no other point.
	crate::tb_cases! {
		fn an_index_finds((empty, held, probe, expected): (KeyIndex<()>, Certificate, Certificate, Option<()>)) {
			let index = index_of(empty, &held, ());
			let found = index.find(&probe.tbs_certificate.subject_public_key_info).copied();
			assert_eq!(found, expected);
		}
		cases {
			/// A key index finds the key it holds by the point in its other
			/// SEC 1 form.
			a_key_by_its_point_in_the_other_form => (
				KeyIndex::default(),
				compressed(),
				TestCertificate::insecure_fixed(),
				Some(()),
			),
			/// A key index finds no key by the negation of the point it holds.
			no_key_by_the_negation_of_its_point => (
				KeyIndex::default(),
				TestCertificate::insecure_fixed(),
				TestCertificate::insecure_fixed_negation(),
				None,
			),
			/// A key index reads the key it inserts under its own curves, so an
			/// index with no decoder of secp256k1 reads an off-curve alias as
			/// the point it names, and finds that point by it.
			the_point_an_alias_names_under_its_own_curves => (
				KeyIndex::new(NO_DECODER),
				off_curve_alias(),
				TestCertificate::insecure_fixed(),
				Some(()),
			),
			/// The default index reads each key under [`KeyCurves::HOUSE`],
			/// whose decoder of secp256k1 refuses an off-curve alias, so the
			/// alias reads as its bits and names no point.
			no_key_by_the_point_an_alias_names_under_the_house_curves => (
				KeyIndex::default(),
				off_curve_alias(),
				TestCertificate::insecure_fixed(),
				None,
			),
			/// A key index finds a key whose canonical form exceeds the inline
			/// bound by its bits.
			a_key_past_the_inline_bound_by_its_bits => (
				KeyIndex::default(),
				ed25519_of_len(300),
				ed25519_of_len(300),
				Some(()),
			),
			/// A key index finds no key past the inline bound by a key one
			/// octet longer.
			no_key_past_the_inline_bound_by_a_longer_key => (
				KeyIndex::default(),
				ed25519_of_len(300),
				ed25519_of_len(301),
				None,
			),
		}
	}

	/// A key index that indexes a key again, in its other SEC 1 form, returns
	/// the value that the key held before.
	#[test]
	fn an_index_returns_the_value_it_replaces() -> TestResult {
		let mut index = index_of(KeyIndex::default(), &TestCertificate::insecure_fixed(), "first");
		let compressed = compressed();

		let replaced = index.insert(&compressed.tbs_certificate.subject_public_key_info, "second")?;
		assert_eq!(replaced, Some("first"));
		Ok(())
	}

	/// A key index removes the key it holds by the point in its other SEC 1
	/// form, and returns its value.
	#[test]
	fn an_index_removes_a_key_by_its_point_in_the_other_form() {
		let mut index = index_of(KeyIndex::default(), &TestCertificate::insecure_fixed(), "enrolled");
		let compressed = compressed();

		let removed = index.remove(&compressed.tbs_certificate.subject_public_key_info);
		assert_eq!(removed, Some("enrolled"));
	}

	/// A lookup of the key of a SubjectPublicKeyInfo in a key index.
	type IndexLookup = fn(&mut KeyIndex<()>, &SubjectPublicKeyInfoOwned) -> Option<()>;

	/// The canonical form of the key that `spki` holds.
	fn canonical_key(spki: &SubjectPublicKeyInfoOwned) -> CanonicalKey {
		CanonicalKey::of(spki).expect("a test key has a canonical form")
	}

	/// The key of the fixed test certificate, the digest of its canonical
	/// form, and the canonical form of an Ed25519 key, which a digest
	/// collision would hold under that digest.
	fn collision() -> (SubjectPublicKeyInfoOwned, KeyDigest, CanonicalKey) {
		let named = TestCertificate::insecure_fixed().tbs_certificate.subject_public_key_info;
		let digest = canonical_key(&named).digest();
		let other = canonical_key(&under(ID_ED_25519).tbs_certificate.subject_public_key_info);
		(named, digest, other)
	}

	// A key index compares the DER of the key it finds by a digest, so a key
	// of another DER under the digest of the key a lookup names gives the
	// lookup no value.
	crate::tb_cases! {
		fn an_index_holds_a_digest_hit_to_its_der(lookup: IndexLookup) {
			let (named, digest, other) = collision();
			let keys = HashMap::from([(digest, (other, ()))]);
			let mut index = KeyIndex { keys, curves: KeyCurves::HOUSE };

			let found = lookup(&mut index, &named);
			assert_eq!(found, None);
		}
		cases {
			find => |index, spki| index.find(spki).copied(),
			get => |index, spki| index.get(&canonical_key(spki)).copied(),
			remove => KeyIndex::remove,
		}
	}

	// A key list holds a key by the point in either SEC 1 form, under its
	// algorithm and its curve.
	crate::tb_cases! {
		fn a_list((listed, probe, held): (Certificate, Certificate, bool)) -> TestResult {
			let list = KeyList::read(KeyCurves::HOUSE, [TestCertificate::spki_der(&listed)])?;

			let holds = list.holds(&probe.tbs_certificate.subject_public_key_info);
			assert_eq!(holds, held);
			Ok(())
		}
		cases {
			/// A list of the negation of a key holds no point of that key,
			/// whose x-coordinate the negation shares.
			of_the_negation_holds_no_point_of_the_key => (
				TestCertificate::insecure_fixed_negation(),
				TestCertificate::insecure_fixed(),
				false,
			),
			/// A list of the compressed form of a point holds the point in its
			/// uncompressed form.
			holds_its_point_in_the_other_form => (compressed(), TestCertificate::insecure_fixed(), true),
			/// A key of another algorithm is another key, though its BIT STRING
			/// holds the octets of a listed point.
			holds_no_key_of_another_algorithm => (
				TestCertificate::insecure_fixed(),
				with_algorithm(ID_ED_25519),
				false,
			),
			/// A list of a key of another algorithm holds that key by its bits.
			holds_a_key_of_another_algorithm_by_its_bits => (under(ID_ED_25519), under(ID_ED_25519), true),
			/// A list holds a key whose canonical form exceeds the inline bound
			/// by its bits.
			holds_a_key_past_the_inline_bound_by_its_bits => (ed25519_of_len(300), ed25519_of_len(300), true),
			/// A list of a key past the inline bound holds no key one octet
			/// longer.
			holds_no_key_past_the_inline_bound_by_a_longer_key => (ed25519_of_len(300), ed25519_of_len(301), false),
		}
	}

	/// A lookup of the key of a SubjectPublicKeyInfo in a key list.
	type ListLookup = fn(&KeyList, &SubjectPublicKeyInfoOwned) -> bool;

	// A key list compares the DER of the key it finds by a digest, so a key of
	// another DER under the digest of the key a lookup names holds no key of
	// the lookup.
	crate::tb_cases! {
		fn a_list_holds_a_digest_hit_to_its_der(lookup: ListLookup) {
			let (named, digest, other) = collision();
			let keys = BTreeMap::from([(digest, other)]);
			let list = KeyList { keys, curves: KeyCurves::HOUSE };

			let held = lookup(&list, &named);
			assert!(!held);
		}
		cases {
			holds => KeyList::holds,
			#[cfg(feature = "colony")]
			contains => |list, spki| list.contains(&canonical_key(spki)),
		}
	}

	// A key list refuses the whole list for an entry it cannot read, and names
	// that entry by its index.
	crate::tb_cases! {
		fn a_list_refuses((curves, entries, refusal): (KeyCurves, Vec<Vec<u8>>, KeyListError)) {
			let refused = KeyList::read(curves, entries);
			assert_eq!(refused.err(), Some(refusal));
		}
		cases {
			/// A list read with no decoder of secp256k1 cannot tell a point of
			/// that curve from an off-curve alias, so it refuses the entry with
			/// its index.
			a_point_of_a_curve_it_holds_no_decoder_for => (
				NO_DECODER,
				vec![TestCertificate::spki_der(&TestCertificate::insecure_fixed())],
				KeyListError::NoDecoder { index: 0 },
			),
			/// An entry that is no SubjectPublicKeyInfo refuses the list with
			/// its index.
			an_unreadable_entry_with_its_index => (
				KeyCurves::HOUSE,
				vec![TestCertificate::spki_der(&TestCertificate::insecure_fixed()), b"no key".to_vec()],
				KeyListError::Unreadable { index: 1 },
			),
		}
	}
}

/// Code proofs of the SEC 1 point forms, which `cargo kani` runs on every point
/// with two-octet coordinates.
#[cfg(kani)]
mod proofs {
	use super::*;
	use crate::der::SliceWriter;

	/// The compressed and the uncompressed form of one point read as its
	/// parity and its x-coordinate, and the canonical encoding of that value
	/// reads back as it, so a pin of either form finds the key and no other.
	#[kani::proof]
	#[kani::unwind(6)]
	fn both_forms_of_a_point_read_as_one_key() {
		let x: [u8; 2] = kani::any();
		let y: [u8; 2] = kani::any();
		let odd = y[1] & 1 == 1;

		let compressed = [0x02 | u8::from(odd), x[0], x[1]];
		let uncompressed = [0x04, x[0], x[1], y[0], y[1]];
		let short = Sec1Point::read(&compressed);
		let long = Sec1Point::read(&uncompressed);

		kani::cover!(short.is_some_and(|point| point.odd), "an odd point reads in both forms");
		kani::cover!(short.is_some_and(|point| !point.odd), "an even point reads in both forms");

		assert!(short == Some(Sec1Point { odd, x: &x }));
		assert!(short == long);

		let Some(point) = short else {
			return;
		};

		let mut buffer = [0u8; 4];
		let mut writer = SliceWriter::new(&mut buffer);
		let written = KeyValue::Point(point).encode_value(&mut writer);
		let canonical = writer.finish();
		let reads_back = canonical.is_ok_and(|octets| match octets.split_first() {
			Some((0, form)) => Sec1Point::read(form) == short,
			_ => false,
		});

		kani::cover!(written.is_ok() && reads_back, "the canonical encoding reads back as the point");

		assert!(written.is_ok() && reads_back);
	}
}
