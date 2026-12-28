//! The ASN.1 syntax of the four CMS types the `cms` crate lacks, each checked
//! field by field against the ASN.1 module of its RFC. A frame carries an
//! [`AuthEnvelopedData`] in every build, so the syntax compiles in every
//! build.

use crate::cms::cert::x509::attr::Attributes;
use crate::cms::content_info::CmsVersion;
use crate::cms::enveloped_data::{
	EncryptedContentInfo, EncryptedKey, OriginatorInfo, RecipientIdentifier, RecipientInfos, UserKeyingMaterial,
};
use crate::der::asn1::OctetString;
use crate::der::Sequence;
use crate::spki::AlgorithmIdentifierOwned;
use crate::wire::wire_sequence;

#[cfg(feature = "aead")]
use crate::der::asn1::OctetStringRef;
#[cfg(feature = "aead")]
use crate::der::{Decode, Encode, Length, Reader, Writer};
#[cfg(feature = "aead")]
use crate::spki::AlgorithmIdentifierRef;

#[cfg(all(feature = "hpke", feature = "signature"))]
use crate::asn1::admission::Comparing;

/// `AuthEnvelopedData` ([RFC 5083 §2.1][rfc5083-2.1]): a content encrypted
/// under an authenticated cipher for one or more recipients.
///
/// ```text
/// AuthEnvelopedData ::= SEQUENCE {
///   version CMSVersion,
///   originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL,
///   recipientInfos RecipientInfos,
///   authEncryptedContentInfo EncryptedContentInfo,
///   authAttrs [1] IMPLICIT AuthAttributes OPTIONAL,
///   mac MessageAuthenticationCode,
///   unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }
/// ```
///
/// [rfc5083-2.1]: https://datatracker.ietf.org/doc/html/rfc5083#section-2.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AuthEnvelopedData {
	/// The syntax version, which RFC 5083 §2.1 sets to 0.
	pub version: CmsVersion,
	/// The originator's certificates and revocation lists.
	#[asn1(
		context_specific = "0",
		tag_mode = "IMPLICIT",
		constructed = "true",
		optional = "true"
	)]
	pub originator_info: Option<OriginatorInfo>,
	/// One `RecipientInfo` for each recipient of the content key.
	pub recipient_infos: RecipientInfos,
	/// The content type, the cipher with its parameters, and the ciphertext.
	pub auth_encrypted_content_info: EncryptedContentInfo,
	/// The attributes the cipher authenticates as associated data.
	#[asn1(
		context_specific = "1",
		tag_mode = "IMPLICIT",
		constructed = "true",
		optional = "true"
	)]
	pub auth_attrs: Option<Attributes>,
	/// The authentication tag of the cipher.
	pub mac: OctetString,
	/// The attributes outside the authentication tag (RFC 5083 §2.1).
	#[asn1(
		context_specific = "2",
		tag_mode = "IMPLICIT",
		constructed = "true",
		optional = "true"
	)]
	pub unauth_attrs: Option<Attributes>,
}

/// `KEMRecipientInfo` ([RFC 9629 §3][rfc9629-3]): a content key wrapped under
/// a key that a KEM shared secret derives, carried as the value of an
/// `OtherRecipientInfo` of type `id-ori-kem`.
///
/// ```text
/// KEMRecipientInfo ::= SEQUENCE {
///   version CMSVersion,  -- always set to 0
///   rid RecipientIdentifier,
///   kem KEMAlgorithmIdentifier,
///   kemct OCTET STRING,
///   kdf KeyDerivationAlgorithmIdentifier,
///   kekLength INTEGER (1..65535),
///   ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL,
///   wrap KeyEncryptionAlgorithmIdentifier,
///   encryptedKey EncryptedKey }
/// ```
///
/// [rfc9629-3]: https://datatracker.ietf.org/doc/html/rfc9629#section-3
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct KemRecipientInfo {
	/// The syntax version, which RFC 9629 §3 sets to 0.
	pub version: CmsVersion,
	/// The certificate or key the sender encapsulated to.
	pub rid: RecipientIdentifier,
	/// The KEM and its parameters.
	pub kem: AlgorithmIdentifierOwned,
	/// The ciphertext the KEM's `Encapsulate` produced.
	pub kemct: OctetString,
	/// The KDF that derives the key-encryption key from the KEM shared secret.
	pub kdf: AlgorithmIdentifierOwned,
	/// The length in octets of the key-encryption key.
	pub kek_length: u16,
	/// The user keying material the KDF binds, when the sender gives one.
	#[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
	pub ukm: Option<UserKeyingMaterial>,
	/// The key-encryption algorithm that wraps the content key.
	pub wrap: AlgorithmIdentifierOwned,
	/// The wrapped content key.
	pub encrypted_key: EncryptedKey,
}

/// [`KemRecipientInfo`] borrowed from the buffer it arrived in, which a
/// typed decode reads the `wrap` of with no copy of a field.
///
/// The `rid` is the element as it arrived, and each other field decodes as
/// the field of the owned type does.
#[cfg(feature = "aead")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct KemRecipientInfoRef<'a> {
	/// The syntax version, which RFC 9629 §3 sets to 0.
	pub(crate) version: CmsVersion,
	/// The `RecipientIdentifier` element.
	pub(crate) rid: ArrivedElement<'a>,
	/// The KEM and its parameters.
	pub(crate) kem: AlgorithmIdentifierRef<'a>,
	/// The ciphertext the KEM's `Encapsulate` produced.
	pub(crate) kemct: OctetStringRef<'a>,
	/// The KDF that derives the key-encryption key from the KEM shared secret.
	pub(crate) kdf: AlgorithmIdentifierRef<'a>,
	/// The length in octets of the key-encryption key.
	pub(crate) kek_length: u16,
	/// The user keying material the KDF binds, when the sender gives one.
	#[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
	pub(crate) ukm: Option<OctetStringRef<'a>>,
	/// The key-encryption algorithm that wraps the content key.
	pub(crate) wrap: AlgorithmIdentifierRef<'a>,
	/// The wrapped content key.
	pub(crate) encrypted_key: OctetStringRef<'a>,
}

/// One DER element of any tag, borrowed as the TLV it arrived as.
///
/// A reader compares the element with the DER of a value it holds, and
/// decodes the element only when the two differ.
#[cfg(feature = "aead")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ArrivedElement<'a>(&'a [u8]);

#[cfg(all(feature = "hpke", feature = "signature"))]
impl<'a> ArrivedElement<'a> {
	/// The DER of the element, its tag and length included.
	#[cfg(feature = "colony")]
	pub(crate) fn as_der(&self) -> &'a [u8] {
		self.0
	}

	/// The `T` that the element is the DER of.
	///
	/// # Errors
	///
	/// - [`crate::der::Error`] -- the element is no DER of a `T`.
	pub(crate) fn decode_as<T: Decode<'a>>(&self) -> crate::der::Result<T> {
		T::from_der(self.0)
	}

	/// Whether the element is the DER that `value` encodes, compared as it
	/// writes.
	///
	/// # Errors
	///
	/// - The encode error of `value`.
	pub(crate) fn is_encoding_of(&self, value: &impl Encode) -> crate::der::Result<bool> {
		Comparing::is_written_by(self.0, |writer| value.encode(writer))
	}
}

/// The element reads as the next TLV of the reader, of any tag.
#[cfg(feature = "aead")]
impl<'a> Decode<'a> for ArrivedElement<'a> {
	fn decode<R: Reader<'a>>(reader: &mut R) -> crate::der::Result<Self> {
		reader.tlv_bytes().map(Self)
	}
}

/// The element encodes as the TLV it arrived as.
#[cfg(feature = "aead")]
impl Encode for ArrivedElement<'_> {
	fn encoded_len(&self) -> crate::der::Result<Length> {
		Length::try_from(self.0.len())
	}

	fn encode(&self, writer: &mut impl Writer) -> crate::der::Result<()> {
		writer.write(self.0)
	}
}

/// `CMSORIforKEMOtherInfo` ([RFC 9629 §5][rfc9629-5]): the `info` the KDF of
/// a `KEMRecipientInfo` derives the key-encryption key under.
///
/// ```text
/// CMSORIforKEMOtherInfo ::= SEQUENCE {
///   wrap KeyEncryptionAlgorithmIdentifier,
///   kekLength INTEGER (1..65535),
///   ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL }
/// ```
///
/// [rfc9629-5]: https://datatracker.ietf.org/doc/html/rfc9629#section-5
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CmsOriForKemOtherInfo {
	/// The `wrap` of the `KEMRecipientInfo`.
	pub wrap: AlgorithmIdentifierOwned,
	/// The `kekLength` of the `KEMRecipientInfo`.
	pub kek_length: u16,
	/// The `ukm` of the `KEMRecipientInfo`, when it carries one.
	#[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
	pub ukm: Option<UserKeyingMaterial>,
}

/// `GCMParameters` ([RFC 5084 §3.2][rfc5084-3.2]): the nonce and the tag
/// length of an AES-GCM content-encryption algorithm.
///
/// ```text
/// GCMParameters ::= SEQUENCE {
///   aes-nonce        OCTET STRING, -- recommended size is 12 octets
///   aes-ICVlen       AES-GCM-ICVlen DEFAULT 12 }
///
/// AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16)
/// ```
///
/// DER omits a value equal to its default, so `aes-ICVlen` encodes when it is
/// 16 and is absent when it is 12. The decoder refuses it present at 12.
///
/// [rfc5084-3.2]: https://datatracker.ietf.org/doc/html/rfc5084#section-3.2
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GcmParameters {
	/// The nonce of the one encryption.
	pub aes_nonce: OctetString,
	/// The length of the authentication tag in octets.
	pub aes_icv_len: u8,
}

wire_sequence!(GcmParameters { aes_nonce: plain, aes_icv_len: default(DEFAULT_ICV_LEN) });

/// [`GcmParameters`] with the nonce borrowed, which a seal encodes from the
/// nonce it drew and an open reads in place, with no copy of the nonce.
#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GcmParametersRef<'a> {
	/// The nonce of the one encryption.
	pub(crate) aes_nonce: OctetStringRef<'a>,
	/// The length of the authentication tag in octets.
	pub(crate) aes_icv_len: u8,
}

#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
wire_sequence!(GcmParametersRef<'a> { aes_nonce: plain, aes_icv_len: default(DEFAULT_ICV_LEN) });

/// The default `aes-ICVlen` of RFC 5084 §3.2.
const DEFAULT_ICV_LEN: u8 = 12;

#[cfg(test)]
mod tests {
	use super::*;
	use crate::asn1::admission::fixtures::{der_refusal, tlv};
	use crate::der::{Decode, ErrorKind, Tag};

	/// The DER of `GCMParameters` that writes the default tag length of 12 as
	/// a field.
	fn with_a_present_default_tag_length() -> Vec<u8> {
		let fields = [tlv(Tag::OctetString, &[0x00; 12]), tlv(Tag::Integer, &[12])];
		tlv(Tag::Sequence, &fields.concat())
	}

	/// A present default tag length is refused as non-canonical, by the owned
	/// parameters and by the borrowed form that an open reads.
	#[test]
	fn a_present_default_tag_length_is_refused_as_noncanonical() {
		let explicit = with_a_present_default_tag_length();
		let noncanonical = Some(ErrorKind::Noncanonical { tag: Tag::Integer });
		assert_eq!(der_refusal(GcmParameters::from_der(&explicit)), noncanonical);
		#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
		assert_eq!(der_refusal(GcmParametersRef::from_der(&explicit)), noncanonical);
	}
}
