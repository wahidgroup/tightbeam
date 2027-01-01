//! The TightBeam frame and its metadata.
//!
//! [`Frame`] and [`Metadata`] keep their fields private to this module, so a
//! frame carries only the fields its version allows:
//!
//! - A frame enters through [`FrameBuilder`](crate::builder::frame::FrameBuilder) or through the DER decoder.
//! - Every in-place change runs through a method defined in this module or its children.

use core::fmt;

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::asn1::{AuthEnvelopedData, CompressedData, DigestInfo, MessagePriority, SignerInfo, Version, WireDer};
use crate::der::{Tag, TagNumber};
use crate::matrix::MatrixDyn;
use crate::version::GatedField;
use crate::wire::wire_sequence;

#[cfg(feature = "builder")]
use crate::builder::error::{BuildError, MetadataError};
#[cfg(feature = "builder")]
use crate::builder::MetadataBuilder;
#[cfg(feature = "zeroize")]
use crate::zeroize::Zeroize;

mod arrived;
mod compress;
mod install;
mod sealer;
mod signed;

#[cfg(feature = "aead")]
mod aead;
#[cfg(any(feature = "digest", feature = "colony-wire"))]
mod integrity;
#[cfg(any(feature = "digest", feature = "signature"))]
mod scaffold;
#[cfg(feature = "signature")]
mod signature;

#[cfg(all(feature = "bpsec", feature = "signature"))]
pub(crate) use arrived::{ArrivedFrame, BundleSignature, NamedBundle};
pub use install::InstallStep;
#[cfg(any(feature = "digest", feature = "colony-wire"))]
pub(crate) use integrity::HeldOctets;
#[cfg(feature = "digest")]
pub(crate) use scaffold::FrameIntegrityScaffold;
#[cfg(feature = "signature")]
pub(crate) use scaffold::TbsParts;
pub use sealer::Sealer;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub(crate) use signed::ArrivedCertificates;
pub use signed::Signed;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub(crate) use signed::CERTIFICATES_TAG;

/// The per-message metadata that a [`Frame`] carries beside its body.
///
/// The frame version determines which fields are present.
///
/// ASN.1 Definition:
/// ```asn1
/// Metadata ::= SEQUENCE {
///     id               OCTET STRING,
///     order            INTEGER,
///     compactness      CompressedData OPTIONAL,
///     integrity        [0] DigestInfo OPTIONAL,
///     confidentiality  [1] AuthEnvelopedData OPTIONAL,
///     priority         [2] MessagePriority OPTIONAL,
///     lifetime         [3] INTEGER OPTIONAL,
///     previousFrame    [4] DigestInfo OPTIONAL,
///     matrix           [5] Matrix OPTIONAL
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
pub struct Metadata {
	id: Vec<u8>,
	order: u64,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	compactness: Option<CompressedData>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	integrity: Option<DigestInfo>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	confidentiality: Option<WireDer<AuthEnvelopedData>>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	priority: Option<MessagePriority>,
	lifetime: Option<u64>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	previous_frame: Option<DigestInfo>,
	matrix: Option<MatrixDyn>,
}

wire_sequence!(Metadata {
	id: octets,
	order: plain,
	compactness: plain,
	integrity: ctx(TagNumber::N0),
	confidentiality: ctx(TagNumber::N1),
	priority: ctx(TagNumber::N2),
	lifetime: ctx(TagNumber::N3),
	previous_frame: ctx(TagNumber::N4),
	matrix: ctx(TagNumber::N5),
});

impl Metadata {
	/// Metadata with an empty id, order zero, and no optional field, which
	/// every version carries.
	fn empty() -> Self {
		Self {
			id: Vec::new(),
			order: 0,
			compactness: None,
			integrity: None,
			confidentiality: None,
			priority: None,
			lifetime: None,
			previous_frame: None,
			matrix: None,
		}
	}

	/// The message identifier.
	///
	/// Receivers use it for idempotence and to correlate a response with its
	/// request.
	pub fn id(&self) -> &[u8] {
		&self.id
	}

	/// The protocol-opaque ordering value, such as a Unix timestamp or a
	/// per-channel counter.
	pub fn order(&self) -> u64 {
		self.order
	}

	/// The compression parameters when the message body is compressed.
	pub fn compactness(&self) -> Option<&CompressedData> {
		self.compactness.as_ref()
	}

	/// The Message Integrity (MI) commitment over the message body (V1+).
	///
	/// Unlike Frame Integrity ([`Frame::integrity`]), this digest covers the
	/// message, and it still verifies after a decryption in place.
	pub fn integrity(&self) -> Option<&DigestInfo> {
		self.integrity.as_ref()
	}

	/// The envelope of the message body when the body is encrypted (V1+).
	///
	/// The ciphertext travels in [`Frame::message`], detached from the
	/// envelope (RFC 5652 §6.1).
	pub fn confidentiality(&self) -> Option<&AuthEnvelopedData> {
		self.confidentiality.as_ref().map(WireDer::value)
	}

	/// The delivery priority (V2+).
	pub fn priority(&self) -> Option<MessagePriority> {
		self.priority
	}

	/// The time-to-live in seconds (V2+).
	pub fn lifetime(&self) -> Option<u64> {
		self.lifetime
	}

	/// The digest of the prior frame in a hash chain (V2+).
	///
	/// This digest links frames, and it stands apart from Message Integrity and
	/// Frame Integrity.
	pub fn previous_frame(&self) -> Option<&DigestInfo> {
		self.previous_frame.as_ref()
	}

	/// The routing matrix (V3+).
	pub fn matrix(&self) -> Option<&MatrixDyn> {
		self.matrix.as_ref()
	}

	/// The first field present here that `version` forbids.
	fn forbidden_field(&self, version: Version) -> Option<GatedField> {
		let present = [
			(GatedField::MessageIntegrity, self.integrity.is_some()),
			(GatedField::Confidentiality, self.confidentiality.is_some()),
			(GatedField::Priority, self.priority.is_some()),
			(GatedField::Lifetime, self.lifetime.is_some()),
			(GatedField::PreviousFrame, self.previous_frame.is_some()),
			(GatedField::Matrix, self.matrix.is_some()),
		];

		first_forbidden(version, present)
	}
}

#[cfg(feature = "builder")]
impl Metadata {
	/// Assemble the metadata a builder describes, and leave the version check
	/// to the frame that carries it.
	///
	/// The frame build takes this path, so [`Frame::assemble`] refuses a
	/// metadata field and a frame field below their versions with one error.
	///
	/// # Errors
	///
	/// - [`MetadataError::MissingId`] -- the builder has no id.
	/// - [`MetadataError::MissingOrder`] -- the builder has no order.
	pub(crate) fn assemble(builder: MetadataBuilder) -> Result<Self, BuildError> {
		let MetadataBuilder {
			version: _,
			id,
			order,
			integrity,
			compactness,
			confidentiality,
			priority,
			lifetime,
			previous_frame,
			matrix,
		} = builder;

		let id = id.ok_or(BuildError::InvalidMetadata(MetadataError::MissingId))?;
		let order = order.ok_or(BuildError::InvalidMetadata(MetadataError::MissingOrder))?;

		Ok(Self {
			id,
			order,
			compactness,
			integrity,
			confidentiality,
			priority,
			lifetime,
			previous_frame,
			matrix,
		})
	}
}

#[cfg(feature = "builder")]
impl TryFrom<MetadataBuilder> for Metadata {
	type Error = BuildError;

	/// Assemble the metadata a builder describes.
	///
	/// # Errors
	///
	/// - [`MetadataError::MissingId`] -- the builder has no id.
	/// - [`MetadataError::MissingOrder`] -- the builder has no order.
	/// - [`MetadataError::UnsupportedField`] -- a set field is gated above the builder's version.
	fn try_from(builder: MetadataBuilder) -> Result<Self, Self::Error> {
		let version = builder.version;
		let metadata = Self::assemble(builder)?;

		if let Some(field) = metadata.forbidden_field(version) {
			return Err(BuildError::InvalidMetadata(MetadataError::UnsupportedField { field, version }));
		}

		Ok(metadata)
	}
}

/// The core TightBeam message structure.
///
/// The version field determines which metadata fields the frame may carry.
/// The signature covers the version, the metadata, the message, and the
/// frame integrity.
///
/// No frame carries a field its version forbids:
///
/// - [`FrameBuilder`](crate::builder::FrameBuilder) and the DER decoder refuse one.
/// - Every method that changes a frame in place refuses one too.
///
/// ASN.1 Definition:
/// ```asn1
/// Frame ::= SEQUENCE {
///     version        Version,
///     metadata       Metadata,
///     message        OCTET STRING,
///     integrity      [0] DigestInfo OPTIONAL,
///     nonrepudiation [1] SignerInfo OPTIONAL
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "zeroize", derive(zeroize::ZeroizeOnDrop))]
pub struct Frame {
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	version: Version,
	metadata: Metadata,
	message: Vec<u8>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	integrity: Option<DigestInfo>,
	#[cfg_attr(feature = "zeroize", zeroize(skip))]
	nonrepudiation: Option<Signed<SignerInfo>>,
}

wire_sequence!(encode Frame {
	version: plain,
	metadata: plain,
	message: octets,
	integrity: ctx(TagNumber::N0),
	nonrepudiation: ctx(TagNumber::N1),
});

/// The frame's identity for error strings and logs: its version and its
/// message id as hex bytes.
///
/// The body is application plaintext, so `Display` prints the identity and
/// `Debug` prints the body as its byte length. An error that carries a frame
/// reaches a consumer log without the payload either way (CWE-532).
impl fmt::Display for Frame {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "frame {:?} id {:02x?}", self.version, self.metadata.id)
	}
}

/// Every field of the frame, with the message as its byte length.
impl fmt::Debug for Frame {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Frame")
			.field("version", &self.version)
			.field("metadata", &self.metadata)
			.field("message_len", &self.message.len())
			.field("integrity", &self.integrity)
			.field("nonrepudiation", &self.nonrepudiation)
			.finish()
	}
}

/// The transform a frame body still needs before a decode.
///
/// Callers read it through [`Frame::body_transform`], and each maps it to its
/// own policy: a typed decode and the router refuse, and a servlet applies
/// the transform.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyTransform {
	/// The body is encrypted. The decrypt also inflates a body that was
	/// compressed before encryption.
	Decrypt,
	/// The body is compressed and in cleartext.
	Inflate,
}

/// The transform as the verb that names it: `decrypt` or `inflate`.
impl fmt::Display for BodyTransform {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Decrypt => f.write_str("decrypt"),
			Self::Inflate => f.write_str("inflate"),
		}
	}
}

/// The Frame Integrity (FI) digest and the signature that an open in place
/// takes out of a frame.
///
/// An open rewrites the body and the metadata field that described it. The
/// FI digest covers that metadata, and the signature covers the frame as it
/// arrived, so neither verifies after the open. A caller verifies both before
/// the open, and reads them here after it, such as to name the signer.
///
/// # Examples
///
/// ```
/// use tightbeam::compose;
/// use tightbeam::crypto::hash::Sha3_256;
/// use tightbeam::crypto::sign::ecdsa::Secp256k1Signature;
/// use tightbeam::testing::{TestIdentity, TestKey, TestMessage};
///
/// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// # runtime.block_on(async {
/// let (_, sealer) = TestKey::insecure_fixed_cipher();
/// let signer = TestIdentity::certified(TestKey::insecure_fixed_signing());
/// let mut frame = compose! {
///     V1: id: "opened",
///         order: 1u64,
///         message: TestMessage::sample(None),
///         confidentiality: sealer,
///         nonrepudiation<Secp256k1Signature, _>: signer,
///         frame_integrity: type Sha3_256
/// }?;
/// let signature = frame.nonrepudiation().cloned();
///
/// let (_, opener) = TestKey::insecure_fixed_cipher();
/// let opened = frame.decrypt_in_place(&opener, None).await?;
/// assert_eq!((frame.integrity(), frame.nonrepudiation()), (None, None));
/// assert_eq!(opened.nonrepudiation(), signature.as_ref());
/// assert!(opened.integrity().is_some());
/// # Ok::<(), tightbeam::TightBeamError>(())
/// # })?;
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[must_use = "the open takes the FI digest and the signature out of the frame"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
	integrity: Option<DigestInfo>,
	nonrepudiation: Option<Signed<SignerInfo>>,
}

impl Opened {
	/// The FI digest the frame carried, over the metadata as it arrived.
	pub fn integrity(&self) -> Option<&DigestInfo> {
		self.integrity.as_ref()
	}

	/// The signature the frame carried, over the frame as it arrived.
	pub fn nonrepudiation(&self) -> Option<&Signed<SignerInfo>> {
		self.nonrepudiation.as_ref()
	}
}

impl AsRef<Frame> for Frame {
	fn as_ref(&self) -> &Frame {
		self
	}
}

impl Frame {
	/// Assemble a frame from parts the builder produced.
	///
	/// # Errors
	///
	/// - [`crate::TightBeamError::UnsupportedField`] -- a part carries a field that `version` forbids.
	/// - [`crate::TightBeamError::InvalidMetadata`] -- the `compactness` is
	///   not version 0, or carries an `eContent`.
	#[cfg(feature = "builder")]
	pub(crate) fn assemble(
		version: Version,
		metadata: Metadata,
		message: impl Into<Vec<u8>>,
		integrity: Option<DigestInfo>,
	) -> crate::error::Result<Self> {
		let message = message.into();
		let frame = Self { version, metadata, message, integrity, nonrepudiation: None };
		frame.refuse(frame.forbidden_field())?;
		frame.metadata.ensure_carried_compactness()?;

		Ok(frame)
	}

	/// A V0 hop-local frame that carries already-encoded bytes.
	///
	/// A V0 frame with no optional field passes every version gate, so this
	/// constructor is infallible.
	#[cfg(feature = "colony-wire")]
	pub(crate) fn v0(id: impl AsRef<[u8]>, message: impl Into<Vec<u8>>) -> Self {
		let mut metadata = Metadata::empty();
		metadata.id = id.as_ref().to_vec();

		let message = message.into();
		Self { version: Version::V0, metadata, message, integrity: None, nonrepudiation: None }
	}

	/// The id of the frame that `der` encodes, read in place from the head of
	/// the frame: the frame `SEQUENCE`, its version, and the metadata
	/// `SEQUENCE`, whose first field is the id.
	///
	/// Each `SEQUENCE` reads within its declared length, and the id borrows
	/// from `der`.
	///
	/// # Errors
	///
	/// - [`crate::TightBeamError::SerializationError`] -- `der` is no single
	///   frame `SEQUENCE`, or it holds no version this crate knows, or no
	///   metadata `SEQUENCE` that opens with an id.
	#[cfg(feature = "colony-wire")]
	pub(crate) fn id_in(der: &(impl AsRef<[u8]> + ?Sized)) -> crate::error::Result<&[u8]> {
		use crate::der::asn1::{AnyRef, OctetStringRef};
		use crate::der::{Decode, SliceReader, Tagged};

		let frame = AnyRef::from_der(der.as_ref())?;
		frame.tag().assert_eq(Tag::Sequence)?;

		// Every version opens its metadata with the id, so the walk checks the
		// version and steps past it.
		let mut fields = SliceReader::new(frame.value())?;
		Version::decode(&mut fields)?;

		let metadata = AnyRef::decode(&mut fields)?;
		metadata.tag().assert_eq(Tag::Sequence)?;

		let id = OctetStringRef::decode(&mut SliceReader::new(metadata.value())?)?;
		Ok(id.as_bytes())
	}

	/// The protocol version, which gates the optional fields this frame
	/// carries.
	pub fn version(&self) -> Version {
		self.version
	}

	/// The frame metadata.
	pub fn metadata(&self) -> &Metadata {
		&self.metadata
	}

	/// The message body bytes.
	///
	/// These bytes are ciphertext while [`Metadata::confidentiality`] is set,
	/// and compressed while [`Metadata::compactness`] is set.
	pub fn message(&self) -> &[u8] {
		&self.message
	}

	/// Take the message body and drop the rest of the frame.
	pub fn into_message(mut self) -> Vec<u8> {
		core::mem::take(&mut self.message)
	}

	/// The Frame Integrity (FI) digest over the version and the metadata (V1+).
	///
	/// FI does not cover the message body. Verify FI before a decryption in
	/// place, because decryption rewrites the metadata.
	pub fn integrity(&self) -> Option<&DigestInfo> {
		self.integrity.as_ref()
	}

	/// The signature over the to-be-signed encoding of this frame (V1+).
	///
	/// A signature read from the wire is trusted only after [`Frame::verify`]
	/// or [`Frame::verify_under`] checks it.
	pub fn nonrepudiation(&self) -> Option<&Signed<SignerInfo>> {
		self.nonrepudiation.as_ref()
	}

	/// Take out the FI digest and the signature, which fail to verify once
	/// the body opens in place.
	fn take_opened(&mut self) -> Opened {
		let integrity = self.integrity.take();
		let nonrepudiation = self.nonrepudiation.take();
		Opened { integrity, nonrepudiation }
	}

	/// Replace the body with `body`. Under `zeroize` the replaced body wipes
	/// first, as the body of a dropped frame does.
	fn replace_body(&mut self, body: Vec<u8>) {
		#[cfg(feature = "zeroize")]
		self.message.zeroize();
		self.message = body;
	}

	/// The transform this body still needs before a decode.
	///
	/// [`None`] means the body is already decodable. Confidentiality is
	/// reported first: an encrypted body may also be compressed, and the
	/// inflate follows the decrypt rather than replacing it.
	#[must_use]
	pub fn body_transform(&self) -> Option<BodyTransform> {
		if self.metadata.confidentiality.is_some() {
			return Some(BodyTransform::Decrypt);
		}
		if self.metadata.compactness.is_some() {
			return Some(BodyTransform::Inflate);
		}

		None
	}

	/// The DER encoding of the `SignerIdentifier` this frame claims.
	///
	/// Per-signer budgets, replay slots, refusal journals, and gossip
	/// attribution all key on these bytes, so they agree on what one signer
	/// is. It returns [`None`] when the frame carries no signature or the
	/// identifier fails to encode.
	#[must_use]
	pub fn signer_id(&self) -> Option<Vec<u8>> {
		let signer_info = self.nonrepudiation.as_ref()?;
		crate::der::Encode::to_der(&signer_info.sid).ok()
	}

	/// The first field this frame carries that its version forbids.
	fn forbidden_field(&self) -> Option<GatedField> {
		let present = [
			(GatedField::FrameIntegrity, self.integrity.is_some()),
			(GatedField::Nonrepudiation, self.nonrepudiation.is_some()),
		];

		self.metadata
			.forbidden_field(self.version)
			.or_else(|| first_forbidden(self.version, present))
	}

	/// Refuse to add `field` when this frame's version forbids it.
	///
	/// # Errors
	///
	/// - [`crate::TightBeamError::UnsupportedField`] -- the frame's version
	///   forbids `field`. The error names the field and the frame version.
	fn ensure_allows(&self, field: GatedField) -> crate::error::Result<()> {
		let forbidden = (!self.version.allows(field)).then_some(field);
		self.refuse(forbidden)
	}

	/// Refuse `forbidden` when it names a field this frame's version forbids.
	///
	/// It is the one refusal of the version gate for a frame in memory, so the
	/// build and every change in place refuse with one error.
	///
	/// # Errors
	///
	/// - [`crate::TightBeamError::UnsupportedField`] -- `forbidden` names a
	///   field. The error names the field and the frame version.
	fn refuse(&self, forbidden: Option<GatedField>) -> crate::error::Result<()> {
		let Some(field) = forbidden else {
			return Ok(());
		};

		Err(crate::TightBeamError::UnsupportedField { field, version: self.version })
	}

	/// The decoder check that rejects a frame that carries a forbidden field,
	/// as [`GatedField`] requires, or whose envelope breaks the sealer rule of
	/// [`Frame::refuse_other_sealer`].
	fn refuse_inadmissible(&self) -> crate::der::Result<()> {
		if self.forbidden_field().is_some() {
			return Err(Tag::Sequence.value_error());
		}

		self.refuse_other_sealer()
	}
}

impl From<Frame> for Metadata {
	fn from(mut frame: Frame) -> Self {
		core::mem::replace(&mut frame.metadata, Metadata::empty())
	}
}

crate::impl_from!(Frame, tb => Version: tb.version);

/// The first field that is present and that `version` forbids.
fn first_forbidden<const N: usize>(version: Version, present: [(GatedField, bool); N]) -> Option<GatedField> {
	present
		.into_iter()
		.find(|&(field, is_present)| is_present && !version.allows(field))
		.map(|(field, _)| field)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::der::{Decode, Encode, ErrorKind};
	use crate::testing::fixtures::TestEnvelope;
	use crate::testing::{TestDigest, TestResult, TestSigner};

	/// A frame at `version` that carries `field`, built without the
	/// constructor's check.
	fn carrying(version: Version, field: GatedField) -> Frame {
		let mut frame = Frame {
			version,
			metadata: Metadata::empty(),
			message: Vec::new(),
			integrity: None,
			nonrepudiation: None,
		};

		match field {
			GatedField::MessageIntegrity => frame.metadata.integrity = Some(TestDigest::info()),
			GatedField::Confidentiality => frame.metadata.confidentiality = Some(sealed_content()),
			GatedField::FrameIntegrity => frame.integrity = Some(TestDigest::info()),
			GatedField::Nonrepudiation => frame.nonrepudiation = Some(TestSigner::info()),
			GatedField::Priority => frame.metadata.priority = Some(MessagePriority::Standard),
			GatedField::Lifetime => frame.metadata.lifetime = Some(60),
			GatedField::PreviousFrame => frame.metadata.previous_frame = Some(TestDigest::info()),
			GatedField::Matrix => frame.metadata.matrix = Some(MatrixDyn::default()),
		}

		frame
	}

	fn sealed_content() -> WireDer<AuthEnvelopedData> {
		WireDer::new(TestEnvelope::empty_auth_enveloped(crate::oids::DATA)).expect("the envelope encodes")
	}

	// At each version, the decoder and the version gate of a frame in memory
	// refuse a frame that carries a gated field exactly when the version lies
	// below the one that introduces the field. The decoder decodes an accepted
	// frame whole.
	crate::tb_cases! {
		fn each_version_carries_the_fields_that_it_allows((field, introduced): (GatedField, Version)) -> TestResult {
			for version in [Version::V0, Version::V1, Version::V2, Version::V3] {
				let frame = carrying(version, field);
				let forbidden = version < introduced;
				let decoded = Frame::from_der(&frame.to_der()?);
				let at = format!("{field:?} at {version:?}");

				assert_eq!(frame.forbidden_field(), forbidden.then_some(field), "{at}");
				match decoded {
					Ok(decoded) => assert!(!forbidden && decoded == frame, "{at}"),
					Err(error) => assert!(forbidden && error.kind() == ErrorKind::Value { tag: Tag::Sequence }, "{at}"),
				}
			}

			Ok(())
		}
		cases {
			message_integrity => (GatedField::MessageIntegrity, Version::V1),
			confidentiality => (GatedField::Confidentiality, Version::V1),
			frame_integrity => (GatedField::FrameIntegrity, Version::V1),
			nonrepudiation => (GatedField::Nonrepudiation, Version::V1),
			priority => (GatedField::Priority, Version::V2),
			lifetime => (GatedField::Lifetime, Version::V2),
			previous_frame => (GatedField::PreviousFrame, Version::V2),
			matrix => (GatedField::Matrix, Version::V3),
		}
	}

	/// The frame assembly refuses a frame field below its version with the
	/// error that names the field and the frame version.
	#[cfg(feature = "builder")]
	#[test]
	fn assembly_refuses_a_field_below_its_version() {
		let integrity = Some(TestDigest::info());
		let result = Frame::assemble(Version::V0, Metadata::empty(), Vec::new(), integrity);
		assert!(matches!(
			result,
			Err(crate::TightBeamError::UnsupportedField { field: GatedField::FrameIntegrity, version: Version::V0 })
		));
	}

	/// The frame build refuses a metadata field below its version with the
	/// error that names the field and the frame version.
	#[cfg(feature = "builder")]
	#[test]
	fn a_build_refuses_a_metadata_field_below_its_version_by_name() {
		let message = crate::testing::TestMessage::sample(None);
		let result = compose! { V2: id: "grid", order: 1u64, message: message, matrix: MatrixDyn::default() };
		assert!(matches!(
			result,
			Err(crate::TightBeamError::UnsupportedField { field: GatedField::Matrix, version: Version::V2 })
		));
	}
}

/// Code proofs of the version gate of a frame, which `cargo kani` runs over
/// every version and every list of gated fields, each present or absent, of the
/// two lengths that the gate's callers pass.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The gate over a list of `N` gated fields names a field exactly when a
	/// present field is one that the version forbids, and it names the first
	/// such field.
	fn names_the_first_forbidden_field<const N: usize>() {
		let version: Version = kani::any();
		let present: [(GatedField, bool); N] = kani::any();
		let forbids = |&(field, is_present): &(GatedField, bool)| is_present && !version.allows(field);
		let named = first_forbidden(version, present);

		kani::cover!(
			named.is_none() && present.iter().any(|&(_, is_present)| is_present),
			"every present field is one that the version allows"
		);
		kani::cover!(named.is_some(), "a present field that the version forbids is named");

		match named {
			None => assert!(!present.iter().any(forbids)),
			Some(field) => {
				let index = present.iter().position(|pair| *pair == (field, true));

				kani::cover!(index == Some(N - 1), "the last field is named");

				assert!(!version.allows(field));
				assert!(index.is_some());
				assert!(index.is_none_or(|index| !present[..index].iter().any(forbids)));
			}
		}
	}

	/// The gate holds that rule over the six fields of the metadata and the
	/// two fields of the frame, so a frame below a field's version never
	/// carries it.
	#[kani::proof]
	#[kani::unwind(7)]
	fn the_gate_names_the_first_present_field_that_the_version_forbids() {
		names_the_first_forbidden_field::<6>();
		names_the_first_forbidden_field::<2>();
	}
}
