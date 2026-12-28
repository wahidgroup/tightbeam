#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::asn1::admission::DerAdmission;
use crate::asn1::{
	Any, CompressedData, DigestInfo, EncapsulatedContentInfo, MessagePriority, ObjectIdentifier, OctetString,
	SignerInfo, Version, WireDer,
};
use crate::cms::cert::x509::attr::{Attribute, AttributeTypeAndValue};
use crate::cms::cert::x509::ext::pkix::SubjectKeyIdentifier;
use crate::cms::cert::x509::name::{RdnSequence, RelativeDistinguishedName};
use crate::cms::cert::x509::serial_number::SerialNumber;
use crate::cms::cert::IssuerAndSerialNumber;
use crate::cms::content_info::CmsVersion;
use crate::cms::signed_data::SignerIdentifier;
use crate::der::asn1::SetOfVec;
use crate::der::{DerOrd, Encode, Tagged, Writer};
use crate::frame::Signed;
use crate::matrix::MatrixDyn;
use crate::spki::AlgorithmIdentifier;
use crate::{Frame, Metadata};

#[cfg(feature = "digest")]
use crate::core::{IntegrityVerdict, Message};
#[cfg(feature = "digest")]
use crate::crypto::commitment::Opening;
#[cfg(feature = "digest")]
use crate::crypto::hash::{ConstantTimeDigest, Digest, DigestInfoExt, DigestWriter};
#[cfg(feature = "digest")]
use crate::der::oid::AssociatedOid;
#[cfg(feature = "digest")]
use crate::error::Result;
#[cfg(feature = "digest")]
use crate::frame::FrameIntegrityScaffold;

#[cfg(feature = "digest")]
impl Frame {
	/// Compute the hash of the frame with the digest algorithm `D`.
	///
	/// # Errors
	///
	/// - The frame does not encode, or its digest does not fit a `DigestInfo`.
	pub fn compute_hash<D>(&self) -> Result<crate::DigestInfo>
	where
		D: Digest + AssociatedOid,
	{
		digest_encoded::<D, _>(self)
	}

	/// Check a disclosed [`Opening`] against this frame's message commitment,
	/// and report which condition held.
	pub fn message_commitment_verdict<D>(&self, opening: &Opening) -> Result<IntegrityVerdict>
	where
		D: Digest + AssociatedOid,
	{
		let Some(commitment) = self.metadata.integrity.as_ref() else {
			return Ok(IntegrityVerdict::Absent);
		};
		if commitment.algorithm.oid != D::OID {
			return Ok(IntegrityVerdict::AlgorithmMismatch);
		}

		if opening.verify::<D>(commitment)? {
			Ok(IntegrityVerdict::Verified)
		} else {
			Ok(IntegrityVerdict::Mismatch)
		}
	}

	/// Verify a disclosed [`Opening`] against this frame's message commitment.
	///
	/// It reduces [`Frame::message_commitment_verdict`] to a `bool`, with
	/// `Ok(false)` for absence, algorithm mismatch, and digest mismatch alike.
	/// A caller that must tell a stripped commitment from a tampered one uses
	/// the verdict.
	pub fn verify_message_commitment<D>(&self, opening: &Opening) -> Result<bool>
	where
		D: Digest + AssociatedOid,
	{
		Ok(self.message_commitment_verdict::<D>(opening)?.is_verified())
	}

	/// Verify this frame's message commitment against a message the caller
	/// holds, with the opening proved again in place.
	///
	/// It joins the proof of an [`Opening`] and
	/// [`Frame::verify_message_commitment`] for a receiver that already decoded
	/// the typed message.
	///
	/// # Contract
	///
	/// - After [`Frame::decrypt_in_place`] unwraps the body, the commitment in
	///   `metadata.integrity` is the surviving cryptographic bind between the
	///   frame and that cleartext.
	/// - `salt` must match the value the sender committed with.
	///
	/// # Returns
	///
	/// `Ok(false)` covers absence, algorithm mismatch, and digest mismatch
	/// alike. A caller that must tell them apart uses
	/// [`Frame::message_commitment_verdict`].
	///
	/// # Errors
	///
	/// - [`InvalidSaltLength`](crate::TightBeamError::InvalidSaltLength) -- a
	///   non-empty `salt` is too short to have hidden the body.
	/// - The encoding errors of `message`.
	pub fn verify_commitment_of<D, M>(&self, message: &M, salt: impl AsRef<[u8]>) -> Result<bool>
	where
		D: Digest + AssociatedOid,
		M: Message,
	{
		let (_, opening) = Opening::prove::<D, M>(message, salt)?;
		self.verify_message_commitment::<D>(&opening)
	}

	/// Check this frame's frame-integrity (FI) digest, and report which
	/// condition held.
	///
	/// It computes `H(SEQUENCE { version, metadata })` again under `D` and
	/// compares it with the stored digest.
	///
	/// # Ordering
	///
	/// The FI digest covers the wire envelope, any `confidentiality` info
	/// included. Verify it *before* [`Frame::decrypt_in_place`], because
	/// decryption rewrites the envelope, and the digest of the rewritten
	/// envelope differs.
	///
	/// # See also
	///
	/// [`Frame::verify_commitment_of`]: the message commitment is the
	/// integrity check that survives decryption.
	pub fn frame_integrity_verdict<D>(&self) -> Result<IntegrityVerdict>
	where
		D: Digest + AssociatedOid,
	{
		let Some(info) = self.integrity.as_ref() else {
			return Ok(IntegrityVerdict::Absent);
		};
		if info.algorithm.oid != D::OID {
			return Ok(IntegrityVerdict::AlgorithmMismatch);
		}

		let scaffold = FrameIntegrityScaffold { version: &self.version, metadata: &self.metadata };
		let recomputed = scaffold.digest::<D>()?;
		if recomputed.digest_matches(info) {
			Ok(IntegrityVerdict::Verified)
		} else {
			Ok(IntegrityVerdict::Mismatch)
		}
	}

	/// Verify this frame's frame-integrity (FI) digest.
	///
	/// It reduces [`Frame::frame_integrity_verdict`] to a `bool`, with
	/// `Ok(false)` for absence, algorithm mismatch, and digest mismatch alike.
	/// A caller that must tell a stripped FI field from a tampered envelope
	/// uses the verdict.
	pub fn verify_frame_integrity<D>(&self) -> Result<bool>
	where
		D: Digest + AssociatedOid,
	{
		Ok(self.frame_integrity_verdict::<D>()?.is_verified())
	}
}

#[cfg(feature = "digest")]
impl FrameIntegrityScaffold<'_> {
	/// The frame integrity (FI) digest under `D`: the digest of the DER of
	/// this view that [`crate::encode`] writes.
	///
	/// # Errors
	///
	/// - The errors of [`crate::encode`] for this view.
	pub(crate) fn digest<D: Digest + AssociatedOid>(&self) -> Result<DigestInfo> {
		digest_encoded::<D, _>(self)
	}
}

/// The `DigestInfo` under `D` of the DER that [`crate::encode`] writes for
/// `value`.
///
/// # Errors
///
/// - The errors of [`crate::encode`] for `value`.
#[cfg(feature = "digest")]
fn digest_encoded<D, T>(value: &T) -> Result<DigestInfo>
where
	D: Digest + AssociatedOid,
	T: Encode + HeldOctets,
{
	let mut writer = DigestWriter(D::new());
	value.encode_arranged(&mut writer)?;
	DigestInfo::of_hasher(writer.0)
}

/// A part of a frame whose encoding can carry runs of octets as the part
/// holds them: the contents of an [`Any`], and the DER of a [`WireDer`].
///
/// - A typed leaf, such as an integer or an `OCTET STRING`, holds no such run.
/// - Every other impl destructures its type and checks each field, so a
///   field of a type with no impl fails to compile.
pub(crate) trait HeldOctets {
	/// Whether the arrangement of [`crate::encode`] leaves each run of octets
	/// that this part holds as it is.
	///
	/// A run that the check refuses on its own counts as moved, because the
	/// arrangement of the whole encoding can read on past its end. Only
	/// [`crate::encode`] gives the refusal of that arrangement.
	fn holds_arranged(&self) -> bool;

	/// Write the DER that [`crate::encode`] writes for this part to `writer`.
	///
	/// `der` writes each octet outside the held runs from typed values, with
	/// each SET in DER order. So the encoding streams into `writer` when
	/// [`Self::holds_arranged`] is true, and the arranged encoding goes to
	/// `writer` as one part otherwise.
	///
	/// # Errors
	///
	/// - The DER errors of [`crate::encode`] for this part.
	fn encode_arranged(&self, writer: &mut impl Writer) -> crate::der::Result<()>
	where
		Self: Encode,
	{
		// `to_der` refuses a value past the DER length limit before it writes.
		self.encoded_len()?;

		if self.holds_arranged() {
			return self.encode(writer);
		}

		let mut der = self.to_der()?;
		DerAdmission::arrange(&mut der)?;
		writer.write(&der)
	}
}

/// Implement [`HeldOctets`] for each leaf type, which `der` writes from typed
/// values alone.
macro_rules! typed_leaves {
	($($leaf:ty),+ $(,)?) => {
		$(
			impl HeldOctets for $leaf {
				fn holds_arranged(&self) -> bool {
					true
				}
			}
		)+
	};
}

typed_leaves!(
	CmsVersion,
	MatrixDyn,
	MessagePriority,
	ObjectIdentifier,
	OctetString,
	SerialNumber,
	Version,
	Vec<u8>,
	u64
);

#[cfg(feature = "digest")]
impl HeldOctets for FrameIntegrityScaffold<'_> {
	fn holds_arranged(&self) -> bool {
		let Self { version, metadata } = self;
		version.holds_arranged() && metadata.holds_arranged()
	}
}

impl HeldOctets for Frame {
	fn holds_arranged(&self) -> bool {
		let Self { version, metadata, message, integrity, nonrepudiation } = self;
		version.holds_arranged()
			&& metadata.holds_arranged()
			&& message.holds_arranged()
			&& integrity.holds_arranged()
			&& nonrepudiation.holds_arranged()
	}
}

impl HeldOctets for Metadata {
	fn holds_arranged(&self) -> bool {
		let Self {
			id,
			order,
			compactness,
			integrity,
			confidentiality,
			priority,
			lifetime,
			previous_frame,
			matrix,
		} = self;

		id.holds_arranged()
			&& order.holds_arranged()
			&& compactness.holds_arranged()
			&& integrity.holds_arranged()
			&& confidentiality.holds_arranged()
			&& priority.holds_arranged()
			&& lifetime.holds_arranged()
			&& previous_frame.holds_arranged()
			&& matrix.holds_arranged()
	}
}

impl<T: HeldOctets> HeldOctets for Option<T> {
	fn holds_arranged(&self) -> bool {
		self.as_ref().is_none_or(T::holds_arranged)
	}
}

impl<T: HeldOctets + DerOrd> HeldOctets for SetOfVec<T> {
	fn holds_arranged(&self) -> bool {
		self.iter().all(T::holds_arranged)
	}
}

impl<T: HeldOctets> HeldOctets for Signed<T> {
	fn holds_arranged(&self) -> bool {
		T::holds_arranged(self)
	}
}

impl<T> HeldOctets for WireDer<T> {
	fn holds_arranged(&self) -> bool {
		matches!(DerAdmission::is_arranged(self.der()), Ok(true))
	}
}

impl HeldOctets for Any {
	fn holds_arranged(&self) -> bool {
		matches!(DerAdmission::is_arranged_element(self.tag(), self.value()), Ok(true))
	}
}

impl<P: HeldOctets> HeldOctets for AlgorithmIdentifier<P> {
	fn holds_arranged(&self) -> bool {
		let Self { oid, parameters } = self;
		oid.holds_arranged() && parameters.holds_arranged()
	}
}

impl HeldOctets for DigestInfo {
	fn holds_arranged(&self) -> bool {
		let Self { algorithm, digest } = self;
		algorithm.holds_arranged() && digest.holds_arranged()
	}
}

impl HeldOctets for CompressedData {
	fn holds_arranged(&self) -> bool {
		let Self { version, compression_alg, encap_content_info } = self;
		version.holds_arranged() && compression_alg.holds_arranged() && encap_content_info.holds_arranged()
	}
}

impl HeldOctets for EncapsulatedContentInfo {
	fn holds_arranged(&self) -> bool {
		let Self { econtent_type, econtent } = self;
		econtent_type.holds_arranged() && econtent.holds_arranged()
	}
}

impl HeldOctets for SignerInfo {
	fn holds_arranged(&self) -> bool {
		let Self {
			version,
			sid,
			digest_alg,
			signed_attrs,
			signature_algorithm,
			signature,
			unsigned_attrs,
		} = self;

		version.holds_arranged()
			&& sid.holds_arranged()
			&& digest_alg.holds_arranged()
			&& signed_attrs.holds_arranged()
			&& signature_algorithm.holds_arranged()
			&& signature.holds_arranged()
			&& unsigned_attrs.holds_arranged()
	}
}

impl HeldOctets for SignerIdentifier {
	fn holds_arranged(&self) -> bool {
		match self {
			Self::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer, serial_number }) => {
				issuer.holds_arranged() && serial_number.holds_arranged()
			}
			Self::SubjectKeyIdentifier(SubjectKeyIdentifier(key_identifier)) => key_identifier.holds_arranged(),
		}
	}
}

impl HeldOctets for RdnSequence {
	fn holds_arranged(&self) -> bool {
		let Self(rdns) = self;
		rdns.iter().all(|RelativeDistinguishedName(values)| values.holds_arranged())
	}
}

impl HeldOctets for Attribute {
	fn holds_arranged(&self) -> bool {
		let Self { oid, values } = self;
		oid.holds_arranged() && values.holds_arranged()
	}
}

impl HeldOctets for AttributeTypeAndValue {
	fn holds_arranged(&self) -> bool {
		let Self { oid, value } = self;
		oid.holds_arranged() && value.holds_arranged()
	}
}

#[cfg(all(test, feature = "builder", feature = "digest", feature = "sha3"))]
mod tests {
	use crate::asn1::DigestInfo;
	use crate::core::IntegrityVerdict;
	use crate::crypto::commitment::Opening;
	use crate::crypto::hash::{Sha3_256, Sha3_512};
	use crate::error::Result;
	use crate::testing::{TestFrame, TestMessage, TestResult};
	use crate::Frame;

	/// A frame of the integrity fixture whose id a tamper changed after its
	/// integrity was computed.
	fn tampered() -> Frame {
		let mut frame = TestFrame::with_integrity();
		frame.metadata.id = b"tampered".to_vec();
		frame
	}

	mod message_commitment {
		use super::*;

		/// The V1 frame of [`TestFrame::v1`], whose metadata holds
		/// `commitment`.
		fn committed(commitment: DigestInfo) -> Frame {
			let mut frame = TestFrame::v1(None, Some("commit"));
			frame.metadata.integrity = Some(commitment);
			frame
		}

		/// The check of a commitment recomputes it over the message it is
		/// handed, so the committed message verifies.
		#[test]
		fn verify_commitment_of_recomputes_over_message() -> TestResult {
			let message = TestMessage::sample(None);
			let (commitment, _) = Opening::prove::<Sha3_256, _>(&message, [])?;
			let frame = committed(commitment);

			let verified = frame.verify_commitment_of::<Sha3_256, _>(&message, [])?;
			assert!(verified);
			Ok(())
		}

		/// A message other than the committed one fails the check.
		#[test]
		fn verify_commitment_of_rejects_other_message() -> TestResult {
			let message = TestMessage::sample(None);
			let (commitment, _) = Opening::prove::<Sha3_256, _>(&message, [])?;
			let frame = committed(commitment);
			let other = TestMessage::sample(Some("a different body"));

			let verified = frame.verify_commitment_of::<Sha3_256, _>(&other, [])?;
			assert!(!verified);
			Ok(())
		}

		/// A frame that holds no commitment verifies no message.
		#[test]
		fn verify_commitment_of_is_false_without_commitment() -> TestResult {
			let message = TestMessage::sample(None);
			let frame = TestFrame::v1(None, Some("commit-3"));

			let verified = frame.verify_commitment_of::<Sha3_256, _>(&message, [])?;
			assert!(!verified);
			Ok(())
		}
	}

	mod frame_integrity {
		use super::*;

		/// A frame, the integrity check under test, and the answer it expects.
		type IntegrityCheckCase = (Frame, fn(&Frame) -> Result<bool>, bool);

		// The integrity check of a frame holds for an intact envelope alone: a
		// tamper, another algorithm, or an absent integrity each fail it.
		crate::tb_cases! {
			fn the_frame_integrity_check_holds_for_an_intact_envelope_alone(
				(frame, check, expected): IntegrityCheckCase
			) {
				assert!(matches!(check(&frame), Ok(verified) if verified == expected));
			}
			cases {
				intact => (TestFrame::with_integrity(), |frame| frame.verify_frame_integrity::<Sha3_256>(), true),
				tampered => (tampered(), |frame| frame.verify_frame_integrity::<Sha3_256>(), false),
				under_another_algorithm => (
					TestFrame::with_integrity(),
					|frame| frame.verify_frame_integrity::<Sha3_512>(),
					false,
				),
				absent => (
					TestFrame::v0(None, Some("no-fi")),
					|frame| frame.verify_frame_integrity::<Sha3_256>(),
					false,
				),
			}
		}

		/// A frame, the verdict under test, and the verdict it expects.
		type IntegrityVerdictCase = (Frame, fn(&Frame) -> Result<IntegrityVerdict>, IntegrityVerdict);

		// The integrity verdict of a frame names why the check holds or fails.
		crate::tb_cases! {
			fn the_frame_integrity_verdict_names_its_reason((frame, verdict, expected): IntegrityVerdictCase) {
				assert!(matches!(verdict(&frame), Ok(reported) if reported == expected));
			}
			cases {
				verified => (
					TestFrame::with_integrity(),
					|frame| frame.frame_integrity_verdict::<Sha3_256>(),
					IntegrityVerdict::Verified,
				),
				mismatch_on_tamper => (
					tampered(),
					|frame| frame.frame_integrity_verdict::<Sha3_256>(),
					IntegrityVerdict::Mismatch,
				),
				algorithm_mismatch => (
					TestFrame::with_integrity(),
					|frame| frame.frame_integrity_verdict::<Sha3_512>(),
					IntegrityVerdict::AlgorithmMismatch,
				),
				absent => (
					TestFrame::v0(None, Some("no-fi")),
					|frame| frame.frame_integrity_verdict::<Sha3_256>(),
					IntegrityVerdict::Absent,
				),
			}
		}
	}

	mod arranged_digest {
		use crate::asn1::{AuthEnvelopedData, CompressedData, EncapsulatedContentInfo, EncryptedContentInfo, WireDer};
		use crate::cms::content_info::CmsVersion;
		use crate::cms::enveloped_data::RecipientInfos;
		use crate::der::asn1::{Any, ObjectIdentifier, OctetString, SetOfVec};
		use crate::der::oid::AssociatedOid;
		use crate::der::Tag;
		use crate::error::TightBeamError;
		use crate::frame::FrameIntegrityScaffold;
		use crate::spki::AlgorithmIdentifier;

		use super::super::HeldOctets;
		use super::*;

		/// The OID that each test structure names.
		const TEST_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4");

		/// The contents of a SET OF three values in ascending order.
		const ASCENDING: [u8; 9] = [0x04, 0x01, 0x01, 0x04, 0x01, 0x02, 0x04, 0x01, 0x03];

		/// The contents of a SET OF three values in descending order.
		const DESCENDING: [u8; 9] = [0x04, 0x01, 0x03, 0x04, 0x01, 0x02, 0x04, 0x01, 0x01];

		/// The `Any` of `tag` around `contents`.
		fn any_of(tag: Tag, contents: &[u8]) -> Any {
			Any::new(tag, contents).expect("a test value fits a DER length")
		}

		/// An algorithm of [`TEST_OID`] whose parameters hold a SET out of DER
		/// order.
		fn misordered_algorithm() -> AlgorithmIdentifier<Any> {
			AlgorithmIdentifier { oid: TEST_OID, parameters: Some(any_of(Tag::Set, &DESCENDING)) }
		}

		/// A digest under [`misordered_algorithm`].
		fn misordered_digest() -> DigestInfo {
			let digest = OctetString::new([0u8; 32]).expect("32 octets fit a DER length");
			DigestInfo { algorithm: misordered_algorithm(), digest }
		}

		/// A [`CompressedData`] under [`misordered_algorithm`].
		fn misordered_compactness() -> CompressedData {
			let encap_content_info = EncapsulatedContentInfo { econtent_type: TEST_OID, econtent: None };
			CompressedData {
				version: CmsVersion::V0,
				compression_alg: misordered_algorithm(),
				encap_content_info,
			}
		}

		/// The integrity fixture, with `misorder` applied.
		fn misordered(misorder: impl FnOnce(&mut Frame)) -> Frame {
			let mut frame = TestFrame::with_integrity();
			misorder(&mut frame);
			frame
		}

		/// The integrity fixture, whose message commitment names parameters of
		/// `tag` around `contents`.
		fn with_parameters(tag: Tag, contents: &[u8]) -> Frame {
			let mut frame = TestFrame::with_integrity();
			let algorithm = AlgorithmIdentifier { oid: Sha3_256::OID, parameters: Some(any_of(tag, contents)) };
			let digest = OctetString::new([0u8; 32]).expect("32 octets fit a DER length");

			frame.metadata.integrity = Some(DigestInfo { algorithm, digest });
			frame
		}

		/// The integrity fixture, whose envelope holds the parameters of its
		/// content cipher out of DER order, as `der` encodes them.
		fn with_misordered_envelope() -> Frame {
			let mut frame = TestFrame::with_integrity();
			let content_enc_alg = misordered_algorithm();
			let auth_encrypted_content_info =
				EncryptedContentInfo { content_type: TEST_OID, content_enc_alg, encrypted_content: None };
			let envelope = AuthEnvelopedData {
				version: CmsVersion::V0,
				originator_info: None,
				recipient_infos: RecipientInfos(SetOfVec::new()),
				auth_encrypted_content_info,
				auth_attrs: None,
				mac: OctetString::new([0u8; 16]).expect("16 octets fit a DER length"),
				unauth_attrs: None,
			};

			frame.metadata.confidentiality = Some(WireDer::new(envelope).expect("the test envelope encodes"));
			frame
		}

		/// The view of `frame` that frame integrity (FI) covers.
		fn view(frame: &Frame) -> FrameIntegrityScaffold<'_> {
			FrameIntegrityScaffold { version: &frame.version, metadata: &frame.metadata }
		}

		/// The digest of the arranged encoding of the FI view of `frame`.
		fn arranged_digest(frame: &Frame) -> Result<DigestInfo> {
			crate::utils::digest::<Sha3_256>(crate::encode(&view(frame))?)
		}

		/// The DER error that `result` holds, or `None` for a digest.
		fn der_error(result: Result<DigestInfo>) -> Option<crate::der::Error> {
			match result {
				Err(TightBeamError::SerializationError(error)) => Some(error),
				_ => None,
			}
		}

		// The FI digest of a frame is the digest of the arranged encoding of
		// its view: (the frame, whether its view holds its runs in DER order).
		crate::tb_cases! {
			fn the_fi_digest_is_that_of_the_arranged_view((frame, in_order): (Frame, bool)) -> TestResult {
				assert_eq!(view(&frame).holds_arranged(), in_order);
				assert_eq!(view(&frame).digest::<Sha3_256>()?, arranged_digest(&frame)?);
				Ok(())
			}
			cases {
				parameters_in_der_order => (with_parameters(Tag::Set, &ASCENDING), true),
				parameters_out_of_der_order => (with_parameters(Tag::Set, &DESCENDING), false),
				an_envelope_out_of_der_order => (with_misordered_envelope(), false),
			}
		}

		/// Parameters that start with a tag number past 30, which `der` 0.7
		/// reads no header of, get the refusal of the arranged view.
		#[test]
		fn parameters_that_are_not_der_get_the_refusal_of_the_arranged_view() {
			let frame = with_parameters(Tag::Sequence, &[0x1F, 0x00]);
			let refusal = der_error(arranged_digest(&frame)).expect("the arrangement refuses the parameters");

			assert_eq!(der_error(view(&frame).digest::<Sha3_256>()), Some(refusal));
		}

		// The hash of a frame is the digest of its arranged encoding: (the
		// frame, whether it holds its runs in DER order).
		crate::tb_cases! {
			fn the_hash_of_a_frame_is_that_of_its_arranged_encoding((frame, in_order): (Frame, bool)) -> TestResult {
				assert_eq!(frame.holds_arranged(), in_order);

				let arranged = crate::utils::digest::<Sha3_256>(crate::encode(&frame)?)?;
				assert_eq!(frame.compute_hash::<Sha3_256>()?, arranged);
				Ok(())
			}
			cases {
				with_integrity => (TestFrame::with_integrity(), true),
				parameters_out_of_der_order => (with_parameters(Tag::Set, &DESCENDING), false),
				compactness_out_of_der_order => (
					misordered(|frame| frame.metadata.compactness = Some(misordered_compactness())),
					false,
				),
				previous_frame_out_of_der_order => (
					misordered(|frame| frame.metadata.previous_frame = Some(misordered_digest())),
					false,
				),
				frame_integrity_out_of_der_order => (
					misordered(|frame| frame.integrity = Some(misordered_digest())),
					false,
				),
				#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
				sealed_and_signed => (TestFrame::sealed_signed(crate::Version::V1, "hashed"), true),
			}
		}

		#[cfg(feature = "signature")]
		mod signer {
			use crate::asn1::SignerInfo;
			use crate::cms::cert::x509::attr::{Attribute, AttributeTypeAndValue};
			use crate::cms::cert::x509::name::{RdnSequence, RelativeDistinguishedName};
			use crate::cms::cert::x509::serial_number::SerialNumber;
			use crate::cms::cert::IssuerAndSerialNumber;
			use crate::cms::signed_data::SignerIdentifier;
			use crate::testing::fixtures::TestSigner;

			use super::*;

			/// Attributes whose one value is a SET out of DER order.
			fn misordered_attributes() -> SetOfVec<Attribute> {
				let values = SetOfVec::try_from(vec![any_of(Tag::Set, &DESCENDING)]).expect("one value is a SET");
				SetOfVec::try_from(vec![Attribute { oid: TEST_OID, values }]).expect("one attribute is a SET")
			}

			/// A signer identifier whose issuer names a value that is a SET out
			/// of DER order.
			fn misordered_sid() -> SignerIdentifier {
				let value = AttributeTypeAndValue { oid: TEST_OID, value: any_of(Tag::Set, &DESCENDING) };
				let rdn = SetOfVec::try_from(vec![value]).expect("one value is a SET");
				let serial_number = SerialNumber::new(&[0x01]).expect("one octet is a serial number");

				let issuer = RdnSequence(vec![RelativeDistinguishedName(rdn)]);
				SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer, serial_number })
			}

			/// The signer of [`TestSigner::info`], with `misorder` applied.
			fn misordered_signer(misorder: impl FnOnce(&mut SignerInfo)) -> SignerInfo {
				let mut signer_info = TestSigner::info().into_inner();
				misorder(&mut signer_info);
				signer_info
			}

			// A signer that holds a SET out of DER order in one of its fields
			// holds a run that the arrangement moves.
			crate::tb_cases! {
				fn a_signer_with_a_misordered_field_holds_a_run_that_moves(signer_info: SignerInfo) {
					assert!(!signer_info.holds_arranged());
				}
				cases {
					sid => misordered_signer(|info| info.sid = misordered_sid()),
					digest_alg => misordered_signer(|info| info.digest_alg = misordered_algorithm()),
					signed_attrs => misordered_signer(|info| info.signed_attrs = Some(misordered_attributes())),
					signature_algorithm => misordered_signer(|info| info.signature_algorithm = misordered_algorithm()),
					unsigned_attrs => misordered_signer(|info| info.unsigned_attrs = Some(misordered_attributes())),
				}
			}
		}
	}
}
