use crate::builder::frame::FrameBuilder;
use crate::builder::TypeBuilder;
use crate::crypto::hash::Sha3_256;
use crate::testing::{TestFrame, TestKey, TestMessage, TestResult, TestSigner};
use crate::version::GatedField;
use crate::{Frame, TightBeamError, Version};

#[cfg(feature = "secp256k1")]
use crate::crypto::profiles::DefaultCryptoProvider;
#[cfg(feature = "secp256k1")]
use crate::crypto::x509::{KeyPurposes, PeerCertificate, Signing};
#[cfg(feature = "secp256k1")]
use crate::testing::TestCertificate;

/// The certificate of the fixed test key, admitted for signing under the
/// house provider.
#[cfg(feature = "secp256k1")]
fn fixed_signer() -> PeerCertificate<Signing<DefaultCryptoProvider>> {
	let certificate = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
	let signer = PeerCertificate::parse(certificate, KeyPurposes::HOUSE.signer);
	signer.expect("the fixed test certificate is admitted for signing")
}

/// A signature on a frame below V1 is refused.
#[test]
fn attaching_a_signature_below_v1_is_refused() {
	let mut frame = TestFrame::v0(None, Some("test-sign"));
	let original = frame.clone();

	let result = frame.attach_signer_info(TestSigner::info());
	assert!(matches!(
		result,
		Err(TightBeamError::UnsupportedField { field: GatedField::Nonrepudiation, version: Version::V0 })
	));
	assert_eq!(frame, original);
}

#[cfg(feature = "sha3")]
mod tbs_encoding {
	use super::*;

	// Signature validity depends on `to_tbs` staying bit-identical to the
	// derived DER encoding of a frame with `nonrepudiation` stripped, with a
	// frame integrity or without one.
	crate::tb_cases! {
		fn tbs_matches_derived_encoding(frame: Frame) -> TestResult {
			let mut unsigned = frame.clone();
			unsigned.nonrepudiation = None;

			let tbs = frame.to_tbs()?;
			assert_eq!(tbs, crate::encode(&unsigned)?);
			Ok(())
		}
		cases {
			with_integrity => TestFrame::with_integrity(),
			without_integrity => TestFrame::v0(None, Some("tbs-basic")),
		}
	}
}

#[cfg(feature = "secp256k1")]
mod sign {
	use super::*;
	use crate::cms::content_info::CmsVersion;
	use crate::cms::signed_data::SignerIdentifier;
	use crate::crypto::hash::Digest;
	use crate::crypto::policy::Secp256k1Policy;
	use crate::crypto::sign::ecdsa::Secp256k1Signature;
	use crate::crypto::sign::{Signed, SignedContent, SignerError, SigningIdentity};
	use crate::crypto::x509::{ErasedSigning, PeerCertificate};
	use crate::der::asn1::{ObjectIdentifier, OctetString};
	use crate::der::oid::AssociatedOid;
	use crate::der::{Decode, Encode};
	use crate::error::ReceivedExpectedError;
	use crate::oids::{ATTR_CMS_ALGORITHM_PROTECTION, ATTR_CONTENT_TYPE, ATTR_MESSAGE_DIGEST, DATA};
	use crate::oids::{FRAME_BUNDLE, HASH_SHA3_256, HASH_SHA3_512, RECEIPT_ROLE};
	use crate::runtime::rt;
	use crate::spki::AlgorithmIdentifierOwned;
	use crate::testing::fixtures::SignedNote;
	use crate::testing::{TestAttributes, TestCertificate, TestIdentity};
	use crate::x509::ext::pkix::SubjectKeyIdentifier;
	use crate::SignerInfo;

	/// Returns the `SignerInfo` that `frame` carries.
	fn signer_info(frame: &Frame) -> &Signed<SignerInfo> {
		frame.nonrepudiation().expect("the frame carries a signature")
	}

	/// The V1 frame of [`TestFrame::v1`] under `test-sign`, signed by
	/// `identity`.
	fn signed(identity: &SigningIdentity) -> Frame {
		TestFrame::signed_by(TestFrame::v1(None, Some("test-sign")), identity)
	}

	/// A frame signature names the identity's certificate (RFC 5652 §5.3).
	#[test]
	fn a_frame_signature_names_the_identity_certificate() {
		let identity = TestIdentity::insecure_fixed();

		let frame = signed(&identity);
		assert_eq!(&signer_info(&frame).sid, identity.signer_identifier());
	}

	/// A frame signature whose digest is not the one its signature algorithm
	/// names is refused (RFC 5753 §2.1.1).
	#[test]
	fn a_frame_signature_whose_digest_its_algorithm_does_not_name_is_refused() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let mut frame = signed(&identity);
		let digest_alg = AlgorithmIdentifierOwned { oid: HASH_SHA3_512, parameters: None };
		let mismatched = SignerInfo { digest_alg, ..signer_info(&frame).as_ref().clone() };
		let received = Signed::<SignerInfo>::from_der(&mismatched.to_der()?)?;

		frame.attach_signer_info(received)?;

		let refused = frame.verify(&fixed_signer());
		let algorithms = ReceivedExpectedError::from((HASH_SHA3_512, HASH_SHA3_256));
		assert!(matches!(refused, Err(TightBeamError::UnexpectedAlgorithm(received)) if received == algorithms));
		Ok(())
	}

	/// A frame signature names its signer by the certificate's key
	/// identifier, so its `SignerInfo` is version 3 (RFC 5652 §5.3).
	#[test]
	fn a_frame_signature_is_version_3_under_a_key_identifier() {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);

		let signer_info = signer_info(&frame);
		assert_eq!(signer_info.version, CmsVersion::V3);
		assert!(matches!(signer_info.sid, SignerIdentifier::SubjectKeyIdentifier(_)));
	}

	/// A frame signature's message digest is the digest of the frame's TBS
	/// encoding, the `id-data` content it signs.
	#[test]
	fn a_frame_signature_digests_the_tbs_encoding() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);

		let tbs_digest = Sha3_256::digest(frame.to_tbs()?);
		let expected = OctetString::new(tbs_digest.as_slice())?;
		let value = TestAttributes::value(signer_info(&frame), ATTR_MESSAGE_DIGEST);

		let digest = value.decode_as::<OctetString>()?;
		assert_eq!(digest, expected);
		Ok(())
	}

	/// A frame signature protects its digest and signature algorithms with
	/// the RFC 6211 attribute.
	#[test]
	fn a_frame_signature_protects_its_algorithms() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);

		let value = TestAttributes::value(signer_info(&frame), ATTR_CMS_ALGORITHM_PROTECTION);
		assert_eq!(value.to_der()?, TestAttributes::ALGORITHM_PROTECTION);
		Ok(())
	}

	/// A signed frame verifies under its signer's key, and the verified
	/// signature is the low-s DER the signer wrote.
	#[test]
	fn a_signed_frame_verifies_under_its_signer_key() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);

		let verified = frame.verify(&fixed_signer())?;
		assert_eq!(verified.as_bytes(), signer_info(&frame).signature.as_bytes());
		Ok(())
	}

	/// A trust store verifies a frame under the certificate its `sid` names,
	/// with the algorithms of its policy.
	#[test]
	fn a_signed_frame_verifies_under_its_certificate_and_policy() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);
		frame.verify_under(identity.signing_certificate(), &Secp256k1Policy::default())?;
		Ok(())
	}

	/// A frame checked against another certificate of the same key is
	/// refused by its `sid` (RFC 5652 §5.3).
	#[test]
	fn a_frame_checked_against_another_certificate_is_refused() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let frame = signed(&identity);
		let other = TestCertificate::self_signed(&TestKey::insecure_fixed_signing());
		let other = TestCertificate::without_extension(other, SubjectKeyIdentifier::OID);
		let other = PeerCertificate::<ErasedSigning>::parse(other, KeyPurposes::HOUSE.signer)?;

		let refused = frame.verify_under(&other, &Secp256k1Policy::default());
		assert!(matches!(refused, Err(TightBeamError::Signer(SignerError::SignerIdentifier))));
		Ok(())
	}

	/// A key provider meets the signature that a message type requires, so
	/// the build that it signs takes the type.
	#[test]
	fn a_provider_meets_the_signature_that_a_type_requires() {
		let note = SignedNote { content: "signed".into() };
		let builder = FrameBuilder::from(Version::V1).with_id("test-sign");
		let builder = builder.with_order(TestFrame::ORDER).with_message(note);

		let identity = TestIdentity::insecure_fixed();
		let built = rt::block_on(builder.build_and_sign_with_provider(&identity));
		assert!(built.is_ok());
	}

	/// A frame that its signer names a bundle for verifies apart from that
	/// bundle too, so an application keeps the frame alone as its proof.
	#[test]
	fn a_frame_that_names_a_bundle_verifies_on_its_own() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let mut frame = TestFrame::v1(None, Some("test-sign"));
		rt::block_on(frame.sign_for(&identity, Some(b"header")))?;

		let named = TestAttributes::value(signer_info(&frame), FRAME_BUNDLE).decode_as::<OctetString>()?;
		assert_eq!(named.as_bytes(), Sha3_256::digest(b"header").as_slice());

		let arrived = Frame::from_der(&frame.to_der()?)?;
		assert_eq!(arrived, frame);
		arrived.verify(&fixed_signer())?;
		arrived.verify_under(identity.signing_certificate(), &Secp256k1Policy::default())?;
		Ok(())
	}

	/// The one signed attribute that a frame can have beside the required ones
	/// names a bundle.
	#[test]
	fn a_frame_with_another_signed_attribute_is_refused() -> TestResult {
		let identity = TestIdentity::insecure_fixed();
		let mut frame = TestFrame::v1(None, Some("test-sign"));
		let tbs = frame.to_tbs()?;
		let content = SignedContent::data(&tbs).with_digested(RECEIPT_ROLE, [b"header".as_slice()]);
		frame.attach_signer_info(rt::block_on(identity.sign(content))?)?;

		let refused = [
			frame.verify(&fixed_signer()).err(),
			frame
				.verify_under(identity.signing_certificate(), &Secp256k1Policy::default())
				.err(),
		];
		let is_attribute =
			|refusal: &Option<_>| matches!(refusal, Some(TightBeamError::Signer(SignerError::SignedAttributes)));
		assert!(refused.iter().all(is_attribute));
		Ok(())
	}

	/// The builder signs the frame's TBS encoding as `id-data` content.
	#[test]
	fn a_builder_signed_frame_signs_id_data() -> TestResult {
		let key = TestIdentity::certified(TestKey::insecure_fixed_signing());
		let frame = FrameBuilder::from(Version::V1)
			.with_id("test-sign")
			.with_order(TestFrame::ORDER)
			.with_message(TestMessage::sample(None))
			.with_signer::<Secp256k1Signature, _>(key)
			.build()?;

		let value = TestAttributes::value(signer_info(&frame), ATTR_CONTENT_TYPE);
		let oid = value.decode_as::<ObjectIdentifier>()?;
		assert_eq!(oid, DATA);
		Ok(())
	}
}

#[cfg(feature = "secp256k1")]
mod detached_sign {
	use super::*;
	use crate::crypto::sign::ecdsa::Secp256k1Signature;
	use crate::crypto::sign::CanonicalSigner;
	use crate::testing::TestCertificate;

	/// An external backend signs the draft's prehash, and the completed
	/// `SignerInfo` attaches and verifies.
	#[test]
	fn a_detached_signature_attaches_and_verifies() -> TestResult {
		let mut frame = TestFrame::v1(None, Some("test-sign"));
		let signing_key = TestKey::insecure_fixed_signing();
		let certificate = TestCertificate::self_signed(&signing_key);
		let draft = frame.signing_draft::<Secp256k1Signature>(&certificate)?;
		let signature: Secp256k1Signature =
			crate::crypto::sign::PrehashSigner::sign_prehash(&signing_key, draft.prehash())?;

		frame.attach_signer_info(draft.complete(signature.to_bytes(), None)?)?;
		frame.verify(&fixed_signer())?;
		Ok(())
	}

	/// A signature over the TBS bytes, with no signed attributes in its
	/// prehash, is not a CMS frame signature, so it fails to verify.
	#[test]
	fn a_signature_over_the_bare_tbs_is_refused() -> TestResult {
		let mut frame = TestFrame::v1(None, Some("test-sign"));
		let signing_key = TestKey::insecure_fixed_signing();
		let certificate = TestCertificate::self_signed(&signing_key);
		let draft = frame.signing_draft::<Secp256k1Signature>(&certificate)?;
		let tbs = frame.to_tbs()?;

		let bare: Secp256k1Signature = signing_key.sign_canonical::<Sha3_256>(&tbs)?;
		frame.attach_signer_info(draft.complete(bare.to_bytes(), None)?)?;

		let refused = frame.verify(&fixed_signer());
		assert!(matches!(refused, Err(TightBeamError::SignatureError(_))));
		Ok(())
	}
}

/// The signer that the envelope of a sealed frame names, and the steps that
/// hold a signature to it.
#[cfg(all(
	feature = "secp256k1",
	feature = "aead",
	feature = "kdf",
	feature = "ecdh",
	feature = "x509"
))]
mod sealer {
	use std::sync::Arc;

	use super::*;
	use crate::asn1::WireDer;
	use crate::crypto::cms::EnvelopeError;
	use crate::crypto::key::{KeyBackend, KeyError, Secp256k1KeyProvider, SigningKeyProvider};
	use crate::crypto::sign::ecdsa::Secp256k1Signature;
	use crate::crypto::sign::{SignedContent, SigningIdentity};
	use crate::der::{Any, Decode, Encode, ErrorKind, Tag};
	use crate::marker::MaybeSendFuture;
	use crate::oids::FRAME_SIGNER;
	use crate::runtime::rt;
	use crate::spki::AlgorithmIdentifierOwned;
	use crate::testing::{SeededStream, TestIdentity};

	/// A frame, or the refusal of the step that made it.
	type Made = Result<Frame, TightBeamError>;

	/// The frame of [`TestFrame::sealed_signed`], which the fixed key seals
	/// and signs.
	fn sealed_signed() -> Frame {
		TestFrame::sealed_signed(Version::V1, "sealer")
	}

	/// An identity apart from the fixed one.
	fn other() -> SigningIdentity {
		TestIdentity::of(&TestKey::fixed(7))
	}

	/// A provider of the key of [`other`] that refuses every signature, as a
	/// backend that a refused frame must not reach.
	#[derive(Debug)]
	struct Unreached(Arc<Secp256k1KeyProvider>);

	impl KeyBackend for Unreached {
		fn algorithm(&self) -> AlgorithmIdentifierOwned {
			self.0.algorithm()
		}

		fn to_public_key_bytes(&self) -> Result<Vec<u8>, KeyError> {
			self.0.to_public_key_bytes()
		}
	}

	impl SigningKeyProvider for Unreached {
		fn sign_prehash(&self, _prehash: &[u8]) -> MaybeSendFuture<'_, Result<Vec<u8>, KeyError>> {
			Box::pin(async { Err(KeyError::SignatureError(crate::crypto::sign::Error::new())) })
		}
	}

	/// `frame` with the signature of `identity` over its TBS in place of its
	/// own, as a party that skips the signature step of this crate makes it.
	fn resigned(frame: &Frame, identity: &SigningIdentity) -> Made {
		let tbs = frame.to_tbs()?;
		let signer_info = rt::block_on(identity.sign(SignedContent::data(&tbs)))?;

		let mut resigned = frame.clone();
		resigned.nonrepudiation = Some(signer_info);
		Ok(resigned)
	}

	/// `frame` with no signature.
	fn stripped(mut frame: Frame) -> Made {
		frame.nonrepudiation = None;
		Ok(frame)
	}

	/// A builder of a frame of [`TestMessage::sample`] sealed to
	/// [`TestKey::insecure_fixed_cipher`].
	fn sealing() -> FrameBuilder<TestMessage> {
		let (_, cipher) = TestKey::insecure_fixed_cipher();
		let builder = FrameBuilder::from(Version::V1)
			.with_message(TestMessage::sample(None))
			.with_id("sealer");
		builder
			.with_order(TestFrame::ORDER)
			.with_encryptor(cipher)
			.with_rng(SeededStream(0))
	}

	/// The values of the attributes [`FRAME_SIGNER`] that the envelope of
	/// `frame` carries.
	fn named(frame: &Frame) -> Vec<Any> {
		let envelope = frame.metadata().confidentiality().expect("the frame is sealed");
		let attributes = envelope.auth_attrs.iter().flat_map(|attributes| attributes.iter());
		let named = attributes.filter(|attribute| attribute.oid == FRAME_SIGNER);
		named.flat_map(|attribute| attribute.values.iter().cloned()).collect()
	}

	/// A sealed frame that a builder signs names its signer in the
	/// authenticated attributes of its envelope.
	#[test]
	fn a_sealed_frame_names_its_signer_in_its_envelope() -> TestResult {
		let frame = sealed_signed();
		let signer_info = frame.nonrepudiation().ok_or(TightBeamError::MissingSignature)?;
		assert_eq!(named(&frame), [Any::encode_from(&signer_info.sid)?]);
		Ok(())
	}

	// A key provider signs the sealed frame of a build that names it, and a
	// build that names no signer leaves a frame that no signer signs. Each case
	// is whether the provider signs through the build.
	crate::tb_cases! {
		fn a_provider_signs_the_sealed_build_that_names_it(through_the_build: bool) -> TestResult {
			let identity = TestIdentity::insecure_fixed();
			let signed = match through_the_build {
				true => rt::block_on(sealing().build_and_sign_with_provider(&identity)).map(drop),
				false => {
					let mut frame = sealing().build()?;
					rt::block_on(frame.sign_with_provider(&identity))
				}
			};

			let refused = matches!(signed, Err(TightBeamError::SealerMismatch));
			assert_eq!((signed.is_ok(), refused), (through_the_build, !through_the_build));
			Ok(())
		}
		cases {
			through_the_build => true,
			after_a_build_that_names_no_signer => false,
		}
	}

	/// A key provider signs a build in place of the key of the build.
	#[test]
	fn a_provider_signs_a_build_in_place_of_its_key() {
		let key = TestIdentity::certified(TestKey::insecure_fixed_signing());
		let builder = sealing().with_signer::<Secp256k1Signature, _>(key);

		let built = rt::block_on(builder.build_and_sign_with_provider(&other()));
		let signer = built.map(|frame| frame.nonrepudiation().map(|signer_info| signer_info.sid.clone()));
		assert_eq!(signer.ok().flatten().as_ref(), Some(other().signer_identifier()));
	}

	/// A sealed and signed frame decodes as it encodes.
	#[test]
	fn a_sealed_frame_of_its_signer_decodes() -> TestResult {
		let frame = sealed_signed();
		assert_eq!(Frame::from_der(&frame.to_der()?)?, frame);
		Ok(())
	}

	/// A second signer cannot sign the sealed frame of another party, and the
	/// frame is unchanged.
	#[test]
	fn a_second_signer_cannot_sign_a_sealed_frame() {
		let mut frame = sealed_signed();
		let original = frame.clone();

		let signed = rt::block_on(frame.sign_with_provider(&other()));
		assert!(matches!(signed, Err(TightBeamError::SealerMismatch)));
		assert_eq!(frame, original);
	}

	/// The signature step refuses a second signer before its provider signs,
	/// so an HSM or a KMS signs no frame that the step refuses.
	#[test]
	fn a_second_signer_is_refused_before_its_provider_signs() -> TestResult {
		let certificate = TestCertificate::self_signed(&TestKey::fixed(7));
		let unreached = Arc::new(Unreached(TestKey::provider(TestKey::fixed(7))));
		let identity = SigningIdentity::new(certificate, unreached)?;

		let mut frame = sealed_signed();
		let signed = rt::block_on(frame.sign_with_provider(&identity));
		assert!(matches!(signed, Err(TightBeamError::SealerMismatch)));
		Ok(())
	}

	/// A `SignerInfo` of a second signer does not attach to the sealed frame of
	/// another party.
	#[test]
	fn the_signature_of_a_second_signer_does_not_attach() -> TestResult {
		let mut frame = sealed_signed();
		let original = frame.clone();
		let mut resigned = resigned(&frame, &other())?;
		let signer_info = resigned.nonrepudiation.take().ok_or(TightBeamError::MissingSignature)?;

		let attached = frame.attach_signer_info(signer_info);
		assert!(matches!(attached, Err(TightBeamError::SealerMismatch)));
		assert_eq!(frame, original);
		Ok(())
	}

	// A receiver decodes no sealed frame whose envelope names another signer
	// than its signature. Each case is a frame made past the signature step,
	// as a party outside this crate makes it.
	crate::tb_cases! {
		fn a_frame_whose_envelope_names_another_signer_does_not_decode(made: Made) -> TestResult {
			let encoded = made?.to_der()?;
			let refused = Frame::from_der(&encoded).err().map(|error| error.kind());
			assert_eq!(refused, Some(ErrorKind::Value { tag: Tag::Sequence }));
			Ok(())
		}
		cases {
			signed_again_by_another => resigned(&sealed_signed(), &other()),
			unsigned_with_a_named_sealer => stripped(sealed_signed()),
			signed_with_no_named_sealer => resigned(&TestFrame::sealed("sealer"), &TestIdentity::insecure_fixed()),
		}
	}

	/// The tag of the body covers the attribute that names the sealer, so a
	/// second signer that renames it to itself and signs leaves a frame that
	/// decodes and does not open.
	#[test]
	fn a_sealer_renamed_to_a_second_signer_fails_the_tag() -> TestResult {
		let frame = sealed_signed();
		let other = other();
		let mut envelope = frame
			.metadata()
			.confidentiality()
			.cloned()
			.ok_or(TightBeamError::MissingEncryptionInfo)?;

		let renamed = Any::encode_from(other.signer_identifier())?;
		let attributes = envelope.auth_attrs.take().ok_or(TightBeamError::MissingEncryptionInfo)?;
		let attributes = attributes.into_vec().into_iter().map(|mut attribute| {
			if attribute.oid == FRAME_SIGNER {
				attribute.values = crate::der::asn1::SetOfVec::try_from([renamed.clone()])?;
			}

			Ok::<_, TightBeamError>(attribute)
		});

		let attributes = attributes.collect::<Result<Vec<_>, _>>()?;
		envelope.auth_attrs = Some(crate::der::asn1::SetOfVec::try_from(attributes)?);

		let mut forged = frame;
		forged.metadata.confidentiality = Some(WireDer::new(envelope)?);
		let forged = Frame::from_der(&resigned(&forged, &other)?.to_der()?)?;

		let (_, cipher) = TestKey::insecure_fixed_cipher();
		let opened = rt::block_on(forged.decrypt::<TestMessage>(&cipher, None));
		assert!(matches!(
			opened,
			Err(TightBeamError::EnvelopeError(EnvelopeError::Authentication))
		));
		Ok(())
	}
}
