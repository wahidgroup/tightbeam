#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::cms::content_info::CmsVersion;
use crate::core::Inflator;
use crate::error::Result;
use crate::frame::{BodyTransform, Metadata, Opened};
use crate::{Frame, TightBeamError};

impl Metadata {
	/// Refuse a `compactness` that `inflator` does not reverse, before any
	/// work on the body.
	///
	/// Metadata with no `compactness` passes. A `CompressedData` passes when
	/// each of these holds:
	///
	/// - Its version is 0 (RFC 3274 §1.1).
	/// - Its `encapContentInfo` carries no `eContent`, because the compressed
	///   bytes travel in `Frame.message`.
	/// - Its `compressionAlgorithm` names [`Inflator::algorithm_oid`].
	/// - [`Inflator::admits_parameters`] admits the parameters of that algorithm.
	///
	/// # Errors
	///
	/// - [`TightBeamError::UnexpectedAlgorithm`] -- the algorithm differs from the inflator's.
	/// - [`TightBeamError::InvalidMetadata`] -- the version, the `eContent`, or
	///   the parameters break a rule above.
	pub(super) fn admit_compactness(&self, inflator: &dyn Inflator) -> Result<()> {
		let Some(compactness) = self.compactness.as_ref() else {
			return Ok(());
		};

		let received = compactness.compression_alg.oid;
		let expected = inflator.algorithm_oid();
		if received != expected {
			return Err(TightBeamError::UnexpectedAlgorithm((received, expected).into()));
		}

		let parameters = inflator.admits_parameters(compactness.compression_alg.parameters.as_ref());
		if !parameters {
			return Err(TightBeamError::InvalidMetadata);
		}

		self.ensure_carried_compactness()
	}

	/// Refuse a `compactness` in a form no frame carries. A frame carries a
	/// `CompressedData` of version 0 (RFC 3274 §1.1) with no `eContent`,
	/// because the compressed bytes travel in `Frame.message`.
	///
	/// Metadata with no `compactness` passes.
	///
	/// # Errors
	///
	/// - [`TightBeamError::InvalidMetadata`] -- the version is not 0, or the
	///   `CompressedData` carries an `eContent`.
	pub(super) fn ensure_carried_compactness(&self) -> Result<()> {
		let Some(compactness) = self.compactness.as_ref() else {
			return Ok(());
		};

		let first_version = compactness.version == CmsVersion::V0;
		let detached = compactness.encap_content_info.econtent.is_none();
		if !(first_version && detached) {
			return Err(TightBeamError::InvalidMetadata);
		}

		Ok(())
	}

	/// Inflate `body`, the body that the `compactness` of this metadata
	/// describes, once [`Self::admit_compactness`] admits `inflator`. Every
	/// inflate of a received body runs through it, so the description refuses
	/// before the codec allocates (CWE-409).
	///
	/// # Errors
	///
	/// - [`TightBeamError::InvalidMetadata`] -- this metadata carries no
	///   `compactness`, or one that breaks a rule of [`Self::admit_compactness`].
	/// - [`TightBeamError::UnexpectedAlgorithm`] -- the algorithm differs from the inflator's.
	/// - The error of [`Inflator::decompress`], when the codec rejects the body.
	pub(super) fn inflate(&self, inflator: &dyn Inflator, body: &[u8]) -> Result<Vec<u8>> {
		if self.compactness.is_none() {
			return Err(TightBeamError::InvalidMetadata);
		}

		self.admit_compactness(inflator)?;
		inflator.decompress(body)
	}
}

impl Frame {
	/// Decompress the message body in place for a frame that is cleartext but
	/// compressed, and clear `compactness` on success.
	///
	/// - A successful inflate moves the FI digest and the signature into the [`Opened`] it returns.
	/// - A frame with no `compactness` stays as it is, and its [`Opened`] holds neither.
	/// - A refusal or a failed decompression leaves the frame in its state before the call.
	///
	/// # Errors
	///
	/// - [`TightBeamError::OpaqueBody`] -- `metadata.confidentiality` is set as
	///   well, so the decrypt opens the body and inflates it after.
	/// - [`TightBeamError::UnexpectedAlgorithm`] -- the `CompressedData` names
	///   another algorithm than [`Inflator::algorithm_oid`].
	/// - [`TightBeamError::InvalidMetadata`] -- the `CompressedData` is not
	///   version 0, carries an `eContent`, or names parameters that
	///   [`Inflator::admits_parameters`] refuses.
	/// - The error of [`Inflator::decompress`], when the codec rejects the body.
	///
	/// # Examples
	///
	/// ```
	/// # #[cfg(feature = "zstd")]
	/// # {
	/// use tightbeam::compose;
	/// use tightbeam::compress::ZstdCompression;
	/// use tightbeam::testing::TestMessage;
	///
	/// let message = TestMessage::sample(None);
	/// let mut frame = compose! {
	///     V1: id: "packed", order: 1u64, message: message.clone(), compactness: ZstdCompression::default()
	/// }?;
	///
	/// let _opened = frame.inflate_in_place(&ZstdCompression::default())?;
	/// assert_eq!(tightbeam::decode::<TestMessage>(frame.message())?, message);
	/// # }
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	pub fn inflate_in_place(&mut self, inflator: &dyn Inflator) -> Result<Opened> {
		if self.metadata.compactness.is_none() {
			return Ok(Opened { integrity: None, nonrepudiation: None });
		}
		// An encrypted body inflates after its decrypt, so the inflate
		// refuses it before any work.
		if self.body_transform() == Some(BodyTransform::Decrypt) {
			return Err(TightBeamError::OpaqueBody(BodyTransform::Decrypt));
		}

		// The inflate reads the body in place, so a refused description or a
		// failed decompression leaves the frame as it was.
		let inflated = self.metadata.inflate(inflator, &self.message)?;
		self.replace_body(inflated);
		self.metadata.compactness = None;
		Ok(self.take_opened())
	}
}

#[cfg(all(test, feature = "zstd"))]
mod tests {
	use crate::cms::content_info::CmsVersion;
	use crate::cms::signed_data::EncapsulatedContentInfo;
	use crate::compress::{Compressor, ZstdCompression};
	use crate::der::asn1::{Null, OctetString};
	use crate::der::{Any, Decode};
	use crate::error::{CompressionError, ReceivedExpectedError};
	use crate::oids::{COMPRESSION_ZLIB, COMPRESSION_ZSTD, DATA};
	use crate::spki::AlgorithmIdentifierOwned;
	use crate::testing::{TestFrame, TestMessage, TestResult};
	use crate::{hex, tb_cases};
	use crate::{CompressedData, Frame, Metadata, TightBeamError, Version};

	/// Returns a V0 frame whose message is `body` compressed by zstd, and
	/// whose metadata holds the description its compressor gave.
	fn compressed_frame(body: impl AsRef<[u8]>) -> Frame {
		let body = body.as_ref();
		let zstd = ZstdCompression::default();
		let compressed = zstd.compress(body, None);
		let (compressed, compression_info) = compressed.expect("zstd compresses a test body");

		let mut metadata = Metadata::empty();
		metadata.id = b"inf-001".to_vec();
		metadata.compactness = Some(compression_info);

		Frame {
			version: Version::V0,
			metadata,
			message: compressed,
			integrity: None,
			nonrepudiation: None,
		}
	}

	/// An inflate restores the original body and clears the compactness of
	/// the frame.
	#[test]
	fn restores_original_body_and_clears_compactness() -> TestResult {
		let body = b"inflate me".repeat(64);
		let mut frame = compressed_frame(&body);
		let _opened = frame.inflate_in_place(&ZstdCompression::default())?;
		assert!(frame.metadata.compactness.is_none());
		assert_eq!(frame.message, body);
		Ok(())
	}

	/// An inflate of a corrupt body fails and restores the frame.
	#[test]
	fn corrupt_body_restores_frame() {
		let mut frame = compressed_frame(b"inflate me");
		frame.message = vec![0xFF; 8];

		let original = frame.clone();
		let result = frame.inflate_in_place(&ZstdCompression::default());
		assert!(matches!(
			result,
			Err(TightBeamError::CompressionError(CompressionError::ZSTD(_)))
		));
		assert_eq!(frame, original);
	}

	/// The DER of the zlib algorithm identifier that RFC 3274 §1.1 prints in
	/// its SMIMECapability: `id-alg-zlibCompress`, its parameters omitted.
	const RFC_3274_ZLIB: [u8; 15] = hex!("300D060B2A864886F70D0109100308");

	/// The `CompressedData` of a zstd body whose algorithm carries
	/// `parameters`.
	fn zstd_description(parameters: Option<Any>) -> CompressedData {
		let compression_alg = AlgorithmIdentifierOwned { oid: COMPRESSION_ZSTD, parameters };
		let encap_content_info = EncapsulatedContentInfo { econtent_type: DATA, econtent: None };
		CompressedData { version: CmsVersion::V0, compression_alg, encap_content_info }
	}

	/// The `CompressedData` of a zstd body whose parameters name `level`.
	fn zstd_at_level(level: i32) -> CompressedData {
		let level = Any::encode_from(&level).expect("an INTEGER encodes");
		zstd_description(Some(level))
	}

	/// The compressed frame of [`compressed_frame`], described by
	/// `description` in place of the description its compressor gave.
	fn described(description: CompressedData) -> Frame {
		let mut frame = compressed_frame(b"inflate me");
		frame.metadata.compactness = Some(description);
		frame
	}

	/// The zlib identifier of RFC 3274 decodes to its OID with no parameters.
	#[test]
	fn the_rfc_3274_zlib_identifier_decodes_to_its_oid() -> TestResult {
		let algorithm = AlgorithmIdentifierOwned::from_der(&RFC_3274_ZLIB)?;
		assert_eq!(algorithm, AlgorithmIdentifierOwned { oid: COMPRESSION_ZLIB, parameters: None });
		Ok(())
	}

	/// A body that names zlib by the identifier of RFC 3274 is refused at
	/// the algorithm before the zstd codec reads it, and the frame keeps its
	/// state.
	#[test]
	fn a_body_under_the_rfc_3274_zlib_identifier_is_refused_at_its_oid() -> TestResult {
		let compression_alg = AlgorithmIdentifierOwned::from_der(&RFC_3274_ZLIB)?;
		let mut frame = described(CompressedData { compression_alg, ..zstd_description(None) });
		let original = frame.clone();

		let refused = frame.inflate_in_place(&ZstdCompression::default());
		let algorithms = ReceivedExpectedError::from((COMPRESSION_ZLIB, COMPRESSION_ZSTD));
		assert!(matches!(refused, Err(TightBeamError::UnexpectedAlgorithm(found)) if found == algorithms));
		assert_eq!(frame, original);
		Ok(())
	}

	// A receiver refuses a description outside RFC 3274 (a version other than
	// 0, an attached `eContent`) and zstd parameters that name no level in its
	// range.
	tb_cases! {
		fn a_description_a_receiver_refuses_leaves_the_body_compressed(description: CompressedData) -> TestResult {
			let mut frame = described(description);
			let original = frame.clone();

			let refused = frame.inflate_in_place(&ZstdCompression::default());
			assert!(matches!(refused, Err(TightBeamError::InvalidMetadata)));
			assert_eq!(frame, original);
			Ok(())
		}
		cases {
			at_version_one => CompressedData { version: CmsVersion::V1, ..zstd_description(None) },
			with_attached_content => CompressedData {
				encap_content_info: EncapsulatedContentInfo {
					econtent_type: DATA,
					econtent: Some(Any::encode_from(&OctetString::new(*b"attached")?)?),
				},
				..zstd_description(None)
			},
			past_the_largest_level => zstd_at_level(zstd_safe::max_c_level().saturating_add(1)),
			below_the_smallest_level => zstd_at_level(zstd_safe::min_c_level().saturating_sub(1)),
			under_null_parameters => zstd_description(Some(Any::encode_from(&Null)?)),
		}
	}

	// A level inside the range zstd accepts passes, though the decoder never
	// reads it.
	tb_cases! {
		fn a_level_inside_the_zstd_range_inflates(level: i32) -> TestResult {
			let mut frame = described(zstd_at_level(level));
			let _opened = frame.inflate_in_place(&ZstdCompression::default())?;
			assert_eq!(frame.message, b"inflate me");
			Ok(())
		}
		cases {
			at_the_smallest_level => zstd_safe::min_c_level(),
			at_the_house_level => 3,
			at_the_largest_level => zstd_safe::max_c_level(),
		}
	}

	/// An inflate leaves a frame that no compression covers as it was.
	#[test]
	fn uncompressed_frame_untouched() -> TestResult {
		let mut frame = TestFrame::v1(None, Some("inf-002"));
		let original = frame.clone();
		let _opened = frame.inflate_in_place(&ZstdCompression::default())?;
		assert_eq!(frame, original);
		Ok(())
	}

	#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
	mod enveloped {
		use super::*;
		use crate::frame::BodyTransform;

		/// The sealed frame of [`TestFrame::sealed`], with the compression
		/// description of a zstd frame in its metadata, as a frame that
		/// compresses and then seals carries both.
		fn sealed_compressed() -> Frame {
			let mut compressed = compressed_frame(b"inflate me");
			let mut frame = TestFrame::sealed("inf-004");
			frame.metadata.compactness = compressed.metadata.compactness.take();
			frame
		}

		/// A V1 frame of a cleartext zstd body under the envelope of a sealed
		/// frame, so no AEAD authenticated the body that the envelope claims.
		fn cleartext_under_an_envelope() -> Frame {
			let mut sealed = TestFrame::sealed("inf-006");
			let mut frame = compressed_frame(b"inflate me");
			frame.version = Version::V1;
			frame.metadata.confidentiality = sealed.metadata.confidentiality.take();
			frame
		}

		// An encrypted body inflates after its decrypt alone. The inflate
		// refuses a compressed frame that carries an envelope, whatever its
		// body holds, and the frame keeps its state.
		tb_cases! {
			fn an_inflate_refuses_a_body_under_an_envelope(frame_of: fn() -> Frame) {
				let mut frame = frame_of();
				let original = frame.clone();

				let refused = frame.inflate_in_place(&ZstdCompression::default());
				assert!(matches!(refused, Err(TightBeamError::OpaqueBody(BodyTransform::Decrypt))));
				assert_eq!(frame, original);
			}
			cases {
				of_a_sealed_compressed_body => sealed_compressed,
				of_a_cleartext_body => cleartext_under_an_envelope,
			}
		}

		/// An inflate leaves a sealed frame that no compression covers as it
		/// was, as it leaves a cleartext one.
		#[test]
		fn an_inflate_leaves_a_sealed_uncompressed_frame_untouched() -> TestResult {
			let mut frame = TestFrame::sealed("inf-005");
			let original = frame.clone();
			let _opened = frame.inflate_in_place(&ZstdCompression::default())?;
			assert_eq!(frame, original);
			Ok(())
		}
	}

	#[cfg(all(feature = "secp256k1", feature = "signature"))]
	mod opened {
		use super::*;
		use crate::crypto::sign::ecdsa::Secp256k1Signature;
		use crate::testing::{TestIdentity, TestKey};
		use crate::TightBeamError;

		/// The signature covers the compressed body, so the inflate moves it
		/// out of the frame and into the product it returns.
		#[test]
		fn an_inflate_moves_the_signature_out_of_the_frame() -> TestResult {
			let message = TestMessage::sample(None);
			let signer = TestIdentity::certified(TestKey::insecure_fixed_signing());
			let mut frame = compose! {
				V1: id: "inf-003",
					order: 1u64,
					message: message,
					compactness: ZstdCompression::default(),
					nonrepudiation<Secp256k1Signature, _>: signer
			}?;

			let signature = frame.nonrepudiation().cloned().ok_or(TightBeamError::MissingSignatureInfo)?;
			let opened = frame.inflate_in_place(&ZstdCompression::default())?;
			assert_eq!((frame.nonrepudiation(), opened.nonrepudiation()), (None, Some(&signature)));
			Ok(())
		}
	}
}
