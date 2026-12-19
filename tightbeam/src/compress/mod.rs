//! Frame body compression.
//!
//! - [`Compressor`] compresses a message body and describes the result as CMS [`CompressedData`].
//! - [`Inflator`] names the algorithm it reverses, and returns the original body.
//! - [`ZstdCompression`] implements both with zstd and bounds the output of decompression (CWE-409).

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::{cms::signed_data::EncapsulatedContentInfo, error::CompressionResult, CompressedData};

#[cfg(feature = "zstd")]
use crate::{
	cms::content_info::CmsVersion,
	constants::DEFAULT_MAX_DECOMPRESSED_LEN,
	der::{asn1::ObjectIdentifier, Any},
	error::CompressionError,
	oids::{COMPRESSION_ZSTD, DATA},
	spki::AlgorithmIdentifierOwned,
};

pub use crate::core::Inflator;

/// zstd's own default level, named here so the compressor has one home for it.
#[cfg(feature = "zstd")]
const ZSTD_LEVEL: i32 = 3;

/// Each decompression takes this value as its [`OutputBound::step`].
///
/// Decompression starts small and grows toward the ceiling, so a frame that
/// declares a large content size cannot make the first allocation the attack.
#[cfg(feature = "zstd")]
const RESERVE_HINT: usize = 64 * 1024;

/// The smallest window log zstd accepts, `ZSTD_WINDOWLOG_ABSOLUTEMIN` in
/// `zstd.h`.
///
/// `zstd-safe` exports the window bounds only under its `experimental`
/// feature, so this module names them.
#[cfg(any(feature = "zstd", kani))]
const ZSTD_WINDOW_LOG_MIN: u32 = 10;

/// The largest window log zstd accepts on a 32-bit target,
/// `ZSTD_WINDOWLOG_MAX_32` in `zstd.h`.
#[cfg(all(any(feature = "zstd", kani), target_pointer_width = "32"))]
const ZSTD_WINDOW_LOG_MAX: u32 = 30;

/// The largest window log zstd accepts on a 64-bit target,
/// `ZSTD_WINDOWLOG_MAX_64` in `zstd.h`.
#[cfg(all(any(feature = "zstd", kani), not(target_pointer_width = "32")))]
const ZSTD_WINDOW_LOG_MAX: u32 = 31;

/// Compresses a frame body into bytes and the CMS [`CompressedData`] that
/// describes them.
///
/// [`Inflator`] is the reverse direction.
pub trait Compressor {
	/// Compresses `data` and returns the compressed bytes with their
	/// [`CompressedData`] metadata.
	///
	/// `content_info` names the encapsulated content. When it is `None`, the
	/// implementation picks its own default, which is `id-data` for
	/// [`ZstdCompression`], the type of the frame body it compresses (RFC 3274
	/// §1.1).
	///
	/// # Errors
	///
	/// - [`CompressionError`] when the backend fails to compress `data`.
	fn compress(
		&self,
		data: &[u8],
		content_info: Option<EncapsulatedContentInfo>,
	) -> CompressionResult<(Vec<u8>, CompressedData)>;
}

/// zstd-backed compressor. It requires `std` I/O, so it lives behind the
/// `zstd` feature.
///
/// The default ceiling is [`DEFAULT_MAX_DECOMPRESSED_LEN`].
/// Raise or lower it with [`with_max_output`](Self::with_max_output).
///
/// # Decompression bounds
///
/// - Output larger than `max_output` bytes is rejected with
///   [`CompressionError::OutputLimitExceeded`] instead of inflating a
///   peer-supplied bomb into memory (CWE-409).
/// - The window a frame header declares is bounded by the same ceiling,
///   rounded up to a power of two, so a short header cannot make the decoder
///   reserve more memory than the output may fill (CWE-770).
#[cfg(feature = "zstd")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ZstdCompression {
	max_output: usize,
}

#[cfg(feature = "zstd")]
impl Default for ZstdCompression {
	fn default() -> Self {
		Self { max_output: DEFAULT_MAX_DECOMPRESSED_LEN }
	}
}

#[cfg(feature = "zstd")]
impl ZstdCompression {
	/// Creates a compressor whose decompression output is capped at
	/// `max_output` bytes.
	pub const fn with_max_output(max_output: usize) -> Self {
		Self { max_output }
	}
}

#[cfg(feature = "zstd")]
impl Compressor for ZstdCompression {
	fn compress(
		&self,
		data: &[u8],
		content_info: Option<EncapsulatedContentInfo>,
	) -> CompressionResult<(Vec<u8>, CompressedData)> {
		let mut output: Vec<u8> = Vec::with_capacity(zstd_safe::compress_bound(data.len()));
		zstd_safe::compress(&mut output, data, ZSTD_LEVEL).map_err(CompressionError::ZSTD)?;

		let compression_alg = AlgorithmIdentifierOwned::from(self);
		let encap_content_info =
			content_info.unwrap_or(EncapsulatedContentInfo { econtent_type: DATA, econtent: None });
		let compressed_data = CompressedData { version: CmsVersion::V0, compression_alg, encap_content_info };

		Ok((output, compressed_data))
	}
}

#[cfg(feature = "zstd")]
impl Inflator for ZstdCompression {
	fn algorithm_oid(&self) -> ObjectIdentifier {
		COMPRESSION_ZSTD
	}

	/// The parameters of a zstd body are absent, or an INTEGER level inside
	/// the range zstd accepts, `ZSTD_minCLevel` to `ZSTD_maxCLevel`.
	fn admits_parameters(&self, parameters: Option<&Any>) -> bool {
		let Some(parameters) = parameters else {
			return true;
		};

		let levels = zstd_safe::min_c_level()..=zstd_safe::max_c_level();
		parameters.decode_as::<i32>().is_ok_and(|level| levels.contains(&level))
	}

	fn decompress(&self, data: &[u8]) -> crate::error::Result<Vec<u8>> {
		let bound = OutputBound { max_output: self.max_output, step: RESERVE_HINT };

		let mut ctx = zstd_safe::DCtx::create();
		let window_log_max = zstd_safe::DParameter::WindowLogMax(bound.window_log_max());
		ctx.set_parameter(window_log_max).map_err(CompressionError::ZSTD)?;

		let out = bound.inflate(&mut ctx, data).map_err(CompressionError::from)?;
		Ok(out)
	}
}

#[cfg(feature = "zstd")]
impl From<&ZstdCompression> for AlgorithmIdentifierOwned {
	fn from(compression: &ZstdCompression) -> AlgorithmIdentifierOwned {
		AlgorithmIdentifierOwned { oid: compression.algorithm_oid(), parameters: None }
	}
}

#[cfg(feature = "zstd")]
impl From<ZstdCompression> for AlgorithmIdentifierOwned {
	fn from(compression: ZstdCompression) -> AlgorithmIdentifierOwned {
		(&compression).into()
	}
}

/// A streaming decoder that [`OutputBound::inflate`] drives one call at a
/// time.
#[cfg(any(feature = "zstd", kani))]
trait InflateStream {
	/// The error that the decoder returns when it refuses its input.
	type Error;

	/// Decode a prefix of `input` into the spare capacity of `out`, after its
	/// length, and report what the call read and whether it ended the frame.
	/// The capacity of `out` stays as the loop set it.
	///
	/// # Errors
	///
	/// - The refusal of the decoder -- `input` breaks its format.
	fn advance(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Progress, Self::Error>;
}

/// The zstd decoder reads `input` from its start, and writes into the whole
/// spare capacity of `out`, which [`zstd_safe::OutBuffer::around_pos`] hands
/// it.
#[cfg(feature = "zstd")]
impl InflateStream for zstd_safe::DCtx<'_> {
	type Error = zstd_safe::ErrorCode;

	fn advance(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Progress, Self::Error> {
		let mut input = zstd_safe::InBuffer { src: input, pos: 0 };
		let produced = out.len();
		let mut buffer = zstd_safe::OutBuffer::around_pos(out, produced);

		let remaining = self.decompress_stream(&mut buffer, &mut input)?;
		Ok(Progress { read: input.pos, frame_end: remaining == 0 })
	}
}

/// What one call of an [`InflateStream`] did.
#[cfg(any(feature = "zstd", kani))]
#[derive(Clone, Copy, Debug)]
struct Progress {
	/// The octets of the input that the call read.
	read: usize,
	/// Whether the call reached the end of the frame.
	frame_end: bool,
}

/// Why [`OutputBound::inflate`] refuses a stream.
#[cfg(any(feature = "zstd", kani))]
#[derive(Debug, PartialEq, Eq)]
enum InflateRefusal<E> {
	/// The decoder refused its input.
	Stream(E),
	/// The output passes the cap that the variant carries.
	OutputLimitExceeded(usize),
	/// The input ended before the frame completed.
	Truncated,
	/// A call consumed no input and produced no output.
	Stalled,
	/// Octets follow the frame, in the count that the variant carries.
	TrailingBytes(usize),
}

/// Each refusal of the inflate loop becomes the compression error of the
/// same name, and a refusal of the stream becomes [`CompressionError::ZSTD`].
#[cfg(feature = "zstd")]
impl From<InflateRefusal<zstd_safe::ErrorCode>> for CompressionError {
	fn from(refusal: InflateRefusal<zstd_safe::ErrorCode>) -> Self {
		match refusal {
			InflateRefusal::Stream(code) => Self::ZSTD(code),
			InflateRefusal::OutputLimitExceeded(limit) => Self::OutputLimitExceeded(limit),
			InflateRefusal::Truncated => Self::Truncated,
			InflateRefusal::Stalled => Self::Stalled,
			InflateRefusal::TrailingBytes(count) => Self::TrailingBytes(count),
		}
	}
}

/// The bound on the output of one decompression, and the growth of the
/// buffer that holds it.
#[cfg(any(feature = "zstd", kani))]
#[derive(Clone, Copy, Debug)]
struct OutputBound {
	/// The most octets the output may hold.
	max_output: usize,
	/// The first capacity of the buffer, and the least step it grows by.
	step: usize,
}

#[cfg(any(feature = "zstd", kani))]
impl OutputBound {
	/// The largest window log a frame may declare: the log of the smallest
	/// power of two at or above `max_output`, within the range zstd accepts.
	///
	/// libzstd sizes its stream buffers from the declared window before it
	/// produces any output, and admits up to 128 MiB by default.
	fn window_log_max(&self) -> u32 {
		let window = self.max_output.checked_next_power_of_two();
		let ceil_log2 = window.map_or(usize::BITS, usize::trailing_zeros);
		ceil_log2.clamp(ZSTD_WINDOW_LOG_MIN, ZSTD_WINDOW_LOG_MAX)
	}

	/// Drive `stream` over `data`, which holds one frame, and return the
	/// output once the frame ends inside the cap.
	///
	/// # Errors
	///
	/// - [`InflateRefusal::Stream`] -- `stream` refuses its input.
	/// - [`InflateRefusal::OutputLimitExceeded`] -- the output passes `max_output`.
	/// - [`InflateRefusal::Truncated`] -- `data` ends before the frame does.
	/// - [`InflateRefusal::Stalled`] -- a call moves neither cursor.
	/// - [`InflateRefusal::TrailingBytes`] -- octets of `data` follow the frame.
	fn inflate<S: InflateStream>(
		&self,
		stream: &mut S,
		data: impl AsRef<[u8]>,
	) -> Result<Vec<u8>, InflateRefusal<S::Error>> {
		// The ceiling sits one octet past the cap, so an over-limit stream
		// differs from one that lands exactly on it. Each growth stops at the
		// ceiling, so the capacity of the buffer never passes it.
		let ceiling = self.max_output.saturating_add(1);
		let mut out: Vec<u8> = Vec::with_capacity(ceiling.min(self.step));
		let mut rest = data.as_ref();

		loop {
			let produced = out.len();
			let room = ceiling.saturating_sub(produced);
			if room == 0 {
				return Err(InflateRefusal::OutputLimitExceeded(self.max_output));
			}
			if out.capacity() == produced {
				// A step of the whole capacity doubles it, so the copies of
				// the growth stay linear in the output.
				let grow = produced.max(self.step).min(room);
				out.reserve_exact(grow);
			}

			let progress = stream.advance(rest, &mut out).map_err(InflateRefusal::Stream)?;
			rest = rest.get(progress.read..).unwrap_or_default();

			// A frame boundary is the only successful exit.
			if progress.frame_end {
				break;
			}

			if rest.is_empty() {
				return Err(InflateRefusal::Truncated);
			}

			// Neither cursor moved, so a further iteration repeats this one.
			// Refusing here bounds the work an input can demand.
			if progress.read == 0 && out.len() == produced {
				return Err(InflateRefusal::Stalled);
			}
		}

		if out.len() > self.max_output {
			return Err(InflateRefusal::OutputLimitExceeded(self.max_output));
		}

		// Octets past the frame belong to a second container, such as a
		// skippable frame or a seekable-format seek table.
		if !rest.is_empty() {
			return Err(InflateRefusal::TrailingBytes(rest.len()));
		}

		Ok(out)
	}
}

#[cfg(all(test, feature = "zstd"))]
mod tests {
	use crate::tb_cases;
	use crate::testing::vectors::patterned;
	use crate::testing::TestResult;

	use super::*;

	/// The zstd frame of `len` zero octets.
	fn compress_zeros(len: usize) -> Vec<u8> {
		let data = vec![0u8; len];
		let (compressed, _) = ZstdCompression::default().compress(&data, None).expect("zeros compress");
		compressed
	}

	/// `id-data`, the content type of opaque data (RFC 5652 §4).
	const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");

	/// The frame body is opaque data, so its `CompressedData` names
	/// [`ID_DATA`] as the type of the content it compresses (RFC 3274 §1.1).
	#[test]
	fn a_compressed_body_declares_id_data() -> TestResult {
		let (_, compressed_data) = ZstdCompression::default().compress(b"frame body", None)?;
		let declared = compressed_data.encap_content_info.econtent_type;
		assert_eq!(declared, ID_DATA);
		Ok(())
	}

	// A body of any size and pattern decompresses to the octets it compressed.
	tb_cases! {
		fn a_body_round_trips_through_compression(data: Vec<u8>) -> TestResult {
			let compressor = ZstdCompression::default();

			let (compressed, _info) = compressor.compress(&data, None)?;
			let decompressed = compressor.decompress(&compressed)?;
			assert_eq!(decompressed, data);
			Ok(())
		}
		cases {
			empty => Vec::new(),
			one_octet => b"a".to_vec(),
			two_words => b"hello world".to_vec(),
			a_pangram => b"The quick brown fox jumps over the lazy dog".to_vec(),
			patterned => patterned(2048),
			repeated => vec![b'a'; 16 * 1024],
		}
	}

	/// A stream that lands exactly on the output cap decompresses whole.
	#[test]
	fn decompress_within_limit_round_trips() -> TestResult {
		let compressed = compress_zeros(4096);
		let out = ZstdCompression::with_max_output(4096).decompress(&compressed)?;
		assert_eq!(out, vec![0u8; 4096]);
		Ok(())
	}

	/// A stream one octet past the output cap is refused with that cap.
	#[test]
	fn decompress_over_limit_rejected() {
		let compressed = compress_zeros(4096);
		let result = ZstdCompression::with_max_output(4095).decompress(&compressed);
		assert!(matches!(
			result,
			Err(crate::TightBeamError::CompressionError(CompressionError::OutputLimitExceeded(
				4095
			)))
		));
	}

	/// One zstd frame followed by a skippable frame whose payload ends in
	/// the seekable-format magic number.
	///
	/// The protocol emits a single plain frame, so this octet stream reaches
	/// the decoder only from a hostile peer.
	const TRAILING_SEEK_TABLE: &[u8] = &[
		0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x54, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0xfb, 0xff, 0x39, 0xc0, 0x02,
		0x02, 0x00, 0x10, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00, 0x10, 0x02, 0x00, 0x10, 0x00,
		0x02, 0x00, 0x10, 0x00, 0x03, 0x12, 0x0a, 0x00, 0x5e, 0x2a, 0x4d, 0x18, 0x11, 0x00, 0x00, 0x00, 0x2f, 0x00,
		0x00, 0x00, 0x40, 0x42, 0x0f, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xb1, 0xea, 0x92, 0x8f,
	];

	/// The skippable frame alone, taken from the octet stream above.
	const SKIPPABLE_TAIL: &[u8] = TRAILING_SEEK_TABLE.split_at(44).1;

	/// A stream with a seek table after its frame ends in a compression error,
	/// so the decode of a hostile footer terminates.
	#[test]
	fn seekable_footer_input_terminates() {
		let result = ZstdCompression::with_max_output(65536).decompress(TRAILING_SEEK_TABLE);
		assert!(matches!(result, Err(crate::TightBeamError::CompressionError(_))));
	}

	/// The octets after the one frame of a stream are refused as trailing.
	#[test]
	fn octets_after_the_frame_are_rejected() {
		let mut framed = compress_zeros(4096);
		framed.extend_from_slice(SKIPPABLE_TAIL);

		let result = ZstdCompression::with_max_output(65536).decompress(&framed);
		let trailing = SKIPPABLE_TAIL.len();
		assert!(matches!(
			result,
			Err(crate::TightBeamError::CompressionError(CompressionError::TrailingBytes(count))) if count == trailing
		));
	}

	/// A frame whose header declares a window of `2^window_log` octets and
	/// whose one RLE block emits a single octet.
	///
	/// The protocol's compressor sizes the window to the content, so a
	/// window past the payload reaches the decoder only from a hostile peer.
	fn frame_declaring_window(window_log: u8) -> Vec<u8> {
		// The window descriptor holds the window log less 10 in its top five
		// bits (RFC 8878, section 3.1.1.1.2).
		let window_descriptor = (window_log - 10) << 3;
		vec![0x28, 0xb5, 0x2f, 0xfd, 0x00, window_descriptor, 0x0b, 0x00, 0x00, 0x41]
	}

	// A frame may declare a window up to the output ceiling rounded up to a
	// power of two, which a cap between two powers exercises.
	tb_cases! {
		fn a_window_within_the_rounded_output_ceiling_decodes((max_output, window_log): (usize, u8)) -> TestResult {
			let frame = frame_declaring_window(window_log);
			let out = ZstdCompression::with_max_output(max_output).decompress(&frame)?;
			assert_eq!(out, vec![0x41]);

			Ok(())
		}
		cases {
			at_a_power_of_two_ceiling => (65536, 16),
			below_the_next_power_of_two => (49152, 16),
			below_the_smallest_window => (512, 10),
			at_an_unbounded_ceiling => (usize::MAX, 16),
		}
	}

	// A wider window is refused before the decoder reserves memory for it.
	tb_cases! {
		fn a_window_past_the_rounded_output_ceiling_is_refused((max_output, window_log): (usize, u8)) {
			let frame = frame_declaring_window(window_log);
			let result = ZstdCompression::with_max_output(max_output).decompress(&frame);
			assert!(matches!(
				result,
				Err(crate::TightBeamError::CompressionError(CompressionError::ZSTD(_)))
			));
		}
		cases {
			past_a_power_of_two_ceiling => (65536, 17),
			past_the_next_power_of_two => (49152, 17),
			past_the_default_ceiling => (DEFAULT_MAX_DECOMPRESSED_LEN, 27),
		}
	}

	/// The default cap refuses a stream that decompresses one octet past it,
	/// so a decompression bomb fails before it fills memory (CWE-409).
	#[test]
	fn decompression_bomb_rejected_by_default_cap() {
		let compressed = compress_zeros(DEFAULT_MAX_DECOMPRESSED_LEN + 1);
		let result = ZstdCompression::default().decompress(&compressed);
		let cap = DEFAULT_MAX_DECOMPRESSED_LEN;
		assert!(matches!(
			result,
			Err(crate::TightBeamError::CompressionError(CompressionError::OutputLimitExceeded(limit))) if limit == cap
		));
	}
}

/// Code proofs of the window bound and of the inflate loop, which
/// `cargo kani` runs under the `compress` feature.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The rule of the window log of a cap, as [`OutputBound::window_log_max`]
	/// and its control decide it. The log is the least in the range zstd
	/// accepts whose window holds the cap, or the top of the range when no
	/// window of the range holds the cap.
	fn the_window_is_the_least_power_of_two_at_or_above_the_cap(window_log_max: impl Fn(usize) -> u32) {
		let max_output: usize = kani::any();
		let log = window_log_max(max_output);
		let least = 1usize << ZSTD_WINDOW_LOG_MIN;
		let largest = 1usize << ZSTD_WINDOW_LOG_MAX;
		let inside = log > ZSTD_WINDOW_LOG_MIN && log < ZSTD_WINDOW_LOG_MAX;

		kani::cover!(max_output == 0, "an empty cap");
		kani::cover!(log == ZSTD_WINDOW_LOG_MIN && max_output == least, "a cap at the least window");
		kani::cover!(
			inside && max_output.is_power_of_two(),
			"a cap at a power of two inside the range"
		);
		kani::cover!(inside && !max_output.is_power_of_two(), "a cap between two powers of two");
		kani::cover!(
			log == ZSTD_WINDOW_LOG_MAX && max_output == largest,
			"a cap at the largest window"
		);
		kani::cover!(
			log == ZSTD_WINDOW_LOG_MAX && max_output > largest,
			"a cap past the largest window"
		);
		kani::cover!(max_output == usize::MAX, "a cap past the largest power of two of a usize");

		assert!((ZSTD_WINDOW_LOG_MIN..=ZSTD_WINDOW_LOG_MAX).contains(&log));

		// The `min` keeps the shift inside a `usize` under any decider.
		let window = 1usize << log.min(ZSTD_WINDOW_LOG_MAX);
		assert!(window >= max_output || log == ZSTD_WINDOW_LOG_MAX);
		assert!(window / 2 < max_output || log == ZSTD_WINDOW_LOG_MIN);
	}

	/// The window log of each cap up to `usize::MAX` holds the rule of
	/// [`the_window_is_the_least_power_of_two_at_or_above_the_cap`].
	#[kani::proof]
	fn the_window_of_each_cap_is_its_least_power_of_two() {
		the_window_is_the_least_power_of_two_at_or_above_the_cap(|max_output| {
			OutputBound { max_output, step: 1 }.window_log_max()
		});
	}

	/// The control: the window of the greatest power of two at or below the
	/// cap, which the floor of the log gives, breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_window_at_the_floor_of_the_log_breaks_the_rule() {
		the_window_is_the_least_power_of_two_at_or_above_the_cap(|max_output| {
			let floor_log2 = max_output.checked_ilog2().unwrap_or(0);
			floor_log2.clamp(ZSTD_WINDOW_LOG_MIN, ZSTD_WINDOW_LOG_MAX)
		});
	}

	/// The largest cap that the loop proofs draw.
	const MAX_OUTPUT: usize = 4;

	/// The most octets of input that the loop proofs draw.
	const INPUT: usize = 3;

	/// The zero octets that a drawn stream writes, enough to fill the buffer
	/// of a control whose ceiling passes the rule.
	const ZEROS: [u8; 2 * (MAX_OUTPUT + 1)] = [0; 2 * (MAX_OUTPUT + 1)];

	/// A stream whose calls the proof draws. Each call refuses, or it reads up
	/// to all the input it gets, writes up to all the spare capacity it gets,
	/// and ends the frame or not. The stream records what the loop hands it.
	struct DrawnStream {
		/// The ceiling that the rule holds the buffer to.
		ceiling: usize,
		/// The count of calls that the loop makes.
		calls: usize,
		/// The capacity of the buffer that the last call gets.
		capacity: usize,
		/// The largest capacity of the buffer that a call gets.
		widest: usize,
		/// Whether the buffer grew between two calls.
		grew: bool,
		/// Whether a growth fell short of doubling the capacity and of the
		/// ceiling.
		grew_slowly: bool,
		/// Whether a growth fell short of doubling the capacity, which the rule
		/// allows at the ceiling alone. It reads the two capacities of the
		/// growth, so a control with another ceiling reaches it too.
		cut_short: bool,
		/// Whether a call wrote all the spare capacity it got.
		filled: bool,
		/// The octets of input that the calls read.
		read: usize,
		/// The octets that the calls wrote.
		written: usize,
		/// Whether the last call read nothing and wrote nothing.
		idle: bool,
		/// Whether the last call ended the frame.
		ended: bool,
	}

	impl DrawnStream {
		/// A stream held to `ceiling`, before its first call.
		fn new(ceiling: usize) -> Self {
			Self {
				ceiling,
				calls: 0,
				capacity: 0,
				widest: 0,
				grew: false,
				grew_slowly: false,
				cut_short: false,
				filled: false,
				read: 0,
				written: 0,
				idle: false,
				ended: false,
			}
		}
	}

	/// Each call records the capacity it gets before the proof draws what the
	/// call does.
	impl InflateStream for DrawnStream {
		type Error = ();

		fn advance(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Progress, ()> {
			let capacity = out.capacity();
			let grew = self.calls > 0 && capacity != self.capacity;
			let doubled = capacity >= 2 * self.capacity;
			self.grew |= grew;
			self.grew_slowly |= grew && !doubled && capacity != self.ceiling;
			self.cut_short |= grew && !doubled;
			self.widest = self.widest.max(capacity);
			self.capacity = capacity;
			self.calls += 1;

			if kani::any() {
				return Err(());
			}

			let spare = capacity - out.len();
			let read = kani::any_where(|read: &usize| *read <= input.len());
			let written = kani::any_where(|written: &usize| *written <= spare);
			let frame_end: bool = kani::any();
			out.extend_from_slice(&ZEROS[..written]);

			self.filled |= spare > 0 && written == spare;
			self.read += read;
			self.written += written;
			self.idle = read == 0 && written == 0;
			self.ended = frame_end;

			Ok(Progress { read, frame_end })
		}
	}

	/// The rule of the inflate loop over a stream that writes only into the
	/// spare capacity it gets, as [`OutputBound::inflate`] and its control
	/// decide it:
	///
	/// - The loop ends. Each call but the last reads input or writes output,
	///   and neither passes its end, so the count of calls is at most the
	///   input length plus the ceiling plus one.
	/// - The capacity of the buffer stays at or below the ceiling, one octet
	///   past the cap, and each growth doubles it or reaches the ceiling.
	/// - The loop returns the output exactly when a call ends the frame, the
	///   calls read the whole input, and the output fits the cap. Each refusal
	///   names what the stream did.
	fn the_loop_ends_with_the_buffer_inside_the_ceiling(
		inflate: impl Fn(&OutputBound, &mut DrawnStream, &[u8]) -> Result<Vec<u8>, InflateRefusal<()>>,
	) {
		let max_output = kani::any_where(|max_output: &usize| *max_output <= MAX_OUTPUT);
		let step = kani::any_where(|step: &usize| (1..=MAX_OUTPUT + 1).contains(step));
		let len = kani::any_where(|len: &usize| *len <= INPUT);
		let input = [0u8; INPUT];
		let ceiling = max_output + 1;

		let bound = OutputBound { max_output, step };
		let mut stream = DrawnStream::new(ceiling);
		let verdict = inflate(&bound, &mut stream, &input[..len]);
		let whole = stream.ended && stream.read == len && stream.written <= max_output;

		kani::cover!(max_output == 0 && len == 0, "an empty cap over no input");
		kani::cover!(max_output == MAX_OUTPUT && len == INPUT, "the largest cap over the most input");
		kani::cover!(step == 1 && stream.grew, "a buffer that starts at one octet grows");
		kani::cover!(
			step == MAX_OUTPUT + 1 && step > ceiling,
			"the largest first step, past the ceiling"
		);
		kani::cover!(stream.filled, "a call fills the whole spare capacity it gets");
		kani::cover!(stream.widest == ceiling, "the buffer reaches the ceiling");
		kani::cover!(stream.cut_short, "the ceiling cuts a growth short of doubling");
		kani::cover!(
			matches!(verdict, Ok(ref out) if out.len() == max_output),
			"a frame that lands on the cap"
		);
		kani::cover!(
			matches!(verdict, Err(InflateRefusal::OutputLimitExceeded(_))) && !stream.ended,
			"the output fills the ceiling before the frame ends"
		);
		kani::cover!(
			matches!(verdict, Err(InflateRefusal::OutputLimitExceeded(_))) && stream.ended,
			"a frame that ends one octet past the cap"
		);
		kani::cover!(
			matches!(verdict, Err(InflateRefusal::Stream(()))),
			"the stream refuses its input"
		);
		kani::cover!(
			matches!(verdict, Err(InflateRefusal::Truncated)),
			"the input ends before the frame"
		);
		kani::cover!(matches!(verdict, Err(InflateRefusal::Stalled)), "a call moves neither cursor");
		kani::cover!(
			matches!(verdict, Err(InflateRefusal::TrailingBytes(_))),
			"octets follow the frame"
		);

		assert!(stream.calls <= len + ceiling + 1);
		assert!(stream.widest <= ceiling);
		assert!(!stream.grew_slowly);
		assert!(verdict.is_ok() == whole);

		match verdict {
			Ok(out) => assert!(out.len() == stream.written),
			// The loop holds no error of its own, so a refusal of the stream
			// carries the error that the stream returned.
			Err(InflateRefusal::Stream(())) => {}
			Err(InflateRefusal::OutputLimitExceeded(limit)) => {
				assert!(limit == max_output && stream.written > max_output);
			}
			Err(InflateRefusal::Truncated) => assert!(!stream.ended && stream.read == len),
			Err(InflateRefusal::Stalled) => assert!(!stream.ended && stream.idle && stream.read < len),
			Err(InflateRefusal::TrailingBytes(count)) => {
				assert!(stream.ended && count > 0 && stream.read + count == len);
			}
		}
	}

	/// The inflate loop holds the rule of
	/// [`the_loop_ends_with_the_buffer_inside_the_ceiling`] at each cap up to
	/// [`MAX_OUTPUT`], each first step up to one past the ceiling, and each
	/// input up to [`INPUT`] octets. A run makes at most nine calls, inside
	/// the unwind bound.
	#[kani::proof]
	#[kani::unwind(11)]
	fn the_inflate_loop_ends_with_the_buffer_inside_the_ceiling() {
		the_loop_ends_with_the_buffer_inside_the_ceiling(
			|bound: &OutputBound, stream: &mut DrawnStream, input: &[u8]| bound.inflate(stream, input),
		);
	}

	/// The control: a loop whose ceiling sits one octet further breaks the
	/// rule.
	#[kani::proof]
	#[kani::should_panic]
	#[kani::unwind(11)]
	fn a_loop_whose_ceiling_sits_one_octet_further_breaks_the_rule() {
		the_loop_ends_with_the_buffer_inside_the_ceiling(
			|bound: &OutputBound, stream: &mut DrawnStream, input: &[u8]| {
				let wider = OutputBound { max_output: bound.max_output + 1, step: bound.step };
				wider.inflate(stream, input)
			},
		);
	}
}
