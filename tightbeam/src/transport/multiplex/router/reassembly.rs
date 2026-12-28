//! The reassembly of a peer's chunks into one buffer, under the ceiling of
//! its stream and the budget of its connection.
//!
//! The reader reassembles a unary stream here, and a [`StreamBody`] collects
//! its chunks here, so both paths hold one bound.
//!
//! [`StreamBody`]: super::body::StreamBody

#[cfg(not(all(test, tightbeam_loom)))]
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[cfg(all(test, tightbeam_loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};

use crate::constants::{MAX_MUX_CONNECTION_REASSEMBLY_BYTES, MAX_MUX_REASSEMBLY_BYTES};
use crate::der::{Decode, Encode, Header, SliceReader};
use crate::transport::{TransportError, TransportFailure, TransportResult};

/// The reassembly bytes that every stream on one connection buffers.
///
/// A per-stream ceiling multiplies by the number of streams a peer opens, so
/// the connection holds this shared counter and every [`Reassembly`] charges
/// against it.
#[derive(Debug)]
pub(crate) struct ReassemblyBudget {
	used: AtomicUsize,
	ceiling: usize,
}

impl Default for ReassemblyBudget {
	fn default() -> Self {
		Self::with_ceiling(MAX_MUX_CONNECTION_REASSEMBLY_BYTES)
	}
}

impl ReassemblyBudget {
	pub(crate) fn with_ceiling(ceiling: usize) -> Self {
		Self { used: AtomicUsize::new(0), ceiling }
	}

	/// Reserve `bytes` for a stream, or refuse when the connection is full.
	fn try_charge(&self, bytes: usize) -> bool {
		let mut used = self.used.load(Ordering::Relaxed);
		loop {
			let Some(next) = used.checked_add(bytes).filter(|next| *next <= self.ceiling) else {
				return false;
			};

			match self
				.used
				.compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
			{
				Ok(_) => return true,
				Err(observed) => used = observed,
			}
		}
	}

	/// Return `bytes` to the connection.
	fn release(&self, bytes: usize) {
		self.used.fetch_sub(bytes, Ordering::Relaxed);
	}

	/// Returns the bytes that the streams of the connection hold.
	#[cfg(test)]
	pub(crate) fn used(&self) -> usize {
		self.used.load(Ordering::Relaxed)
	}
}

/// What the chunks of a [`Reassembly`] form, which decides how its buffer
/// grows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contents {
	/// One DER frame. The header in the first chunk declares the length of
	/// the frame, so the buffer reserves it once, up to `window`.
	Frame {
		/// The octets that the credit granted to the peer admits before the
		/// next grant, so a header alone reserves no more than the peer may
		/// send.
		window: usize,
	},
	/// Octets with no header of their own, so the capacity doubles as they
	/// arrive.
	Octets,
}

/// The bytes one peer stream reassembles, under the stream ceiling and a share
/// of its connection's [`ReassemblyBudget`].
///
/// One predicate checks both ceilings for every chunk. The capacity of the
/// buffer stays within the stream ceiling, and the charge of the reassembly
/// returns to the budget when it drops or hands its bytes over.
pub(crate) struct Reassembly {
	/// The chunks concatenated in arrival order.
	buffer: Vec<u8>,
	/// The hard byte ceiling on `buffer`, fixed whatever credit the reader
	/// grants.
	max_bytes: usize,
	/// What the chunks form.
	contents: Contents,
	/// The bytes that this reassembly charged against `budget`: the bytes it
	/// holds, or the larger reservation of a frame that its header declared.
	charged: usize,
	/// The connection-wide ceiling that this stream charges its bytes against.
	///
	/// The reassembly holds the budget instead of a borrow per call, so the
	/// [`Drop`] below returns the bytes whichever path discards it.
	budget: Arc<ReassemblyBudget>,
}

/// Return the charge of the reassembly to the connection budget.
///
/// Map removal, an error return, and task teardown all run this, so every
/// path that discards a stream releases its reservation.
impl Drop for Reassembly {
	fn drop(&mut self) {
		self.budget.release(self.charged);
	}
}

impl Reassembly {
	/// Creates an empty reassembly of octets under
	/// [`MAX_MUX_REASSEMBLY_BYTES`], charged against `budget`.
	pub(crate) fn new(budget: Arc<ReassemblyBudget>) -> Self {
		Self::with_ceiling(MAX_MUX_REASSEMBLY_BYTES, budget)
	}

	/// Creates an empty reassembly of one DER frame under
	/// [`MAX_MUX_REASSEMBLY_BYTES`], whose header reserves at most `window`
	/// octets, charged against `budget`.
	pub(crate) fn frame(window: usize, budget: Arc<ReassemblyBudget>) -> Self {
		Self::of(Contents::Frame { window }, MAX_MUX_REASSEMBLY_BYTES, budget)
	}

	/// Creates an empty reassembly of octets under a ceiling of `max_bytes`,
	/// charged against `budget`.
	pub(crate) fn with_ceiling(max_bytes: usize, budget: Arc<ReassemblyBudget>) -> Self {
		Self::of(Contents::Octets, max_bytes, budget)
	}

	/// Creates an empty reassembly of `contents` under a ceiling of
	/// `max_bytes`, charged against `budget`.
	fn of(contents: Contents, max_bytes: usize, budget: Arc<ReassemblyBudget>) -> Self {
		Self { buffer: Vec::new(), max_bytes, contents, charged: 0, budget }
	}

	/// Append `payload` under the stream ceiling and the connection ceiling.
	///
	/// It charges the connection ceiling before it holds the bytes, so the
	/// budget refuses a peer that spreads its payload across many streams once
	/// their total passes the connection ceiling, as the stream ceiling refuses
	/// one stream (CWE-770).
	///
	/// - The first chunk of a frame reserves its [`Self::reservation`], and the
	///   reservation charges the budget before the buffer holds it.
	/// - Past the reservation, the capacity doubles up to the stream ceiling,
	///   so the buffer holds at most what the ceiling admits.
	///
	/// # Errors
	///
	/// - [`TransportError::OperationFailed`] with
	///   [`TransportFailure::SizeExceeded`] -- `payload` passes the stream
	///   ceiling, or the charge passes the connection ceiling.
	pub(crate) fn append(&mut self, payload: impl AsRef<[u8]>) -> TransportResult<()> {
		let payload = payload.as_ref();
		let collected = self.buffer.len().saturating_add(payload.len());
		if collected > self.max_bytes {
			return Err(TransportError::OperationFailed(TransportFailure::SizeExceeded));
		}

		let reserved = self.reservation(payload).unwrap_or(0);
		let charge = collected.max(reserved).saturating_sub(self.charged);
		if !self.budget.try_charge(charge) {
			return Err(TransportError::OperationFailed(TransportFailure::SizeExceeded));
		}

		self.charged = self.charged.saturating_add(charge);

		if collected > self.buffer.capacity() {
			let doubled = self.buffer.capacity().saturating_mul(2);
			let capacity = doubled.max(collected).max(reserved).min(self.max_bytes);
			self.buffer.reserve_exact(capacity.saturating_sub(self.buffer.len()));
		}
		self.buffer.extend_from_slice(payload);

		Ok(())
	}

	/// The octets that `first` reserves when it opens a frame: the whole
	/// frame that its DER header declares, header included, up to the window
	/// of the frame.
	///
	/// Each chunk below reserves nothing, and the buffer grows as octets do:
	///
	/// - a chunk of octets, or a chunk past the first of a frame,
	/// - a chunk that opens with no whole definite header, and
	/// - a header that declares more than the stream ceiling.
	fn reservation(&self, first: &[u8]) -> Option<usize> {
		let window = match self.contents {
			Contents::Frame { window } if self.buffer.is_empty() => window,
			Contents::Frame { .. } | Contents::Octets => return None,
		};

		let header = Header::decode(&mut SliceReader::new(first).ok()?).ok()?;
		let frame_len = (header.encoded_len().ok()? + header.length).ok()?;
		let frame_len = usize::try_from(frame_len).ok().filter(|len| *len <= self.max_bytes)?;

		Some(frame_len.min(window))
	}

	/// Returns the bytes reassembled so far.
	pub(crate) fn as_slice(&self) -> &[u8] {
		&self.buffer
	}

	/// Whether the bytes reach the stream ceiling, so no further payload fits.
	pub(crate) fn is_full(&self) -> bool {
		self.buffer.len() >= self.max_bytes
	}

	/// Hand the reassembled bytes over, and return the charge of the
	/// reassembly to the connection budget, because they leave the
	/// reassembly.
	pub(crate) fn into_bytes(mut self) -> Vec<u8> {
		let bytes = core::mem::take(&mut self.buffer);
		self.budget.release(core::mem::take(&mut self.charged));

		bytes
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The stream ceiling of the reassemblies under test.
	const CEILING: usize = 100;

	/// The capacity grows toward the stream ceiling and stops there, where a
	/// plain `Vec` would double past it.
	#[test]
	fn a_reassembly_holds_no_capacity_past_its_ceiling() -> crate::testing::TestResult {
		let mut reassembly = Reassembly::with_ceiling(CEILING, Arc::new(ReassemblyBudget::default()));
		reassembly.append([0u8; 30])?;
		reassembly.append([0u8; 30])?;
		reassembly.append([0u8; 30])?;

		let bytes = reassembly.into_bytes();
		assert!(bytes.capacity() <= CEILING);
		Ok(())
	}

	/// The reassembly refuses a payload past the stream ceiling, though the
	/// connection has room.
	#[test]
	fn a_payload_past_the_stream_ceiling_is_refused() {
		let mut reassembly = Reassembly::with_ceiling(CEILING, Arc::new(ReassemblyBudget::default()));
		let refusal = reassembly.append([0u8; CEILING + 1]);
		assert!(matches!(
			refusal,
			Err(TransportError::OperationFailed(TransportFailure::SizeExceeded))
		));
	}

	/// Bytes handed over leave the reassembly, so they return to the
	/// connection budget.
	#[test]
	fn handing_bytes_over_returns_them_to_the_connection() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut reassembly = Reassembly::with_ceiling(CEILING, Arc::clone(&budget));
		reassembly.append([0u8; CEILING])?;

		let _bytes = reassembly.into_bytes();
		assert_eq!(budget.used(), 0);
		Ok(())
	}

	/// The header of a frame whose SEQUENCE holds 60 octets, which a first
	/// chunk carries alone.
	const DECLARED_HEADER: [u8; 2] = [0x30, 60];

	/// The octets of the frame that [`DECLARED_HEADER`] declares, header
	/// included.
	const DECLARED_FRAME: usize = 62;

	/// A window of credit below [`DECLARED_FRAME`].
	const WINDOW: usize = 10;

	/// A whole frame of three octets, an OCTET STRING that holds one octet.
	const WHOLE_FRAME: [u8; 3] = [0x04, 0x01, 0xAA];

	/// A peer that declares a whole frame on two streams, and sends each
	/// header alone, charges each reservation against the connection, so the
	/// streams hold no reservation past the connection ceiling (CWE-770).
	#[test]
	fn a_declared_frame_charges_its_reservation() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut first = Reassembly::of(Contents::Frame { window: CEILING }, CEILING, Arc::clone(&budget));
		let mut second = Reassembly::of(Contents::Frame { window: CEILING }, CEILING, Arc::clone(&budget));

		first.append(DECLARED_HEADER)?;

		let refusal = second.append(DECLARED_HEADER);
		assert!(matches!(
			refusal,
			Err(TransportError::OperationFailed(TransportFailure::SizeExceeded))
		));
		assert_eq!(budget.used(), DECLARED_FRAME);
		assert!(first.buffer.capacity() >= DECLARED_FRAME);

		drop(first);
		assert_eq!(budget.used(), 0);
		Ok(())
	}

	/// A header that declares more than the window of its frame reserves the
	/// window alone, so a peer that sends a header holds no more than its
	/// credit lets it send (CWE-770).
	#[test]
	fn a_frame_past_its_window_reserves_the_window() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut reassembly = Reassembly::of(Contents::Frame { window: WINDOW }, CEILING, Arc::clone(&budget));
		reassembly.append(DECLARED_HEADER)?;

		assert_eq!(budget.used(), WINDOW);
		Ok(())
	}

	/// A reassembly of octets reads no header, so a first chunk that opens
	/// with one charges its own octets alone.
	#[test]
	fn octets_that_open_with_a_header_charge_their_own_length() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut reassembly = Reassembly::with_ceiling(CEILING, Arc::clone(&budget));
		reassembly.append(DECLARED_HEADER)?;

		assert_eq!(budget.used(), DECLARED_HEADER.len());
		Ok(())
	}

	/// Only the first chunk of a frame declares a length, so a later chunk
	/// that opens with a header charges its own octets alone.
	#[test]
	fn a_header_past_the_first_chunk_reserves_nothing() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut reassembly = Reassembly::of(Contents::Frame { window: CEILING }, CEILING, Arc::clone(&budget));
		reassembly.append(WHOLE_FRAME)?;
		reassembly.append(DECLARED_HEADER)?;

		assert_eq!(budget.used(), WHOLE_FRAME.len() + DECLARED_HEADER.len());
		Ok(())
	}

	/// A frame handed over returns its whole reservation to the connection,
	/// though it holds fewer octets than its header declared.
	#[test]
	fn handing_a_declared_frame_over_returns_its_reservation() -> crate::testing::TestResult {
		let budget = Arc::new(ReassemblyBudget::with_ceiling(CEILING));
		let mut reassembly = Reassembly::of(Contents::Frame { window: CEILING }, CEILING, Arc::clone(&budget));
		reassembly.append(DECLARED_HEADER)?;

		let _bytes = reassembly.into_bytes();
		assert_eq!(budget.used(), 0);
		Ok(())
	}
}

/// The loom models of the connection budget, whose charge and release race on
/// one counter from the reader task and the stream bodies.
#[cfg(all(test, tightbeam_loom))]
mod loom_models {
	use std::collections::HashSet;

	use loom::thread::{self, JoinHandle};

	use super::*;
	use crate::testing::loom_model::{joined, outcomes_of};

	/// The stream ceiling of the reassemblies under test, past every payload.
	const CEILING: usize = 100;

	/// Appends `len` octets to a new reassembly charged against `budget`, and
	/// returns the reassembly, which holds its charge, and whether the
	/// reassembly admitted the append.
	fn append(budget: &Arc<ReassemblyBudget>, len: usize) -> (Reassembly, bool) {
		let mut reassembly = Reassembly::with_ceiling(CEILING, Arc::clone(budget));
		let admitted = reassembly.append(vec![0u8; len]).is_ok();
		(reassembly, admitted)
	}

	/// Runs [`append`] on a new thread.
	fn spawn_append(budget: &Arc<ReassemblyBudget>, len: usize) -> JoinHandle<(Reassembly, bool)> {
		let budget = Arc::clone(budget);
		thread::spawn(move || append(&budget, len))
	}

	/// Drops `reassembly` on a new thread, which returns its bytes to the
	/// budget.
	fn spawn_drop(reassembly: Reassembly) -> JoinHandle<()> {
		thread::spawn(move || drop(reassembly))
	}

	/// Two appends that together pass the connection ceiling race, and the
	/// budget admits one of them and holds its bytes alone.
	#[test]
	fn two_racing_appends_past_the_ceiling_admit_one() {
		loom::model(|| {
			let budget = Arc::new(ReassemblyBudget::with_ceiling(8));
			let racer = spawn_append(&budget, 5);
			let (_here, admitted_here) = append(&budget, 5);
			let (_there, admitted_there) = joined(racer);

			assert_ne!(admitted_here, admitted_there);
			assert_eq!(budget.used(), 5);
		});
	}

	/// A reassembly that drops while another appends past the room left
	/// returns its bytes. The append passes when the release comes first and
	/// fails when it comes second, and the budget then holds the charge of the
	/// append alone. The race reaches both outcomes.
	#[test]
	fn a_release_racing_an_append_keeps_the_charge_of_the_append() {
		let outcomes = outcomes_of(|| {
			let budget = Arc::new(ReassemblyBudget::with_ceiling(8));
			let (held, _) = append(&budget, 5);
			let releasing = spawn_drop(held);
			let (_kept, admitted) = append(&budget, 5);
			joined(releasing);

			let charged = if admitted {
				5
			} else {
				0
			};
			assert_eq!(budget.used(), charged);
			admitted
		});

		assert_eq!(outcomes, HashSet::from([true, false]));
	}
}
