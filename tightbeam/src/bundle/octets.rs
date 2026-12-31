//! The octets of a bundle, with the payload in one place from the first read to
//! the last write.

#[cfg(not(feature = "std"))]
use alloc::{borrow::Cow, vec::Vec};
#[cfg(feature = "std")]
use std::borrow::Cow;

use core::fmt;

use crate::bundle::block::OpenPayload;
use crate::bundle::cbor::{Span, Writer};

/// A payload, and the buffer that it arrived in or was made in.
pub(super) struct HeldPayload {
	buffer: Vec<u8>,
	/// The place of the payload in `buffer`.
	span: Span,
}

/// The payload of a bundle that this node makes, which fills its buffer.
impl From<Vec<u8>> for HeldPayload {
	fn from(buffer: Vec<u8>) -> Self {
		let span = Span::whole(&buffer);
		Self { buffer, span }
	}
}

impl HeldPayload {
	pub(super) fn octets(&self) -> &[u8] {
		self.span.of(&self.buffer)
	}

	/// The first `len` octets of the payload, in the same buffer.
	#[cfg(feature = "bpsec")]
	pub(super) fn first(self, len: usize) -> Self {
		Self { span: self.span.first(len), ..self }
	}
}

/// The octets that a bundle holds.
pub(super) enum HeldOctets {
	/// The buffer that arrived, which holds the whole bundle.
	Arrived(HeldPayload),
	/// The parts of a bundle that this node wrote.
	Made { head: Vec<u8>, payload: HeldPayload, tail: Vec<u8> },
}

impl HeldOctets {
	/// The bundle that arrived in `buffer`, with its payload at `span`.
	pub(super) const fn arrived(buffer: Vec<u8>, span: Span) -> Self {
		Self::Arrived(HeldPayload { buffer, span })
	}

	/// The bundle of the blocks in `head`, whose last one is `open` and holds
	/// `payload`.
	pub(super) fn made(head: Vec<u8>, open: &OpenPayload, payload: HeldPayload) -> Self {
		let mut tail = Writer::default();
		if let Some(checksum) = open.header().checksum {
			tail.encoded(checksum.field([open.head().of(&head), payload.octets()]));
		}

		tail.close_bundle();

		Self::Made { head, payload, tail: tail.into_octets() }
	}

	/// The octets before the payload, the payload, and the octets after it.
	fn parts(&self) -> [&[u8]; 3] {
		match self {
			Self::Arrived(held) => held.span.split(&held.buffer),
			Self::Made { head, payload, tail } => [head, payload.octets(), tail],
		}
	}

	/// The octets before the payload, and the payload, which a security context
	/// changes in place.
	#[cfg(feature = "bpsec")]
	pub(super) fn split_mut(&mut self) -> (&[u8], &mut [u8]) {
		match self {
			Self::Arrived(held) => held.span.split_mut(&mut held.buffer),
			Self::Made { head, payload, .. } => {
				let (_, octets) = payload.span.split_mut(&mut payload.buffer);
				(head, octets)
			}
		}
	}

	/// The payload, in the buffer that holds it.
	#[cfg(feature = "bpsec")]
	pub(super) fn into_payload(self) -> HeldPayload {
		match self {
			Self::Arrived(payload) | Self::Made { payload, .. } => payload,
		}
	}

	/// The octets before the payload.
	pub(super) fn head(&self) -> &[u8] {
		let [head, _, _] = self.parts();
		head
	}

	pub(super) fn payload(&self) -> &[u8] {
		let [_, payload, _] = self.parts();
		payload
	}

	/// The encoded bundle.
	pub(super) fn encoding(&self) -> BundleOctets<'_> {
		let [head, payload, tail] = self.parts();
		BundleOctets { head: Cow::Borrowed(head), payload, tail }
	}

	/// The encoded bundle with `head` in place of the octets before the
	/// payload.
	pub(super) fn with_head(&self, head: Vec<u8>) -> BundleOctets<'_> {
		let [_, payload, tail] = self.parts();
		BundleOctets { head: Cow::Owned(head), payload, tail }
	}
}

/// An encoded bundle in three parts, which borrows the payload from the
/// [`Bundle`](crate::bundle::Bundle).
///
/// A link writes the parts in order, so a relay sends a payload with no copy of
/// it. [`Self::to_vec`] joins the parts.
///
/// # Examples
///
/// ```
/// # use core::time::Duration;
/// # use tightbeam::bundle::{Birth, BundleBuilder, BundleRefusal, Lifetime};
/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
/// # let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
/// #     .with_source("ipn:10.1".parse()?)
/// #     .build(Lifetime::from_millis(3_600_000), b"telemetry")?;
/// let sender = "ipn:10.0".parse()?;
/// let departure = bundle.departure(&sender, Duration::ZERO)?;
///
/// let mut link = Vec::new();
/// for part in departure.parts() {
///     link.extend_from_slice(part);
/// }
///
/// assert_eq!(link.len(), departure.size());
/// # Ok::<(), BundleRefusal>(())
/// ```
#[derive(Clone)]
pub struct BundleOctets<'a> {
	head: Cow<'a, [u8]>,
	payload: &'a [u8],
	tail: &'a [u8],
}

impl BundleOctets<'_> {
	/// The parts, in the order in which a link writes them.
	#[must_use]
	pub fn parts(&self) -> [&[u8]; 3] {
		[&self.head, self.payload, self.tail]
	}

	/// The count of octets of the encoded bundle.
	#[must_use]
	pub fn size(&self) -> usize {
		let [head, payload, tail] = self.parts().map(<[u8]>::len);
		head.saturating_add(payload).saturating_add(tail)
	}

	/// The encoded bundle in one buffer.
	#[must_use]
	pub fn to_vec(&self) -> Vec<u8> {
		self.parts().concat()
	}
}

/// Shows the size of the bundle in place of its octets.
impl fmt::Debug for BundleOctets<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("BundleOctets")
			.field("size", &self.size())
			.finish_non_exhaustive()
	}
}
