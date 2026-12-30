//! The octets of a bundle, with the payload in one place from the first read to
//! the last write.

#[cfg(not(feature = "std"))]
use alloc::{borrow::Cow, vec::Vec};
#[cfg(feature = "std")]
use std::borrow::Cow;

use core::fmt;

use crate::bundle::block::BlockHeader;
use crate::bundle::cbor::{Span, Writer};
use crate::bundle::Checksum;

/// The octets that a bundle holds.
pub(super) enum HeldOctets {
	/// The buffer that arrived.
	Arrived {
		octets: Vec<u8>,
		/// The place of the payload in `octets`.
		payload: Span,
	},
	/// The parts of a bundle that this node made.
	Made { head: Vec<u8>, payload: Vec<u8>, tail: Vec<u8> },
}

impl HeldOctets {
	/// The bundle of the blocks in `head` and a payload block after them, which
	/// holds `payload` and a CRC of the kind `checksum`.
	pub(super) fn made(mut head: Writer, payload: Vec<u8>, checksum: Option<Checksum>) -> Self {
		let start = head.position();
		BlockHeader::payload(checksum).write(&mut head, payload.len());

		let mut tail = Writer::default();
		if let Some(checksum) = checksum {
			tail.encoded(checksum.field([head.since(start), &payload]));
		}
		tail.close_bundle();

		Self::Made { head: head.into_octets(), payload, tail: tail.into_octets() }
	}

	/// The octets before the payload, the payload, and the octets after it.
	fn parts(&self) -> [&[u8]; 3] {
		match self {
			Self::Arrived { octets, payload } => payload.split(octets),
			Self::Made { head, payload, tail } => [head, payload, tail],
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
/// # use tightbeam::bundle::{Birth, BundleBuilder, BundleRefusal, EndpointId, Lifetime};
/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
/// # let source: EndpointId = "ipn:10.1".parse()?;
/// # let sender = source.node().ok_or(BundleRefusal::NotANode)?;
/// # let bundle = BundleBuilder::new("ipn:20.1".parse()?, birth)
/// #     .with_source(source)
/// #     .build(Lifetime::from_millis(3_600_000), b"telemetry")?;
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
