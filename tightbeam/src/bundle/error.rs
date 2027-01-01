//! The reasons the bundle codec refuses octets or a request.

use crate::bundle::BlockType;
use crate::Errorizable;

#[cfg(feature = "policy")]
use crate::policy::TransitStatus;

/// Why the codec refuses octets, a URI, a time, or a request.
///
/// A variant that enforces a clause of a standard names that clause.
#[derive(Errorizable, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleRefusal {
	/// The octets are more than [`BundleLimits`](crate::bundle::BundleLimits)
	/// allows.
	#[error("The bundle is larger than the limit")]
	TooLarge,

	/// The extension blocks are more than
	/// [`BundleLimits`](crate::bundle::BundleLimits) allows.
	#[error("The bundle has more extension blocks than the limit")]
	TooManyBlocks,

	/// The octets end inside an item.
	#[error("The octets end inside an item")]
	Truncated,

	/// Octets follow the item that ends the value.
	#[error("Octets follow the end of the value")]
	TrailingOctets,

	/// An integer or a length is longer than its shortest form (RFC 8949
	/// §4.2.1).
	#[error("An integer or a length is not in its shortest form")]
	NotShortest,

	/// An item starts with a reserved value (RFC 8949 §3), or it has no
	/// definite length where RFC 9171 takes a definite length alone.
	#[error("An item starts with a reserved value or an indefinite length")]
	ReservedHead,

	/// An item has another CBOR type than its field takes, or a text string is
	/// not UTF-8 (RFC 8949 §3.1).
	#[error("An item has the wrong CBOR type for its field, or a text string is not UTF-8")]
	UnexpectedItem,

	/// A value of a security block has more levels than the codec reads.
	#[error("A value of a security block has too many levels")]
	TooDeep,

	/// An array has another count of items than its structure takes (RFC 9171
	/// §4.3.1 and §4.3.2, RFC 9172 §3.6).
	#[error("An array has the wrong count of items")]
	ItemCount,

	/// The octets do not start with an array of indefinite length (RFC 9171
	/// §4.1).
	#[error("A bundle starts with an array of indefinite length")]
	NotABundle,

	/// The primary block has a version other than 7 (RFC 9171 §4.3.1).
	#[error("Bundle protocol version {0} is not version 7")]
	UnknownVersion(u64),

	/// A block has a CRC type other than 0, 1, or 2 (RFC 9171 §4.2.1).
	#[error("CRC type {0} is not registered")]
	UnknownChecksum(u64),

	/// The CRC of a block differs from the CRC of its octets (RFC 9171
	/// §4.2.2).
	#[error("The CRC of a block does not match its octets")]
	ChecksumMismatch,

	/// The primary block has no CRC, and no Block Integrity Block targets it
	/// (RFC 9171 §4.3.1).
	#[error("The primary block has no CRC and no integrity block")]
	UnprotectedPrimary,

	/// An endpoint ID has a URI scheme other than `dtn` and `ipn` (RFC 9171
	/// §9.6).
	#[error("URI scheme {0} is not registered")]
	UnknownScheme(u64),

	/// An endpoint ID breaks the syntax of its scheme (RFC 9171 §4.2.5.1.1,
	/// RFC 9758 §4.1).
	#[error("The endpoint ID breaks the syntax of its scheme")]
	InvalidEndpoint,

	/// A field that names a node holds an endpoint that is no singleton (RFC
	/// 9171 §4.2.5.2).
	#[error("The endpoint ID does not name one node")]
	NotANode,

	/// A bundle that goes to another node, or that comes from one, holds a
	/// LocalNode endpoint ID (RFC 9758 §5.4).
	#[error("A LocalNode endpoint ID must not leave its node")]
	LocalNode,

	/// A bundle with no source can be fragmented (RFC 9171 §4.2.3).
	#[error("A bundle with no source must not be fragmented")]
	AnonymousFragments,

	/// An administrative record or a bundle with no source requests a status
	/// report (RFC 9171 §4.2.3 and §4.2.4).
	#[error("An administrative record or an anonymous bundle requests a report")]
	ForbiddenReport,

	/// A bundle that must not be fragmented is a fragment (RFC 9171 §5.8).
	#[error("A bundle that must not be fragmented is a fragment")]
	ForbiddenFragment,

	/// The payload of a fragment is empty, or ends past its application data
	/// unit (RFC 9171 §4.3.1 and §5.8).
	#[error("The payload of a fragment is empty, or ends past its data unit")]
	InvalidExtent,

	/// The bundle has no payload block (RFC 9171 §4.1).
	#[error("The bundle has no payload block")]
	MissingPayload,

	/// A block follows the payload block (RFC 9171 §4.1).
	#[error("A block follows the payload block")]
	PayloadNotLast,

	/// The payload block has a number other than 1 (RFC 9171 §4.1).
	#[error("The payload block has number {0}, not 1")]
	PayloadNumber(u64),

	/// Two blocks have one number (RFC 9171 §4.1). The primary block has
	/// number 0, and the payload block has number 1.
	#[error("Two blocks have number {0}")]
	DuplicateNumber(u64),

	/// The bundle has two blocks of a type that occurs once at most (RFC 9171
	/// §4.4).
	#[error("The bundle has two blocks of type {0:?}")]
	DuplicateBlock(BlockType),

	/// A security block has no target (RFC 9172 §3.6).
	#[error("A security block has no target")]
	NoTarget,

	/// A security block targets a block that the bundle does not have (RFC 9172
	/// §3.6).
	#[error("A security block targets block {0}, which does not exist")]
	UnknownTarget(u64),

	/// An integrity block targets a security block, or a confidentiality block
	/// targets the primary block or another confidentiality block (RFC 9172
	/// §3.7 and §3.8).
	///
	/// A decrypted integrity block whose targets were all in the clear breaks
	/// the same rule, because nothing permits its encryption (RFC 9172 §3.8).
	#[error("A security block must not target block {0}")]
	ForbiddenTarget(u64),

	/// Two security operations on one block exclude each other: they apply one
	/// service twice, or a readable integrity block signs an encrypted block
	/// (RFC 9172 §3.2 and §3.9).
	#[error("Two security operations on block {0} conflict")]
	ConflictingOperations(u64),

	/// A confidentiality block can be removed when a node cannot process it, or
	/// it encrypts the payload and is not in each fragment (RFC 9172 §3.8).
	#[error("Confidentiality block {0} has forbidden processing flags")]
	ForbiddenBlockFlags(u64),

	/// The creation time is unknown, and no readable Bundle Age Block states
	/// the age.
	///
	/// RFC 9171 §4.4.2 demands the block. This module also refuses a block that
	/// BPSec encrypts, because a node with no key cannot tell when the bundle
	/// expires.
	#[error("A bundle with no creation time has no readable age")]
	MissingAge,

	/// The hop limit is outside 1 to 255 (RFC 9171 §4.4.3).
	#[error("Hop limit {0} is outside 1 to 255")]
	InvalidHopLimit(u64),

	/// One more hop passes the hop limit (RFC 9171 §4.4.3).
	#[error("The hop limit is exceeded")]
	HopLimitExceeded,

	/// The instant has no DTN time, because it is not after the DTN epoch (RFC
	/// 9171 §4.2.6).
	#[error("The instant is not after the DTN epoch")]
	BeforeEpoch,

	/// The span has more milliseconds than a lifetime holds.
	#[error("The span is longer than the longest lifetime")]
	LifetimeRange,

	/// The frame states no lifetime, or a lifetime of zero, so a bundle that
	/// carries it is of no use.
	#[error("The frame has no lifetime for its bundle")]
	NoLifetime,

	/// The bundle holds no administrative record, or one part of it alone (RFC
	/// 9171 §6.1).
	#[error("The bundle holds no whole administrative record")]
	NotARecord,

	/// The administrative record has a type other than a status report (RFC
	/// 9171 §6.1).
	#[error("Administrative record type {0} is not a status report")]
	UnknownRecord(u64),

	/// The bundle has no source, so no report can name it (RFC 9171 §4.2.3).
	#[error("A bundle with no source has no identity")]
	NoIdentity,
}

#[cfg(feature = "policy")]
impl From<BundleRefusal> for TransitStatus {
	/// The status that answers the peer whose bundle is refused.
	///
	/// The three refusals of a time of this node are internal, and each other
	/// one is an invalid argument.
	fn from(refusal: BundleRefusal) -> Self {
		match refusal {
			BundleRefusal::BeforeEpoch | BundleRefusal::LifetimeRange | BundleRefusal::NoLifetime => Self::Internal,
			_ => Self::InvalidArgument,
		}
	}
}

#[cfg(all(test, feature = "policy"))]
mod tests {
	use super::*;
	use crate::tb_cases;

	tb_cases! {
		fn a_refusal_answers_with_its_status((refusal, status): (BundleRefusal, TransitStatus)) {
			assert_eq!(TransitStatus::from(refusal), status);
		}
		cases {
			of_octets_outside_the_format => (BundleRefusal::Truncated, TransitStatus::InvalidArgument),
			of_an_exceeded_hop_limit => (BundleRefusal::HopLimitExceeded, TransitStatus::InvalidArgument),
			of_a_time_before_the_epoch => (BundleRefusal::BeforeEpoch, TransitStatus::Internal),
			of_a_span_that_is_too_long => (BundleRefusal::LifetimeRange, TransitStatus::Internal),
			of_a_frame_with_no_lifetime => (BundleRefusal::NoLifetime, TransitStatus::Internal),
		}
	}
}
