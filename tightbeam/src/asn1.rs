pub(crate) mod admission;
mod syntax;
pub mod wire_der;

pub use crate::cms::compressed_data::CompressedData;
pub use crate::cms::content_info::ContentInfo;
pub use crate::cms::enveloped_data::EncryptedContentInfo;
pub use crate::cms::signed_data::{EncapsulatedContentInfo, SignerInfo};
pub use crate::der::asn1::{Any, BitString, ObjectIdentifier, OctetString};
pub use crate::der::{Choice, Enumerated, Sequence};
pub use crate::frame::{BodyTransform, Frame, InstallStep, Metadata, Opened, Sealer};
pub use crate::pkcs12::digest_info::DigestInfo;
pub use crate::spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned};
pub use crate::version::GatedField;
pub use syntax::{AuthEnvelopedData, CmsOriForKemOtherInfo, GcmParameters, KemRecipientInfo};
pub use wire_der::WireDer;

#[cfg(all(feature = "hpke", feature = "signature"))]
pub(crate) use syntax::ArrivedElement;
#[cfg(all(feature = "aead", feature = "signature", feature = "kdf", feature = "ecdh"))]
pub(crate) use syntax::GcmParametersRef;
#[cfg(feature = "aead")]
pub(crate) use syntax::KemRecipientInfoRef;

/// The protocol version of a frame, which selects the metadata structure and
/// the features the frame can use.
///
/// ASN.1 Definition:
/// ```asn1
/// Version ::= ENUMERATED {
///     v0(0),
///     v1(1),
///     v2(2),
///     v3(3)
/// }
/// ```
#[repr(u8)]
#[derive(Enumerated, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Version {
	V0 = 0,
	V1 = 1,
	V2 = 2,
	V3 = 3,
}

/// The priority level of a message, from protocol version V2 on.
///
/// The levels follow the IETF Differentiated Services (DiffServ) architecture,
/// so each level maps to a DiffServ Per-Hop Behavior (PHB) or service class.
///
/// Mapping (lowest to highest priority):
/// - LowEffort: LE PHB (RFC 8622) -- background, non-urgent traffic, logs
/// - Standard: Default Forwarding / CS0 (RFC 2474) -- best-effort default
/// - HighThroughput: High-Throughput Data / AF1 (RFC 4594) -- batch, large transfers
/// - LowLatency: Real-Time Interactive / CS4 (RFC 4594) -- time-sensitive data
/// - Expedited: Expedited Forwarding (RFC 3246) -- real-time interactive responses
/// - NetworkControl: Network Control / CS6-CS7 (RFC 2474, RFC 4594) -- control
///   plane, security/emergency alerts, keep-alive signals
///
/// The levels also map to ITU-T X.400 and X.420 importance (low, normal, high).
///
/// ASN.1 Definition:
/// ```asn1
/// MessagePriority ::= ENUMERATED {
///     lowEffort(0),
///     standard(1),
///     highThroughput(2),
///     lowLatency(3),
///     expedited(4),
///     networkControl(5)
/// }
/// ```
#[repr(u8)]
#[derive(Enumerated, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MessagePriority {
	LowEffort = 0,
	Standard = 1,
	HighThroughput = 2,
	LowLatency = 3,
	Expedited = 4,
	NetworkControl = 5,
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;

	// A version reads back from its wire code.
	tb_cases! {
		fn a_version_reads_back_from_its_code((code, version): (u8, Version)) {
			assert_eq!(Version::try_from(code).ok(), Some(version));
		}
		cases {
			v0 => (0, Version::V0),
			v1 => (1, Version::V1),
			v2 => (2, Version::V2),
			v3 => (3, Version::V3),
		}
	}

	#[test]
	fn a_code_past_the_last_version_is_refused() {
		assert!(Version::try_from(4).is_err());
	}

	// A priority reads back from its wire code.
	tb_cases! {
		fn a_priority_reads_back_from_its_code((code, priority): (u8, MessagePriority)) {
			assert_eq!(MessagePriority::try_from(code).ok(), Some(priority));
		}
		cases {
			low_effort => (0, MessagePriority::LowEffort),
			standard => (1, MessagePriority::Standard),
			high_throughput => (2, MessagePriority::HighThroughput),
			low_latency => (3, MessagePriority::LowLatency),
			expedited => (4, MessagePriority::Expedited),
			network_control => (5, MessagePriority::NetworkControl),
		}
	}

	#[test]
	fn a_code_past_the_last_priority_is_refused() {
		assert!(MessagePriority::try_from(6).is_err());
	}
}
