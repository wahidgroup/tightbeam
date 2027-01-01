//! The reasons that bundle security refuses a bundle, a key, or a request.

use crate::bundle::security::SecurityService;
use crate::bundle::{BundleRefusal, ReasonCode};
use crate::Errorizable;

#[cfg(feature = "policy")]
use crate::policy::TransitStatus;

/// Why bundle security refuses a bundle, a key, or a request.
#[derive(Errorizable, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityRefusal {
	/// The bundle breaks a rule of its format.
	#[error("{0}")]
	#[from]
	Bundle(BundleRefusal),

	/// The policy demands a security operation, and the bundle has none that
	/// meets the demand, for one of these reasons:
	///
	/// - The block of the demand has no operation of the node that the demand names.
	/// - The operation signs the block, and the demand is for encryption.
	/// - An operation protects the block, and the demand is for a signature
	///   under a certificate.
	/// - The operation does not bind the block to the bundle.
	/// - The operation is still encrypted, as a signature is until
	///   [`Bundle::open`](crate::bundle::Bundle::open) decrypts it.
	#[error("The bundle has no {service:?} operation on block {target} that meets the policy")]
	MissingOperation {
		/// The service that the policy demands.
		service: SecurityService,
		/// The number of the block that needs the service.
		target: u64,
	},

	/// The bundle has the security operation that the policy demands, or that
	/// encrypts the payload to open, and this node has no context or no key for
	/// it.
	///
	/// The signature of a frame that names this bundle counts as an integrity
	/// operation on the payload. It needs a certificate and an algorithm of the
	/// trust in place of a context and a key.
	#[error(
		"This node lacks the context, key, certificate, or algorithm for the {service:?} operation on block {target}"
	)]
	UncheckedOperation {
		/// The service that the operation applies.
		service: SecurityService,
		/// The number of the block that the operation targets.
		target: u64,
	},

	/// The tag of an operation does not match its target and its scope under
	/// the key that this node has, or its wrapped key is false. Somebody
	/// changed the bundle, or it is under another key, such as one that this
	/// key replaced.
	///
	/// The signature of a frame that names this bundle fails with this refusal
	/// too, when somebody changed the frame.
	#[error("A security operation fails its check")]
	FailedCheck,

	/// The signature of the frame in the payload names another bundle, and no
	/// operation of the source binds the payload to this one. Somebody put the
	/// frame of one bundle in another one. An opening gives this refusal too
	/// when this node cannot check the operation.
	#[error("The frame in the payload is signed for another bundle")]
	ForeignFrame,

	/// The certificate of the signer does not name the node of the bundle
	/// source (RFC 9174 §4.4.1).
	#[error("The certificate of the signer does not name the node of the source")]
	ForeignSigner,

	/// The frame in the payload states another lifetime than its bundle.
	#[error("The frame in the payload has another lifetime than its bundle")]
	FrameLifetime,

	/// A parameter or a result is missing, occurs twice, or has a type or a
	/// value that its security context does not define.
	#[error("A security operation has invalid parameters or results")]
	InvalidOperation,

	/// One confidentiality block encrypts two targets or more under one key and
	/// one initialization vector (IV). AES-GCM then proves nothing, because its
	/// authentication key leaks (RFC 9173 §4.6).
	#[error("Two targets have one key and one initialization vector")]
	RepeatedIv,

	/// The node that adds the operation has no key that protects a bundle to
	/// this destination. A shared AES key opens a bundle, and encrypts none.
	#[error("The security source has no key that protects a bundle to this destination")]
	UnknownKey,

	/// A key has a length that its use does not take.
	#[error("A key of {0} octets does not fit its use")]
	KeyLength(usize),

	/// The provider of a wrapping key uses another algorithm than AES key wrap
	/// (RFC 3394), which is the one of RFC 9173.
	#[error("The provider of a wrapping key does not use AES key wrap")]
	KeyAlgorithm,

	/// The provider of a wrapping key gave no answer, which says nothing about
	/// the bundle.
	#[error("The provider of a wrapping key failed")]
	KeyProvider,

	/// The key is already the key of another node, of the other context, or of
	/// another algorithm. A key of two nodes proves neither, and RFC 9173 §6.2
	/// forbids one key for two contexts or two algorithms.
	#[error("The same key serves another node, context, or algorithm")]
	SharedKey,

	/// The random source gave no octets.
	#[error("The random source failed")]
	RandomSource,

	/// The data is longer than the cipher takes under one key.
	#[error("The data is too long for the cipher")]
	TooLong,

	/// The bundle is a fragment (RFC 9172 §5.2), or a node on the way joined it
	/// from fragments. Such a bundle takes no operation, and none is checked.
	#[error("A fragment takes no security operation")]
	Fragment,
}

impl SecurityRefusal {
	/// The reason that a status report gives for the refusal (RFC 9172 §7.1).
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::bundle::security::SecurityRefusal;
	/// use tightbeam::bundle::ReasonCode;
	///
	/// assert_eq!(SecurityRefusal::FailedCheck.reason(), ReasonCode::FailedSecurityOperation);
	/// ```
	#[must_use]
	pub const fn reason(self) -> ReasonCode {
		match self {
			Self::MissingOperation { .. } => ReasonCode::MissingSecurityOperation,
			Self::UncheckedOperation { .. } | Self::InvalidOperation => ReasonCode::UnknownSecurityOperation,
			Self::FailedCheck | Self::RepeatedIv | Self::ForeignFrame | Self::ForeignSigner | Self::FrameLifetime => {
				ReasonCode::FailedSecurityOperation
			}
			Self::Bundle(
				BundleRefusal::NoTarget
				| BundleRefusal::UnknownTarget(_)
				| BundleRefusal::ForbiddenTarget(_)
				| BundleRefusal::ConflictingOperations(_)
				| BundleRefusal::ForbiddenBlockFlags(_),
			) => ReasonCode::ConflictingSecurityOperation,
			_ => ReasonCode::NoInformation,
		}
	}
}

#[cfg(feature = "policy")]
impl From<SecurityRefusal> for TransitStatus {
	/// The status that answers the peer whose bundle is refused.
	///
	/// - A bundle with no proof is unauthenticated.
	/// - A proof that fails, or that this node cannot check, is denied.
	/// - An operation that breaks its context, and a fragment, are an invalid argument.
	/// - A refusal of a key or a random source of this node is internal, and so is data that is too long.
	/// - A [`BundleRefusal`] keeps the status of its own conversion.
	fn from(refusal: SecurityRefusal) -> Self {
		match refusal {
			SecurityRefusal::Bundle(refusal) => refusal.into(),
			SecurityRefusal::MissingOperation { .. } => Self::Unauthenticated,
			SecurityRefusal::UncheckedOperation { .. }
			| SecurityRefusal::FailedCheck
			| SecurityRefusal::ForeignFrame
			| SecurityRefusal::ForeignSigner
			| SecurityRefusal::FrameLifetime => Self::PermissionDenied,
			SecurityRefusal::InvalidOperation | SecurityRefusal::RepeatedIv | SecurityRefusal::Fragment => {
				Self::InvalidArgument
			}
			SecurityRefusal::UnknownKey
			| SecurityRefusal::KeyLength(_)
			| SecurityRefusal::KeyAlgorithm
			| SecurityRefusal::KeyProvider
			| SecurityRefusal::SharedKey
			| SecurityRefusal::RandomSource
			| SecurityRefusal::TooLong => Self::Internal,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;

	#[cfg(feature = "policy")]
	const MISSING: SecurityRefusal =
		SecurityRefusal::MissingOperation { service: SecurityService::Integrity, target: 1 };

	#[cfg(feature = "policy")]
	const UNCHECKED: SecurityRefusal =
		SecurityRefusal::UncheckedOperation { service: SecurityService::Integrity, target: 1 };

	#[cfg(feature = "policy")]
	tb_cases! {
		fn a_refusal_answers_with_its_status((refusal, status): (SecurityRefusal, TransitStatus)) {
			assert_eq!(TransitStatus::from(refusal), status);
		}
		cases {
			of_a_missing_operation => (MISSING, TransitStatus::Unauthenticated),
			of_an_operation_with_no_context_or_key => (UNCHECKED, TransitStatus::PermissionDenied),
			of_a_check_that_fails => (SecurityRefusal::FailedCheck, TransitStatus::PermissionDenied),
			of_a_frame_of_another_bundle => (SecurityRefusal::ForeignFrame, TransitStatus::PermissionDenied),
			of_a_signer_of_another_node => (SecurityRefusal::ForeignSigner, TransitStatus::PermissionDenied),
			of_a_frame_with_another_lifetime => (SecurityRefusal::FrameLifetime, TransitStatus::PermissionDenied),
			of_an_operation_that_nobody_can_read => (
				SecurityRefusal::InvalidOperation,
				TransitStatus::InvalidArgument,
			),
			of_a_repeated_vector => (SecurityRefusal::RepeatedIv, TransitStatus::InvalidArgument),
			of_a_fragment => (SecurityRefusal::Fragment, TransitStatus::InvalidArgument),
			of_a_rule_of_the_format => (BundleRefusal::NoTarget.into(), TransitStatus::InvalidArgument),
			of_a_local_node => (BundleRefusal::LocalNode.into(), TransitStatus::InvalidArgument),
			of_a_provider_that_fails => (SecurityRefusal::KeyProvider, TransitStatus::Internal),
			of_a_missing_key_of_this_node => (SecurityRefusal::UnknownKey, TransitStatus::Internal),
			of_the_length_of_a_key => (SecurityRefusal::KeyLength(33), TransitStatus::Internal),
			of_the_algorithm_of_a_provider => (SecurityRefusal::KeyAlgorithm, TransitStatus::Internal),
			of_a_key_that_two_nodes_share => (SecurityRefusal::SharedKey, TransitStatus::Internal),
			of_a_random_source_that_fails => (SecurityRefusal::RandomSource, TransitStatus::Internal),
			of_data_that_is_too_long => (SecurityRefusal::TooLong, TransitStatus::Internal),
		}
	}

	// The reason codes of RFC 9172 §7.1.
	tb_cases! {
		fn a_refusal_gives_its_reason((refusal, reason): (SecurityRefusal, ReasonCode)) {
			assert_eq!(refusal.reason(), reason);
		}
		cases {
			of_a_missing_operation => (
				SecurityRefusal::MissingOperation { service: SecurityService::Integrity, target: 1 },
				ReasonCode::MissingSecurityOperation,
			),
			of_an_operation_with_no_context_or_key => (
				SecurityRefusal::UncheckedOperation { service: SecurityService::Integrity, target: 1 },
				ReasonCode::UnknownSecurityOperation,
			),
			of_an_operation_that_nobody_can_read => (
				SecurityRefusal::InvalidOperation,
				ReasonCode::UnknownSecurityOperation,
			),
			of_a_check_that_fails => (SecurityRefusal::FailedCheck, ReasonCode::FailedSecurityOperation),
			of_a_frame_of_another_bundle => (SecurityRefusal::ForeignFrame, ReasonCode::FailedSecurityOperation),
			of_a_signer_of_another_node => (SecurityRefusal::ForeignSigner, ReasonCode::FailedSecurityOperation),
			of_a_frame_with_another_lifetime => (
				SecurityRefusal::FrameLifetime,
				ReasonCode::FailedSecurityOperation,
			),
			of_a_repeated_vector => (SecurityRefusal::RepeatedIv, ReasonCode::FailedSecurityOperation),
			of_an_operation_with_no_target => (
				BundleRefusal::NoTarget.into(),
				ReasonCode::ConflictingSecurityOperation,
			),
			of_an_unknown_target => (
				BundleRefusal::UnknownTarget(9).into(),
				ReasonCode::ConflictingSecurityOperation,
			),
			of_a_forbidden_target => (
				BundleRefusal::ForbiddenTarget(0).into(),
				ReasonCode::ConflictingSecurityOperation,
			),
			of_two_operations_on_one_block => (
				BundleRefusal::ConflictingOperations(1).into(),
				ReasonCode::ConflictingSecurityOperation,
			),
			of_forbidden_flags => (
				BundleRefusal::ForbiddenBlockFlags(6).into(),
				ReasonCode::ConflictingSecurityOperation,
			),
			of_another_rule_of_the_format => (BundleRefusal::LocalNode.into(), ReasonCode::NoInformation),
			of_a_provider_that_fails => (SecurityRefusal::KeyProvider, ReasonCode::NoInformation),
			of_a_fragment => (SecurityRefusal::Fragment, ReasonCode::NoInformation),
		}
	}
}
