//! The seam between a bundle and a security context.
//!
//! # Sources
//!
//! - RFC 9172 §4, canonical forms: <https://datatracker.ietf.org/doc/html/rfc9172#section-4>
//! - RFC 9172 §9, security context considerations: <https://datatracker.ietf.org/doc/html/rfc9172#section-9>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::block::PAYLOAD_NUMBER;
use crate::bundle::cbor::Writer;
use crate::bundle::security::operation::HAS_PARAMETERS;
use crate::bundle::security::{ContextId, SecurityOperation, SecurityRefusal, SecurityValue};
use crate::bundle::{EndpointId, NodeId};
use crate::marker::MaybeSendFuture;
use crate::random::CryptoRngCore;

/// What one security operation covers beside the data of its target.
///
/// Each part is in its canonical form (RFC 9172 §4), so the source and each
/// verifier give the same octets to the cipher.
#[derive(Clone, Debug)]
pub struct SecurityScope<'a> {
	pub(super) source: &'a NodeId,
	pub(super) destination: &'a EndpointId,
	pub(super) primary: &'a [u8],
	pub(super) target: Option<Vec<u8>>,
	pub(super) security: Vec<u8>,
}

impl<'a> SecurityScope<'a> {
	/// The node that adds the operation.
	#[must_use]
	pub const fn source(&self) -> &'a NodeId {
		self.source
	}

	/// The endpoint that the bundle goes to.
	#[must_use]
	pub const fn destination(&self) -> &'a EndpointId {
		self.destination
	}

	/// The primary block, which names one bundle.
	#[must_use]
	pub const fn primary_block(&self) -> &'a [u8] {
		self.primary
	}

	/// The type, the number, and the flags of the target, or `None` when the
	/// target is the primary block.
	#[must_use]
	pub fn target_header(&self) -> Option<&[u8]> {
		self.target.as_deref()
	}

	/// The type, the number, and the flags of the security block.
	#[must_use]
	pub fn security_header(&self) -> &[u8] {
		&self.security
	}
}

/// How far a verified operation of [`SecurityScope::source`] binds its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Coverage {
	/// The operation covers the data of the target, its header, and the primary
	/// block, so the target belongs to this bundle.
	///
	/// The primary block has no header. An operation on it has this coverage
	/// only when no operation on another block can have the same input.
	Bundle,
	/// The operation covers less, so an attacker can move its tag to another
	/// bundle or another block.
	Target,
}

/// The parameters and the result that protect one target, in the order in which
/// the security block holds them.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::{Protection, SecurityValue};
///
/// let protection = Protection::default()
///     .with_parameter(1, SecurityValue::Unsigned(6))
///     .with_result(1, SecurityValue::Bytes(&[0xab; 48]));
/// ```
#[derive(Debug, Default)]
#[must_use]
pub struct Protection {
	parameters: EncodedFields,
	results: EncodedFields,
}

/// Pairs of an identifier and a value, encoded one after the other.
#[derive(Debug, Default)]
struct EncodedFields {
	count: u64,
	fields: Writer,
}

impl EncodedFields {
	fn push(&mut self, id: u64, value: SecurityValue<'_>) {
		self.count = self.count.saturating_add(1);
		self.fields.array(2);
		self.fields.unsigned(id);
		value.write(&mut self.fields);
	}

	fn write(&self, writer: &mut Writer) {
		writer.array(self.count);
		writer.encoded(self.fields.since(0));
	}
}

impl Protection {
	/// Adds a parameter of the security block.
	pub fn with_parameter(mut self, id: u64, value: SecurityValue<'_>) -> Self {
		self.parameters.push(id, value);
		self
	}

	/// Adds a result for the target.
	pub fn with_result(mut self, id: u64, value: SecurityValue<'_>) -> Self {
		self.results.push(id, value);
		self
	}

	/// Writes the data of the security block that `source` adds to protect the
	/// payload under `context` (RFC 9172 §3.6).
	pub(super) fn write(&self, writer: &mut Writer, context: ContextId, source: &NodeId) {
		let has_parameters = self.parameters.count > 0;
		let flags = if has_parameters {
			HAS_PARAMETERS
		} else {
			0
		};

		writer.array(1);
		writer.unsigned(PAYLOAD_NUMBER);
		writer.signed(context.code());
		writer.unsigned(flags);
		source.write(writer);
		if has_parameters {
			self.parameters.write(writer);
		}
		writer.array(1);
		self.results.write(writer);
	}
}

/// A security context whose operations sign or authenticate a target, for a
/// Block Integrity Block (RFC 9172 §3.7).
///
/// - [`Bundle::with_integrity`] calls [`Self::protect`].
/// - [`Bundle::admit`] calls [`Self::verify`] once for each operation that names [`Self::id`].
/// - [`Bundle::open`] does so too, for the operations that it decrypts included.
/// - [`Admitted::open`] leaves out each operation that the admission verified.
///
/// [`Admitted::open`]: crate::bundle::security::Admitted::open
/// [`Bundle::admit`]: crate::bundle::Bundle::admit
/// [`Bundle::open`]: crate::bundle::Bundle::open
/// [`Bundle::with_integrity`]: crate::bundle::Bundle::with_integrity
pub trait IntegrityContext: Send + Sync {
	/// The identifier of the context.
	fn id(&self) -> ContextId;

	/// Protects `data`, the content of the target. `None` for `rng` takes the
	/// random source of the operating system. Another source is
	/// cryptographically secure, and never gives the same octets twice.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::UnknownKey`] -- no key protects a bundle of this scope.
	/// - Each other refusal says what the context cannot do.
	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a [u8],
		rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>>;

	/// Checks `operation` over `data`, the content of its target. The content
	/// of the primary block is its canonical form.
	///
	/// A [`Coverage`] says that [`SecurityScope::source`] made the operation,
	/// which its key or its tag must prove. `None` says that this node has no
	/// key for it. Each comparison of a secret value runs in constant time.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::FailedCheck`] -- the operation does not match the target or its scope.
	/// - [`SecurityRefusal::InvalidOperation`] -- the context cannot read the operation.
	/// - [`SecurityRefusal::KeyProvider`] -- the provider of the key gave no answer.
	/// - Each other refusal names a rule of the context that the operation breaks.
	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>>;
}

/// A security context whose operations encrypt and authenticate a target, for a
/// Block Confidentiality Block (RFC 9172 §3.8).
///
/// - [`Bundle::with_confidentiality`] calls [`Self::protect`].
/// - [`Bundle::admit`] calls [`Self::verify`] once for each operation that names [`Self::id`].
/// - [`Bundle::open`] and [`Admitted::open`] call [`Self::open`] once for each such operation.
///
/// [`Admitted::open`]: crate::bundle::security::Admitted::open
/// [`Bundle::admit`]: crate::bundle::Bundle::admit
/// [`Bundle::open`]: crate::bundle::Bundle::open
/// [`Bundle::with_confidentiality`]: crate::bundle::Bundle::with_confidentiality
pub trait ConfidentialityContext: Send + Sync {
	/// The identifier of the context.
	fn id(&self) -> ContextId;

	/// Encrypts `data`, the content of the target, in place. `None` for `rng`
	/// takes the random source of the operating system. Another source is
	/// cryptographically secure, and never gives the same octets twice.
	///
	/// No two calls encrypt under one key and one initialization vector. Each
	/// [`SecurityValue::Encoded`] of the [`Protection`] keeps the rules of that
	/// variant, or the bundle comes back with the ciphertext.
	///
	/// # Errors
	///
	/// A refusal leaves `data` as it was, because [`RefusedBundle`] gives the
	/// bundle back.
	///
	/// - [`SecurityRefusal::UnknownKey`] -- no key protects a bundle of this scope.
	/// - Each other refusal says what the context cannot do.
	///
	/// [`RefusedBundle`]: crate::bundle::security::RefusedBundle
	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a mut [u8],
		rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>>;

	/// Checks `operation` over `data`, the ciphertext of its target.
	///
	/// A [`Coverage`] says that [`SecurityScope::source`] made the operation,
	/// which its key or its tag must prove. `None` says that this node has no
	/// key for it. The ciphertext stays as it is, because a node stores a
	/// bundle in the form that arrived.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::FailedCheck`] -- the operation does not match the target or its scope.
	/// - [`SecurityRefusal::InvalidOperation`] -- the context cannot read the operation.
	/// - [`SecurityRefusal::KeyProvider`] -- the provider of the key gave no answer.
	/// - Each other refusal names a rule of the context that the operation breaks.
	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>>;

	/// Checks `operation` as [`Self::verify`] does, and decrypts `data`, the
	/// ciphertext of its target, in place.
	///
	/// The length is the one of the plaintext, which starts at the first octet.
	/// `None` says that this node has no key for the operation.
	///
	/// # Errors
	///
	/// - The refusals of [`Self::verify`].
	fn open<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a mut [u8],
	) -> MaybeSendFuture<'a, Result<Option<(usize, Coverage)>, SecurityRefusal>>;
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::bundle::fixtures::{decode, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::source;
	use crate::bundle::BundleRefusal;
	use crate::tb_cases;
	use crate::testing::vectors::unhex;

	const TAG: SecurityValue<'static> = SecurityValue::Bytes(&[0x41]);

	// RFC 9172 §3.6: a block with no parameters has the flag 0 and no array of
	// them.
	tb_cases! {
		fn a_protection_writes_a_body_that_a_node_reads(
			(protection, body): (Protection, &'static str)
		) -> Result<(), BundleRefusal> {
			let mut writer = Writer::default();
			protection.write(&mut writer, ContextId::new(-7), &source());
			assert_eq!(writer.into_octets(), unhex(body));

			let block = RawBlock::new(11, 5, body);
			let bundle = decode(raw_bundle(RawPrimary::DATA, &[block, RawBlock::PAYLOAD]))?;
			assert_eq!(bundle.security_operations().count(), 1);
			Ok(())
		}
		cases {
			with_no_parameters => (Protection::default().with_result(1, TAG), "810126008202820a00818182014141"),
			with_a_parameter => (
				Protection::default().with_parameter(3, SecurityValue::Unsigned(7)).with_result(1, TAG),
				"810126018202820a0081820307818182014141",
			),
			with_two_results => (
				Protection::default().with_result(1, TAG).with_result(2, TAG),
				"810126008202820a0081828201414182024141",
			),
			with_a_parameter_of_another_kind => (
				Protection::default().with_parameter(3, SecurityValue::Encoded(&[0xf5])).with_result(1, TAG),
				"810126018202820a00818203f5818182014141",
			),
		}
	}
}
