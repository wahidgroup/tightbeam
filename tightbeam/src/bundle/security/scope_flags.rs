//! The part of the parameters that both contexts of RFC 9173 share.
//!
//! # Sources
//!
//! - RFC 9173 §3.3.3 and §3.7: <https://datatracker.ietf.org/doc/html/rfc9173#section-3.3.3>
//! - RFC 9173 §4.3.4 and §4.7.2: <https://datatracker.ietf.org/doc/html/rfc9173#section-4.3.4>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::cbor::Writer;
use crate::bundle::security::{Coverage, SecurityRefusal, SecurityScope, SecurityValue};

/// The flags that say what an operation covers beside the data of its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScopeFlags(u64);

/// Every assigned flag, which a block with no such parameter has.
impl Default for ScopeFlags {
	fn default() -> Self {
		Self(Self::PRIMARY_BLOCK | Self::TARGET_HEADER | Self::SECURITY_HEADER)
	}
}

impl ScopeFlags {
	const PRIMARY_BLOCK: u64 = 0x01;
	const TARGET_HEADER: u64 = 0x02;
	const SECURITY_HEADER: u64 = 0x04;

	/// The flags that bind a target to its bundle.
	const BINDING: u64 = Self::PRIMARY_BLOCK | Self::TARGET_HEADER;

	/// Reads the flags, a field of 16 bits. Each unassigned flag counts as 0.
	pub(super) fn read(value: SecurityValue<'_>) -> Result<Self, SecurityRefusal> {
		match value {
			SecurityValue::Unsigned(flags @ 0..=0xffff) => Ok(Self(flags & Self::default().0)),
			_ => Err(SecurityRefusal::InvalidOperation),
		}
	}

	/// The value of the parameter that states the flags.
	pub(super) const fn value(self) -> SecurityValue<'static> {
		SecurityValue::Unsigned(self.0)
	}

	const fn has(self, flag: u64) -> bool {
		self.0 & flag != 0
	}

	/// How far an operation with these flags binds its target.
	///
	/// The primary block has no header, so one binding flag is enough for it:
	/// the input of each other target then goes on with other octets. With
	/// neither flag, a signed payload that holds the octets of a primary block
	/// has the same input as that primary block.
	pub(super) fn coverage(self, scope: &SecurityScope<'_>) -> Coverage {
		let is_bound = if scope.target_header().is_some() {
			self.0 & Self::BINDING == Self::BINDING
		} else {
			self.has(Self::BINDING)
		};
		if is_bound {
			Coverage::Bundle
		} else {
			Coverage::Target
		}
	}

	/// The octets that come ahead of the target in the signed input, and that
	/// are the additional authenticated data of the cipher.
	pub(super) fn covered(self, scope: &SecurityScope<'_>) -> Vec<u8> {
		let mut writer = Writer::default();
		writer.unsigned(self.0);
		if let Some(target_header) = scope.target_header() {
			if self.has(Self::PRIMARY_BLOCK) {
				writer.encoded(scope.primary_block());
			}
			if self.has(Self::TARGET_HEADER) {
				writer.encoded(target_header);
			}
		}
		if self.has(Self::SECURITY_HEADER) {
			writer.encoded(scope.security_header());
		}

		writer.into_octets()
	}
}

/// A parameter or a result that occurs once at most.
#[derive(Debug)]
pub(super) struct Once<T>(Option<T>);

impl<T> Default for Once<T> {
	fn default() -> Self {
		Self(None)
	}
}

impl<T> Once<T> {
	/// Takes the value.
	///
	/// # Errors
	///
	/// - [`SecurityRefusal::InvalidOperation`] -- a value came before.
	pub(super) fn set(&mut self, value: T) -> Result<(), SecurityRefusal> {
		match self.0.replace(value) {
			Some(_) => Err(SecurityRefusal::InvalidOperation),
			None => Ok(()),
		}
	}

	pub(super) fn get(self) -> Option<T> {
		self.0
	}
}
