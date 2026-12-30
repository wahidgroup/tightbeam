//! The CRC that a block carries.
//!
//! Both CRCs of RFC 9171 §4.2.1 are reflected, so one table-driven engine runs
//! both. It reads sixteen octets at a step.
//!
//! # Sources
//!
//! - RFC 9171 §4.2.1 and §4.2.2: <https://datatracker.ietf.org/doc/html/rfc9171#section-4.2.1>
//! - RFC 7143 Appendix A.4, CRC-32C examples: <https://datatracker.ietf.org/doc/html/rfc7143#appendix-A.4>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::cbor::Writer;
use crate::bundle::BundleRefusal;

/// A CRC that a block of a bundle carries (RFC 9171 §4.2.1).
///
/// A CRC finds accidental damage. Anyone can write a matching one, so it proves
/// nothing about who wrote the block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Checksum {
	/// The 16-bit CRC of X.25, which is CRC type 1.
	Crc16X25,
	/// The 32-bit CRC-32C (Castagnoli), which is CRC type 2.
	#[default]
	Crc32C,
}

impl Checksum {
	/// The CRC type code of a block that carries `checksum`.
	pub(super) const fn code(checksum: Option<Self>) -> u64 {
		match checksum {
			None => 0,
			Some(Self::Crc16X25) => 1,
			Some(Self::Crc32C) => 2,
		}
	}

	/// The CRC that the type code `code` names, or `None` for a block with no
	/// CRC.
	pub(super) const fn from_code(code: u64) -> Result<Option<Self>, BundleRefusal> {
		match code {
			0 => Ok(None),
			1 => Ok(Some(Self::Crc16X25)),
			2 => Ok(Some(Self::Crc32C)),
			_ => Err(BundleRefusal::UnknownChecksum(code)),
		}
	}

	/// The count of octets of the value.
	const fn width(self) -> usize {
		match self {
			Self::Crc16X25 => 2,
			Self::Crc32C => 4,
		}
	}

	/// The register before the first octet, which is also the final XOR.
	const fn ones(self) -> u32 {
		match self {
			Self::Crc16X25 => 0xffff,
			Self::Crc32C => 0xffff_ffff,
		}
	}

	const fn tables(self) -> &'static Tables {
		match self {
			Self::Crc16X25 => &CRC16_X25,
			Self::Crc32C => &CRC32C,
		}
	}

	/// The value of a block of the octets `before`, then the value itself, and
	/// then the octets `after`. The value counts as zero octets.
	pub(super) fn value(self, before: &[u8], after: &[u8]) -> CrcValue {
		self.close(self.tables().step(self.ones(), before), after)
	}

	/// The encoded CRC field that ends a block of definite length after the
	/// octets of `parts`.
	pub(super) fn field<'a>(self, parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
		let mut field = Writer::default();
		field.byte_head(self.width());

		let register = parts
			.into_iter()
			.fold(self.ones(), |register, part| self.tables().step(register, part));
		let register = self.tables().step(register, field.since(0));
		field.encoded(self.close(register, &[]));
		field.into_octets()
	}

	/// The value of a block that left `register` before its value, and has the
	/// octets `after` behind it.
	fn close(self, register: u32, after: &[u8]) -> CrcValue {
		let zeros: &[u8] = match self {
			Self::Crc16X25 => &[0; 2],
			Self::Crc32C => &[0; 4],
		};
		let register = [zeros, after]
			.into_iter()
			.fold(register, |register, part| self.tables().step(register, part));

		CrcValue { checksum: self, octets: (register ^ self.ones()).to_be_bytes() }
	}
}

/// The value of a [`Checksum`].
pub(super) struct CrcValue {
	checksum: Checksum,
	octets: [u8; 4],
}

impl AsRef<[u8]> for CrcValue {
	fn as_ref(&self) -> &[u8] {
		match (self.checksum, &self.octets) {
			(Checksum::Crc16X25, [_, _, low @ ..]) => low,
			(Checksum::Crc32C, octets) => octets,
		}
	}
}

/// The slicing tables of one CRC. Table `k` maps an octet to the register that
/// the octet and `k` zero octets after it leave.
struct Tables([[u32; 256]; STEP]);

/// The octets that one step reads.
const STEP: usize = 16;

static CRC16_X25: Tables = Tables::of(0x8408);
static CRC32C: Tables = Tables::of(0x82f6_3b78);

impl Tables {
	/// The tables of the CRC with the bit-reflected `polynomial`.
	const fn of(polynomial: u32) -> Self {
		let mut tables = [[0; 256]; STEP];
		let mut remaining: &mut [[u32; 256]] = &mut tables;
		let mut bits = 8u32;
		while let [table, rest @ ..] = remaining {
			let mut entries: &mut [u32] = table;
			let mut octet = 0u32;
			while let [entry, later @ ..] = entries {
				*entry = Self::shift(octet, polynomial, bits);
				octet = octet.wrapping_add(1);
				entries = later;
			}

			bits = bits.wrapping_add(8);
			remaining = rest;
		}

		Self(tables)
	}

	/// The register that `bits` zero bits leave after `register`.
	const fn shift(register: u32, polynomial: u32, bits: u32) -> u32 {
		let mut register = register;
		let mut left = bits;
		while left > 0 {
			let carry = register & 1 == 1;

			register >>= 1;

			if carry {
				register ^= polynomial;
			}

			left = left.wrapping_sub(1);
		}

		register
	}

	/// The register that `octets` leave after `register`.
	fn step(&self, register: u32, octets: &[u8]) -> u32 {
		let at = |table: &[u32; 256], octet: u8| table.get(usize::from(octet)).copied().unwrap_or_default();
		let [near @ .., t12, t13, t14, t15] = &self.0;
		let [single, ..] = near;

		// The lookups that depend on the register start the chain of XORs. The
		// compiler then loads them last, which is faster than the reverse
		// order.
		let (chunks, tail) = octets.as_chunks::<STEP>();
		let register = chunks.iter().fold(register, |register, [a, b, c, d, rest @ ..]| {
			let [r0, r1, r2, r3] = register.to_le_bytes();
			let first = at(t15, a ^ r0) ^ at(t14, b ^ r1) ^ at(t13, c ^ r2) ^ at(t12, d ^ r3);

			let lookups = near.iter().rev().zip(rest);
			lookups.fold(first, |next, (table, octet)| next ^ at(table, *octet))
		});

		tail.iter().fold(register, |register, octet| {
			let [low, ..] = register.to_le_bytes();
			(register >> 8) ^ at(single, octet ^ low)
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::tb_cases;
	use crate::testing::vectors::patterned;

	/// The value of `octets` with no value field among them.
	fn plain(checksum: Checksum, octets: &[u8]) -> u32 {
		checksum.tables().step(checksum.ones(), octets) ^ checksum.ones()
	}

	// The check values of the two CRCs over the nine digits, and the CRC-32C
	// examples of RFC 7143 Appendix A.4, which prints each value from its last
	// octet on.
	tb_cases! {
		fn a_published_value_holds((checksum, octets, value): (Checksum, &[u8], u32)) {
			assert_eq!(plain(checksum, octets), value);
		}
		cases {
			of_crc16_over_the_digits => (Checksum::Crc16X25, b"123456789", 0x906e),
			of_crc32c_over_the_digits => (Checksum::Crc32C, b"123456789", 0xe306_9283),
			of_crc32c_over_zeros => (Checksum::Crc32C, &[0x00; 32], u32::from_le_bytes([0xaa, 0x36, 0x91, 0x8a])),
			of_crc32c_over_ones => (Checksum::Crc32C, &[0xff; 32], u32::from_le_bytes([0x43, 0xab, 0xa8, 0x62])),
		}
	}

	// The step of sixteen octets and the step of one octet leave one register,
	// at each split of the octets between the two.
	tb_cases! {
		fn a_split_leaves_the_field_unchanged(checksum: Checksum) {
			let octets = patterned(64);
			let whole = checksum.field([&octets[..]]);

			let mut splits = (0..=octets.len()).map(|at| checksum.field([&octets[..at], &octets[at..]]));
			assert!(splits.all(|field| field == whole));
		}
		cases {
			of_crc16 => Checksum::Crc16X25,
			of_crc32c => Checksum::Crc32C,
		}
	}

	// The value field counts as zero octets of its own width.
	tb_cases! {
		fn the_value_counts_as_zeros((checksum, zeros): (Checksum, &[u8])) {
			let block = [b"before", zeros, b"after"].concat();
			let value = checksum.value(b"before", b"after");

			let expected = plain(checksum, &block).to_be_bytes();
			assert_eq!(value.as_ref(), &expected[4 - checksum.width()..]);
		}
		cases {
			of_crc16 => (Checksum::Crc16X25, &[0; 2]),
			of_crc32c => (Checksum::Crc32C, &[0; 4]),
		}
	}
}
