//! The rules that join the security operations of one bundle.
//!
//! # Sources
//!
//! - RFC 9172 §3.2 and §3.6 to §3.9: <https://datatracker.ietf.org/doc/html/rfc9172#section-3.2>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::block::{PAYLOAD_NUMBER, PRIMARY_NUMBER};
use crate::bundle::security::SecurityService;
use crate::bundle::{BlockType, BundleRefusal};

/// What a block is to the operations that target it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Role {
	Primary,
	Integrity,
	Confidentiality,
	/// The payload block, or an extension block with no security service.
	Data,
}

impl Role {
	/// Whether an operation of `service` can target a block of this role (RFC
	/// 9172 §3.7 and §3.8).
	const fn accepts(self, service: SecurityService) -> bool {
		match service {
			SecurityService::Integrity => matches!(self, Self::Primary | Self::Data),
			SecurityService::Confidentiality => matches!(self, Self::Integrity | Self::Data),
		}
	}
}

/// A block of a bundle, and the one operation that targets it.
#[derive(Clone, Copy, Debug)]
struct Target {
	number: u64,
	role: Role,
	applied: Option<SecurityService>,
}

/// The blocks of a bundle in ascending order of their numbers, each with the
/// security operation that targets it.
///
/// One block takes one readable operation at most. RFC 9172 §3.2 forbids the
/// same service twice, and §3.9 encrypts each integrity block that signs an
/// encrypted block, so a node cannot read both operations of such a block.
#[derive(Debug)]
pub(in crate::bundle) struct Targets(Vec<Target>);

impl Targets {
	/// The primary block, the payload block, and the extension blocks of
	/// `extensions`, with no operation yet.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::DuplicateNumber`] -- two blocks have one number (RFC 9171 §4.1).
	pub(in crate::bundle) fn new(extensions: impl Iterator<Item = (u64, BlockType)>) -> Result<Self, BundleRefusal> {
		let extensions = extensions.map(|(number, block_type)| {
			let role = match block_type {
				BlockType::Integrity => Role::Integrity,
				BlockType::Confidentiality => Role::Confidentiality,
				_ => Role::Data,
			};
			(number, role)
		});

		let blocks = [(PRIMARY_NUMBER, Role::Primary), (PAYLOAD_NUMBER, Role::Data)];
		let mut targets: Vec<Target> = blocks
			.into_iter()
			.chain(extensions)
			.map(|(number, role)| Target { number, role, applied: None })
			.collect();

		targets.sort_unstable_by_key(|target| target.number);

		let mut pairs = targets.iter().zip(targets.iter().skip(1));
		if let Some((_, twice)) = pairs.find(|(first, second)| first.number == second.number) {
			return Err(BundleRefusal::DuplicateNumber(twice.number));
		}

		Ok(Self(targets))
	}

	/// Applies one more operation, of `service` on the block `number`.
	///
	/// # Errors
	///
	/// - [`BundleRefusal::UnknownTarget`] -- the bundle has no such block.
	/// - [`BundleRefusal::ForbiddenTarget`] -- `service` never targets a block of this role.
	/// - [`BundleRefusal::ConflictingOperations`] -- another operation targets the block.
	pub(in crate::bundle) fn apply(&mut self, service: SecurityService, number: u64) -> Result<(), BundleRefusal> {
		let place = self.0.binary_search_by_key(&number, |target| target.number).ok();
		let target = place.and_then(|place| self.0.get_mut(place));
		let target = target.ok_or(BundleRefusal::UnknownTarget(number))?;
		if !target.role.accepts(service) {
			return Err(BundleRefusal::ForbiddenTarget(number));
		}
		if target.applied.is_some() {
			return Err(BundleRefusal::ConflictingOperations(number));
		}

		target.applied = Some(service);
		Ok(())
	}

	/// Whether an operation encrypts the block `number`.
	pub(in crate::bundle) fn is_encrypted(&self, number: u64) -> bool {
		let place = self.0.binary_search_by_key(&number, |target| target.number).ok();
		let target = place.and_then(|place| self.0.get(place));
		target.is_some_and(|target| target.applied == Some(SecurityService::Confidentiality))
	}
}

#[cfg(test)]
mod tests {
	use crate::bundle::fixtures::{decode, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::BundleRefusal;
	use crate::tb_cases;

	const PAYLOAD: RawBlock = RawBlock::PAYLOAD;
	const HOP_COUNT: RawBlock = RawBlock::new(10, 4, "820602");
	const BIB_OF_PAYLOAD: RawBlock = RawBlock::new(11, 5, "8101010082028201008181820141ff");
	const BIB_OF_PRIMARY: RawBlock = RawBlock::new(11, 7, "8100010082028201008181820141ff");
	const BIB_OF_HOP_COUNT: RawBlock = RawBlock::new(11, 7, "8104010082028201008181820141ff");
	const BCB_OF_HOP_COUNT: RawBlock = RawBlock::new(12, 6, "8104020082028201008181820141ff");
	const BCB_OF_PAYLOAD: RawBlock = replicated(RawBlock::new(12, 6, "8101020082028201008181820141ff"));
	const BCB_OF_BLOCK_5: RawBlock = RawBlock::new(12, 8, "8105020082028201008181820141ff");

	const fn replicated(block: RawBlock) -> RawBlock {
		RawBlock { flags: 0x01, ..block }
	}

	tb_cases! {
		fn operations_that_meet_the_rules_are_accepted(blocks: &[RawBlock]) -> Result<(), BundleRefusal> {
			decode(raw_bundle(RawPrimary::DATA, blocks))?;
			Ok(())
		}
		cases {
			one_integrity_block_for_each_target => &[HOP_COUNT, BIB_OF_PAYLOAD, BIB_OF_HOP_COUNT, PAYLOAD],
			an_integrity_block_for_the_primary => &[BIB_OF_PRIMARY, PAYLOAD],
			an_encrypted_payload => &[BCB_OF_PAYLOAD, PAYLOAD],
			an_encrypted_payload_and_its_encrypted_signature => {
				&[RawBlock { data: "deadbeef", ..BIB_OF_PAYLOAD }, BCB_OF_PAYLOAD, BCB_OF_BLOCK_5, PAYLOAD]
			},
			a_signed_payload_and_another_encrypted_block => &[HOP_COUNT, BIB_OF_PAYLOAD, BCB_OF_HOP_COUNT, PAYLOAD],
			a_confidentiality_block_with_each_permitted_flag => {
				&[RawBlock { flags: 0x07, ..BCB_OF_PAYLOAD }, PAYLOAD]
			},
			an_integrity_block_with_a_discard_flag => &[RawBlock { flags: 0x10, ..BIB_OF_PAYLOAD }, PAYLOAD],
		}
	}

	tb_cases! {
		fn an_operation_that_breaks_a_rule_is_refused((blocks, refusal): (&[RawBlock], BundleRefusal)) {
			let decoded = decode(raw_bundle(RawPrimary::DATA, blocks));
			assert_eq!(decoded.err(), Some(refusal));
		}
		cases {
			on_a_block_that_is_not_there => (&[BIB_OF_HOP_COUNT, PAYLOAD], BundleRefusal::UnknownTarget(4)),
			that_encrypts_a_block_that_is_not_there => (
				&[BCB_OF_HOP_COUNT, PAYLOAD],
				BundleRefusal::UnknownTarget(4),
			),
			that_signs_an_integrity_block => (
				&[BIB_OF_PAYLOAD, RawBlock::new(11, 7, "8105010082028201008181820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenTarget(5),
			),
			that_signs_its_own_block => (
				&[RawBlock::new(11, 5, "8105010082028201008181820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenTarget(5),
			),
			that_signs_a_confidentiality_block => (
				&[BCB_OF_PAYLOAD, RawBlock::new(11, 7, "8106010082028201008181820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenTarget(6),
			),
			that_encrypts_the_primary_block => (
				&[RawBlock::new(12, 6, "8100020082028201008181820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenTarget(0),
			),
			that_encrypts_a_confidentiality_block => (
				&[BCB_OF_PAYLOAD, RawBlock::new(12, 7, "8106020082028201008181820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenTarget(6),
			),
			that_signs_one_block_a_second_time => (
				&[BIB_OF_PAYLOAD, RawBlock { number: 7, ..BIB_OF_PAYLOAD }, PAYLOAD],
				BundleRefusal::ConflictingOperations(1),
			),
			that_signs_one_block_twice_in_one_block => (
				&[RawBlock::new(11, 5, "820101010082028201008281820141ff81820141ff"), PAYLOAD],
				BundleRefusal::ConflictingOperations(1),
			),
			that_encrypts_one_block_a_second_time => (
				&[BCB_OF_PAYLOAD, RawBlock { number: 7, ..BCB_OF_PAYLOAD }, PAYLOAD],
				BundleRefusal::ConflictingOperations(1),
			),
			that_signs_an_encrypted_block_in_the_clear => (
				&[BIB_OF_PAYLOAD, BCB_OF_PAYLOAD, PAYLOAD],
				BundleRefusal::ConflictingOperations(1),
			),
			in_a_confidentiality_block_with_a_discard_flag => (
				&[HOP_COUNT, RawBlock { flags: 0x10, ..BCB_OF_HOP_COUNT }, PAYLOAD],
				BundleRefusal::ForbiddenBlockFlags(6),
			),
			that_encrypts_the_payload_with_no_replicate_flag => (
				&[RawBlock { flags: 0x00, ..BCB_OF_PAYLOAD }, PAYLOAD],
				BundleRefusal::ForbiddenBlockFlags(6),
			),
			that_encrypts_the_payload_first_with_no_replicate_flag => (
				&[HOP_COUNT, RawBlock::new(12, 6, "820104020082028201008281820141ff81820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenBlockFlags(6),
			),
			that_encrypts_the_payload_last_with_no_replicate_flag => (
				&[HOP_COUNT, RawBlock::new(12, 6, "820401020082028201008281820141ff81820141ff"), PAYLOAD],
				BundleRefusal::ForbiddenBlockFlags(6),
			),
		}
	}
}

/// Code proofs of the rules, which `cargo kani` runs over each bundle of six
/// blocks.
///
/// Each harness starts from any operations that the rules permit, and applies
/// one more. The rule therefore holds for any count of operations.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The primary block, the payload block, and four extension blocks.
	const BLOCKS: usize = 6;

	/// Whether RFC 9172 forbids an operation of `service` on a block of `role`,
	/// as §3.7 and §3.8 list what a security block must not target.
	fn forbids(service: SecurityService, role: Role) -> bool {
		match service {
			SecurityService::Integrity => matches!(role, Role::Integrity | Role::Confidentiality),
			SecurityService::Confidentiality => matches!(role, Role::Primary | Role::Confidentiality),
		}
	}

	/// The blocks of any bundle, with any operations that the rules permit.
	fn any_blocks() -> [Target; BLOCKS] {
		let mut blocks = [(); BLOCKS].map(|()| Target { number: kani::any(), role: kani::any(), applied: kani::any() });
		blocks[0].number = PRIMARY_NUMBER;
		blocks[0].role = Role::Primary;
		blocks[1].number = PAYLOAD_NUMBER;
		blocks[1].role = Role::Data;

		kani::assume(blocks.iter().skip(1).all(|block| block.role != Role::Primary));
		kani::assume(blocks.windows(2).all(|pair| pair[0].number < pair[1].number));
		kani::assume(
			blocks
				.iter()
				.all(|block| block.applied.is_none_or(|service| !forbids(service, block.role))),
		);
		blocks
	}

	/// The rule: `apply` accepts an operation exactly when its target exists,
	/// RFC 9172 permits its service there, and no other operation targets that
	/// block. The other blocks keep their operations.
	fn an_operation_joins_when_the_rules_permit_it(
		apply: impl Fn(&mut Targets, SecurityService, u64) -> Result<(), BundleRefusal>,
	) {
		let before = any_blocks();
		let service: SecurityService = kani::any();
		let number: u64 = kani::any();
		let target = before.iter().find(|block| block.number == number);
		let expected = match target {
			None => Err(BundleRefusal::UnknownTarget(number)),
			Some(block) if forbids(service, block.role) => Err(BundleRefusal::ForbiddenTarget(number)),
			Some(Target { applied: Some(_), .. }) => Err(BundleRefusal::ConflictingOperations(number)),
			Some(_) => Ok(()),
		};

		let mut targets = Targets(Vec::from(before));
		let verdict = apply(&mut targets, service, number);

		kani::cover!(verdict.is_ok() && number > PAYLOAD_NUMBER, "an operation on an extension block");
		kani::cover!(verdict == Err(BundleRefusal::UnknownTarget(number)), "an operation on no block");
		kani::cover!(verdict == Err(BundleRefusal::ForbiddenTarget(number)), "a forbidden target");
		kani::cover!(
			verdict == Err(BundleRefusal::ConflictingOperations(number)),
			"a second operation"
		);

		assert!(verdict == expected);

		let encrypts = service == SecurityService::Confidentiality;
		for (block, after) in before.iter().zip(&targets.0) {
			let joined = verdict.is_ok() && block.number == number;
			let applied = if joined {
				Some(service)
			} else {
				block.applied
			};
			assert!(after.applied == applied);
			assert!(!joined || targets.is_encrypted(number) == encrypts);
		}
	}

	/// Each operation on each bundle of six blocks.
	#[kani::proof]
	#[kani::unwind(8)]
	fn each_operation_joins_when_the_rules_permit_it() {
		an_operation_joins_when_the_rules_permit_it(Targets::apply);
	}

	/// The control: an encryption that replaces another operation breaks the
	/// rule.
	#[kani::proof]
	#[kani::unwind(8)]
	#[kani::should_panic]
	fn an_operation_that_replaces_another_breaks_the_rule() {
		an_operation_joins_when_the_rules_permit_it(|targets, service, number| {
			if service == SecurityService::Confidentiality {
				targets.0.iter_mut().for_each(|target| target.applied = None);
			}
			targets.apply(service, number)
		});
	}
}
