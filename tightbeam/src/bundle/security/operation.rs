//! The body of a security block, and the security operations that it holds.
//!
//! # Sources
//!
//! - RFC 9172 §3.6, the abstract security block: <https://datatracker.ietf.org/doc/html/rfc9172#section-3.6>
//! - Erratum 7672, the sign of a context identifier: <https://www.rfc-editor.org/errata/eid7672>

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::bundle::block::BlockHeader;
use crate::bundle::cbor::{Array, Reader, Span, Writer};
#[cfg(feature = "bpsec")]
use crate::bundle::security::{Coverage, SecurityPolicy, SecurityRefusal, SecurityScope};
use crate::bundle::{BundleRefusal, NodeId};

/// The flag that says that a security block has parameters.
pub(super) const HAS_PARAMETERS: u64 = 0x01;

/// The service that a security operation applies to its target (RFC 9172
/// §1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum SecurityService {
	/// A Block Integrity Block signs or authenticates the target.
	Integrity,
	/// A Block Confidentiality Block encrypts and authenticates the target.
	Confidentiality,
}

/// The identifier of a security context, from the IANA registry "BPSec Security
/// Context Identifiers" (RFC 9172 §11.3).
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::ContextId;
///
/// // A negative identifier is for a private context.
/// let private = ContextId::new(-7);
///
/// assert_eq!(private.code(), -7);
/// assert_eq!(ContextId::BIB_HMAC_SHA2.code(), 1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextId(i16);

impl ContextId {
	/// BIB-HMAC-SHA2 (RFC 9173 §3).
	pub const BIB_HMAC_SHA2: Self = Self(1);

	/// BCB-AES-GCM (RFC 9173 §4).
	pub const BCB_AES_GCM: Self = Self(2);

	/// The identifier `code`.
	#[must_use]
	pub const fn new(code: i16) -> Self {
		Self(code)
	}

	/// The identifier on the wire.
	#[must_use]
	pub const fn code(self) -> i16 {
		self.0
	}
}

/// The value of a parameter or of a result of a security operation. The
/// security context defines its type (RFC 9172 §3.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityValue<'a> {
	/// An unsigned integer.
	Unsigned(u64),
	/// The content of a byte string of definite length.
	Bytes(&'a [u8]),
	/// One CBOR item of any other type, in its encoding. Each integer and each
	/// length of it is in its shortest form, and it nests 16 levels deep at
	/// most.
	Encoded(&'a [u8]),
}

impl<'a> SecurityValue<'a> {
	fn read(reader: &mut Reader<'a>) -> Result<Self, BundleRefusal> {
		let item = reader.item()?;
		let encoded = reader.octets(item);
		let mut item = Reader::new(encoded);
		if let Ok(value) = item.unsigned() {
			return Ok(Self::Unsigned(value));
		}
		if let Ok(content) = item.bytes() {
			return Ok(Self::Bytes(content));
		}

		Ok(Self::Encoded(encoded))
	}

	#[cfg(feature = "bpsec")]
	pub(super) fn write(self, writer: &mut Writer) {
		match self {
			Self::Unsigned(value) => writer.unsigned(value),
			Self::Bytes(content) => {
				writer.byte_head(content.len());
				writer.encoded(content);
			}
			Self::Encoded(item) => writer.encoded(item),
		}
	}
}

/// The parameters or the results of a security operation: an array of pairs,
/// each an identifier and a value.
#[derive(Debug)]
struct Fields<'a> {
	reader: Reader<'a>,
	array: Option<Array>,
	read: u64,
}

impl<'a> Fields<'a> {
	/// The fields that `octets` hold, which [`Self::take`] read before, or no
	/// fields when `octets` are empty.
	fn new(octets: &'a [u8]) -> Self {
		let mut reader = Reader::new(octets);
		let array = reader.array().ok();
		Self { reader, array, read: 0 }
	}

	fn field(reader: &mut Reader<'a>) -> Result<(u64, SecurityValue<'a>), BundleRefusal> {
		reader.array_of(2, |reader| Ok((reader.unsigned()?, SecurityValue::read(reader)?)))
	}

	/// Checks the fields that come next in `reader`, and returns their span.
	fn take(reader: &mut Reader<'a>) -> Result<Span, BundleRefusal> {
		let start = reader.position();
		let array = reader.array()?;
		let mut read = 0u64;
		while reader.has_more(&array, read) {
			Self::field(reader)?;
			read = read.saturating_add(1);
		}

		reader.close(array, read)?;
		Ok(reader.span_from(start))
	}
}

impl<'a> Iterator for Fields<'a> {
	type Item = (u64, SecurityValue<'a>);

	fn next(&mut self) -> Option<Self::Item> {
		let array = self.array.as_ref()?;
		if !self.reader.has_more(array, self.read) {
			return None;
		}

		self.read = self.read.saturating_add(1);
		Self::field(&mut self.reader).ok()
	}
}

/// One target of a security block, with the results that the block holds for
/// it.
#[derive(Debug)]
struct TargetResults {
	target: u64,
	results: Span,
}

/// The body of a security block that a node can read, which RFC 9172 §3.6
/// calls an abstract security block.
///
/// Each span is a place in the data of the block.
#[derive(Debug)]
pub(in crate::bundle) struct SecurityBody {
	targets: Vec<TargetResults>,
	context: ContextId,
	source: NodeId,
	parameters: Option<Span>,
	/// The fields that all the targets share: the context identifier, the
	/// flags, the source, and the parameters.
	shared: Span,
}

impl SecurityBody {
	/// Reads the data of a security block. `apply` takes the number of each
	/// target as it is read, and refuses the ones that break a rule of the
	/// bundle, so the count of blocks bounds the targets.
	pub(in crate::bundle) fn read(
		data: &[u8],
		mut apply: impl FnMut(u64) -> Result<(), BundleRefusal>,
	) -> Result<Self, BundleRefusal> {
		let mut reader = Reader::new(data);
		let mut numbers = Vec::new();
		let array = reader.array()?;
		while reader.has_more(&array, numbers.len() as u64) {
			let number = reader.unsigned()?;
			apply(number)?;
			numbers.push(number);
		}

		let count = numbers.len() as u64;

		reader.close(array, count)?;

		if numbers.is_empty() {
			return Err(BundleRefusal::NoTarget);
		}

		// A reader ignores each reserved flag.
		let start = reader.position();
		let context = ContextId(reader.signed()?);
		let has_parameters = reader.unsigned()? & HAS_PARAMETERS != 0;
		let source = NodeId::read(&mut reader)?;
		let parameters = has_parameters.then(|| Fields::take(&mut reader)).transpose()?;
		let shared = reader.span_from(start);

		let array = reader.array()?;
		let mut targets = Vec::with_capacity(numbers.len());
		for target in numbers {
			if !reader.has_more(&array, targets.len() as u64) {
				return Err(BundleRefusal::ItemCount);
			}

			targets.push(TargetResults { target, results: Fields::take(&mut reader)? });
		}

		reader.close(array, count)?;
		reader.end()?;
		Ok(Self { targets, context, source, parameters, shared })
	}

	pub(in crate::bundle) const fn source(&self) -> &NodeId {
		&self.source
	}

	/// The numbers of the targets.
	pub(in crate::bundle) fn targets(&self) -> impl Iterator<Item = u64> + '_ {
		self.targets.iter().map(|target| target.target)
	}

	/// Writes the body with the targets that `stays` accepts alone. `data` is
	/// the data that the body was read from.
	pub(in crate::bundle) fn write_with(&self, writer: &mut Writer, data: &[u8], stays: impl Fn(u64) -> bool) {
		let targets: Vec<&TargetResults> = self.targets.iter().filter(|target| stays(target.target)).collect();
		let count = targets.len() as u64;

		writer.array(count);
		targets.iter().for_each(|target| writer.unsigned(target.target));
		writer.encoded(self.shared.of(data));
		writer.array(count);
		targets.iter().for_each(|target| writer.encoded(target.results.of(data)));
	}
}

/// A security operation of a [`Bundle`](crate::bundle::Bundle): one service
/// that a security block applies to one target (RFC 9172 §1.4).
///
/// These are the claims of the security block. A check by its security context
/// proves them.
///
/// # Examples
///
/// ```
/// use tightbeam::bundle::security::SecurityService;
/// use tightbeam::bundle::{Bundle, NodeId};
///
/// /// The node that says that it signed the payload of `bundle`.
/// fn payload_signer(bundle: &Bundle) -> Option<&NodeId> {
///     let mut operations = bundle.security_operations();
///     let signature = operations
///         .find(|operation| operation.service() == SecurityService::Integrity && operation.target() == 1)?;
///     Some(signature.source())
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct SecurityOperation<'a> {
	/// The fields of the security block.
	header: &'a BlockHeader,
	service: SecurityService,
	body: &'a SecurityBody,
	target: &'a TargetResults,
	/// The data that `body` was read from.
	data: &'a [u8],
}

impl<'a> SecurityOperation<'a> {
	/// The operations of `body`, which was read from `data`, the data of the
	/// block with the fields `header`.
	pub(in crate::bundle) fn all_of(
		header: &'a BlockHeader,
		service: SecurityService,
		body: &'a SecurityBody,
		data: &'a [u8],
	) -> impl Iterator<Item = Self> {
		body.targets
			.iter()
			.map(move |target| Self { header, service, body, target, data })
	}

	/// The service that the operation applies.
	#[must_use]
	pub const fn service(&self) -> SecurityService {
		self.service
	}

	/// Whether the operation encrypts its target.
	pub(in crate::bundle) fn encrypts(&self) -> bool {
		self.service == SecurityService::Confidentiality
	}

	/// Checks the operation over `data`, the content of its target, with the
	/// context that `policy` has for it. `None` says that this node has no
	/// context or no key for the operation.
	#[cfg(feature = "bpsec")]
	pub(super) async fn verify(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		scope: &SecurityScope<'_>,
		data: &[u8],
	) -> Result<Option<Coverage>, SecurityRefusal> {
		let checked = match self.service {
			SecurityService::Integrity => {
				let context = policy.integrity_context(self.context());
				context.map(|context| context.verify(scope, self, data))
			}
			SecurityService::Confidentiality => {
				let context = policy.confidentiality_context(self.context());
				context.map(|context| context.verify(scope, self, data))
			}
		};
		match checked {
			Some(coverage) => coverage.await,
			None => Ok(None),
		}
	}

	/// Decrypts `data`, the content of the target, in place, as
	/// [`Self::verify`] checks it. The length is the one of the plaintext.
	#[cfg(feature = "bpsec")]
	pub(super) async fn open(
		&self,
		policy: &(impl SecurityPolicy + ?Sized),
		scope: &SecurityScope<'_>,
		data: &mut [u8],
	) -> Result<Option<(usize, Coverage)>, SecurityRefusal> {
		match policy.confidentiality_context(self.context()) {
			Some(context) => context.open(scope, self, data).await,
			None => Ok(None),
		}
	}

	/// The number of the security block that holds the operation.
	#[must_use]
	pub const fn block_number(&self) -> u64 {
		self.header.number
	}

	/// The canonical form of the fields of the security block.
	#[cfg(feature = "bpsec")]
	pub(super) fn canonical_header(&self) -> Vec<u8> {
		self.header.canonical()
	}

	/// The number of the block that the operation targets. The primary block
	/// has number 0, and the payload block has number 1.
	#[must_use]
	pub const fn target(&self) -> u64 {
		self.target.target
	}

	/// The security context of the operation.
	#[must_use]
	pub const fn context(&self) -> ContextId {
		self.body.context
	}

	/// The node that added the operation, which RFC 9172 calls the security
	/// source.
	#[must_use]
	pub const fn source(&self) -> &'a NodeId {
		&self.body.source
	}

	/// The count of operations that share the security block, and so its
	/// parameters.
	#[must_use]
	pub fn block_size(&self) -> usize {
		self.body.targets.len()
	}

	/// The parameters of the security block, each an identifier and a value.
	pub fn parameters(&self) -> impl Iterator<Item = (u64, SecurityValue<'a>)> {
		let octets = self.body.parameters.map_or(&[][..], |parameters| parameters.of(self.data));
		Fields::new(octets)
	}

	/// The results for the target, each an identifier and a value.
	pub fn results(&self) -> impl Iterator<Item = (u64, SecurityValue<'a>)> {
		Fields::new(self.target.results.of(self.data))
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::bundle::fixtures::{decode, node, raw_bundle, RawBlock, RawPrimary};
	use crate::tb_cases;

	/// The bundle with a hop count in block 4 and a security block 5 with
	/// `data`.
	fn with_security(block_type: u64, data: &'static str) -> Vec<u8> {
		let hop_count = RawBlock::new(10, 4, "820602");
		raw_bundle(
			RawPrimary::DATA,
			&[hop_count, RawBlock::new(block_type, 5, data), RawBlock::PAYLOAD],
		)
	}

	#[test]
	fn an_operation_gives_its_fields() -> Result<(), BundleRefusal> {
		// Two targets, the context -3, the source `ipn:15.0`, two parameters,
		// and the results of each target.
		let data = "82010422018202820f00828201184082024201028281820107818204f6";
		let bundle = decode(with_security(11, data))?;
		let operations: Vec<_> = bundle.security_operations().collect();
		let [first, second] = operations[..] else {
			return Err(BundleRefusal::NoTarget);
		};

		let parameters = [(1, SecurityValue::Unsigned(64)), (2, SecurityValue::Bytes(&[1, 2]))];
		assert_eq!((first.target(), second.target()), (1, 4));
		assert_eq!(first.parameters().collect::<Vec<_>>(), parameters);
		assert_eq!(second.parameters().collect::<Vec<_>>(), parameters);
		assert_eq!(first.results().collect::<Vec<_>>(), [(1, SecurityValue::Unsigned(7))]);
		assert_eq!(second.results().collect::<Vec<_>>(), [(4, SecurityValue::Encoded(&[0xf6]))]);
		assert_eq!(second.service(), SecurityService::Integrity);
		assert_eq!(second.context(), ContextId::new(-3));
		assert_eq!(second.source(), &node("ipn:15.0"));
		assert_eq!(second.block_number(), 5);
		assert_eq!(second.block_size(), 2);
		Ok(())
	}

	#[test]
	fn an_operation_with_no_parameters_and_no_results_gives_none() -> Result<(), BundleRefusal> {
		let bundle = decode(with_security(12, "8104020082028201008180"))?;
		let operation = bundle.security_operations().next().ok_or(BundleRefusal::NoTarget)?;
		assert_eq!(operation.service(), SecurityService::Confidentiality);
		assert_eq!(operation.parameters().count(), 0);
		assert_eq!(operation.results().count(), 0);
		Ok(())
	}

	// A reader ignores the reserved flags, and takes arrays of either length.
	tb_cases! {
		fn a_security_block_in_another_form_is_accepted(data: &'static str) -> Result<(), BundleRefusal> {
			let octets = with_security(11, data);
			let bundle = decode(octets.clone())?;
			assert_eq!(bundle.security_operations().count(), 1);
			assert_eq!(bundle.encoding().to_vec(), octets);
			Ok(())
		}
		cases {
			with_reserved_flags_alone => "8101011848820282010081818201f6",
			with_reserved_flags_and_parameters => "810101184982028201008182018081818201f6",
			with_arrays_of_indefinite_length => "9f01ff01019f029f0100ffff9f9f0180ffff9f9f9f01f6ffffff",
			with_a_context_of_the_least_number => "8101397fff00820282010081818201f6",
			with_a_context_of_the_greatest_number => "8101197fff00820282010081818201f6",
		}
	}

	tb_cases! {
		fn a_security_block_outside_the_format_is_refused((data, refusal): (&'static str, BundleRefusal)) {
			assert_eq!(decode(with_security(11, data)).err(), Some(refusal));
		}
		cases {
			with_no_targets => ("80010082028201008181820141ff", BundleRefusal::NoTarget),
			with_an_empty_open_list_of_targets => ("9fff010082028201008181820141ff", BundleRefusal::NoTarget),
			with_a_target_that_is_no_number => ("8141ff010082028201008181820141ff", BundleRefusal::UnexpectedItem),
			with_a_context_past_16_bits => ("810119800000820282010081818201f6", BundleRefusal::UnexpectedItem),
			with_a_context_below_16_bits => ("810139800000820282010081818201f6", BundleRefusal::UnexpectedItem),
			with_a_context_that_is_no_number => ("810141010082028201008181820141ff", BundleRefusal::UnexpectedItem),
			from_no_node => ("8101010082010081818201f6", BundleRefusal::NotANode),
			from_a_group => ("810101008201672f2f6e312f7e6781818201f6", BundleRefusal::NotANode),
			with_a_flag_and_no_parameters => ("8101010182028201008181820141ff", BundleRefusal::UnexpectedItem),
			with_parameters_and_no_flag => (
				"8101010082028201008182010181818201f6",
				BundleRefusal::UnexpectedItem,
			),
			with_a_parameter_of_three_items => (
				"810101018202820100818301020381818201f6",
				BundleRefusal::ItemCount,
			),
			with_a_result_of_one_item => ("8101010082028201008181810141ff", BundleRefusal::ItemCount),
			with_a_result_identifier_that_is_no_number => (
				"81010100820282010081818241ff01",
				BundleRefusal::UnexpectedItem,
			),
			with_no_result_set => ("81010100820282010080", BundleRefusal::ItemCount),
			with_a_result_set_more => ("810101008202820100828080", BundleRefusal::ItemCount),
			with_an_open_result_set_more => ("8101010082028201009f8080ff", BundleRefusal::ItemCount),
			with_an_octet_more => ("8101010082028201008181820141ff00", BundleRefusal::TrailingOctets),
			with_a_value_that_ends_early => ("8101010082028201008181820142ff", BundleRefusal::Truncated),
			with_a_value_past_the_deepest_level => (
				"810101008202820100818182018181818181818181818181818181818180",
				BundleRefusal::TooDeep,
			),
		}
	}
}
