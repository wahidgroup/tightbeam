//! The security context BIB-HMAC-SHA2 (RFC 9173 §3).
//!
//! # Sources
//!
//! - RFC 9173 §3: <https://datatracker.ietf.org/doc/html/rfc9173#section-3>

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::sync::Arc;

use core::fmt;

use crate::bundle::cbor::Writer;
use crate::bundle::security::scope_flags::{Once, ScopeFlags};
use crate::bundle::security::{
	ContextId, ContextKeys, Coverage, IntegrityContext, IntegrityKey, Protection, SecurityOperation, SecurityRefusal,
	SecurityScope, SecurityValue,
};
use crate::crypto::common::typenum::Unsigned;
use crate::crypto::hash::{CoreProxy, HashCore, OutputSizeUser};
use crate::crypto::k256::sha2::{Sha256, Sha384, Sha512};
use crate::crypto::kdf::ZeroizingHmac;
use crate::crypto::subtle::ConstantTimeEq;
use crate::marker::MaybeSendFuture;
use crate::random::CryptoRngCore;
use crate::ZeroizingBytes;

/// The parameter that names the hash.
const VARIANT: u64 = 1;

/// The parameter that holds the wrapped key.
const WRAPPED_KEY: u64 = 2;

/// The parameter that holds the scope flags.
const SCOPE_FLAGS: u64 = 3;

/// The result that holds the tag.
const TAG: u64 = 1;

/// The hash of the HMAC, whose output is as long as its key (RFC 9173 §3.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Variant {
	Sha256,
	#[default]
	Sha384,
	Sha512,
}

impl Variant {
	const ALL: [Self; 3] = [Self::Sha256, Self::Sha384, Self::Sha512];

	fn read(value: SecurityValue<'_>) -> Result<Self, SecurityRefusal> {
		match value {
			SecurityValue::Unsigned(5) => Ok(Self::Sha256),
			SecurityValue::Unsigned(6) => Ok(Self::Sha384),
			SecurityValue::Unsigned(7) => Ok(Self::Sha512),
			_ => Err(SecurityRefusal::InvalidOperation),
		}
	}

	const fn value(self) -> SecurityValue<'static> {
		SecurityValue::Unsigned(match self {
			Self::Sha256 => 5,
			Self::Sha384 => 6,
			Self::Sha512 => 7,
		})
	}

	/// The length in octets of the key and of the tag.
	const fn len(self) -> usize {
		match self {
			Self::Sha256 => <Sha256 as OutputSizeUser>::OutputSize::USIZE,
			Self::Sha384 => <Sha384 as OutputSizeUser>::OutputSize::USIZE,
			Self::Sha512 => <Sha512 as OutputSizeUser>::OutputSize::USIZE,
		}
	}

	/// The variant whose key has `len` octets.
	pub(super) fn of_key(len: usize) -> Result<Self, SecurityRefusal> {
		let mut variants = Self::ALL.into_iter();
		variants
			.find(|variant| variant.len() == len)
			.ok_or(SecurityRefusal::KeyLength(len))
	}

	/// The tag of `parts` under `key`.
	fn tag(self, key: &[u8], parts: [&[u8]; 3]) -> ZeroizingBytes {
		match self {
			Self::Sha256 => Self::hmac::<Sha256>(key, parts),
			Self::Sha384 => Self::hmac::<Sha384>(key, parts),
			Self::Sha512 => Self::hmac::<Sha512>(key, parts),
		}
	}

	fn hmac<D: CoreProxy<Core: HashCore>>(key: &[u8], parts: [&[u8]; 3]) -> ZeroizingBytes {
		let mut hmac = ZeroizingHmac::<D>::new(key);
		parts.into_iter().for_each(|part| hmac.update(part));
		ZeroizingBytes::new(hmac.finalize().as_slice().to_vec())
	}
}

/// What the tag of an operation covers: the octets ahead of the target, the
/// head of its byte string, and its data (RFC 9173 §3.7).
struct SignedInput<'a> {
	covered: Vec<u8>,
	head: Vec<u8>,
	data: &'a [u8],
}

impl<'a> SignedInput<'a> {
	fn new(flags: ScopeFlags, scope: &SecurityScope<'_>, data: &'a [u8]) -> Self {
		let mut head = Writer::default();
		head.byte_head(data.len());
		Self { covered: flags.covered(scope), head: head.into_octets(), data }
	}

	fn parts(&self) -> [&[u8]; 3] {
		[&self.covered, &self.head, self.data]
	}
}

/// The parameters and the result of an operation.
struct Signed<'a> {
	variant: Variant,
	wrapped_key: Option<&'a [u8]>,
	flags: ScopeFlags,
	tag: &'a [u8],
}

impl<'a> Signed<'a> {
	/// Reads `operation`, and refuses each field that RFC 9173 §3 does not
	/// define.
	fn read(operation: &SecurityOperation<'a>) -> Result<Self, SecurityRefusal> {
		let mut variant = Once::default();
		let mut wrapped_key = Once::default();
		let mut flags = Once::default();
		for parameter in operation.parameters() {
			match parameter {
				(VARIANT, value) => variant.set(Variant::read(value)?)?,
				(WRAPPED_KEY, SecurityValue::Bytes(key)) => wrapped_key.set(key)?,
				(SCOPE_FLAGS, value) => flags.set(ScopeFlags::read(value)?)?,
				_ => return Err(SecurityRefusal::InvalidOperation),
			}
		}

		let mut tag = Once::default();
		for result in operation.results() {
			match result {
				(TAG, SecurityValue::Bytes(value)) => tag.set(value)?,
				_ => return Err(SecurityRefusal::InvalidOperation),
			}
		}

		Ok(Self {
			variant: variant.get().unwrap_or_default(),
			wrapped_key: wrapped_key.get(),
			flags: flags.get().unwrap_or_default(),
			tag: tag.get().ok_or(SecurityRefusal::InvalidOperation)?,
		})
	}

	/// The fields of an operation that signs `data` under the HMAC key `key`,
	/// whose wrapped form is `wrapped_key`.
	fn write(
		key: &[u8],
		wrapped_key: Option<&[u8]>,
		scope: &SecurityScope<'_>,
		data: &[u8],
	) -> Result<Protection, SecurityRefusal> {
		let variant = Variant::of_key(key.len())?;
		let flags = ScopeFlags::default();
		let tag = variant.tag(key, SignedInput::new(flags, scope, data).parts());

		let mut protection = Protection::default().with_parameter(VARIANT, variant.value());
		if let Some(wrapped_key) = wrapped_key {
			protection = protection.with_parameter(WRAPPED_KEY, SecurityValue::Bytes(wrapped_key));
		}

		Ok(protection
			.with_parameter(SCOPE_FLAGS, flags.value())
			.with_result(TAG, SecurityValue::Bytes(&tag)))
	}

	/// Checks the operation over `data` under `key`.
	async fn verify(
		&self,
		key: &IntegrityKey,
		scope: &SecurityScope<'_>,
		data: &[u8],
	) -> Result<Coverage, SecurityRefusal> {
		let len = self.variant.len();
		key.with_content_key(self.wrapped_key, len, |key| self.verify_under(key, scope, data))
			.await
	}

	/// Checks the operation over `data` under the HMAC key `key`.
	fn verify_under(&self, key: &[u8], scope: &SecurityScope<'_>, data: &[u8]) -> Result<Coverage, SecurityRefusal> {
		let input = SignedInput::new(self.flags, scope, data);
		let expected = self.variant.tag(key, input.parts());
		if !bool::from(expected.as_slice().ct_eq(self.tag)) {
			return Err(SecurityRefusal::FailedCheck);
		}

		Ok(self.flags.coverage(scope))
	}
}

/// The integrity context BIB-HMAC-SHA2 (RFC 9173 §3).
///
/// Each node that can verify an operation holds the key that made it, so it can
/// also forge one. An operation that this context makes covers the payload, the
/// primary block, and the headers of the payload block and the security block.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use tightbeam::bundle::security::{BibHmacSha2, Destinations, IntegrityKey, KeyRing, SecurityRefusal};
/// # use core::time::Duration;
/// # use tightbeam::bundle::{Birth, BundleBuilder, Lifetime};
/// # let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
/// # let builder = BundleBuilder::new("ipn:20.1".parse()?, birth).with_source("ipn:10.1".parse()?);
///
/// let mut keys = KeyRing::default();
/// keys.add_integrity_key("ipn:10.0".parse()?, Destinations::Each, IntegrityKey::shared([0x42; 48])?)?;
/// let context = BibHmacSha2::new(Arc::new(keys));
///
/// # tightbeam::runtime::rt::block_on(async {
/// let hour = Lifetime::from_millis(3_600_000);
/// let signed = builder.with_integrity(&context).build(hour, b"telemetry").await?;
/// assert_eq!(signed.security_operations().count(), 1);
/// # Ok::<(), SecurityRefusal>(())
/// # })?;
/// # Ok::<(), SecurityRefusal>(())
/// ```
#[derive(Clone)]
pub struct BibHmacSha2 {
	keys: Arc<dyn ContextKeys>,
}

impl BibHmacSha2 {
	/// The context under the keys that `keys` finds.
	#[must_use]
	pub fn new(keys: Arc<dyn ContextKeys>) -> Self {
		Self { keys }
	}
}

impl IntegrityContext for BibHmacSha2 {
	fn id(&self) -> ContextId {
		ContextId::BIB_HMAC_SHA2
	}

	fn protect<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		data: &'a [u8],
		rng: Option<&'a mut (dyn CryptoRngCore + Send)>,
	) -> MaybeSendFuture<'a, Result<Protection, SecurityRefusal>> {
		Box::pin(async move {
			let key = self.keys.integrity_key(scope.source(), scope.destination());
			let key = key.ok_or(SecurityRefusal::UnknownKey)?;
			let sign = |key: &[u8], wrapped: Option<&[u8]>| Signed::write(key, wrapped, scope, data);
			key.with_new_key(Variant::default().len(), rng, sign).await
		})
	}

	fn verify<'a>(
		&'a self,
		scope: &'a SecurityScope<'_>,
		operation: &'a SecurityOperation<'_>,
		data: &'a [u8],
	) -> MaybeSendFuture<'a, Result<Option<Coverage>, SecurityRefusal>> {
		Box::pin(async move {
			let Some(key) = self.keys.integrity_key(scope.source(), scope.destination()) else {
				return Ok(None);
			};

			let coverage = Signed::read(operation)?.verify(&key, scope, data).await?;
			Ok(Some(coverage))
		})
	}
}

/// Hides the keys.
impl fmt::Debug for BibHmacSha2 {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("BibHmacSha2").finish_non_exhaustive()
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::bundle::fixtures::{decode, raw_bundle, RawBlock, RawPrimary};
	use crate::bundle::security::fixtures::{unjoined, with_operation, HMAC_KEY, PAYLOAD};
	use crate::bundle::security::KeyRing;
	use crate::tb_cases;
	use crate::testing::vectors::{rfc9173, unhex};

	/// The octets of Example 4 of RFC 9173 before the encryption.
	fn signed_example_4() -> Vec<u8> {
		let (primary, bib, payload) = (rfc9173::PRIMARY, rfc9173::SIGNED_PAYLOAD, rfc9173::PAYLOAD);
		unhex(&format!("9f{primary}850b0300005846{bib}85010100005823{payload}ff"))
	}

	// The key of the examples has 16 octets, so the check starts below the
	// length rule of `ContextKey`.
	tb_cases! {
		async fn a_published_tag_matches(
			(octets, index, coverage): (Vec<u8>, usize, Coverage)
		) -> Result<(), SecurityRefusal> {
			let bundle = unjoined(octets)?;
			let verified = with_operation(&bundle, index, async |scope, operation, data| {
				Signed::read(operation)?.verify_under(&unhex(rfc9173::HMAC_KEY), scope, data)
			}).await;
			assert_eq!(verified, Ok(coverage));
			Ok(())
		}
		cases {
			of_the_payload_alone => (unhex(rfc9173::BUNDLES[0]), 0, Coverage::Target),
			of_the_primary_block_alone => (unhex(rfc9173::BUNDLES[2]), 0, Coverage::Target),
			of_an_extension_block => (unhex(rfc9173::BUNDLES[2]), 1, Coverage::Target),
			of_the_payload_and_each_header => (signed_example_4(), 0, Coverage::Bundle),
		}
	}

	/// Checks the integrity block 5 with `data` over the payload block
	/// `payload` under `key`.
	async fn check_under(
		key: Result<IntegrityKey, SecurityRefusal>,
		data: &'static str,
		payload: RawBlock,
	) -> Result<Coverage, SecurityRefusal> {
		let bundle = decode(raw_bundle(RawPrimary::DATA, &[RawBlock::new(11, 5, data), payload]))?;
		with_operation(&bundle, 0, async |scope, operation, data| {
			Signed::read(operation)?.verify(&key?, scope, data).await
		})
		.await
	}

	async fn check(data: &'static str, payload: RawBlock) -> Result<Coverage, SecurityRefusal> {
		check_under(IntegrityKey::shared(HMAC_KEY), data, payload).await
	}

	// A wrapped key is as long as the output of its hash. Each tag comes from
	// an encoder that shares no code with this crate.
	tb_cases! {
		async fn a_tag_under_a_wrapped_key_matches(data: &'static str) {
			let checked = check_under(IntegrityKey::wrapping([0x42; 32]), data, PAYLOAD).await;
			assert_eq!(checked, Ok(Coverage::Bundle));
		}
		cases {
			of_256_bits => {
				"810101018202820a0083820105820258282ba58533e54f79b993b626ec7233ad4291924d6e52ad8e0b3056a31e850dddd13a\
				133bf6926842eb8203078181820158204b08e44f8ff2174090152f19844571fe780bb3a3a7a1e1b7b8020d30388e0b61"
			},
			of_384_bits => {
				"810101018202820a008382010682025838d7c45de634ab26c3c06d30f7d47252f40cb56e52d6773768156db65f503747292a\
				072b97a265610c3aa57dfe2205a25c4e53fea8958b320382030781818201583017b4e83738c60251da5a66024a134bc43837\
				487ab0767228afb5666d121eea816e857fab6b825fe7ea3bc039f86b5383"
			},
			of_512_bits => {
				"810101018202820a00838201078202584841f2b0bb1a252de08aed18fde2027c66f19374c9b26698b1e487954b9a7cd9076e\
				026400107fe2f6196e6344c9201264b3a262f3bbb32ca46c9e80c11749f947664f1320caafe5d68203078181820158400738\
				99501cf6e226684b2e383b28cf0c5f3a4c536c124634c37d198e8b34503f635465abbab4ffa99ca6ee8ce3712e41a6fc0aff\
				91acb670fc608917b10ce10e"
			},
		}
	}

	// Each tag comes from an encoder that shares no code with this crate.
	tb_cases! {
		async fn the_scope_flags_say_what_a_tag_covers((data, coverage): (&'static str, Coverage)) {
			assert_eq!(check(data, PAYLOAD).await, Ok(coverage));
		}
		cases {
			of_the_payload_alone => (
				"810101018202820a0082820106820300818182015830b446776b137efd53f221b51c1f42d9b65992d0ae0b28d3c07c7a5b9f\
				ca31e511fcccdf03b40a3a791020b2280421c902",
				Coverage::Target,
			),
			of_the_primary_block => (
				"810101018202820a0082820106820301818182015830d22ae426f0ca3ac3f255593bfd8c4eb589172846e4c0ac4d24f12280\
				81d74096785880b89852fcaf069208032f8c3542",
				Coverage::Target,
			),
			of_the_payload_header => (
				"810101018202820a0082820106820302818182015830bd858b553b0ba687f8d5335baa06436b16b9cd9e7c2a56f2e6ddb822\
				adafada9acb494465c8ca6cf8ee00d2e8ba52680",
				Coverage::Target,
			),
			of_the_primary_block_and_the_payload_header => (
				"810101018202820a0082820106820303818182015830e17c964deac2e94c7a1088f4cfd87745cb0b6cad20a7a5112faa54de\
				e7cd8c7736a8b4c816719fbdd94b0ef69947c270",
				Coverage::Bundle,
			),
			of_the_security_header => (
				"810101018202820a0082820106820304818182015830da7b744a5efaf1d5921732b16aa582cae75576a0f688533f88f50a12\
				593b6596e3d456638ac43b0559462584804a6cb5",
				Coverage::Target,
			),
			of_the_primary_block_and_the_security_header => (
				"810101018202820a0082820106820305818182015830bcb80209a2f338c119fb363c800e37fa940299e255adeff9a8de1c35\
				aba895084b92ca84c79c5aef9ff3e254374028dc",
				Coverage::Target,
			),
			of_both_block_headers => (
				"810101018202820a00828201068203068181820158308bf9664978a59288d944d6707b0dddfb0628f5ff4a5311904b1530b9\
				7ba256ba376a56c12c48eaaf0ed6f33a8fc14509",
				Coverage::Target,
			),
			of_each_part => (
				"810101018202820a00828201068203078181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e0125182783b2\
				9e401330840b4f10b1fc27ffb00e7d40b4d28c96",
				Coverage::Bundle,
			),
			of_each_part_and_of_no_meaning => (
				"810101018202820a0082820106820319ffff8181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e01251827\
				83b29e401330840b4f10b1fc27ffb00e7d40b4d28c96",
				Coverage::Bundle,
			),
			of_each_part_and_with_no_parameters => (
				"810101008202820a008181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e0125182783b29e401330840b4f\
				10b1fc27ffb00e7d40b4d28c96",
				Coverage::Bundle,
			),
		}
	}

	// The signed input of a primary block has the flags, and not the parts that
	// the first two of them name.
	tb_cases! {
		async fn a_tag_on_the_primary_block_needs_a_binding_flag((data, coverage): (&'static str, Coverage)) {
			assert_eq!(check(data, PAYLOAD).await, Ok(coverage));
		}
		cases {
			and_has_no_flag => (
				"810001018202820a00828201068203008181820158305eff65a073ff1ed27c32e5337cd703b04836730281f78a0c50ae7f1f\
				68f799fe4bec44cb53e69c22e0c6af1fc1eac571",
				Coverage::Target,
			),
			and_has_the_flag_of_the_primary_block => (
				"810001018202820a0082820106820301818182015830bdecd7c62bd23b48fde8ab8a0a3a6cc1bbe5c6b8168a0f8504bd932f\
				b87c5eff8507b3712ae6c0378b4edbc2640900bc",
				Coverage::Bundle,
			),
			and_has_the_flag_of_the_target_header => (
				"810001018202820a0082820106820302818182015830dcd5b4d13159b012cd733f9697a388383384166a58d467984470fb5c\
				a08edcdf014054d5290303d9b8d665fca3f0f084",
				Coverage::Bundle,
			),
			and_has_the_flag_of_the_security_header_alone => (
				"810001018202820a00828201068203048181820158302d5aa607752b354e38fbaeb290f8e8a17808b75b9c01e8f2fbd91b91\
				2b261a085f862e3f629a62cab34a76cf122aeed0",
				Coverage::Target,
			),
			and_has_each_flag => (
				"810001018202820a008282010682030781818201583081e71cb172978a9d862c3f6d8bd5e9f88eecce506485100bfda69ae7\
				8fedbdb8dc35910d863e3fb9a04a60f117f76417",
				Coverage::Bundle,
			),
		}
	}

	/// An operation over a payload block with the block flag 0x01.
	const OVER_FLAG_1: &str = "810101018202820a0082820106820307818182015830b48db93ca3cd6d5068f3089c1412516737ea2dc1\
		2ffc1c16e2487abf5c5b7193bd158dd7a06e2396265129525f886bd1";

	/// An operation over a payload block with each block flag of a known
	/// meaning.
	const OVER_EACH_FLAG: &str = "810101018202820a008282010682030781818201583098e48c028b6fe0e4b9b27c68fff87f014b1053\
		c4d9410f9b8ccf35af95cc15e39a4a0ff2a779a6a7e1c961a93f8de6be";

	tb_cases! {
		async fn a_covered_header_holds_the_flags_of_a_known_meaning(
			(data, flags, checked): (&'static str, u64, Result<Coverage, SecurityRefusal>)
		) {
			assert_eq!(check(data, RawBlock { flags, ..PAYLOAD }).await, checked);
		}
		cases {
			with_flags_of_no_meaning => (OVER_FLAG_1, 0x109, Ok(Coverage::Bundle)),
			with_another_flag => (OVER_FLAG_1, 0x03, Err(SecurityRefusal::FailedCheck)),
			with_each_flag => (OVER_EACH_FLAG, 0x11f, Ok(Coverage::Bundle)),
		}
	}

	tb_cases! {
		async fn an_operation_outside_the_context_is_refused(data: &'static str) {
			assert_eq!(check(data, PAYLOAD).await, Err(SecurityRefusal::InvalidOperation));
		}
		cases {
			with_an_unknown_variant => "810101018202820a00818201088181820141ff",
			with_a_variant_that_is_no_number => "810101018202820a0081820141068181820141ff",
			with_a_variant_twice => "810101018202820a00828201068201068181820141ff",
			with_a_wrapped_key_that_is_no_byte_string => "810101018202820a00818202068181820141ff",
			with_a_wrapped_key_twice => "810101018202820a0082820241ff820241ff8181820141ff",
			with_a_wrapped_key_of_one_octet => "810101018202820a0081820241ff8181820141ff",
			with_scope_flags_twice => "810101018202820a00828203078203078181820141ff",
			with_scope_flags_past_16_bits => "810101018202820a008182031a000100078181820141ff",
			with_scope_flags_that_are_no_number => "810101018202820a0081820341078181820141ff",
			with_an_unknown_parameter => "810101018202820a00818204078181820141ff",
			with_no_result => "810101008202820a008180",
			with_a_result_twice => "810101008202820a008182820141ff820141ff",
			with_an_unknown_result => "810101008202820a008181820241ff",
			with_a_result_that_is_no_byte_string => "810101008202820a0081818201182a",
		}
	}

	// The key of the node has 48 octets, and it wraps nothing. Each tag matches
	// under that key, so the kind of key alone refuses the operation.
	tb_cases! {
		async fn an_operation_for_another_key_is_no_match(data: &'static str) {
			assert_eq!(check(data, PAYLOAD).await, Err(SecurityRefusal::FailedCheck));
		}
		cases {
			of_another_length => {
				"810101018202820a00828201058203078181820158200222592dfc25b6ee667ddfd4033676a115aa750f77ca93c52ca5a26d\
				e59cdd33"
			},
			that_wraps => {
				"810101018202820a0083820106820258380000000000000000000000000000000000000000000000000000000000000000000000\
				0000000000000000000000000000000000000000008203078181820158305d16ee36ff9bab3670205f8441fc7cdad69428a8\
				fd3e0125182783b29e401330840b4f10b1fc27ffb00e7d40b4d28c96"
			},
		}
	}

	// A tag of another length is no match, also when it starts as the whole tag
	// does.
	tb_cases! {
		async fn a_tag_of_another_length_is_no_match(data: &'static str) {
			assert_eq!(check(data, PAYLOAD).await, Err(SecurityRefusal::FailedCheck));
		}
		cases {
			of_no_octets => "810101008202820a008181820140",
			of_the_first_octets => "810101008202820a0081818201505d16ee36ff9bab3670205f8441fc7cda",
			of_one_octet_more => "810101008202820a008181820158315d16ee36ff9bab3670205f8441fc7cdad69428a8fd3e0125182783b29e401330840b4f10b1fc27ffb00e7d40b4d28c9600",
		}
	}

	#[test]
	fn the_debug_text_shows_no_key() {
		let context = BibHmacSha2::new(Arc::new(KeyRing::default()));
		assert_eq!(format!("{context:?}"), "BibHmacSha2 { .. }");
	}
}
