//! Bundle Protocol Security (BPSec), which signs and encrypts the blocks of a
//! [`Bundle`].
//!
//! The codec reads the security blocks of each bundle, and holds the rules that
//! join them. The feature `bpsec` adds the part that proves them, in the order
//! in which a bundle meets it:
//!
//! 1. [`BundleBuilder::with_integrity`] and
//!    [`BundleBuilder::with_confidentiality`] protect the payload at its source.
//!    [`BundleBuilder::with_frame`] signs a frame and its bundle at once, and
//!    can encrypt the frame in the same build.
//! 2. [`Bundle::admit`] holds a bundle on its way to the [`SecurityPolicy`] of a relay or a store.
//! 3. [`Bundle::open`] decrypts the bundle at its destination, and holds it to the [`SecurityPolicy`] there.
//!
//! [`Bundle::with_integrity`] and [`Bundle::with_confidentiality`] protect the
//! bundle of another node, as a gateway does.
//!
//! # Async calls
//!
//! A key can stay in a hardware module or behind a service, so each call that
//! can use a key is async. The cipher runs on the task of the caller. Each call
//! owns its bundle, so a call that is dropped before its end drops the bundle.
//!
//! # Guarantees
//!
//! - An [`Admitted`] bundle met each demand of its policy, and an opening holds
//!   it to each demand of the policy that it takes.
//! - A verified operation comes from a node that holds the key of its source.
//! - A frame of [`SourceCheck::Frame`] comes from a node whose certificate names the bundle source.
//! - [`BcbAesGcm`] encrypts under a fresh key and a fresh initialization vector for each operation.
//!
//! The second and the last hold for the contexts of this module, and another
//! context keeps the rules of [`IntegrityContext`] and
//! [`ConfidentialityContext`].
//!
//! # What an admitted bundle does not prove
//!
//! An extension block is a claim until a verified operation covers it, which
//! [`Admitted::meets`] tells. A previous node stays a claim, and so do a hop
//! count and an age in the clear, because each hop changes them.
//!
//! A second copy of a bundle passes the same checks, so a node keeps the
//! [`BundleId`](crate::bundle::BundleId) of each bundle that it accepts until
//! the bundle expires. The expiry needs a creation time and an accurate clock,
//! because an attacker can reset an age.
//!
//! # Sources
//!
//! - RFC 9172, Bundle Protocol Security: <https://datatracker.ietf.org/doc/html/rfc9172>
//! - RFC 9173, Default Security Contexts for BPSec: <https://datatracker.ietf.org/doc/html/rfc9173>
//! - RFC 9174, the name of a node in a certificate: <https://datatracker.ietf.org/doc/html/rfc9174>
//!
//! [`BundleBuilder::with_confidentiality`]: crate::bundle::BundleBuilder::with_confidentiality
//! [`BundleBuilder::with_frame`]: crate::bundle::BundleBuilder::with_frame
//! [`BundleBuilder::with_integrity`]: crate::bundle::BundleBuilder::with_integrity
//! [`Bundle`]: crate::bundle::Bundle
//! [`Bundle::admit`]: crate::bundle::Bundle::admit
//! [`Bundle::open`]: crate::bundle::Bundle::open
//! [`Bundle::with_confidentiality`]: crate::bundle::Bundle::with_confidentiality
//! [`Bundle::with_integrity`]: crate::bundle::Bundle::with_integrity

#[cfg(feature = "bpsec")]
mod admission;
#[cfg(feature = "bpsec")]
mod context;
#[cfg(all(test, feature = "bpsec"))]
mod fixtures;
#[cfg(feature = "bpsec")]
mod gcm;
#[cfg(feature = "bpsec")]
mod hmac;
#[cfg(feature = "bpsec")]
mod keys;
mod operation;
#[cfg(feature = "bpsec")]
mod policy;
#[cfg(feature = "bpsec")]
mod protect;
#[cfg(feature = "bpsec")]
mod refusal;
mod rules;
#[cfg(feature = "bpsec")]
mod scope_flags;
#[cfg(all(feature = "bpsec", feature = "signature"))]
mod source;

pub use operation::{ContextId, SecurityOperation, SecurityService, SecurityValue};

#[cfg(feature = "bpsec")]
pub use admission::{Admitted, RefusedBundle, VerifiedOperation};
#[cfg(feature = "bpsec")]
pub use context::{ConfidentialityContext, Coverage, IntegrityContext, Protection, SecurityScope};
#[cfg(feature = "bpsec")]
pub use gcm::BcbAesGcm;
#[cfg(feature = "bpsec")]
pub use hmac::BibHmacSha2;
#[cfg(feature = "bpsec")]
pub use keys::{ConfidentialityKey, ContextKeys, Destinations, IntegrityKey, KeyRing};
#[cfg(feature = "bpsec")]
pub use policy::{Arrival, Demand, RulePolicy, SecurityPolicy};
#[cfg(all(feature = "bpsec", feature = "builder", feature = "signature"))]
pub use protect::FrameBundleBuilder;
#[cfg(feature = "bpsec")]
pub use protect::ProtectedBundleBuilder;
#[cfg(feature = "bpsec")]
pub use refusal::SecurityRefusal;
#[cfg(all(feature = "bpsec", feature = "signature"))]
pub use source::SourceCheck;

pub(super) use operation::SecurityBody;
pub(super) use rules::Targets;
