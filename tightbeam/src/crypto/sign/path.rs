//! The certification path a signer presents in the `certificates` of a
//! `SignedData` (RFC 5652 §5.1).
//!
//! A handshake reply, and the client Finished of a mutual client, carry the
//! signing certificate and the issuers above it, so a peer whose store holds
//! the trust anchor alone can build the path. [`PresentedCertificates`] is
//! what a signing identity presents.
//!
//! # The walk
//!
//! The set is unordered, so [`PresentedPath`] builds the path once by name,
//! from the certificate the signer's `sid` names:
//!
//! 1. The set holds at most [`MAX_PRESENTED_PATH`] certificates.
//! 2. Each step takes the one certificate whose subject is the issuer of the
//!    one below it (RFC 5280 §6.1.3(a)(4)).
//! 3. A self-issued certificate, or an issuer that the set does not hold, ends the path.
//!
//! The walk refuses an issuer that two certificates of the set carry as
//! subject, and a path that returns to a certificate it holds. The store then
//! validates the path to one of its trust anchors (RFC 5280 §6.1). A signing
//! identity holds only a chain that the walk takes whole.

use core::iter;

#[cfg(not(feature = "std"))]
use alloc::{borrow::ToOwned, string::ToString, sync::Arc, vec::Vec};
#[cfg(feature = "std")]
use std::sync::Arc;

use crate::asn1::admission::DerAdmission;
use crate::cms::cert::CertificateChoices;
use crate::cms::signed_data::CertificateSet;
use crate::constants::MAX_PRESENTED_PATH;
use crate::crypto::sign::SignerError;
use crate::crypto::x509::error::CertificateValidationError;
use crate::der::asn1::{ContextSpecificRef, SetOfVec};
use crate::der::{Encode, TagMode, TagNumber};
use crate::frame::CERTIFICATES_TAG;
use crate::x509::name::Name;
use crate::x509::Certificate;

/// The certification path of a signing certificate as a `SignedData`
/// presents it: the certificate the signer's `sid` names, and each issuer
/// above it that the set holds.
///
/// The HPKE trust names it as what a reply presents, so it is `pub` in a
/// private module. Its fields and its constructors stay in the crate.
pub struct PresentedPath {
	/// The certificate the signer's `sid` names.
	leaf: Certificate,
	/// The issuers above the leaf that the set holds.
	issuers: PresentedIssuers,
}

/// The issuers above a signing certificate that its `SignedData` holds, the
/// top first, so each issues the one after it and the last issues the leaf.
///
/// A trust that holds a store validates them with the leaf, through the
/// `verify_presented` of a [`CertificateTrust`] or the `evaluate_presented`
/// of a [`CertificateValidation`].
///
/// [`CertificateTrust`]: crate::crypto::x509::store::CertificateTrust
/// [`CertificateValidation`]: crate::crypto::x509::policy::CertificateValidation
pub(crate) struct PresentedIssuers(Vec<Certificate>);

/// The names of a certificate that the walk of [`PresentedPath`] reads.
trait CertificateNames {
	/// The type of a name, which the walk compares for equality.
	type Name: PartialEq;

	/// The name that the certificate carries as subject.
	fn subject(&self) -> &Self::Name;

	/// The name that the certificate carries as issuer.
	fn issuer(&self) -> &Self::Name;
}

impl CertificateNames for Certificate {
	type Name = Name;

	fn subject(&self) -> &Name {
		&self.tbs_certificate.subject
	}

	fn issuer(&self) -> &Name {
		&self.tbs_certificate.issuer
	}
}

/// A refusal of the walk of [`PresentedPath`], which names the issuer that
/// the walk refuses.
#[derive(Debug)]
enum OrderRefusal<'n, N> {
	/// Two certificates of the set carry the name as subject.
	AmbiguousIssuer(&'n N),
	/// The name is the subject of the leaf, or of a certificate that the walk
	/// has taken.
	PathCycle(&'n N),
}

impl From<OrderRefusal<'_, Name>> for CertificateValidationError {
	fn from(refusal: OrderRefusal<'_, Name>) -> Self {
		match refusal {
			OrderRefusal::AmbiguousIssuer(issuer) => Self::AmbiguousIssuer { issuer: issuer.to_string() },
			OrderRefusal::PathCycle(issuer) => Self::PathCycle { issuer: issuer.to_string() },
		}
	}
}

impl PresentedPath {
	/// Refuse a set of `presented` certificates past [`MAX_PRESENTED_PATH`].
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::PathLenExceeded`] -- the set holds more
	///   than [`MAX_PRESENTED_PATH`] certificates.
	pub(crate) fn bound(presented: usize) -> Result<(), CertificateValidationError> {
		if presented > MAX_PRESENTED_PATH {
			return Err(CertificateValidationError::PathLenExceeded);
		}

		Ok(())
	}

	/// The path of `leaf` among `held`, the other certificates of its set.
	///
	/// A certificate of `held` off the path stays out of it, so a validator
	/// reads the path alone.
	///
	/// # Errors
	///
	/// - [`CertificateValidationError::PathLenExceeded`] -- the set holds more
	///   than [`MAX_PRESENTED_PATH`] certificates.
	/// - [`CertificateValidationError::AmbiguousIssuer`] -- two certificates of
	///   `held` carry as subject the name of one issuer.
	/// - [`CertificateValidationError::PathCycle`] -- the walk returns to a certificate of the path.
	pub(crate) fn walk(leaf: Certificate, held: Vec<Certificate>) -> Result<Self, CertificateValidationError> {
		Self::bound(held.len().saturating_add(1))?;
		let order = Self::issuer_order(&leaf, &held)?;

		// Each issuer moves out of the set by its position, top first.
		let mut held: Vec<Option<Certificate>> = held.into_iter().map(Some).collect();
		let take = |position: &usize| held.get_mut(*position).and_then(Option::take);
		let taken = order.iter().rev().filter_map(take);
		let issuers = PresentedIssuers(taken.collect());
		Ok(Self { leaf, issuers })
	}

	/// The positions in `held` of the issuers above `leaf`, the nearest
	/// first.
	///
	/// Each step takes the certificate of `held` whose subject is the issuer
	/// of the one below it. The walk ends at a self-issued certificate, or at
	/// an issuer that `held` does not hold. Each step takes a certificate the
	/// walk has not taken, so the walk ends within `held.len()` steps.
	///
	/// # Errors
	///
	/// - [`OrderRefusal::AmbiguousIssuer`] -- two certificates of `held` carry
	///   as subject the name of one issuer.
	/// - [`OrderRefusal::PathCycle`] -- the walk returns to a certificate of the path.
	fn issuer_order<'c, C: CertificateNames>(
		leaf: &'c C,
		held: &'c [C],
	) -> Result<Vec<usize>, OrderRefusal<'c, C::Name>> {
		let mut order: Vec<usize> = Vec::new();
		let mut current = leaf;
		while current.issuer() != current.subject() {
			let issuer = current.issuer();
			let names_issuer = |(_, held): &(usize, &C)| held.subject() == issuer;
			let mut named = held.iter().enumerate().filter(names_issuer);
			let Some((position, next)) = named.next() else {
				break;
			};

			if named.next().is_some() {
				return Err(OrderRefusal::AmbiguousIssuer(issuer));
			}
			if order.contains(&position) || leaf.subject() == issuer {
				return Err(OrderRefusal::PathCycle(issuer));
			}

			order.push(position);
			current = next;
		}

		Ok(order)
	}

	/// The leaf, and the issuers the set holds above it.
	pub(crate) fn into_parts(self) -> (Certificate, PresentedIssuers) {
		(self.leaf, self.issuers)
	}
}

impl PresentedIssuers {
	/// The issuers, top first, the order that
	/// [`CertificateTrust::verify_presented`] reads.
	///
	/// [`CertificateTrust::verify_presented`]: crate::crypto::x509::store::CertificateTrust::verify_presented
	pub(crate) fn as_slice(&self) -> &[Certificate] {
		&self.0
	}
}

/// The `certificates` field a signing identity presents in a `SignedData`:
/// its signing certificate and each issuer it presents, encoded once.
///
/// [`Self::chain`] is its one constructor, and it holds a chain that the walk
/// of [`PresentedPath`] takes whole, so every reader rebuilds the path the
/// identity presents.
#[derive(Clone, Debug)]
pub(crate) struct PresentedCertificates {
	/// The set the signer writes into `certificates`.
	set: Arc<CertificateSet>,
	/// The DER of the `[0] IMPLICIT` field that holds the set, which a
	/// handshake transcript binds as it is sent.
	field: Arc<[u8]>,
}

impl PresentedCertificates {
	/// The field of `leaf` and `issuers`, in which each certificate names the
	/// next one as its issuer.
	///
	/// A self-issued certificate ends the walk of a reader, so it ends the
	/// chain too, and the walk then takes the whole chain.
	///
	/// # Errors
	///
	/// - [`SignerError::Certificate`] -- a certificate does not name the next
	///   one as its issuer, a self-issued certificate sits below another, the
	///   chain repeats a subject or returns to a certificate it holds, or it
	///   holds more than [`MAX_PRESENTED_PATH`] certificates.
	/// - [`SignerError::Encoding`] -- the set or the field fails to encode.
	pub(crate) fn chain(leaf: &Certificate, issuers: &[Arc<Certificate>]) -> Result<Self, SignerError> {
		// 1. Each certificate names the next one as its issuer, and a
		//    self-issued one, which is its own issuer, is the last.
		let lower = iter::once(leaf).chain(issuers.iter().map(AsRef::as_ref));
		for (lower, upper) in lower.zip(issuers.iter()) {
			let issuer = &lower.tbs_certificate.issuer;
			if *issuer != upper.tbs_certificate.subject {
				let subject = upper.tbs_certificate.subject.to_string();
				return Err(CertificateValidationError::InvalidChain { issuer: issuer.to_string(), subject }.into());
			}
			if *issuer == lower.tbs_certificate.subject {
				let subject = lower.tbs_certificate.subject.to_string();
				return Err(CertificateValidationError::SelfIssuedBelowIssuer { subject }.into());
			}
		}

		// 2. A reader walks the set back to this chain, within the cap, and
		//    the walk hands each certificate back to the set.
		let held = issuers.iter().map(|issuer| Certificate::clone(issuer)).collect();
		let (leaf, issuers) = PresentedPath::walk(leaf.to_owned(), held)?.into_parts();

		// 3. Encode the set, and the field that holds it, once, with its
		//    choices in DER order (X.690 § 11.6), as a `Signed` encode of a
		//    `SignedData` of the set sends them.
		let presented = iter::once(leaf).chain(issuers.0);
		let choices: Vec<CertificateChoices> = presented.map(CertificateChoices::Certificate).collect();
		let set = SetOfVec::try_from(choices)?;
		let field = ContextSpecificRef { tag_number: TagNumber::N0, tag_mode: TagMode::Implicit, value: &set };
		let mut field = field.to_der()?;
		DerAdmission::arrange_fields(&mut field, &[CERTIFICATES_TAG])?;
		Ok(Self { set: Arc::new(CertificateSet(set)), field: Arc::from(field) })
	}

	/// The set the signer writes into `certificates`, as a copy a
	/// `SignedData` owns.
	pub(crate) fn set(&self) -> CertificateSet {
		CertificateSet::clone(&self.set)
	}

	/// The DER of the `certificates` field, which a handshake transcript
	/// binds as it is sent.
	pub(crate) fn field(&self) -> &[u8] {
		&self.field
	}
}

/// Code proofs of the walk of [`PresentedPath`], which `cargo kani` runs over
/// every leaf and every set of up to 3 certificates of drawn names.
#[cfg(kani)]
mod proofs {
	use super::*;

	/// The most certificates of a set that the proofs draw.
	const HELD: usize = 3;

	/// The number of names that a drawn certificate can carry.
	const NAMES: u8 = 4;

	/// A certificate whose names the proofs draw.
	#[derive(Clone, Copy)]
	struct Drawn {
		/// The name that the certificate carries as subject.
		subject: u8,
		/// The name that the certificate carries as issuer.
		issuer: u8,
	}

	impl CertificateNames for Drawn {
		type Name = u8;

		fn subject(&self) -> &u8 {
			&self.subject
		}

		fn issuer(&self) -> &u8 {
			&self.issuer
		}
	}

	/// A walk that orders the issuers of a leaf among a set.
	type Walk = for<'c> fn(&'c Drawn, &'c [Drawn]) -> Result<Vec<usize>, OrderRefusal<'c, u8>>;

	/// A certificate whose subject and issuer are each a name below [`NAMES`].
	fn any_drawn() -> Drawn {
		let subject = kani::any_where(|name: &u8| *name < NAMES);
		let issuer = kani::any_where(|name: &u8| *name < NAMES);
		Drawn { subject, issuer }
	}

	/// The number of certificates of `held` that carry `name` as subject.
	fn carrying(held: &[Drawn], name: u8) -> usize {
		held.iter().filter(|cert| cert.subject == name).count()
	}

	/// Whether `name` lies on a ring of `held`, in which each certificate is
	/// the one carrier of the issuer of the one before it, and none is
	/// self-issued.
	fn on_a_ring(held: &[Drawn], name: u8) -> bool {
		let mut at = name;
		for _ in 0..held.len() {
			let Some(carrier) = held.iter().find(|cert| cert.subject == at) else {
				return false;
			};
			if carrying(held, at) != 1 || carrier.issuer == carrier.subject {
				return false;
			}

			at = carrier.issuer;
			if at == name {
				return true;
			}
		}

		false
	}

	/// Asserts that `walk` holds this rule over a drawn leaf and set:
	///
	/// - Each step of an accepted walk takes the one certificate whose subject
	///   is the issuer of the one below it.
	/// - No step returns to the subject of the leaf.
	/// - An accepted walk ends at a self-issued certificate, or at an issuer that the set does not hold.
	/// - An ambiguous refusal names an issuer that two certificates carry.
	/// - A cycle refusal names an issuer that one certificate carries, and that
	///   is the subject of the leaf or lies on a ring.
	///
	/// [`the_walk_takes_each_chain_that_the_rule_admits`] proves the converse,
	/// so the walk refuses only a set that holds no such chain.
	fn the_walk_takes_the_one_chain_of_names(walk: Walk) {
		let leaf = any_drawn();
		let drawn = [any_drawn(), any_drawn(), any_drawn()];
		let len = kani::any_where(|len: &usize| *len <= HELD);
		let held = &drawn[..len];

		match walk(&leaf, held) {
			Ok(order) => {
				let mut below = leaf;
				for position in order.iter() {
					let next = held[*position];
					assert!(next.subject == below.issuer);
					assert!(carrying(held, below.issuer) == 1);
					assert!(below.issuer != leaf.subject);
					below = next;
				}

				kani::cover!(order.len() == HELD, "a walk that takes the whole set");
				kani::cover!(
					below.issuer == below.subject && !order.is_empty(),
					"a walk to a self-issued issuer"
				);
				kani::cover!(below.issuer != below.subject, "a walk to an issuer that the set does not hold");

				assert!(below.issuer == below.subject || carrying(held, below.issuer) == 0);
			}
			Err(OrderRefusal::AmbiguousIssuer(issuer)) => {
				kani::cover!(true, "an ambiguous issuer");
				assert!(carrying(held, *issuer) >= 2);
			}
			Err(OrderRefusal::PathCycle(issuer)) => {
				kani::cover!(*issuer == leaf.subject, "a walk back to the leaf");
				kani::cover!(*issuer != leaf.subject, "a walk around a ring");
				assert!(carrying(held, *issuer) == 1);
				assert!(*issuer == leaf.subject || on_a_ring(held, *issuer));
			}
		}
	}

	/// The walk of [`PresentedPath`] holds the rule of
	/// [`the_walk_takes_the_one_chain_of_names`].
	#[kani::proof]
	#[kani::unwind(5)]
	fn an_accepted_walk_is_the_one_chain_of_names() {
		the_walk_takes_the_one_chain_of_names(PresentedPath::issuer_order::<Drawn>);
	}

	/// The control: a walk that looks for a second certificate of a name at its
	/// first step alone breaks the rule.
	#[kani::proof]
	#[kani::unwind(5)]
	#[kani::should_panic]
	fn a_walk_that_takes_the_first_issuer_breaks_the_rule() {
		the_walk_takes_the_one_chain_of_names(|leaf, held| {
			let mut order: Vec<usize> = Vec::new();
			let mut current = leaf;
			while current.issuer != current.subject {
				let issuer = &current.issuer;
				if order.is_empty() && carrying(held, *issuer) >= 2 {
					return Err(OrderRefusal::AmbiguousIssuer(issuer));
				}

				let Some(position) = held.iter().position(|cert| cert.subject == *issuer) else {
					break;
				};
				if order.contains(&position) || leaf.subject == *issuer {
					return Err(OrderRefusal::PathCycle(issuer));
				}

				order.push(position);
				current = &held[position];
			}

			Ok(order)
		});
	}

	/// The walk takes each chain that the rule admits. The proof draws a leaf,
	/// a set, and an order of the set, and keeps each draw in which the order
	/// is a chain of the rule of [`the_walk_takes_the_one_chain_of_names`].
	#[kani::proof]
	#[kani::unwind(5)]
	fn the_walk_takes_each_chain_that_the_rule_admits() {
		let leaf = any_drawn();
		let drawn = [any_drawn(), any_drawn(), any_drawn()];
		let len = kani::any_where(|len: &usize| *len <= HELD);
		let held = &drawn[..len];
		let depth = kani::any_where(|depth: &usize| *depth <= len);
		let order: [usize; HELD] = kani::any();

		// 1. Each step takes the one certificate whose subject is the issuer
		//    of the one below it, past no self-issued certificate and no
		//    subject of the leaf.
		let mut below = leaf;
		for at in 0..depth {
			kani::assume(order[at] < len);
			let next = held[order[at]];
			kani::assume(below.issuer != below.subject && below.issuer != leaf.subject);
			kani::assume(carrying(held, below.issuer) == 1 && next.subject == below.issuer);
			below = next;
		}

		// 2. The chain ends at a self-issued certificate, or at an issuer that the set does not hold.
		kani::assume(below.issuer == below.subject || carrying(held, below.issuer) == 0);

		let twins = held.iter().any(|cert| carrying(held, cert.subject) >= 2);
		kani::cover!(depth == HELD, "a chain of the whole set");
		kani::cover!(
			depth > 0 && below.issuer == below.subject,
			"a chain to a self-issued certificate"
		);
		kani::cover!(depth < len, "a chain beside a certificate off it");
		kani::cover!(
			depth == 0 && leaf.issuer == leaf.subject && carrying(held, leaf.subject) > 0,
			"a self-issued leaf beside a certificate of its subject"
		);
		kani::cover!(depth > 0 && twins, "a chain beside two certificates of one subject");

		// The proof compares each place alone, so it unwinds no `memcmp` of the
		// bytes.
		let walk = PresentedPath::issuer_order(&leaf, held);
		let taken = |walked: &[usize]| walked.len() == depth && (0..depth).all(|at| walked[at] == order[at]);
		assert!(walk.is_ok_and(|walked| taken(&walked)));
	}
}
