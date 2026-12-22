//! Security profile and transport negotiation for TightBeam handshakes.
//!
//! The offer and accept structures carry algorithm and mux capability as DER
//! values, so negotiation runs before any concrete crypto exists. The server
//! and client helpers derive clamped [`MuxSettings`], consult the optional
//! [`TransportAuthorizer`] hook, and hold each profile to the floor of a
//! [`ProfileStrengthPolicy`].

use core::marker::PhantomData;
use core::num::NonZeroU32;

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
#[cfg(all(not(feature = "std"), any(feature = "transport-cms", feature = "transport-hpke")))]
use alloc::sync::Arc;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(all(feature = "std", any(feature = "transport-cms", feature = "transport-hpke")))]
use std::sync::Arc;
#[cfg(feature = "std")]
use std::vec::Vec;

use crate::constants::{
	DEFAULT_MUX_CHUNK_SIZE, DEFAULT_MUX_CREDIT_UNIT, DEFAULT_MUX_STREAM_CREDIT, MAX_MUX_CHUNK_SIZE,
	MAX_MUX_SESSION_BUDGET, MAX_MUX_STREAM_CAP, MAX_MUX_STREAM_CREDIT, MIN_MUX_CHUNK_SIZE,
};
use crate::crypto::common::KeySizeUser;
use crate::crypto::exchange::KeyExchange;
use crate::crypto::hash::Digest;
use crate::crypto::profiles::{CryptoProvider, ProfileStrength, SecurityProfileDesc};
use crate::der::asn1::OctetString;
use crate::der::Error as DerDecodeError;
use crate::der::Sequence;
use crate::marker::{MaybeSend, MaybeSendFuture, MaybeSync};
use crate::transport::handshake::receipt::SessionReceipt;
use crate::x509::Certificate;
use crate::Beamable;
use crate::Errorizable;

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::crypto::profiles::ProfileStrengthPolicy;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::handshake::error::HandshakeError;
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
use crate::transport::handshake::HandshakeProvider;

/// Maximum number of profiles accepted in a [`SecurityOffer`].
///
/// The bound limits the pre-authentication O(offer x supported)
/// negotiation scan against offer-flood DoS (CWE-770).
pub const MAX_OFFER_PROFILES: usize = 32;

/// Client security-profile offer, encoded as DER.
///
/// The offer lists the algorithm combinations the client supports, most
/// preferred first. The server selects in *its* local order, so the peer
/// ordering carries no weight (CWE-757).
#[derive(Clone, Debug, Eq, PartialEq, Beamable, Sequence)]
pub struct SecurityOffer {
	/// Security profile descriptors in preference order, most preferred first.
	pub profiles: Vec<SecurityProfileDesc>,
}

impl SecurityOffer {
	/// Creates an offer from `profiles`, most preferred first.
	pub fn new(profiles: impl IntoIterator<Item = SecurityProfileDesc>) -> Self {
		let profiles: Vec<SecurityProfileDesc> = profiles.into_iter().collect();
		Self { profiles }
	}

	/// Creates a one-profile offer with the encoding of a singleton list.
	pub fn single(profile: SecurityProfileDesc) -> Self {
		Self { profiles: Vec::from([profile]) }
	}
}

/// Server security-profile accept, encoded as DER.
///
/// The accept carries the profile the server selected from the client's
/// [`SecurityOffer`] under its local preference and the floor of its
/// [`ProfileStrengthPolicy`].
#[derive(Clone, Debug, Eq, PartialEq, Beamable, Sequence)]
pub struct SecurityAccept {
	/// The security profile descriptor the server selected.
	pub profile: SecurityProfileDesc,
}

impl SecurityAccept {
	/// Creates an accept for the profile the server selected from the peer
	/// offer.
	pub fn new(profile: SecurityProfileDesc) -> Self {
		Self { profile }
	}
}

/// Per-direction session budgets, in credits.
///
/// A credit is the abstract TightBeam volume unit. A data chunk debits
/// `ceil(payload_len / credit_unit)` credits from its sender's direction.
///
/// # Lifetime
///
/// The budgets are fixed per key epoch and only shrink inside an epoch. The
/// application assigns the value of a credit (free, fiat, or other).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Beamable, Sequence)]
pub struct MuxBudgets {
	/// Credits spendable on client-to-server data chunks.
	pub client_to_server: u64,
	/// Credits spendable on server-to-client data chunks.
	pub server_to_client: u64,
}

impl MuxBudgets {
	/// Returns the componentwise minimum, which is the grant a server derives
	/// from a request under its local ceiling.
	pub fn min(self, ceiling: MuxBudgets) -> MuxBudgets {
		MuxBudgets {
			client_to_server: self.client_to_server.min(ceiling.client_to_server),
			server_to_client: self.server_to_client.min(ceiling.server_to_client),
		}
	}

	/// Clamp both directions to [`MAX_MUX_SESSION_BUDGET`] (CWE-770).
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn clamped(self) -> MuxBudgets {
		MuxBudgets {
			client_to_server: self.client_to_server.min(MAX_MUX_SESSION_BUDGET),
			server_to_client: self.server_to_client.min(MAX_MUX_SESSION_BUDGET),
		}
	}
}

/// Client transport capability offer for multiplexing.
///
/// The handshake transcript binds this offer with the client's opening
/// message.
///
/// # Directionality
///
/// Each field advertises what the *sender of this struct* will receive: the
/// peer-initiated stream cap, the inbound chunk size, and the inbound stream
/// credit. The [`requested_budgets`](Self::requested_budgets) and
/// [`authorization`](Self::authorization) fields travel from client to server
/// only.
///
/// # Sources
///
/// - RFC 9113 § 5.1.2, stream concurrency: <https://datatracker.ietf.org/doc/html/rfc9113#section-5.1.2>
#[derive(Clone, Debug, Eq, PartialEq, Beamable, Sequence)]
pub struct TransportOffer {
	/// `true` when the sender supports stream multiplexing.
	pub mux: bool,
	/// Maximum concurrent streams the peer may initiate toward the sender.
	pub max_peer_initiated_streams: u32,
	/// Largest inbound chunk payload the sender of this struct accepts.
	///
	/// The receiver clamps it to `MIN_MUX_CHUNK_SIZE..=MAX_MUX_CHUNK_SIZE`.
	/// Chunking is always on, so every value, zero included, clamps into that
	/// range.
	pub chunk_payload_size: u32,
	/// Bytes per session-budget credit that the client proposes. The value in
	/// the [`TransportAccept`] wins.
	pub credit_unit: u32,
	/// Initial per-stream chunk allowance the sender of this struct grants to
	/// inbound streams, clamped to [`MAX_MUX_STREAM_CREDIT`].
	pub initial_stream_credit: u64,
	/// Per-direction session budgets the client requests. `None` requests an
	/// unmetered session with flow control only.
	#[asn1(optional = "true")]
	pub requested_budgets: Option<MuxBudgets>,
	/// Opaque settlement token that the transcript binds and the server's
	/// [`TransportAuthorizer`] consumes.
	///
	/// It travels in the cleartext opening of the client, so it is public data
	/// and never a secret. A replay of it by another client is the
	/// application's to refuse in [`TransportAuthorizer::settle`], which
	/// receives the certificate of the client that spends it (CWE-294).
	#[asn1(optional = "true")]
	pub authorization: Option<OctetString>,
}

impl TransportOffer {
	/// Create a multiplexing offer that advertises a peer-initiated cap of
	/// `max_peer_initiated_streams`, with default chunking, credit, and
	/// unmetered budget settings.
	pub fn mux(max_peer_initiated_streams: u32) -> Self {
		Self {
			mux: true,
			max_peer_initiated_streams,
			chunk_payload_size: DEFAULT_MUX_CHUNK_SIZE,
			credit_unit: DEFAULT_MUX_CREDIT_UNIT,
			initial_stream_credit: DEFAULT_MUX_STREAM_CREDIT,
			requested_budgets: None,
			authorization: None,
		}
	}

	/// Request per-direction budgets for the session.
	#[must_use]
	pub fn with_budgets(mut self, budgets: MuxBudgets) -> Self {
		self.requested_budgets = Some(budgets);
		self
	}

	/// Attach an opaque settlement token for the server's authorizer.
	#[must_use]
	pub fn with_authorization(mut self, token: OctetString) -> Self {
		self.authorization = Some(token);
		self
	}

	/// Advertise the inbound chunk payload ceiling in the offer.
	#[must_use]
	pub fn with_chunk_payload_size(mut self, size: u32) -> Self {
		self.chunk_payload_size = size;
		self
	}

	/// Propose the bytes-per-credit unit. The value in the accept wins.
	#[must_use]
	pub fn with_credit_unit(mut self, unit: u32) -> Self {
		self.credit_unit = unit;
		self
	}

	/// Advertise the initial per-stream chunk allowance granted inbound.
	#[must_use]
	pub fn with_initial_stream_credit(mut self, credit: u64) -> Self {
		self.initial_stream_credit = credit;
		self
	}

	/// Returns the budgets that a server grants for this offer under `bound`,
	/// which is its local ceiling or the grant of its authorizer. The grant is
	/// the componentwise minimum of the request and `bound`, clamped to
	/// [`MAX_MUX_SESSION_BUDGET`]. Without both a request and a bound, the
	/// server grants none.
	///
	/// - The grant clamps before the accept carries it, so the accept equals
	///   what the transport enforces and what the session receipt attests
	///   (SSOT, CWE-770).
	/// - The minimum with the request binds the client's countersignature to figures it asked for.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	fn grant_within(&self, bound: Option<MuxBudgets>) -> Option<MuxBudgets> {
		match (self.requested_budgets, bound) {
			(Some(requested), Some(bound)) => Some(requested.min(bound).clamped()),
			_ => None,
		}
	}
}

/// Server transport capability accept for multiplexing.
///
/// The handshake transcript binds this accept with the server's response.
/// It has the directional shape of [`TransportOffer`], so the server
/// advertises what it will *receive*. The accept also sets the terms for
/// both directions in [`credit_unit`](Self::credit_unit) and
/// [`granted_budgets`](Self::granted_budgets).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Beamable, Sequence)]
pub struct TransportAccept {
	/// `true` when the sender supports stream multiplexing.
	pub mux: bool,
	/// Maximum concurrent streams the peer may initiate toward the sender.
	pub max_peer_initiated_streams: u32,
	/// Largest inbound chunk payload the server accepts.
	pub chunk_payload_size: u32,
	/// Bytes per session-budget credit. This value wins for both
	/// directions.
	pub credit_unit: u32,
	/// Initial per-stream chunk allowance the server grants to inbound
	/// streams.
	pub initial_stream_credit: u64,
	/// Per-direction budgets granted for the epoch. `None` means the session
	/// is unmetered.
	#[asn1(optional = "true")]
	pub granted_budgets: Option<MuxBudgets>,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl TransportAccept {
	/// Decides whether [`MuxSettings::for_client`] admits the grant of this
	/// accept against `offer`, the mux offer that the client sent.
	///
	/// The grant of a conforming server, [`TransportOffer::grant_within`],
	/// passes the first three checks.
	///
	/// # Errors
	///
	/// The first check that fails, in this order, names the refusal:
	///
	/// 1. [`GrantRefusal::Unsolicited`] -- the accept grants budgets the client never requested.
	/// 2. [`GrantRefusal::BeyondCap`] -- the grant exceeds [`MAX_MUX_SESSION_BUDGET`] in either direction.
	/// 3. [`GrantRefusal::BeyondRequest`] -- the grant exceeds the request in either direction.
	/// 4. [`GrantRefusal::Withheld`] -- the client requested budgets and the accept grants none.
	fn admit_grant(&self, offer: &TransportOffer) -> Result<(), GrantRefusal> {
		let granted = self.granted_budgets;
		let requested = offer.requested_budgets;
		if granted.is_some() && requested.is_none() {
			return Err(GrantRefusal::Unsolicited);
		}
		if granted.is_some_and(|granted| granted != granted.clamped()) {
			return Err(GrantRefusal::BeyondCap);
		}
		if let (Some(granted), Some(requested)) = (granted, requested) {
			if granted != granted.min(requested) {
				return Err(GrantRefusal::BeyondRequest);
			}
		}
		if granted.is_none() && requested.is_some() {
			return Err(GrantRefusal::Withheld);
		}

		Ok(())
	}
}

/// Negotiated multiplexing settings for one connection endpoint.
///
/// Both endpoints derive their settings from the same clamped offer and
/// accept.
///
/// # Directionality
///
/// Caps, chunk sizes, and stream credit are directional. Each endpoint
/// enforces what it advertised and respects what its peer advertised, so
/// the settings keep both values instead of a symmetric minimum.
///
/// # Clamps
///
/// The fields are private, and each constructor and setter clamps every term
/// it writes, so each value a reader takes is in its range (CWE-770).
///
/// # Sources
///
/// - RFC 9113 § 5.1.2, stream concurrency: <https://datatracker.ietf.org/doc/html/rfc9113#section-5.1.2>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MuxSettings {
	/// Maximum concurrent streams this endpoint may initiate, as the peer
	/// advertised.
	local_initiated_cap: u32,
	/// Maximum concurrent streams the peer may initiate, as this endpoint
	/// advertised.
	peer_initiated_cap: u32,
	/// Largest chunk payload this endpoint may send, from the receive size
	/// the peer advertised.
	send_chunk_size: u32,
	/// Largest inbound chunk payload this endpoint accepts, as it
	/// advertised.
	recv_chunk_size: u32,
	/// Bytes per session-budget credit in both directions, from the accept.
	credit_unit: NonZeroU32,
	/// Initial chunk allowance on each stream this endpoint initiates or
	/// answers toward the peer, as the peer advertised.
	initial_send_credit: u64,
	/// Initial chunk allowance this endpoint grants to each inbound stream,
	/// as it advertised.
	initial_recv_credit: u64,
	/// Credits spendable on outbound data this epoch. `None` means the
	/// session is unmetered.
	send_budget: Option<u64>,
	/// Credits the peer may spend on inbound data this epoch, enforced
	/// locally. `None` means the session is unmetered.
	recv_budget: Option<u64>,
}

impl MuxSettings {
	/// Creates settings with equal caps in both directions and default
	/// chunking and credit, for cleartext multiplexing links that skip the
	/// handshake negotiation.
	///
	/// # Budgets
	///
	/// The settings start unmetered. A cleartext link has no key epoch to
	/// renew, so a spent bound could never recover.
	///
	/// # Contract
	///
	/// Both endpoints MUST configure the same `cap`, or enforcement diverges.
	/// It clamps the cap to [`MAX_MUX_STREAM_CAP`].
	pub fn symmetric(cap: u32) -> Self {
		let cap = clamp_stream_cap(cap);
		Self {
			local_initiated_cap: cap,
			peer_initiated_cap: cap,
			send_chunk_size: DEFAULT_MUX_CHUNK_SIZE,
			recv_chunk_size: DEFAULT_MUX_CHUNK_SIZE,
			credit_unit: clamp_credit_unit(DEFAULT_MUX_CREDIT_UNIT),
			initial_send_credit: DEFAULT_MUX_STREAM_CREDIT,
			initial_recv_credit: DEFAULT_MUX_STREAM_CREDIT,
			send_budget: None,
			recv_budget: None,
		}
	}

	/// Sets the chunk payload size of both directions to `size`, clamped into
	/// `MIN_MUX_CHUNK_SIZE..=MAX_MUX_CHUNK_SIZE`, for a link that skips the
	/// handshake negotiation. Both endpoints MUST set the same size.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::MIN_MUX_CHUNK_SIZE;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// let settings = MuxSettings::symmetric(4).with_chunk_size(1);
	/// assert_eq!(settings.send_chunk_size(), MIN_MUX_CHUNK_SIZE);
	/// ```
	pub fn with_chunk_size(mut self, size: u32) -> Self {
		let size = clamp_chunk_size(size);
		self.send_chunk_size = size;
		self.recv_chunk_size = size;
		self
	}

	/// Sets the initial chunk allowance of each stream in both directions to
	/// `credit`, clamped into `1..=MAX_MUX_STREAM_CREDIT`, for a link that
	/// skips the handshake negotiation. Both endpoints MUST set the same
	/// allowance.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// let settings = MuxSettings::symmetric(4).with_initial_credit(0);
	/// assert_eq!(settings.initial_send_credit(), 1);
	/// ```
	pub fn with_initial_credit(mut self, credit: u64) -> Self {
		let credit = clamp_stream_credit(credit);
		self.initial_send_credit = credit;
		self.initial_recv_credit = credit;
		self
	}

	/// Sets the credits this endpoint may spend on outbound data this epoch
	/// to `budget`, clamped to [`MAX_MUX_SESSION_BUDGET`]. `None` leaves the
	/// session unmetered.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::MAX_MUX_SESSION_BUDGET;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// let settings = MuxSettings::symmetric(4).with_send_budget(Some(u64::MAX));
	/// assert_eq!(settings.send_budget(), Some(MAX_MUX_SESSION_BUDGET));
	/// ```
	pub fn with_send_budget(mut self, budget: Option<u64>) -> Self {
		self.send_budget = budget.map(|budget| budget.min(MAX_MUX_SESSION_BUDGET));
		self
	}

	/// Maximum concurrent streams this endpoint may initiate, as the peer
	/// advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).local_initiated_cap(), 4);
	/// ```
	pub const fn local_initiated_cap(&self) -> u32 {
		self.local_initiated_cap
	}

	/// Maximum concurrent streams the peer may initiate, as this endpoint
	/// advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).peer_initiated_cap(), 4);
	/// ```
	pub const fn peer_initiated_cap(&self) -> u32 {
		self.peer_initiated_cap
	}

	/// Largest chunk payload this endpoint may send, from the receive size
	/// the peer advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::DEFAULT_MUX_CHUNK_SIZE;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).send_chunk_size(), DEFAULT_MUX_CHUNK_SIZE);
	/// ```
	pub const fn send_chunk_size(&self) -> u32 {
		self.send_chunk_size
	}

	/// Largest inbound chunk payload this endpoint accepts, as it advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::DEFAULT_MUX_CHUNK_SIZE;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).recv_chunk_size(), DEFAULT_MUX_CHUNK_SIZE);
	/// ```
	pub const fn recv_chunk_size(&self) -> u32 {
		self.recv_chunk_size
	}

	/// Bytes per session-budget credit in both directions, from the accept.
	/// The unit is at least one byte, so the debit of a chunk always divides.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::DEFAULT_MUX_CREDIT_UNIT;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).credit_unit().get(), DEFAULT_MUX_CREDIT_UNIT);
	/// ```
	pub const fn credit_unit(&self) -> NonZeroU32 {
		self.credit_unit
	}

	/// Initial chunk allowance on each stream this endpoint initiates or
	/// answers toward the peer, as the peer advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::DEFAULT_MUX_STREAM_CREDIT;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).initial_send_credit(), DEFAULT_MUX_STREAM_CREDIT);
	/// ```
	pub const fn initial_send_credit(&self) -> u64 {
		self.initial_send_credit
	}

	/// Initial chunk allowance this endpoint grants to each inbound stream,
	/// as it advertised.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::constants::DEFAULT_MUX_STREAM_CREDIT;
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).initial_recv_credit(), DEFAULT_MUX_STREAM_CREDIT);
	/// ```
	pub const fn initial_recv_credit(&self) -> u64 {
		self.initial_recv_credit
	}

	/// Credits spendable on outbound data this epoch, or `None` for an
	/// unmetered session.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).send_budget(), None);
	/// ```
	pub const fn send_budget(&self) -> Option<u64> {
		self.send_budget
	}

	/// Credits the peer may spend on inbound data this epoch, enforced
	/// locally, or `None` for an unmetered session.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::transport::handshake::negotiation::MuxSettings;
	///
	/// assert_eq!(MuxSettings::symmetric(4).recv_budget(), None);
	/// ```
	pub const fn recv_budget(&self) -> Option<u64> {
		self.recv_budget
	}

	/// Static records this endpoint reserves so the drain can finish after the
	/// GoAway fires. The total is `2 * (local_cap + peer_cap) + 1`:
	///
	/// - One terminal record for each stream that the caps admit, and the GoAway.
	/// - One more record for each stream that the caps admit, which queued payload spends in arrival order.
	///
	/// Once the records left reach the first part, the writer writes no record
	/// that carries payload. A drain so ends within the reserve whatever the
	/// outbound queue holds.
	///
	/// # Sources
	///
	/// - RFC 9846 § 5.5, AEAD limits: <https://datatracker.ietf.org/doc/html/rfc9846#section-5.5>
	pub fn drain_reserve_records(&self) -> u64 {
		let streams = u64::from(self.local_initiated_cap).saturating_add(u64::from(self.peer_initiated_cap));
		self.control_reserve_records().saturating_add(streams)
	}

	/// The terminal records and the GoAway of [`Self::drain_reserve_records`],
	/// below which the writer writes no payload.
	pub(crate) fn control_reserve_records(&self) -> u64 {
		u64::from(self.local_initiated_cap)
			.saturating_add(u64::from(self.peer_initiated_cap))
			.saturating_add(1)
	}

	/// Credits reserved from the outbound session budget for the drain
	/// reserve.
	///
	/// The reserve is [`Self::drain_reserve_records`] priced at the worst-case
	/// per-chunk debit, `ceil(send_chunk_size / credit_unit)`.
	pub fn send_budget_reserve(&self) -> u64 {
		let chunk = u64::from(self.send_chunk_size);
		let unit = u64::from(self.credit_unit.get());
		self.drain_reserve_records().saturating_mul(chunk.div_ceil(unit))
	}

	/// Credits spendable on application data before the budget watermark
	/// opens an in-band renewal, or drains an unrenewable session through
	/// GoAway.
	///
	/// The value is the granted budget minus [`Self::send_budget_reserve`],
	/// so a metering embedder should size invoices against it. It is `None`
	/// when the session is unmetered.
	pub fn usable_send_budget(&self) -> Option<u64> {
		let budget = self.send_budget?;
		Some(budget.saturating_sub(self.send_budget_reserve()))
	}
}

/// Clamp an advertised concurrent-stream cap to [`MAX_MUX_STREAM_CAP`]
/// (CWE-770).
///
/// Both endpoints apply the clamp to the same advertised value, so their
/// directional views stay consistent.
fn clamp_stream_cap(cap: u32) -> u32 {
	cap.min(MAX_MUX_STREAM_CAP)
}

/// Clamp an advertised chunk payload size into
/// `MIN_MUX_CHUNK_SIZE..=MAX_MUX_CHUNK_SIZE`.
///
/// The floor bounds the records a tiny advertisement could consume
/// (CWE-770). Chunking is the only send path, so every value clamps into the
/// range.
fn clamp_chunk_size(size: u32) -> u32 {
	size.clamp(MIN_MUX_CHUNK_SIZE, MAX_MUX_CHUNK_SIZE)
}

/// Clamp an advertised credit unit to at least one byte, the type that debit
/// arithmetic divides by.
fn clamp_credit_unit(unit: u32) -> NonZeroU32 {
	NonZeroU32::new(unit).unwrap_or(NonZeroU32::MIN)
}

/// Clamp an advertised initial stream credit window into
/// `1..=MAX_MUX_STREAM_CREDIT`.
///
/// The ceiling bounds receive memory (CWE-770). The floor of one chunk keeps
/// every stream startable, because credit grants flow only after a first
/// chunk arrives.
fn clamp_stream_credit(credit: u64) -> u64 {
	credit.clamp(1, MAX_MUX_STREAM_CREDIT)
}

/// The peer offer and the local configuration for one accept decision.
///
/// Multiplexing activates only when the peer offered it and the local
/// configuration enables it. A missing side yields no accept, so both
/// endpoints share the same activation decision.
///
/// # Local configuration
///
/// The local [`TransportOffer`] is the server configuration:
///
/// - The server advertises its receive-side values back to the client.
/// - Its `requested_budgets` is the grant ceiling, combined with the client's
///   request by componentwise minimum.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub(crate) struct TransportNegotiation<'a> {
	/// Client transport offer, when the handshake carried one.
	pub(crate) offer: Option<&'a TransportOffer>,
	/// Server transport configuration, when multiplexing is configured.
	pub(crate) local: Option<&'a TransportOffer>,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl<'a> TransportNegotiation<'a> {
	/// Applies the accept rule that runs before any authorizer.
	///
	/// The answer holds the client offer beside its accept, so one read of
	/// the offer serves this rule and the authorizer that follows it.
	///
	/// # Budgets
	///
	/// Budgets are opt-in, because a grant is a signed receipt attestation.
	/// The server grants budgets only under a local ceiling or an authorizer
	/// verdict that overrides this rule, whatever the client requested.
	fn offered_accept(&self) -> Option<(&'a TransportOffer, TransportAccept)> {
		let offer = self.offer?;
		let local = self.local?;
		if !offer.mux || !local.mux {
			return None;
		}

		let accept = TransportAccept {
			mux: true,
			max_peer_initiated_streams: local.max_peer_initiated_streams,
			chunk_payload_size: local.chunk_payload_size,
			credit_unit: clamp_credit_unit(local.credit_unit).get(),
			initial_stream_credit: local.initial_stream_credit,
			granted_budgets: offer.grant_within(local.requested_budgets),
		};
		Some((offer, accept))
	}

	/// Runs the accept path with an optional [`TransportAuthorizer`].
	///
	/// The path starts from [`TransportNegotiation::offered_accept`], and
	/// [`MuxSettings::for_client`] enforces client consistency for an
	/// unsolicited or over-request grant.
	///
	/// # Budgets
	///
	/// When an authorizer is present, its grant replaces the local-config
	/// budget. It still clamps the grant to the componentwise minimum with the
	/// client's request before the accept and the receipt bind it.
	///
	/// # Errors
	///
	/// - [`NegotiationError::AuthorizationRefused`] -- the authorizer refused the offer.
	/// - [`NegotiationError::ChallengeWithoutBudgets`] -- the authorizer issued
	///   a challenge without budgets, so no receipt exists to carry it.
	pub(crate) async fn authorize(
		self,
		authorizer: Option<&dyn TransportAuthorizer>,
	) -> Result<Option<AuthorizedTransport>, NegotiationError> {
		let Some((offer, mut accept)) = self.offered_accept() else {
			return Ok(None);
		};
		let Some(authorizer) = authorizer else {
			let authorized = AuthorizedTransport::new(offer, accept, None);
			return Ok(Some(authorized));
		};

		let grant = authorizer.authorize(offer).await?;
		accept.granted_budgets = offer.grant_within(grant.budgets);

		let challenge = grant.challenge;
		if challenge.is_some() && accept.granted_budgets.is_none() {
			return Err(NegotiationError::ChallengeWithoutBudgets);
		}

		let authorized = AuthorizedTransport::new(offer, accept, challenge);
		Ok(Some(authorized))
	}
}

/// Refusal verdict from a [`TransportAuthorizer`].
///
/// The refusal carries an application-defined code from the shared u32 code
/// space.
///
/// # Code space
///
/// - Application codes sit at or above [`MUX_APPLICATION_CODE_FLOOR`].
/// - Codes below the floor are reserved for the protocol, such as [`SETTLEMENT_UNSUPPORTED_CODE`].
///
/// [`MUX_APPLICATION_CODE_FLOOR`]: crate::transport::envelopes::MUX_APPLICATION_CODE_FLOOR
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationRefusal {
	/// Application-defined refusal code.
	pub code: u32,
}

/// Grant verdict from a [`TransportAuthorizer`].
///
/// The grant carries the budgets awarded and an optional settlement
/// challenge, such as an unsigned transaction, an invoice, or other opaque
/// bytes. The server puts the challenge in the [`SessionReceipt`] body, so
/// both receipt signatures cover it.
///
/// # Fail closed
///
/// Receipts exist only for budget-bearing sessions, so a challenge without
/// budgets has no receipt to carry it. That combination aborts the
/// handshake.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AuthorizationGrant {
	/// Per-direction budgets granted. `None` grants an unmetered session.
	pub budgets: Option<MuxBudgets>,
	/// Opaque settlement challenge bound into the session receipt.
	pub challenge: Option<OctetString>,
}

impl From<Option<MuxBudgets>> for AuthorizationGrant {
	fn from(budgets: Option<MuxBudgets>) -> Self {
		Self { budgets, challenge: None }
	}
}

/// Server policy for session budget grants and receipt settlement.
///
/// The handshake awaits two hooks inline, in this order:
///
/// 1. [`authorize`](Self::authorize) runs after the client [`TransportOffer`]
///    and before the accept enters the transcript.
/// 2. [`settle`](Self::settle) runs after the client's countersigned receipt verifies.
///
/// # Deadline
///
/// Where the clock of the async transport races a wait
/// ([`Clock::timing`](crate::clock::Clock::timing)), the handshake deadline
/// bounds both hooks. A hook still pending when the deadline elapses aborts
/// the handshake with
/// [`DeadlineExceeded`](crate::transport::TransportFailure::DeadlineExceeded).
///
/// The blocking transport, a clock that parks, and an in-band renewal enforce
/// no library deadline on a hook, so bound external work in the hook. A slow
/// hook stalls per-connection handshake state and widens the window an
/// unauthenticated peer can hold it.
///
/// # Grants
///
/// - `budgets: Some(_)` opens a metered session. The library still clamps the
///   grant to the componentwise minimum with the client's request before it
///   binds the accept and the receipt.
/// - `budgets: None` opens an unmetered session. A client that requested
///   budgets fails closed with
///   [`BudgetGrantWithheld`](NegotiationError::BudgetGrantWithheld). To deny
///   metering, return [`AuthorizationRefusal`] instead of an empty grant.
/// - A challenge without budgets fails closed with
///   [`ChallengeWithoutBudgets`](NegotiationError::ChallengeWithoutBudgets),
///   because no receipt exists to carry it.
///
/// # Without an authorizer
///
/// The server applies its local accept rule alone, which grants the
/// componentwise minimum of the request and the local budget ceiling. A
/// server with no ceiling grants no budgets.
pub trait TransportAuthorizer: MaybeSend + MaybeSync {
	/// Grant budgets and an optional settlement challenge for `offer`.
	///
	/// The hook reads [`TransportOffer::requested_budgets`] and the opaque
	/// [`TransportOffer::authorization`] token. The server's signature over its
	/// reply covers the grant.
	///
	/// # Errors
	///
	/// - [`AuthorizationRefusal`] -- aborts the handshake with its application code.
	fn authorize<'a>(
		&'a self,
		offer: &'a TransportOffer,
	) -> MaybeSendFuture<'a, Result<AuthorizationGrant, AuthorizationRefusal>>;

	/// Settle the countersigned receipt when the client's closing arrives.
	///
	/// The handshake calls this hook after the countersignature verifies, with
	/// the receipt body, the client's ancillary response, and `client`, the
	/// certificate the countersignature verified under. The session activates
	/// only on `Ok`, so an authorizer that binds a token to the client it
	/// issued the token to refuses any other `client` here (CWE-294).
	///
	/// # Default
	///
	/// A challenge-free receipt settles with `Ok`. An authorizer that issues
	/// a challenge and keeps this default refuses every settlement with
	/// [`SETTLEMENT_UNSUPPORTED_CODE`].
	///
	/// # Errors
	///
	/// - [`AuthorizationRefusal`] -- aborts the handshake with its application code.
	fn settle<'a>(
		&'a self,
		receipt: &'a SessionReceipt,
		_response: Option<&'a [u8]>,
		_client: &'a Certificate,
	) -> MaybeSendFuture<'a, Result<(), AuthorizationRefusal>> {
		Box::pin(async move {
			if receipt.ancillary.is_some() {
				return Err(AuthorizationRefusal { code: SETTLEMENT_UNSUPPORTED_CODE });
			}

			Ok(())
		})
	}

	/// Issue the settlement challenge for an in-band epoch-renewal
	/// receipt, given the session's initial receipt body.
	///
	/// The epoch receipt inherits the initial budgets and credit unit under
	/// the credit-match invariant, so only the challenge may vary. The session
	/// then calls [`TransportAuthorizer::settle`] on the renewed receipt as it
	/// does at the handshake.
	///
	/// # Default
	///
	/// The default renewal is challenge-free. The epoch receipt carries no
	/// ancillary and settles with `Ok` under the default `settle`.
	///
	/// # Errors
	///
	/// - [`AuthorizationRefusal`] -- refuses the renewal with its application
	///   code, and the session falls back to the drain path.
	fn challenge_renewal<'a>(
		&'a self,
		_prior: &'a SessionReceipt,
	) -> MaybeSendFuture<'a, Result<Option<OctetString>, AuthorizationRefusal>> {
		Box::pin(async move { Ok(None) })
	}
}

/// The refusal code the default [`TransportAuthorizer::settle`] emits for a
/// challenge-bearing receipt.
///
/// The code is protocol-reserved, because it sits below the application
/// code floor.
pub const SETTLEMENT_UNSUPPORTED_CODE: u32 = 1;

/// Transport verdict after the authorizer ran on the offer and the accept.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
pub struct AuthorizedTransport {
	/// The transport accept sent to the client and bound into the
	/// transcript.
	accept: TransportAccept,
	/// Settlement challenge from the authorizer, carried in the session
	/// receipt body.
	challenge: Option<OctetString>,
	/// The multiplexing settings the server runs under, which the offer and
	/// this accept fix.
	mux: MuxSettings,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl AuthorizedTransport {
	/// The verdict on `offer`: the accept, the challenge, and the settings
	/// the pair fixes for the server.
	fn new(offer: &TransportOffer, accept: TransportAccept, challenge: Option<OctetString>) -> Self {
		let mux = MuxSettings::for_server(offer, &accept);
		Self { accept, challenge, mux }
	}

	/// The accept, the challenge, and the settings, for the reply that sends
	/// the first, the receipt that carries the second, and the session that
	/// runs under the third.
	pub(crate) fn into_parts(self) -> (TransportAccept, Option<OctetString>, MuxSettings) {
		(self.accept, self.challenge, self.mux)
	}
}

/// The end of the negotiation this endpoint holds. The role decides the
/// direction each local and peer figure maps to.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Clone, Copy)]
enum LocalRole {
	Client,
	Server,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl LocalRole {
	/// Returns `(send_budget, recv_budget)` for this role from the granted
	/// budgets.
	///
	/// An absent grant yields `(None, None)`, which is unmetered.
	fn budget_views(self, granted: Option<MuxBudgets>) -> (Option<u64>, Option<u64>) {
		let granted = match granted {
			Some(budgets) => budgets.clamped(),
			None => return (None, None),
		};

		match self {
			Self::Client => (Some(granted.client_to_server), Some(granted.server_to_client)),
			Self::Server => (Some(granted.server_to_client), Some(granted.client_to_server)),
		}
	}

	/// Builds the directional [`MuxSettings`] for this role from the clamped
	/// values both endpoints observed.
	///
	/// The role selects which advertisement is the local receive side and
	/// which is the peer receive side.
	fn mux_settings(self, offer: &TransportOffer, accept: &TransportAccept) -> MuxSettings {
		let (send_budget, recv_budget) = self.budget_views(accept.granted_budgets);

		let local_initiated_cap;
		let peer_initiated_cap;
		let send_chunk_size;
		let recv_chunk_size;
		let initial_send_credit;
		let initial_recv_credit;
		if matches!(self, Self::Client) {
			local_initiated_cap = accept.max_peer_initiated_streams;
			peer_initiated_cap = offer.max_peer_initiated_streams;
			send_chunk_size = accept.chunk_payload_size;
			recv_chunk_size = offer.chunk_payload_size;
			initial_send_credit = accept.initial_stream_credit;
			initial_recv_credit = offer.initial_stream_credit;
		} else {
			local_initiated_cap = offer.max_peer_initiated_streams;
			peer_initiated_cap = accept.max_peer_initiated_streams;
			send_chunk_size = offer.chunk_payload_size;
			recv_chunk_size = accept.chunk_payload_size;
			initial_send_credit = offer.initial_stream_credit;
			initial_recv_credit = accept.initial_stream_credit;
		}

		MuxSettings {
			local_initiated_cap: clamp_stream_cap(local_initiated_cap),
			peer_initiated_cap: clamp_stream_cap(peer_initiated_cap),
			send_chunk_size: clamp_chunk_size(send_chunk_size),
			recv_chunk_size: clamp_chunk_size(recv_chunk_size),
			credit_unit: clamp_credit_unit(accept.credit_unit),
			initial_send_credit: clamp_stream_credit(initial_send_credit),
			initial_recv_credit: clamp_stream_credit(initial_recv_credit),
			send_budget,
			recv_budget,
		}
	}
}

#[cfg(all(test, feature = "transport-multiplex"))]
impl MuxSettings {
	/// Settings of one stream and 1,024-octet chunks whose send budget holds
	/// `credits`.
	pub(crate) fn budgeted(credits: u64) -> Self {
		let settings = MuxSettings::symmetric(1).with_chunk_size(1024);
		settings.with_send_budget(Some(credits))
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl MuxSettings {
	/// Client-side settings derived from the offer and the accept.
	///
	/// The client validates the server's accept against its own offer, then
	/// builds directional settings through the shared clamp choke points. The
	/// receipt countersigns the raw granted budgets, so the client refuses
	/// every divergence rather than clamp it.
	///
	/// # Errors
	///
	/// - [`NegotiationError::UnsolicitedTransportAccept`] -- the accept enables
	///   mux without a matching mux offer, or it grants budgets the client
	///   never requested.
	/// - [`NegotiationError::BudgetBeyondCap`] -- the grant exceeds
	///   [`MAX_MUX_SESSION_BUDGET`]. A conforming server never emits it, and a
	///   clamp would attest figures the client never enforces.
	/// - [`NegotiationError::BudgetBeyondRequest`] -- the grant exceeds the
	///   request. A conforming server grants the componentwise minimum with the
	///   request, so the client refuses to countersign figures it never asked
	///   for.
	/// - [`NegotiationError::BudgetGrantWithheld`] -- the client requested
	///   budgets and the accept grants none. A budget request asks for an
	///   attested, spend-bounded session, and an unmetered session would
	///   silently drop the receipt. A client that tolerates an unmetered
	///   session requests no budgets.
	pub(crate) fn for_client(
		offer: Option<&TransportOffer>,
		accept: Option<&TransportAccept>,
	) -> Result<Option<Self>, NegotiationError> {
		let accept = match accept {
			Some(accept) => accept,
			None => return Ok(None),
		};
		if !accept.mux {
			return Ok(None);
		}

		let offer = match offer {
			Some(offer) if offer.mux => offer,
			_ => return Err(NegotiationError::UnsolicitedTransportAccept),
		};
		accept.admit_grant(offer)?;

		let settings = LocalRole::Client.mux_settings(offer, accept);
		Ok(Some(settings))
	}

	/// Server-side settings from the client's offer and the server's accept,
	/// clamped through the same choke points as [`Self::for_client`].
	pub(crate) fn for_server(offer: &TransportOffer, accept: &TransportAccept) -> Self {
		LocalRole::Server.mux_settings(offer, accept)
	}
}

/// Errors from security profile and transport negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Errorizable)]
pub enum NegotiationError {
	/// The peer offer shares no profile with the local supported list.
	#[error("No mutually supported security profile")]
	NoMutualProfile,

	/// The offer contains no profiles.
	#[error("Security offer is empty")]
	EmptyOffer,

	/// No profile meets the minimum-strength policy.
	#[error("No profile meets the minimum-strength policy")]
	BelowStrengthFloor,

	/// The profile names an algorithm the local provider does not run.
	#[error("Security profile names an algorithm the provider does not run")]
	UnrunnableProfile,

	/// The offer exceeds the maximum accepted profile count.
	#[error("Security offer too large: {count} profiles exceeds cap of {max}")]
	OfferTooLarge { count: usize, max: usize },

	/// The peer accepted a transport capability that the client never
	/// offered.
	#[error("Peer accepted a transport capability that was never offered")]
	UnsolicitedTransportAccept,

	/// The transport authorizer refused the session.
	#[error("Transport authorization refused: code {code}")]
	AuthorizationRefused { code: u32 },

	/// The authorizer issued a settlement challenge with no budget grant, so
	/// no receipt exists to carry it.
	#[error("Settlement challenge issued without budget grant")]
	ChallengeWithoutBudgets,

	/// The peer granted budgets beyond [`MAX_MUX_SESSION_BUDGET`], and the
	/// client refuses the grant rather than clamp it.
	#[error("Granted budgets exceed the session budget cap")]
	BudgetBeyondCap,

	/// The peer granted budgets beyond the client's request, and the client
	/// refuses to countersign them.
	#[error("Granted budgets exceed the requested budgets")]
	BudgetBeyondRequest,

	/// The peer withheld budgets from a session that requested them, and the
	/// client refuses to run the session unmetered.
	#[error("Budget grant withheld for a budget-requesting session")]
	BudgetGrantWithheld,

	/// DER encoding or decoding failed.
	#[error("DER encoding error: {0}")]
	DerError(DerDecodeError),
}

impl From<AuthorizationRefusal> for NegotiationError {
	fn from(refusal: AuthorizationRefusal) -> Self {
		Self::AuthorizationRefused { code: refusal.code }
	}
}

impl From<DerDecodeError> for NegotiationError {
	fn from(e: DerDecodeError) -> Self {
		Self::DerError(e)
	}
}

/// The refusal of a client to the grant of a server's accept, which
/// [`MuxSettings::for_client`] reports as the [`NegotiationError`] each
/// variant names.
///
/// Each refusal is a plain tag, so a code proof reads it.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrantRefusal {
	/// The accept grants budgets the client never requested, reported as
	/// [`NegotiationError::UnsolicitedTransportAccept`].
	Unsolicited,
	/// The grant exceeds [`MAX_MUX_SESSION_BUDGET`], reported as
	/// [`NegotiationError::BudgetBeyondCap`].
	BeyondCap,
	/// The grant exceeds the request, reported as
	/// [`NegotiationError::BudgetBeyondRequest`].
	BeyondRequest,
	/// The client requested budgets and the accept grants none, reported as
	/// [`NegotiationError::BudgetGrantWithheld`].
	Withheld,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl From<GrantRefusal> for NegotiationError {
	fn from(refusal: GrantRefusal) -> Self {
		match refusal {
			GrantRefusal::Unsolicited => Self::UnsolicitedTransportAccept,
			GrantRefusal::BeyondCap => Self::BudgetBeyondCap,
			GrantRefusal::BeyondRequest => Self::BudgetBeyondRequest,
			GrantRefusal::Withheld => Self::BudgetGrantWithheld,
		}
	}
}

/// A security profile that the provider `P` runs.
///
/// A peer's descriptor names algorithms, and `P` runs one fixed set of them.
/// A descriptor becomes a `RunnableProfile` only when it names exactly the
/// algorithms of `P`'s own profile. A handshake therefore signs and keys a
/// session only under the algorithms its provider runs (CWE-345).
pub struct RunnableProfile<P> {
	descriptor: SecurityProfileDesc,
	provider: PhantomData<fn() -> P>,
}

impl<P: CryptoProvider> RunnableProfile<P> {
	/// Returns the profile `P` runs.
	pub fn native() -> Self {
		let profile = <P::Profile as Default>::default();
		let descriptor = SecurityProfileDesc::from(&profile);
		Self { descriptor, provider: PhantomData }
	}

	/// The descriptor this profile names.
	pub fn descriptor(&self) -> SecurityProfileDesc {
		self.descriptor
	}

	/// The strength a [`ProfileStrengthPolicy`] judges, read from the
	/// provider's cipher, digest, and key exchange.
	pub fn strength(&self) -> ProfileStrength {
		ProfileStrength {
			descriptor: self.descriptor,
			aead_key_bytes: <P::AeadCipher as KeySizeUser>::key_size(),
			digest_bytes: <P::Digest as Digest>::output_size(),
			key_exchange: <P::KeyExchange as KeyExchange>::strength(),
		}
	}
}

impl<P: CryptoProvider> TryFrom<SecurityProfileDesc> for RunnableProfile<P> {
	type Error = NegotiationError;

	/// # Errors
	///
	/// - [`NegotiationError::UnrunnableProfile`] -- `descriptor` names an algorithm other than one of `P`'s.
	fn try_from(descriptor: SecurityProfileDesc) -> Result<Self, Self::Error> {
		let native = Self::native();
		if descriptor != native.descriptor {
			return Err(NegotiationError::UnrunnableProfile);
		}

		Ok(native)
	}
}

impl<P> Clone for RunnableProfile<P> {
	fn clone(&self) -> Self {
		*self
	}
}

impl<P> Copy for RunnableProfile<P> {}

impl<P> PartialEq for RunnableProfile<P> {
	fn eq(&self, other: &Self) -> bool {
		self.descriptor == other.descriptor
	}
}

impl<P> Eq for RunnableProfile<P> {}

impl<P> core::fmt::Debug for RunnableProfile<P> {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_tuple("RunnableProfile").field(&self.descriptor).finish()
	}
}

/// The strength floor one handshake endpoint holds.
///
/// A server selects only a profile that meets its floor, and a client accepts
/// only such a profile, whether or not it sent an offer. Without an explicit
/// policy the floor is the one its provider names,
/// [`CryptoProvider::strength_floor`].
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Clone, Default)]
pub(crate) struct StrengthFloor(Option<Arc<dyn ProfileStrengthPolicy + Send + Sync>>);

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl StrengthFloor {
	/// A floor that applies `policy` in place of the floor of the provider.
	pub(crate) fn with_policy(policy: Arc<dyn ProfileStrengthPolicy + Send + Sync>) -> Self {
		Self(Some(policy))
	}

	/// The policy this floor applies under the provider `P`: its own policy,
	/// or the floor `P` names.
	pub(crate) fn policy<P: CryptoProvider>(&self) -> &dyn ProfileStrengthPolicy {
		match &self.0 {
			Some(policy) => policy.as_ref(),
			None => P::strength_floor(),
		}
	}

	/// Refuse `profile` when it falls below this floor.
	///
	/// # Errors
	///
	/// - [`NegotiationError::BelowStrengthFloor`] -- the policy refuses the profile.
	pub(crate) fn admit<P: CryptoProvider>(&self, profile: &RunnableProfile<P>) -> Result<(), NegotiationError> {
		if !self.policy::<P>().meets_floor(&profile.strength()) {
			return Err(NegotiationError::BelowStrengthFloor);
		}

		Ok(())
	}
}

/// The security profiles a server runs, in preference order.
///
/// The list holds at least one profile, so a server always has a profile to
/// choose from.
///
/// # Examples
///
/// ```
/// use tightbeam::transport::handshake::{HandshakeError, SupportedProfiles};
///
/// let refusal = SupportedProfiles::new([]);
/// assert!(matches!(refusal, Err(HandshakeError::NoSupportedProfiles)));
/// ```
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Clone, Debug)]
pub struct SupportedProfiles(Vec<SecurityProfileDesc>);

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl SupportedProfiles {
	/// The profiles a server runs, in the preference order `profiles` yields
	/// them.
	///
	/// # Errors
	///
	/// - [`HandshakeError::NoSupportedProfiles`] -- `profiles` yields nothing.
	pub fn new(profiles: impl IntoIterator<Item = SecurityProfileDesc>) -> Result<Self, HandshakeError> {
		let profiles: Vec<SecurityProfileDesc> = profiles.into_iter().collect();
		if profiles.is_empty() {
			return Err(HandshakeError::NoSupportedProfiles);
		}

		Ok(Self(profiles))
	}

	/// The profiles, in preference order.
	pub fn as_slice(&self) -> &[SecurityProfileDesc] {
		&self.0
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl TryFrom<Vec<SecurityProfileDesc>> for SupportedProfiles {
	type Error = HandshakeError;

	/// # Errors
	///
	/// - [`HandshakeError::NoSupportedProfiles`] -- `profiles` is empty.
	fn try_from(profiles: Vec<SecurityProfileDesc>) -> Result<Self, Self::Error> {
		Self::new(profiles)
	}
}

/// One profile makes a list of one, so the conversion is infallible.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl From<SecurityProfileDesc> for SupportedProfiles {
	fn from(profile: SecurityProfileDesc) -> Self {
		Self(Vec::from([profile]))
	}
}

/// The two profile decisions of a handshake, under one strength floor.
///
/// A server chooses a profile and a client admits the server's selection, both
/// through this policy. Each decision yields a profile `P` runs that meets the
/// floor, so no other profile reaches a session.
#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
#[derive(Clone)]
pub struct ProfilePolicy<P> {
	floor: StrengthFloor,
	provider: PhantomData<fn() -> P>,
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl<P: HandshakeProvider> Default for ProfilePolicy<P> {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
impl<P: HandshakeProvider> ProfilePolicy<P> {
	/// A policy under the floor `P` names, [`CryptoProvider::strength_floor`].
	pub fn new() -> Self {
		Self { floor: StrengthFloor::default(), provider: PhantomData }
	}

	/// A policy under `policy` in place of the floor `P` names.
	///
	/// Pass [`NoStrengthFloor`] only where weaker profiles must remain
	/// negotiable.
	///
	/// [`NoStrengthFloor`]: crate::crypto::profiles::NoStrengthFloor
	pub fn with_floor(policy: Arc<dyn ProfileStrengthPolicy + Send + Sync>) -> Self {
		Self { floor: StrengthFloor::with_policy(policy), provider: PhantomData }
	}

	/// Choose the profile a server runs a handshake under.
	///
	/// Only a profile in `supported` that `P` runs and that meets the floor is
	/// eligible, so a weak profile left in `supported` for compatibility cannot
	/// be negotiated (CWE-757).
	///
	/// - With an `offer`, the server takes the first eligible profile the
	///   client also offered, in server preference order.
	/// - Without one, the server takes its first eligible profile.
	///
	/// # Errors
	///
	/// Each [`NegotiationError`] arrives wrapped in
	/// [`HandshakeError::NegotiationError`].
	///
	/// - [`NegotiationError::UnrunnableProfile`] -- no supported profile runs on `P`.
	/// - [`NegotiationError::BelowStrengthFloor`] -- no runnable profile meets the floor.
	/// - [`NegotiationError::EmptyOffer`] -- the client sent an empty offer.
	/// - [`NegotiationError::OfferTooLarge`] -- the offer holds too many profiles.
	/// - [`NegotiationError::NoMutualProfile`] -- the offer shares no eligible profile.
	pub(crate) fn choose(
		&self,
		supported: &SupportedProfiles,
		offer: Option<&SecurityOffer>,
	) -> Result<RunnableProfile<P>, HandshakeError> {
		let runs = |descriptor: &SecurityProfileDesc| RunnableProfile::<P>::try_from(*descriptor).ok();
		let runnable: Vec<RunnableProfile<P>> = supported.as_slice().iter().filter_map(runs).collect();
		if runnable.is_empty() {
			return Err(NegotiationError::UnrunnableProfile.into());
		}

		let policy = self.floor.policy::<P>();
		let meets_floor = |profile: &&RunnableProfile<P>| policy.meets_floor(&profile.strength());
		let strong = runnable.iter().filter(meets_floor);
		let eligible: Vec<SecurityProfileDesc> = strong.map(RunnableProfile::descriptor).collect();

		let dealers_choice = eligible.first().copied().ok_or(NegotiationError::BelowStrengthFloor)?;
		let selected = match offer {
			Some(offer) => offer.select_profile(&eligible)?,
			None => dealers_choice,
		};
		Ok(RunnableProfile::try_from(selected)?)
	}

	/// Admit the profile a server selected, on the client.
	///
	/// A selection is mandatory with or without an `offer`. With one, the
	/// selection must be a member of it. In both cases `P` must run the
	/// selected profile and it must meet the floor.
	///
	/// # Errors
	///
	/// Each [`NegotiationError`] arrives wrapped in
	/// [`HandshakeError::NegotiationError`].
	///
	/// - [`HandshakeError::InvalidProfileSelection`] -- the server selected
	///   nothing, or a profile outside the offer.
	/// - [`NegotiationError::UnrunnableProfile`] -- `P` does not run the selection.
	/// - [`NegotiationError::BelowStrengthFloor`] -- the selection is below the floor.
	pub(crate) fn admit(
		&self,
		offer: Option<&SecurityOffer>,
		accept: Option<&SecurityAccept>,
	) -> Result<RunnableProfile<P>, HandshakeError> {
		let accept = accept.ok_or(HandshakeError::InvalidProfileSelection)?;
		let offered = offer.is_none_or(|offer| offer.profiles.contains(&accept.profile));
		if !offered {
			return Err(HandshakeError::InvalidProfileSelection);
		}

		let profile = RunnableProfile::<P>::try_from(accept.profile)?;
		self.floor.admit(&profile)?;
		Ok(profile)
	}
}

impl SecurityOffer {
	/// Select the first mutually supported profile in *local* preference order.
	///
	/// The scan walks `supported` in its configured order and picks the first
	/// profile the peer also offered. The peer ordering carries no weight, so
	/// a MITM that rewrites it cannot steer selection toward a weaker mutual
	/// profile (CWE-757).
	///
	/// # Errors
	///
	/// - [`NegotiationError::EmptyOffer`] -- the peer sent an empty offer.
	/// - [`NegotiationError::OfferTooLarge`] -- the offer exceeds [`MAX_OFFER_PROFILES`].
	/// - [`NegotiationError::NoMutualProfile`] -- the offer shares no profile with `supported`.
	#[cfg(any(feature = "transport-cms", feature = "transport-hpke"))]
	pub(crate) fn select_profile(
		&self,
		supported: impl AsRef<[SecurityProfileDesc]>,
	) -> Result<SecurityProfileDesc, NegotiationError> {
		let supported = supported.as_ref();
		if self.profiles.is_empty() {
			return Err(NegotiationError::EmptyOffer);
		}
		if self.profiles.len() > MAX_OFFER_PROFILES {
			return Err(NegotiationError::OfferTooLarge { count: self.profiles.len(), max: MAX_OFFER_PROFILES });
		}

		for candidate in supported {
			if self.profiles.contains(candidate) {
				return Ok(*candidate);
			}
		}

		Err(NegotiationError::NoMutualProfile)
	}
}

#[cfg(all(test, any(feature = "transport-cms", feature = "transport-hpke")))]
mod tests {
	use super::*;
	use crate::crypto::profiles::{DefaultCryptoProvider, DefaultStrengthFloor, SecurityStrength};
	use crate::der::asn1::ObjectIdentifier;
	use crate::oids::{
		AES_128_GCM, AES_128_WRAP, AES_192_WRAP, AES_256_GCM, AES_256_WRAP, CURVE_SECP256K1, HASH_SHA256,
		HASH_SHA3_256, HASH_SHA3_512, HKDF_SHA3_256, SIGNER_ECDSA_WITH_SHA256, SIGNER_ECDSA_WITH_SHA3_512,
	};
	use crate::testing::fixtures::handshake::create_default_test_profile;
	use crate::testing::{TestCertificate, TestResult};
	use crate::transport::handshake::tests::{fixture_receipt, foreign_profile};

	#[cfg(feature = "preview-pqc")]
	use crate::crypto::profiles::{PreviewPqcProfile, TightbeamProfile};

	/// A SHA3-256 descriptor that wraps keys under `key_wrap`.
	fn profile(key_wrap: ObjectIdentifier) -> SecurityProfileDesc {
		SecurityProfileDesc {
			digest: Some(HASH_SHA3_256),
			aead: Some(AES_256_GCM),
			signature: Some(SIGNER_ECDSA_WITH_SHA3_512),
			kdf: Some(HKDF_SHA3_256),
			key_exchange: Some(CURVE_SECP256K1),
			key_wrap: Some(key_wrap),
		}
	}

	/// A SHA-256 descriptor under AES-128-GCM.
	const AES_128_SHA256: SecurityProfileDesc = SecurityProfileDesc {
		digest: Some(HASH_SHA256),
		aead: Some(AES_128_GCM),
		signature: Some(SIGNER_ECDSA_WITH_SHA256),
		kdf: Some(HASH_SHA256),
		key_exchange: Some(CURVE_SECP256K1),
		key_wrap: Some(AES_128_WRAP),
	};

	/// The descriptor of [`AES_128_SHA256`] under AES-256-GCM.
	const AES_256_SHA256: SecurityProfileDesc =
		SecurityProfileDesc { aead: Some(AES_256_GCM), key_wrap: Some(AES_256_WRAP), ..AES_128_SHA256 };

	/// A single offer holds the one profile it names.
	#[test]
	fn a_single_offer_holds_its_one_profile() {
		let named = profile(AES_128_WRAP);
		let offer = SecurityOffer::single(named);
		assert_eq!(offer.profiles, vec![named]);
	}

	/// Settings with a cap of 1 in each direction, a 1024-byte chunk, and the
	/// default 1024-byte credit unit, so the drain reserve is 5 records priced
	/// at 1 credit each.
	fn reserve_settings() -> MuxSettings {
		MuxSettings::symmetric(1).with_chunk_size(1024)
	}

	/// The drain reserve covers a response and a cancel on each stream that
	/// either side may open, and one GoAway.
	#[test]
	fn the_drain_reserve_covers_each_stream_and_a_goaway() {
		let settings = MuxSettings { local_initiated_cap: 3, peer_initiated_cap: 5, ..MuxSettings::symmetric(1) };
		assert_eq!(settings.drain_reserve_records(), 17);
	}

	// The reserve prices each reserved record at the credits of one chunk:
	// (the settings, the reserve in credits).
	crate::tb_cases! {
		fn the_send_budget_reserve_prices_each_record_by_the_credit_unit((settings, reserve): (MuxSettings, u64)) {
			assert_eq!(settings.send_budget_reserve(), reserve);
		}
		cases {
			default_unit => (reserve_settings(), 5),
			half_unit => (MuxSettings { credit_unit: clamp_credit_unit(512), ..reserve_settings() }, 10),
		}
	}

	// The usable budget is the send budget less the reserve, and zero at the
	// least: (the send budget, the usable budget).
	crate::tb_cases! {
		fn the_usable_send_budget_subtracts_the_reserve((send_budget, usable): (Option<u64>, Option<u64>)) {
			let settings = MuxSettings { send_budget, ..reserve_settings() };
			assert_eq!(settings.usable_send_budget(), usable);
		}
		cases {
			unmetered => (None, None),
			above_the_reserve => (Some(10), Some(5)),
			below_the_reserve => (Some(3), Some(0)),
		}
	}

	// A server takes the first profile of its own list that the client also
	// offered, in the order of its list: (the offer, the list of the server,
	// the selection).
	crate::tb_cases! {
		fn a_server_selects_its_first_profile_the_client_offered(
			(offered, supported, selected): (Vec<SecurityProfileDesc>, Vec<SecurityProfileDesc>, SecurityProfileDesc)
		) {
			let offer = SecurityOffer::new(offered);
			assert_eq!(offer.select_profile(supported), Ok(selected));
		}
		cases {
			first_mutual => (
				vec![profile(AES_128_WRAP), profile(AES_256_WRAP), profile(AES_192_WRAP)],
				vec![profile(AES_256_WRAP), profile(AES_192_WRAP)],
				profile(AES_256_WRAP),
			),
			/// The client prefers the first profile and the server prefers the
			/// second. The server preference wins, so a MITM that reorders the
			/// offer cannot force the weaker profile.
			server_preference => (
				vec![profile(AES_128_WRAP), profile(AES_256_WRAP)],
				vec![profile(AES_256_WRAP), profile(AES_128_WRAP)],
				profile(AES_256_WRAP),
			),
			aead_of_the_server_order => (
				vec![AES_128_SHA256, AES_256_SHA256],
				vec![AES_256_SHA256, AES_128_SHA256],
				AES_256_SHA256,
			),
			aead_both_orders_name_first => (
				vec![AES_256_SHA256, AES_128_SHA256],
				vec![AES_256_SHA256, AES_128_SHA256],
				AES_256_SHA256,
			),
			aead_of_the_server_order_against_the_client => (
				vec![AES_256_SHA256, AES_128_SHA256],
				vec![AES_128_SHA256, AES_256_SHA256],
				AES_128_SHA256,
			),
			aead_the_server_runs_alone => (vec![AES_128_SHA256, AES_256_SHA256], vec![AES_256_SHA256], AES_256_SHA256),
		}
	}

	// A server refuses an offer it has no selection from: (the offer, the
	// list of the server, the refusal).
	crate::tb_cases! {
		fn a_server_refuses_an_unselectable_offer(
			(offered, supported, refusal): (Vec<SecurityProfileDesc>, Vec<SecurityProfileDesc>, NegotiationError)
		) {
			let offer = SecurityOffer::new(offered);
			assert_eq!(offer.select_profile(supported), Err(refusal));
		}
		cases {
			no_mutual_profile => (
				vec![profile(AES_128_WRAP), profile(AES_256_WRAP)],
				vec![profile(AES_192_WRAP)],
				NegotiationError::NoMutualProfile,
			),
			oversized => (
				vec![profile(AES_128_WRAP); MAX_OFFER_PROFILES + 1],
				vec![profile(AES_128_WRAP)],
				NegotiationError::OfferTooLarge { count: 33, max: 32 },
			),
			empty => (Vec::new(), vec![profile(AES_128_WRAP)], NegotiationError::EmptyOffer),
		}
	}

	/// A server that supports the preview profile alone finds no profile in an
	/// offer of the house profile alone, since the two name other exchanges.
	#[cfg(feature = "preview-pqc")]
	#[test]
	fn a_house_offer_finds_no_profile_on_a_preview_server() {
		let offer = SecurityOffer::new(Vec::from([SecurityProfileDesc::from(&TightbeamProfile)]));
		let supported = [SecurityProfileDesc::from(&PreviewPqcProfile)];

		let selected = offer.select_profile(supported);
		assert!(matches!(selected, Err(NegotiationError::NoMutualProfile)));
	}

	/// The budgets a client requests.
	const REQUEST: MuxBudgets = MuxBudgets { client_to_server: 100, server_to_client: 900 };

	/// The ceiling a server grants under.
	const CEILING: MuxBudgets = MuxBudgets { client_to_server: 500, server_to_client: 300 };

	/// The componentwise minimum of [`REQUEST`] and [`CEILING`], the grant a
	/// server derives from the two.
	const GRANT: MuxBudgets = MuxBudgets { client_to_server: 100, server_to_client: 300 };

	/// The budgets an authorizer rules.
	const VERDICT: MuxBudgets = MuxBudgets { client_to_server: 40, server_to_client: 60 };

	/// Budgets one credit past the session cap from client to server.
	const OVER_CAP: MuxBudgets = MuxBudgets { client_to_server: MAX_MUX_SESSION_BUDGET + 1, server_to_client: 1 };

	/// The settlement challenge of the authorizer tests.
	const INVOICE: &[u8] = b"invoice";

	/// [`INVOICE`] as the challenge an authorizer issues.
	fn invoice() -> OctetString {
		OctetString::new(INVOICE).expect("short octets encode")
	}

	/// A client offer of a cap of 8 that requests `budgets`.
	fn offer(budgets: impl Into<Option<MuxBudgets>>) -> TransportOffer {
		TransportOffer { requested_budgets: budgets.into(), ..TransportOffer::mux(8) }
	}

	/// A server configuration of a cap of 4 that grants under the ceiling
	/// `budgets`.
	fn local(budgets: impl Into<Option<MuxBudgets>>) -> TransportOffer {
		TransportOffer { requested_budgets: budgets.into(), ..TransportOffer::mux(4) }
	}

	fn disabled_offer(cap: u32) -> TransportOffer {
		TransportOffer { mux: false, ..TransportOffer::mux(cap) }
	}

	fn transport_negotiation<'a>(
		offer: Option<&'a TransportOffer>,
		local: Option<&'a TransportOffer>,
	) -> TransportNegotiation<'a> {
		TransportNegotiation { offer, local }
	}

	fn plain_accept(cap: u32) -> TransportAccept {
		TransportAccept {
			mux: true,
			max_peer_initiated_streams: cap,
			chunk_payload_size: DEFAULT_MUX_CHUNK_SIZE,
			credit_unit: DEFAULT_MUX_CREDIT_UNIT,
			initial_stream_credit: DEFAULT_MUX_STREAM_CREDIT,
			granted_budgets: None,
		}
	}

	/// The accept of [`plain_accept`] of a cap of 4 that grants `budgets`.
	fn granting(budgets: MuxBudgets) -> TransportAccept {
		TransportAccept { granted_budgets: Some(budgets), ..plain_accept(4) }
	}

	/// The settings a client derives from `offer` and an `accept` it admits.
	fn client_settings(offer: &TransportOffer, accept: &TransportAccept) -> MuxSettings {
		let settings = MuxSettings::for_client(Some(offer), Some(accept));
		let settings = settings.expect("the client admits the accept");
		settings.expect("the accept enables multiplexing")
	}

	/// The rule accepts when both sides enable multiplexing, under the cap the
	/// server configured.
	#[test]
	fn the_rule_accepts_when_both_sides_enable_mux() {
		let accept = rule_accept(Some(&offer(None)), Some(&local(None)));
		assert!(matches!(
			accept,
			Some(TransportAccept { mux: true, max_peer_initiated_streams: 4, .. })
		));
	}

	// The rule declines unless both sides enable multiplexing: (the offer of
	// the client, the configuration of the server).
	crate::tb_cases! {
		fn the_rule_declines_unless_both_sides_enable_mux(
			(offered, configured): (Option<TransportOffer>, Option<TransportOffer>)
		) {
			let accept = rule_accept(offered.as_ref(), configured.as_ref());
			assert_eq!(accept, None);
		}
		cases {
			absent_offer => (None, Some(local(None))),
			absent_local => (Some(offer(None)), None),
			disabled_offer => (Some(disabled_offer(8)), Some(local(None))),
			disabled_local => (Some(offer(None)), Some(disabled_offer(4))),
		}
	}

	// The rule grants the minimum of a request and a ceiling, and nothing
	// without both: (the request, the ceiling, the grant of the accept).
	crate::tb_cases! {
		fn the_rule_grants_budgets_under_a_request_and_a_ceiling(
			(request, ceiling, granted): (Option<MuxBudgets>, Option<MuxBudgets>, Option<MuxBudgets>)
		) {
			let accept = rule_accept(Some(&offer(request)), Some(&local(ceiling)));
			assert_eq!(accept.map(|accept| accept.granted_budgets), Some(granted));
		}
		cases {
			min_of_request_and_ceiling => (Some(REQUEST), Some(CEILING), Some(GRANT)),
			nothing_unrequested => (None, Some(CEILING), None),
			no_ceiling => (Some(REQUEST), None, None),
		}
	}

	/// The accept of the pre-authorizer rule alone, for `offer` under `local`.
	fn rule_accept(offer: Option<&TransportOffer>, local: Option<&TransportOffer>) -> Option<TransportAccept> {
		let (_, accept) = TransportNegotiation { offer, local }.offered_accept()?;
		Some(accept)
	}

	/// An authorizer that answers every offer with the verdict and the
	/// challenge it holds.
	///
	/// Each embedder supplies its own authorizer as its policy, so a test of
	/// the negotiation around a verdict holds this double.
	struct FixedAuthorizer {
		verdict: Result<Option<MuxBudgets>, AuthorizationRefusal>,
		challenge: Option<OctetString>,
	}

	impl FixedAuthorizer {
		fn budgets(verdict: Result<Option<MuxBudgets>, AuthorizationRefusal>) -> Self {
			Self { verdict, challenge: None }
		}
	}

	impl TransportAuthorizer for FixedAuthorizer {
		fn authorize<'a>(
			&'a self,
			_offer: &'a TransportOffer,
		) -> MaybeSendFuture<'a, Result<AuthorizationGrant, AuthorizationRefusal>> {
			Box::pin(async move {
				let budgets = self.verdict?;
				Ok(AuthorizationGrant { budgets, challenge: self.challenge.to_owned() })
			})
		}
	}

	// The verdict of an authorizer replaces the rule, within the request of
	// the client: (the request, the ceiling, the authorizer, the grant of the
	// accept).
	crate::tb_cases! {
		async fn the_authorized_grant_stays_within_the_request(
			(request, ceiling, authorizer, granted): (
				Option<MuxBudgets>,
				Option<MuxBudgets>,
				Option<FixedAuthorizer>,
				Option<MuxBudgets>,
			)
		) -> TestResult {
			let (offered, configured) = (offer(request), local(ceiling));
			let authorizer = authorizer.as_ref().map(|fixed| fixed as &dyn TransportAuthorizer);

			let negotiation = transport_negotiation(Some(&offered), Some(&configured));
			let authorized = negotiation.authorize(authorizer).await?;
			assert_eq!(authorized.map(|authorized| authorized.accept.granted_budgets), Some(granted));
			Ok(())
		}
		cases {
			/// With no authorizer, the rule grants under the local ceiling.
			local_config => (Some(REQUEST), Some(CEILING), None, Some(GRANT)),
			verdict_replaces_the_rule => (
				Some(REQUEST),
				Some(REQUEST),
				Some(FixedAuthorizer::budgets(Ok(Some(VERDICT)))),
				Some(VERDICT),
			),
			bounded_by_request => (
				Some(REQUEST),
				Some(REQUEST),
				Some(FixedAuthorizer::budgets(Ok(Some(MuxBudgets { client_to_server: 250, server_to_client: 60 })))),
				Some(MuxBudgets { client_to_server: 100, server_to_client: 60 }),
			),
			unsolicited_masked => (None, None, Some(FixedAuthorizer::budgets(Ok(Some(VERDICT)))), None),
		}
	}

	/// The verdict carries the server's settings: it initiates up to the cap
	/// the client offered, and admits up to the cap it advertised.
	#[tokio::test]
	async fn an_authorized_transport_carries_the_stream_caps_of_its_accept() -> TestResult {
		let (offered, configured) = (offer(None), local(None));
		let negotiation = transport_negotiation(Some(&offered), Some(&configured));

		let outcome = negotiation.authorize(None).await?;
		let authorized = outcome.ok_or("both sides offer multiplexing")?;
		assert_eq!(authorized.mux.local_initiated_cap, 8);
		assert_eq!(authorized.mux.peer_initiated_cap, 4);
		Ok(())
	}

	/// The settings follow the grant the authorizer settled, which lands on
	/// the accept after the pre-authorizer rule ran.
	#[tokio::test]
	async fn an_authorized_transport_carries_the_budgets_of_the_grant() -> TestResult {
		let (offered, configured) = (offer(REQUEST), local(None));
		let authorizer = FixedAuthorizer::budgets(Ok(Some(VERDICT)));
		let negotiation = transport_negotiation(Some(&offered), Some(&configured));

		let outcome = negotiation.authorize(Some(&authorizer)).await?;
		let authorized = outcome.ok_or("both sides offer multiplexing")?;
		assert_eq!(authorized.mux.send_budget, Some(60));
		assert_eq!(authorized.mux.recv_budget, Some(40));
		Ok(())
	}

	/// A refusal of the authorizer fails the negotiation with the code it
	/// carries.
	#[tokio::test]
	async fn an_authorizer_refusal_carries_its_code() {
		let (offered, configured) = (offer(REQUEST), local(None));
		let authorizer = FixedAuthorizer::budgets(Err(AuthorizationRefusal { code: 7 }));

		let negotiation = transport_negotiation(Some(&offered), Some(&configured));
		let result = negotiation.authorize(Some(&authorizer)).await;
		assert!(matches!(result, Err(NegotiationError::AuthorizationRefused { code: 7 })));
	}

	/// A negotiation that activates no multiplexing skips the authorizer, so a
	/// refusing one yields neither an accept nor its refusal.
	#[tokio::test]
	async fn an_inactive_mux_skips_the_authorizer() {
		let offered = offer(None);
		let authorizer = FixedAuthorizer::budgets(Err(AuthorizationRefusal { code: 7 }));

		let negotiation = transport_negotiation(Some(&offered), None);
		let accept = negotiation.authorize(Some(&authorizer)).await;
		assert!(matches!(accept, Ok(None)));
	}

	/// The challenge of the authorizer rides beside the budgets it grants.
	#[tokio::test]
	async fn an_authorizer_challenge_rides_beside_its_budgets() -> TestResult {
		let (offered, configured) = (offer(REQUEST), local(None));
		let authorizer = FixedAuthorizer { verdict: Ok(Some(REQUEST)), challenge: Some(invoice()) };

		let negotiation = transport_negotiation(Some(&offered), Some(&configured));
		let authorized = negotiation.authorize(Some(&authorizer)).await?;
		let challenge_out = authorized.and_then(|authorized| authorized.challenge);
		assert_eq!(challenge_out, Some(invoice()));

		Ok(())
	}

	/// A challenge with no budgets fails closed, because no receipt exists to
	/// carry it.
	#[tokio::test]
	async fn a_challenge_without_budgets_fails_closed() {
		let (offered, configured) = (offer(None), local(None));
		let authorizer = FixedAuthorizer { verdict: Ok(None), challenge: Some(invoice()) };

		let negotiation = transport_negotiation(Some(&offered), Some(&configured));
		let result = negotiation.authorize(Some(&authorizer)).await;
		assert!(matches!(result, Err(NegotiationError::ChallengeWithoutBudgets)));
	}

	// The default settlement admits a receipt with no challenge and refuses
	// one that carries a challenge: (the challenge of the receipt, the
	// settlement).
	crate::tb_cases! {
		async fn the_default_settlement_admits_only_a_challenge_free_receipt(
			(challenge, settled): (Option<&[u8]>, Result<(), AuthorizationRefusal>)
		) {
			let receipt = fixture_receipt(GRANT, challenge);
			let authorizer = FixedAuthorizer::budgets(Ok(None));

			let settlement = authorizer.settle(&receipt, None, &TestCertificate::insecure_fixed()).await;
			assert_eq!(settlement, settled);
		}
		cases {
			challenge_free => (None, Ok(())),
			challenge_bearing => (Some(INVOICE), Err(AuthorizationRefusal { code: SETTLEMENT_UNSUPPORTED_CODE })),
		}
	}

	/// The default renewal issues no challenge, even after an initial receipt
	/// that carried one, so the epoch receipt settles under the default
	/// settlement.
	#[tokio::test]
	async fn the_default_renewal_issues_no_challenge() {
		let prior = fixture_receipt(GRANT, Some(INVOICE));
		let authorizer = FixedAuthorizer::budgets(Ok(None));

		let renewal = authorizer.challenge_renewal(&prior).await;
		assert_eq!(renewal, Ok(None));
	}

	/// The settings one endpoint derives from an offer and an accept, by its
	/// role.
	type Role = fn(&TransportOffer, &TransportAccept) -> MuxSettings;

	// Each endpoint initiates up to the clamped cap its peer advertised and
	// admits up to its own: (the role, the caps of the offer and the accept,
	// the caps the endpoint initiates and admits).
	crate::tb_cases! {
		fn an_endpoint_initiates_up_to_the_cap_of_its_peer(
			(settings_of, (offered, accepted), caps): (Role, (u32, u32), (u32, u32))
		) {
			let settings = settings_of(&TransportOffer::mux(offered), &plain_accept(accepted));
			assert_eq!((settings.local_initiated_cap, settings.peer_initiated_cap), caps);
		}
		cases {
			client => (client_settings, (8, 4), (4, 8)),
			server => (MuxSettings::for_server, (8, 4), (8, 4)),
			client_past_the_cap => (client_settings, (u32::MAX, u32::MAX), (MAX_MUX_STREAM_CAP, MAX_MUX_STREAM_CAP)),
			server_past_the_cap => (
				MuxSettings::for_server,
				(u32::MAX, u32::MAX),
				(MAX_MUX_STREAM_CAP, MAX_MUX_STREAM_CAP),
			),
		}
	}

	// Each endpoint sends by the chunk size and the stream credit its peer
	// advertised and receives by its own, under the credit unit of the accept:
	// (the role, the send and receive chunk sizes, the credit unit, the
	// initial send and receive credit).
	crate::tb_cases! {
		fn an_endpoint_takes_its_chunk_and_credit_terms_by_role(
			(settings_of, terms): (Role, (u32, u32, u32, u64, u64))
		) {
			let offered = offer(None)
				.with_chunk_payload_size(8 * 1024)
				.with_credit_unit(512)
				.with_initial_stream_credit(16);
			let accept = TransportAccept {
				chunk_payload_size: 32 * 1024,
				credit_unit: 2048,
				initial_stream_credit: 32,
				..plain_accept(4)
			};

			let settings = settings_of(&offered, &accept);

			let read = (
				settings.send_chunk_size,
				settings.recv_chunk_size,
				settings.credit_unit().get(),
				settings.initial_send_credit,
				settings.initial_recv_credit,
			);
			assert_eq!(read, terms);
		}
		cases {
			client => (client_settings, (32 * 1024, 8 * 1024, 2048, 32, 16)),
			server => (MuxSettings::for_server, (8 * 1024, 32 * 1024, 2048, 16, 32)),
		}
	}

	// Each endpoint spends the grant of its own direction and meters the grant
	// of its peer: (the role, the send and receive budgets).
	crate::tb_cases! {
		fn an_endpoint_takes_its_budgets_by_role((settings_of, budgets): (Role, (Option<u64>, Option<u64>))) {
			let settings = settings_of(&offer(GRANT), &granting(GRANT));
			assert_eq!((settings.send_budget, settings.recv_budget), budgets);
		}
		cases {
			client => (client_settings, (Some(100), Some(300))),
			server => (MuxSettings::for_server, (Some(300), Some(100))),
		}
	}

	/// A grant of zero credits meters the session with nothing to spend.
	#[test]
	fn a_zero_budget_grant_meters_the_session() {
		let budgets = MuxBudgets { client_to_server: 0, server_to_client: 0 };
		let offered = offer(budgets);
		let accept = granting(budgets);

		let client = client_settings(&offered, &accept);
		assert_eq!(client.send_budget, Some(0));
		assert_eq!(client.recv_budget, Some(0));
	}

	/// An initial stream credit of zero clamps to one chunk, so every stream
	/// can start.
	#[test]
	fn a_zero_stream_credit_clamps_to_one_chunk() {
		let offered = offer(None).with_initial_stream_credit(0);
		let accept = TransportAccept { initial_stream_credit: 0, ..plain_accept(4) };

		let client = client_settings(&offered, &accept);
		assert_eq!(client.initial_send_credit, 1);
		assert_eq!(client.initial_recv_credit, 1);
	}

	/// A client clamps each term the offer and the accept advertise into its
	/// range, and admits a grant at the session cap.
	#[test]
	fn a_client_clamps_each_advertised_term_into_its_range() {
		let at_cap = MuxBudgets {
			client_to_server: MAX_MUX_SESSION_BUDGET,
			server_to_client: MAX_MUX_SESSION_BUDGET,
		};
		let offered = offer(at_cap)
			.with_chunk_payload_size(1)
			.with_credit_unit(0)
			.with_initial_stream_credit(u64::MAX);
		let accept = TransportAccept {
			chunk_payload_size: u32::MAX,
			credit_unit: 0,
			initial_stream_credit: u64::MAX,
			granted_budgets: Some(at_cap),
			..plain_accept(4)
		};

		let client = client_settings(&offered, &accept);
		assert_eq!(client.send_chunk_size, MAX_MUX_CHUNK_SIZE);
		assert_eq!(client.recv_chunk_size, MIN_MUX_CHUNK_SIZE);
		assert_eq!(client.credit_unit().get(), 1);
		assert_eq!(client.initial_send_credit, MAX_MUX_STREAM_CREDIT);
		assert_eq!(client.initial_recv_credit, MAX_MUX_STREAM_CREDIT);
		assert_eq!(client.send_budget, Some(MAX_MUX_SESSION_BUDGET));
		assert_eq!(client.recv_budget, Some(MAX_MUX_SESSION_BUDGET));
	}

	/// Symmetric settings clamp the stream cap to [`MAX_MUX_STREAM_CAP`].
	#[test]
	fn symmetric_settings_clamp_the_stream_cap() {
		let settings = MuxSettings::symmetric(u32::MAX);
		assert_eq!(settings.local_initiated_cap, MAX_MUX_STREAM_CAP);
		assert_eq!(settings.peer_initiated_cap, MAX_MUX_STREAM_CAP);
	}

	/// Symmetric settings start unmetered, under the default chunking and
	/// credit.
	#[test]
	fn symmetric_settings_start_unmetered_under_default_flow_control() {
		let settings = MuxSettings::symmetric(8);
		assert_eq!(settings.send_chunk_size, DEFAULT_MUX_CHUNK_SIZE);
		assert_eq!(settings.recv_chunk_size, DEFAULT_MUX_CHUNK_SIZE);
		assert_eq!(settings.credit_unit().get(), DEFAULT_MUX_CREDIT_UNIT);
		assert_eq!(settings.initial_send_credit, DEFAULT_MUX_STREAM_CREDIT);
		assert_eq!(settings.initial_recv_credit, DEFAULT_MUX_STREAM_CREDIT);
		assert_eq!(settings.send_budget, None);
		assert_eq!(settings.recv_budget, None);
	}

	/// A chunk size below the floor clamps to it on a link that skips the
	/// negotiation, as it does on a negotiated link (CWE-770).
	#[test]
	fn a_chunk_size_below_the_floor_clamps_to_it() {
		let settings = MuxSettings::symmetric(4).with_chunk_size(1);
		let chunk_sizes = (settings.send_chunk_size(), settings.recv_chunk_size());
		assert_eq!(chunk_sizes, (MIN_MUX_CHUNK_SIZE, MIN_MUX_CHUNK_SIZE));
	}

	// A client refuses an accept that departs from its offer: (the offer, the
	// accept, the refusal).
	crate::tb_cases! {
		fn a_client_refuses_an_accept_that_departs_from_its_offer(
			(offered, accept, refusal): (Option<TransportOffer>, TransportAccept, NegotiationError)
		) {
			let settings = MuxSettings::for_client(offered.as_ref(), Some(&accept));
			assert_eq!(settings, Err(refusal));
		}
		cases {
			no_offer => (None, plain_accept(4), NegotiationError::UnsolicitedTransportAccept),
			disabled_offer => (Some(disabled_offer(8)), plain_accept(4), NegotiationError::UnsolicitedTransportAccept),
			unsolicited_budget => (Some(offer(None)), granting(GRANT), NegotiationError::UnsolicitedTransportAccept),
			over_cap => (Some(offer(OVER_CAP)), granting(OVER_CAP), NegotiationError::BudgetBeyondCap),
			over_request => (
				Some(offer(GRANT)),
				granting(MuxBudgets { client_to_server: 100, server_to_client: 301 }),
				NegotiationError::BudgetBeyondRequest,
			),
			withheld => (Some(offer(GRANT)), plain_accept(4), NegotiationError::BudgetGrantWithheld),
		}
	}

	// A client whose server accepts no multiplexing runs without it: (the
	// offer, the accept).
	crate::tb_cases! {
		fn a_client_without_a_mux_accept_stays_unmultiplexed(
			(offered, accept): (Option<TransportOffer>, Option<TransportAccept>)
		) {
			let settings = MuxSettings::for_client(offered.as_ref(), accept.as_ref());
			assert_eq!(settings, Ok(None));
		}
		cases {
			no_accept => (Some(offer(None)), None),
			nothing => (None, None),
			declined => (Some(offer(None)), Some(TransportAccept { mux: false, ..plain_accept(0) })),
		}
	}

	// A descriptor that names an algorithm other than those of the provider
	// is not runnable: (the descriptor).
	crate::tb_cases! {
		fn a_descriptor_that_names_another_algorithm_is_not_runnable(descriptor: SecurityProfileDesc) {
			let result = RunnableProfile::<DefaultCryptoProvider>::try_from(descriptor);
			assert!(matches!(result, Err(NegotiationError::UnrunnableProfile)));
		}
		cases {
			foreign_digest => SecurityProfileDesc { digest: Some(HASH_SHA3_512), ..create_default_test_profile() },
			/// The KDF has an OID of its own, so a descriptor that names it by
			/// the OID of its digest names another algorithm.
			kdf_by_its_digest_oid => SecurityProfileDesc { kdf: Some(HASH_SHA3_256), ..create_default_test_profile() },
		}
	}

	/// A runnable profile reports the key size of the cipher and the output
	/// size of the digest its provider runs.
	#[test]
	fn a_runnable_profile_reports_the_provider_key_and_digest_sizes() {
		let strength = RunnableProfile::<DefaultCryptoProvider>::native().strength();
		assert_eq!(strength.aead_key_bytes, 32);
		assert_eq!(strength.digest_bytes, 32);
	}

	// The default floor admits the native strength and refuses it weakened in
	// one term: (the weakening).
	crate::tb_cases! {
		fn the_default_floor_refuses_a_weakened_profile(weaken: fn(ProfileStrength) -> ProfileStrength) {
			let strength = RunnableProfile::<DefaultCryptoProvider>::native().strength();
			let weak = weaken(strength);
			assert!(DefaultStrengthFloor.meets_floor(&strength));
			assert!(!DefaultStrengthFloor.meets_floor(&weak));
		}
		cases {
			aead_128_bit_key => |strength| ProfileStrength { aead_key_bytes: 16, ..strength },
			/// An exchange that rates 112 bits, such as ECDH on a curve whose
			/// order is 224 to 255 bits, falls below the floor (NIST SP 800-57
			/// Part 1 Rev. 5 Table 2, CWE-757).
			key_exchange_112_bit => |strength| ProfileStrength { key_exchange: SecurityStrength::BITS_112, ..strength },
		}
	}

	/// A policy that refuses every profile.
	///
	/// Each house floor admits the native profile, so a test of a refusal by
	/// the floor holds this double.
	struct RefuseAll;

	impl ProfileStrengthPolicy for RefuseAll {
		fn meets_floor(&self, _strength: &ProfileStrength) -> bool {
			false
		}
	}

	type DefaultPolicy = ProfilePolicy<DefaultCryptoProvider>;

	// A server chooses the profile its provider runs from a list that also
	// names a foreign profile, with or without an offer: (the offer).
	crate::tb_cases! {
		fn a_server_chooses_the_profile_its_provider_runs(offered: Option<SecurityOffer>) -> TestResult {
			let supported = SupportedProfiles::try_from(vec![foreign_profile(), create_default_test_profile()])?;
			let chosen = DefaultPolicy::new().choose(&supported, offered.as_ref())?;
			assert_eq!(chosen.descriptor(), create_default_test_profile());
			Ok(())
		}
		cases {
			offered => Some(SecurityOffer::new(vec![foreign_profile(), create_default_test_profile()])),
			dealers_choice => None,
		}
	}

	// A server refuses to choose from a list of one profile its policy refuses:
	// (the policy, the profile of the list, the refusal).
	crate::tb_cases! {
		fn a_server_refuses_to_choose_an_ineligible_profile(
			(policy, listed, refusal): (DefaultPolicy, SecurityProfileDesc, NegotiationError)
		) {
			let supported = SupportedProfiles::from(listed);
			let chosen = policy.choose(&supported, None);
			assert!(matches!(chosen, Err(HandshakeError::NegotiationError(error)) if error == refusal));
		}
		cases {
			unrunnable => (DefaultPolicy::new(), foreign_profile(), NegotiationError::UnrunnableProfile),
			below_its_floor => (
				DefaultPolicy::with_floor(Arc::new(RefuseAll)),
				create_default_test_profile(),
				NegotiationError::BelowStrengthFloor,
			),
		}
	}

	/// A profile list holds at least one profile.
	#[test]
	fn an_empty_profile_list_is_refused() {
		let refusal = SupportedProfiles::try_from(Vec::new());
		assert!(matches!(refusal, Err(HandshakeError::NoSupportedProfiles)));
	}

	/// A profile list holds its profiles in the order it took them.
	#[test]
	fn a_profile_list_keeps_its_preference_order() -> TestResult {
		let supported = SupportedProfiles::try_from(vec![foreign_profile(), create_default_test_profile()])?;
		assert_eq!(supported.as_slice(), [foreign_profile(), create_default_test_profile()]);
		Ok(())
	}

	// A client admits a selection its provider runs, with or without an offer:
	// (the offer).
	crate::tb_cases! {
		fn a_client_admits_a_selected_profile_it_runs(offered: Option<SecurityOffer>) -> TestResult {
			let accept = SecurityAccept::new(create_default_test_profile());
			let admitted = DefaultPolicy::new().admit(offered.as_ref(), Some(&accept))?;
			assert_eq!(admitted.descriptor(), create_default_test_profile());
			Ok(())
		}
		cases {
			offered => Some(SecurityOffer::new(vec![foreign_profile(), create_default_test_profile()])),
			dealers_choice => None,
		}
	}

	// A client refuses a selection outside its offer and a reply that selects
	// nothing: (the offer, the selection).
	crate::tb_cases! {
		fn a_client_refuses_an_invalid_profile_selection(
			(offered, selected): (Option<SecurityOffer>, Option<SecurityAccept>)
		) {
			let admitted = DefaultPolicy::new().admit(offered.as_ref(), selected.as_ref());
			assert!(matches!(admitted, Err(HandshakeError::InvalidProfileSelection)));
		}
		cases {
			not_offered => (
				Some(SecurityOffer::new(vec![foreign_profile()])),
				Some(SecurityAccept::new(create_default_test_profile())),
			),
			unanswered => (Some(SecurityOffer::new(vec![create_default_test_profile()])), None),
			/// Without an offer the server still names the profile it chose, so
			/// the client refuses a reply that selects nothing.
			missing_selection => (None, None),
		}
	}

	// Without an offer the server chooses, and the client still refuses a
	// selection its policy refuses: (the policy, the selection, the refusal).
	crate::tb_cases! {
		fn a_dealers_choice_client_refuses_an_ineligible_profile(
			(policy, selected, refusal): (DefaultPolicy, SecurityProfileDesc, NegotiationError)
		) {
			let accept = SecurityAccept::new(selected);
			let admitted = policy.admit(None, Some(&accept));
			assert!(matches!(admitted, Err(HandshakeError::NegotiationError(error)) if error == refusal));
		}
		cases {
			/// The client refuses a selection that names an algorithm its
			/// provider does not run, so a session runs only under the
			/// algorithms of its provider.
			unrunnable => (DefaultPolicy::new(), foreign_profile(), NegotiationError::UnrunnableProfile),
			/// The client floor bounds the choice of the server.
			below_its_floor => (
				DefaultPolicy::with_floor(Arc::new(RefuseAll)),
				create_default_test_profile(),
				NegotiationError::BelowStrengthFloor,
			),
		}
	}
}

/// Code proofs of the transport terms of one negotiation, which `cargo kani`
/// runs over every client offer, every server configuration, and every grant
/// of an authorizer.
///
/// A settlement token is opaque to these terms and its type holds a heap
/// buffer, so each offer of the proofs carries none.
#[cfg(all(kani, any(feature = "transport-cms", feature = "transport-hpke")))]
mod proofs {
	use core::ops::RangeInclusive;

	use super::*;

	/// Returns any budgets, or none.
	fn any_budgets() -> Option<MuxBudgets> {
		let budgets = MuxBudgets { client_to_server: kani::any(), server_to_client: kani::any() };
		kani::any::<bool>().then_some(budgets)
	}

	/// Any transport offer that enables multiplexing and carries no settlement
	/// token. A client offer and a server configuration both take this form.
	fn any_mux_offer() -> TransportOffer {
		TransportOffer {
			mux: true,
			max_peer_initiated_streams: kani::any(),
			chunk_payload_size: kani::any(),
			credit_unit: kani::any(),
			initial_stream_credit: kani::any(),
			requested_budgets: any_budgets(),
			authorization: None,
		}
	}

	/// The accept a server sends for `offer` under its configuration `local`,
	/// before any authorizer runs.
	fn accept_of(offer: &TransportOffer, local: &TransportOffer) -> TransportAccept {
		let negotiation = TransportNegotiation { offer: Some(offer), local: Some(local) };
		let Some((_, accept)) = negotiation.offered_accept() else {
			unreachable!("an offer and a configuration that both enable multiplexing take an accept")
		};

		accept
	}

	/// The grant of a server under the rule of [`TransportAuthorizer`]: in
	/// each direction the least of the request, the bound of the server, and
	/// [`MAX_MUX_SESSION_BUDGET`]. A server grants nothing without both a
	/// request and a bound.
	fn rule_grant(requested: Option<MuxBudgets>, bound: Option<MuxBudgets>) -> Option<MuxBudgets> {
		let (requested, bound) = (requested?, bound?);
		let least = |asked: u64, allowed: u64| asked.min(allowed).min(MAX_MUX_SESSION_BUDGET);

		Some(MuxBudgets {
			client_to_server: least(requested.client_to_server, bound.client_to_server),
			server_to_client: least(requested.server_to_client, bound.server_to_client),
		})
	}

	/// Whether `kept`, the figure an end holds for an `advertised` figure,
	/// keeps an advertised figure inside `range` and takes the nearer bound
	/// for one outside it.
	fn kept_inside<T: Ord + Copy>(advertised: T, kept: T, range: &RangeInclusive<T>) -> bool {
		let (low, high) = (*range.start(), *range.end());
		if advertised < low {
			return kept == low;
		}
		if advertised > high {
			return kept == high;
		}

		kept == advertised
	}

	/// The rule of the settings of the two ends of one negotiation, from the
	/// docs of [`TransportOffer`] and [`MuxSettings`], as
	/// [`LocalRole::mux_settings`] and its controls decide it, for any client
	/// offer and any server configuration:
	///
	/// - Each end receives under the figures it advertised: the client under
	///   its offer, and the server under its configuration.
	/// - Each figure lies inside its clamp range, and a figure the range holds stays as advertised.
	/// - The send figures of each end are the receive figures of the other.
	/// - Both ends take the credit unit that the server configured, at least one byte.
	/// - The client spends the grant from client to server and the server
	///   meters it, and the reverse holds for the other grant.
	///
	/// So each end enforces what it advertised and respects what its peer
	/// enforces.
	fn the_two_ends_mirror_each_other(settings: impl Fn(LocalRole, &TransportOffer, &TransportAccept) -> MuxSettings) {
		let offer = any_mux_offer();
		let local = any_mux_offer();
		let accept = accept_of(&offer, &local);
		let grant = rule_grant(offer.requested_budgets, local.requested_budgets);

		kani::cover!(
			offer.max_peer_initiated_streams > MAX_MUX_STREAM_CAP,
			"a client cap past the clamp"
		);
		kani::cover!(
			local.chunk_payload_size < MIN_MUX_CHUNK_SIZE,
			"a server chunk size below the floor"
		);
		kani::cover!(
			offer.chunk_payload_size > MAX_MUX_CHUNK_SIZE,
			"a client chunk size past the ceiling"
		);
		kani::cover!(
			(MIN_MUX_CHUNK_SIZE..=MAX_MUX_CHUNK_SIZE).contains(&offer.chunk_payload_size),
			"a client chunk size inside the range"
		);
		kani::cover!(local.credit_unit == 0, "a credit unit of 0");
		kani::cover!(offer.initial_stream_credit == 0, "a client stream credit of 0");
		kani::cover!(
			local.initial_stream_credit > MAX_MUX_STREAM_CREDIT,
			"a server stream credit past the clamp"
		);
		kani::cover!(grant.is_some(), "a grant");
		kani::cover!(offer.requested_budgets.is_some() && grant.is_none(), "a request with no grant");

		let client = settings(LocalRole::Client, &offer, &accept);
		let server = settings(LocalRole::Server, &offer, &accept);

		// 1. Each end receives under its own advertisement, inside the clamp.
		let caps = 0..=MAX_MUX_STREAM_CAP;
		let chunks = MIN_MUX_CHUNK_SIZE..=MAX_MUX_CHUNK_SIZE;
		let credits = 1..=MAX_MUX_STREAM_CREDIT;
		let units = 1..=u32::MAX;
		assert!(kept_inside(offer.max_peer_initiated_streams, client.peer_initiated_cap, &caps));
		assert!(kept_inside(local.max_peer_initiated_streams, server.peer_initiated_cap, &caps));
		assert!(kept_inside(offer.chunk_payload_size, client.recv_chunk_size, &chunks));
		assert!(kept_inside(local.chunk_payload_size, server.recv_chunk_size, &chunks));
		assert!(kept_inside(offer.initial_stream_credit, client.initial_recv_credit, &credits));
		assert!(kept_inside(local.initial_stream_credit, server.initial_recv_credit, &credits));
		assert!(kept_inside(local.credit_unit, client.credit_unit.get(), &units));

		// 2. Each end sends under the receive figures of the other.
		assert!(client.local_initiated_cap == server.peer_initiated_cap);
		assert!(server.local_initiated_cap == client.peer_initiated_cap);
		assert!(client.send_chunk_size == server.recv_chunk_size);
		assert!(server.send_chunk_size == client.recv_chunk_size);
		assert!(client.initial_send_credit == server.initial_recv_credit);
		assert!(server.initial_send_credit == client.initial_recv_credit);
		assert!(client.credit_unit == server.credit_unit);

		// 3. The sender of each direction spends its grant, and the other end
		// meters it.
		let client_to_server = grant.map(|grant| grant.client_to_server);
		let server_to_client = grant.map(|grant| grant.server_to_client);
		assert!(client.send_budget == client_to_server);
		assert!(server.recv_budget == client_to_server);
		assert!(server.send_budget == server_to_client);
		assert!(client.recv_budget == server_to_client);
	}

	/// The settings of the two ends of a negotiation hold the rule of
	/// [`the_two_ends_mirror_each_other`].
	#[kani::proof]
	fn the_settings_of_the_two_ends_mirror_each_other() {
		the_two_ends_mirror_each_other(LocalRole::mux_settings);
	}

	/// The control: a server that sends chunks of the size it receives breaks
	/// the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_server_that_sends_its_own_chunk_size_breaks_the_rule() {
		the_two_ends_mirror_each_other(|role, offer, accept| {
			let settings = role.mux_settings(offer, accept);
			match role {
				LocalRole::Client => settings,
				LocalRole::Server => MuxSettings { send_chunk_size: settings.recv_chunk_size, ..settings },
			}
		});
	}

	/// The control: an end that admits each stream cap it advertised, past
	/// [`MAX_MUX_STREAM_CAP`], breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn an_unclamped_stream_cap_breaks_the_rule() {
		the_two_ends_mirror_each_other(|role, offer, accept| {
			let settings = role.mux_settings(offer, accept);
			let advertised = match role {
				LocalRole::Client => offer.max_peer_initiated_streams,
				LocalRole::Server => accept.max_peer_initiated_streams,
			};

			MuxSettings { peer_initiated_cap: advertised, ..settings }
		});
	}

	/// The rule of the budget grant of one negotiation, from the docs of
	/// [`TransportAuthorizer`] and [`MuxSettings::for_client`], as
	/// [`TransportOffer::grant_within`] and [`TransportAccept::admit_grant`]
	/// and their controls decide it, for any request, any ceiling of the
	/// server, and any grant of an authorizer or none:
	///
	/// - The bound of the server is the grant of its authorizer, or its ceiling when it runs no authorizer.
	/// - The server grants the budgets of [`rule_grant`] for the request under that bound.
	/// - The client admits the accept, and refuses it with
	///   [`GrantRefusal::Withheld`] exactly when it requested budgets and the
	///   server had no bound.
	fn the_client_admits_the_grant_of_the_server(
		grant: impl Fn(&TransportOffer, Option<MuxBudgets>) -> Option<MuxBudgets>,
		admit: impl Fn(&TransportAccept, &TransportOffer) -> Result<(), GrantRefusal>,
	) {
		let offer = any_mux_offer();
		let local = any_mux_offer();
		let authorized = kani::any::<bool>().then(any_budgets);
		let mut accept = accept_of(&offer, &local);
		if let Some(verdict) = authorized {
			accept.granted_budgets = grant(&offer, verdict);
		}

		let requested = offer.requested_budgets;
		let bound = authorized.unwrap_or(local.requested_budgets);
		let withheld = requested.is_some() && bound.is_none();
		let both = requested.zip(bound);

		kani::cover!(
			authorized.is_none() && bound.is_some(),
			"a server that grants under its ceiling"
		);
		kani::cover!(
			authorized.is_some() && bound.is_some(),
			"a server that grants under its authorizer"
		);
		kani::cover!(withheld && authorized.is_none(), "a request to a server with no ceiling");
		kani::cover!(withheld && authorized.is_some(), "a request that an authorizer grants nothing");
		kani::cover!(requested.is_none(), "a client that requests no budgets");
		kani::cover!(
			both.is_some_and(|(requested, bound)| bound.client_to_server < requested.client_to_server),
			"a bound below the request"
		);
		kani::cover!(
			both.is_some_and(|(requested, bound)| requested.server_to_client < bound.server_to_client),
			"a request below the bound"
		);
		kani::cover!(
			both.is_some_and(|(requested, bound)| {
				requested.client_to_server.min(bound.client_to_server) > MAX_MUX_SESSION_BUDGET
			}),
			"a grant past the session cap"
		);

		assert!(accept.granted_budgets == rule_grant(requested, bound));

		let admitted = admit(&accept, &offer);
		let refusal = withheld.then_some(GrantRefusal::Withheld);

		kani::cover!(admitted.is_ok(), "a client that admits the grant");

		assert!(admitted.err() == refusal);
	}

	/// A server and a client hold the rule of
	/// [`the_client_admits_the_grant_of_the_server`].
	#[kani::proof]
	fn a_client_admits_each_grant_of_its_server() {
		the_client_admits_the_grant_of_the_server(TransportOffer::grant_within, TransportAccept::admit_grant);
	}

	/// The control: a server that grants its whole bound, past the request,
	/// breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_grant_past_the_request_breaks_the_rule() {
		let grant = |offer: &TransportOffer, bound: Option<MuxBudgets>| {
			let bound = offer.requested_budgets.and(bound);
			bound.map(MuxBudgets::clamped)
		};

		the_client_admits_the_grant_of_the_server(grant, TransportAccept::admit_grant);
	}

	/// The control: a client that refuses a grant of its whole request breaks
	/// the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_client_that_refuses_a_grant_of_its_whole_request_breaks_the_rule() {
		let admit = |accept: &TransportAccept, offer: &TransportOffer| {
			let whole = accept.granted_budgets.is_some() && accept.granted_budgets == offer.requested_budgets;
			if whole {
				return Err(GrantRefusal::BeyondRequest);
			}

			accept.admit_grant(offer)
		};

		the_client_admits_the_grant_of_the_server(TransportOffer::grant_within, admit);
	}

	/// The rule of the verdict of a client on any accept, from the doc of
	/// [`TransportAccept::admit_grant`], as it and its control decide it. The
	/// first of these that holds names the refusal, and the client admits the
	/// accept when none holds:
	///
	/// 1. The accept grants budgets and the client requested none.
	/// 2. The grant passes [`MAX_MUX_SESSION_BUDGET`] in either direction.
	/// 3. The grant passes the request in either direction.
	/// 4. The client requested budgets and the accept grants none.
	fn the_client_refuses_each_grant_that_departs_from_its_offer(
		admit: impl Fn(&TransportAccept, &TransportOffer) -> Result<(), GrantRefusal>,
	) {
		let offer = any_mux_offer();
		let accept = TransportAccept {
			mux: true,
			max_peer_initiated_streams: kani::any(),
			chunk_payload_size: kani::any(),
			credit_unit: kani::any(),
			initial_stream_credit: kani::any(),
			granted_budgets: any_budgets(),
		};

		let granted = accept.granted_budgets;
		let requested = offer.requested_budgets;

		let past_cap = |budgets: MuxBudgets| {
			let client_to_server = budgets.client_to_server > MAX_MUX_SESSION_BUDGET;
			let server_to_client = budgets.server_to_client > MAX_MUX_SESSION_BUDGET;
			(client_to_server, server_to_client)
		};
		let past_request = |(granted, requested): (MuxBudgets, MuxBudgets)| {
			let client_to_server = granted.client_to_server > requested.client_to_server;
			let server_to_client = granted.server_to_client > requested.server_to_client;
			(client_to_server, server_to_client)
		};

		let either = |(one, other): (bool, bool)| one || other;
		let beyond_cap = granted.map(past_cap);
		let beyond_request = granted.zip(requested).map(past_request);

		let rule = if granted.is_some() && requested.is_none() {
			Err(GrantRefusal::Unsolicited)
		} else if beyond_cap.is_some_and(either) {
			Err(GrantRefusal::BeyondCap)
		} else if beyond_request.is_some_and(either) {
			Err(GrantRefusal::BeyondRequest)
		} else if granted.is_none() && requested.is_some() {
			Err(GrantRefusal::Withheld)
		} else {
			Ok(())
		};

		kani::cover!(rule == Ok(()) && granted.is_some(), "a grant inside the request");
		kani::cover!(rule == Ok(()) && granted.is_none(), "no request and no grant");
		kani::cover!(rule == Err(GrantRefusal::Unsolicited), "an unsolicited grant");
		kani::cover!(beyond_cap == Some((true, false)), "a grant past the cap from the client alone");
		kani::cover!(beyond_cap == Some((false, true)), "a grant past the cap to the client alone");
		kani::cover!(
			rule == Err(GrantRefusal::BeyondRequest) && beyond_request == Some((true, false)),
			"a grant past the request from the client alone"
		);
		kani::cover!(
			rule == Err(GrantRefusal::BeyondRequest) && beyond_request == Some((false, true)),
			"a grant past the request to the client alone"
		);
		kani::cover!(rule == Err(GrantRefusal::Withheld), "a withheld grant");

		assert!(admit(&accept, &offer) == rule);
	}

	/// The verdict of a client holds the rule of
	/// [`the_client_refuses_each_grant_that_departs_from_its_offer`].
	#[kani::proof]
	fn a_client_refuses_each_grant_that_departs_from_its_offer() {
		the_client_refuses_each_grant_that_departs_from_its_offer(TransportAccept::admit_grant);
	}

	/// The control: a client that reads the grant from the server to the
	/// client alone breaks the rule.
	#[kani::proof]
	#[kani::should_panic]
	fn a_client_that_reads_one_direction_of_the_grant_breaks_the_rule() {
		the_client_refuses_each_grant_that_departs_from_its_offer(|accept, offer| {
			let one_way = |granted: MuxBudgets| MuxBudgets { client_to_server: 0, ..granted };
			let narrowed = TransportAccept { granted_budgets: accept.granted_budgets.map(one_way), ..*accept };
			narrowed.admit_grant(offer)
		});
	}
}
