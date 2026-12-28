//! The shared pool, digest, and request-context types of the cluster gateway
//! runtime.

use core::hash::Hash;
use core::marker::PhantomData;
use core::ops::Deref;
use core::str::FromStr;
use std::sync::{Arc, Mutex};

use crate::asn1::ArrivedElement;
use crate::builder::frame::{CheckDigestOid, FrameBuilder, LentMessage};
use crate::clock::Timing;
use crate::colony::cluster::gossip::RumorReach;
use crate::colony::cluster::registry::ColonyMembership;
use crate::colony::cluster::runtime::freshness::GatewayReplayGuard;
use crate::colony::cluster::runtime::gossip_tasks::PeerLedgers;
use crate::colony::cluster::runtime::hop::{HivePlane, PeerPlane};
use crate::colony::cluster::runtime::verify::RequestAudit;
use crate::colony::cluster::{ClusterConfig, ClusterError, HiveRegistry, HopBudget, ServletRegistry, WireHopBudget};
use crate::colony::protocol::{ClusterRequest, GossipRumor, IssueClock, IssuedOrder, LentRequest};
use crate::colony::urn::ServletTypeKey;
use crate::crypto::profiles::DigestProvider;
use crate::macros::server::AcceptedConnection;
use crate::policy::{SessionContext, TransitStatus};
use crate::runtime::TaskGroup;
use crate::trace::TraceCollector;
use crate::transport::client::ConnectionPool;
use crate::transport::handshake::HandshakeProvider;
use crate::transport::messaging::{MessageCollector, MessageEmitter};
use crate::transport::multiplex::{MuxCapable, MuxConnector};
use crate::transport::policy::PolicyConfig;
use crate::transport::state::EncryptedProtocolState;
use crate::transport::{AsyncListenerTrait, EncryptedProtocol, PersistentConnection, Protocol};
use crate::urn::Urn;
use crate::{Message, MessagePriority, TightBeamError, Version};

pub(crate) type ClusterPool<P> = ConnectionPool<P>;

/// A protocol that can bind a gateway accept plane, colony or edge.
///
/// The associated-type bounds are in supertrait position, so
/// `T: GatewayAcceptProtocol` implies the listener and address requirements
/// at use sites. The dial and pool bounds are on [`ColonyDialProtocol`].
pub(crate) trait GatewayAcceptProtocol:
	Protocol<
		Listener: AsyncListenerTrait
		              + Protocol<Transport: AcceptedConnection + PolicyConfig + MuxCapable + 'static>
		              + Sync
		              + 'static,
		Address: Clone + Send + Sync + FromStr + 'static,
	> + EncryptedProtocol<CryptoProvider: HandshakeProvider>
	+ Send
	+ Sync
	+ 'static
{
}

impl<T> GatewayAcceptProtocol for T where
	T: Protocol<
			Listener: AsyncListenerTrait
			              + Protocol<Transport: AcceptedConnection + PolicyConfig + MuxCapable + 'static>
			              + Sync
			              + 'static,
			Address: Clone + Send + Sync + FromStr + 'static,
		> + EncryptedProtocol<CryptoProvider: HandshakeProvider>
		+ Send
		+ Sync
		+ 'static
{
}

/// The protocol of a colony dial: the pool, the handshake, and the transport
/// that a bound dial connects, admits, and emits on.
///
/// The associated-type bounds are in supertrait position, so
/// `T: ColonyDialProtocol` implies the address and transport requirements at
/// use sites. The gateway's hive and peer planes and a hive's sibling calls
/// dial through it.
pub(crate) trait ColonyDialProtocol:
	Protocol<
		Address: Hash + Eq + Clone + Send + Sync + FromStr + 'static,
		Transport: MessageEmitter
		               + MessageCollector
		               + PolicyConfig
		               + MuxConnector
		               + EncryptedProtocolState
		               + Send
		               + Sync
		               + 'static,
	> + PersistentConnection
	+ EncryptedProtocol<CryptoProvider: HandshakeProvider>
	+ Send
	+ Sync
	+ 'static
{
}

impl<T> ColonyDialProtocol for T where
	T: Protocol<
			Address: Hash + Eq + Clone + Send + Sync + FromStr + 'static,
			Transport: MessageEmitter
			               + MessageCollector
			               + PolicyConfig
			               + MuxConnector
			               + EncryptedProtocolState
			               + Send
			               + Sync
			               + 'static,
		> + PersistentConnection
		+ EncryptedProtocol<CryptoProvider: HandshakeProvider>
		+ Send
		+ Sync
		+ 'static
{
}

/// The colony protocol: the accept plane plus the dial stack of the outbound
/// pool.
///
/// Edge protocols need only [`GatewayAcceptProtocol`]. The colony type is
/// also the pool protocol (`P`) for hive and peer dials, through
/// [`ColonyDialProtocol`].
pub(crate) trait GatewayColonyProtocol: GatewayAcceptProtocol + ColonyDialProtocol {}

impl<T> GatewayColonyProtocol for T where T: GatewayAcceptProtocol + ColonyDialProtocol {}

/// The gateway state that the accept loop shares with each request handler.
pub(crate) struct GatewayRuntimeCtx<P: Protocol> {
	/// The registered hives and the servlet types each one advertises.
	pub(crate) registry: Arc<HiveRegistry>,
	/// The servlet routes, local and peer-learned, with their trails.
	pub(crate) servlet_registry: Arc<ServletRegistry>,
	/// Serialises one hive's membership move across both registries.
	pub(crate) admission: Arc<Mutex<()>>,
	/// The colony identity, gates, peer caps, and gossip policy.
	pub(crate) config: ColonyConfig<P>,
	/// The plane this gateway dials its hives and their servlets on, which
	/// holds the hive pool and hands out bound dials alone.
	pub(crate) hive_plane: HivePlane<P>,
	/// The plane this gateway dials peer gateways on: the peer pool, or the
	/// hive pool for a gateway that configures no peer trust.
	pub(crate) peer_plane: PeerPlane<P>,
	/// The instrumentation collector for the gateway's control-plane events.
	pub(crate) trace: Arc<TraceCollector>,
	/// The trace of the accept planes, and of each record no credential backs.
	pub(crate) connections: Arc<TraceCollector>,
	/// The freshness ledger that admits each signed control frame once.
	pub(crate) replay_guard: GatewayReplayGuard,
	/// The owner of the background work that a request handler starts.
	pub(crate) tasks: TaskGroup,
	/// The origins that each gossip target refused, shared by the beat and by
	/// every inbound reflood.
	pub(crate) ledgers: Arc<PeerLedgers>,
}

impl<P: Protocol> GatewayRuntimeCtx<P> {
	/// The two registries one hive's membership spans.
	///
	/// Admission and retirement move both, so they run on the returned
	/// `ColonyMembership` and not at each call site.
	pub(crate) fn membership(&self) -> ColonyMembership<'_> {
		ColonyMembership::new(&self.registry, &self.servlet_registry, &self.admission)
	}

	/// The traces that the records of a request on `session` go on.
	pub(crate) fn audit(&self, session: &SessionContext) -> RequestAudit {
		RequestAudit::of(&self.trace, &self.connections, session)
	}
}

impl<P: Protocol> Clone for GatewayRuntimeCtx<P> {
	fn clone(&self) -> Self {
		Self {
			registry: Arc::clone(&self.registry),
			servlet_registry: Arc::clone(&self.servlet_registry),
			admission: Arc::clone(&self.admission),
			config: self.config.clone(),
			hive_plane: self.hive_plane.clone(),
			peer_plane: self.peer_plane.clone(),
			trace: Arc::clone(&self.trace),
			connections: Arc::clone(&self.connections),
			tasks: self.tasks.clone(),
			ledgers: Arc::clone(&self.ledgers),
			replay_guard: self.replay_guard.clone(),
		}
	}
}

/// The digest of the provider that protocol `P` names, which names each
/// gateway and digests each rumor and frame witness of the colony.
///
/// In production code, the methods of [`ColonyConfig`] alone name it.
pub(crate) type ColonyDigest<P> = <<P as Protocol>::CryptoProvider as DigestProvider>::Digest;

/// The configuration of a gateway that runs protocol `P`, whose provider
/// names the colony digest.
///
/// Each operation that names a gateway, or digests a rumor or a frame
/// witness, is a method here under [`ColonyDigest`] of `P`, so all of them
/// use one digest. It shares the configuration and dereferences to it.
pub(crate) struct ColonyConfig<P> {
	config: Arc<ClusterConfig>,
	/// The issue times of the gateway's signed control frames, which every
	/// clone shares, so the orders of the gateway increase strictly.
	issue_clock: Arc<IssueClock>,
	/// The issue times of the gateway's relay frames, apart from
	/// `issue_clock`, so the relay rate of the flood moves no order of a
	/// control frame.
	relay_clock: Arc<IssueClock>,
	/// The route key of the gossip ingress, minted once under the namespace
	/// of the gateway.
	gossip_ingress: Option<Arc<ServletTypeKey>>,
	/// The DER that `der` writes for the audience of the gateway, encoded
	/// once. An audience that a request names, admitted under
	/// [`DerAdmission::SetOrder`], decodes to the audience of the gateway
	/// exactly when its DER is this one. [`crate::encode`] arranges a SET out
	/// of DER order, so its DER of such an audience decodes to another value.
	///
	/// [`DerAdmission::SetOrder`]: crate::asn1::admission::DerAdmission::SetOrder
	audience: Arc<[u8]>,
	protocol: PhantomData<fn() -> P>,
}

impl<P> ColonyConfig<P> {
	/// The shared configuration `config` of a gateway that runs `P`, with the
	/// route key of its gossip ingress minted under its namespace.
	///
	/// # Errors
	///
	/// - [`ClusterError::ClockParks`] -- the clock parks its thread for each
	///   sleep, so no bounded wait of the gateway ends at its bound.
	/// - The errors of [`ClusterConfig::gossip_ingress_key`] -- the ingress is
	///   no bare servlet type of the namespace.
	/// - [`ClusterError::Frame`] -- the audience of the gateway fails to encode.
	pub(crate) fn new(config: ClusterConfig) -> Result<Self, ClusterError> {
		if config.clock.timing() == Timing::Parks {
			return Err(ClusterError::ClockParks);
		}

		let gossip_ingress = config.gossip_ingress_key()?.map(Arc::new);
		let audience = crate::der::Encode::to_der(config.tls.audience()).map_err(TightBeamError::from)?;
		let audience: Arc<[u8]> = Arc::from(audience);
		let issue_clock = Arc::new(IssueClock::new(Arc::clone(&config.clock)));
		let relay_clock = Arc::new(IssueClock::new(Arc::clone(&config.clock)));
		let config = Arc::new(config);

		Ok(Self {
			config,
			issue_clock,
			relay_clock,
			gossip_ingress,
			audience,
			protocol: PhantomData,
		})
	}

	/// The issue time of the next signed control frame of this gateway, which
	/// [`Self::control_frame`] states in `metadata.order`.
	pub(crate) fn issue_order(&self) -> IssuedOrder {
		self.issue_clock.issue()
	}

	/// The issue time of the next relay of a rumor, which each relay frame of
	/// that relay states.
	///
	/// Each member reads the relay frame that names it alone, so the frames
	/// of one relay share one order, and the relay clock moves once for each
	/// relay, whatever the count of members.
	pub(crate) fn relay_order(&self) -> IssuedOrder {
		self.relay_clock.issue()
	}

	/// The route key that the gateway delivers admitted rumors under, or
	/// [`None`] when it delivers none to a local servlet.
	pub(crate) fn gossip_ingress(&self) -> Option<&ServletTypeKey> {
		self.gossip_ingress.as_deref()
	}

	/// Whether `audience`, as a request names it, names this gateway: its DER
	/// is the DER of the audience of this gateway.
	pub(crate) fn names_this_gateway(&self, audience: ArrivedElement<'_>) -> bool {
		audience.as_der() == self.audience.as_ref()
	}

	/// Refuses a control frame whose `audience` names another gateway than
	/// this one. A hive or a relaying peer names the audience of the gateway
	/// that it dialed, so a frame signed for one gateway applies at that
	/// gateway alone.
	///
	/// # Errors
	///
	/// - [`ClusterError::AudienceMismatch`] -- `audience` names another gateway.
	pub(crate) fn refuse_other_audience(&self, audience: ArrivedElement<'_>) -> Result<(), ClusterError> {
		if !self.names_this_gateway(audience) {
			return Err(ClusterError::AudienceMismatch);
		}

		Ok(())
	}
}

// The impl is manual because a derive would demand `P: Clone`, and the
// configuration is reference-counted regardless of `P`.
impl<P> Clone for ColonyConfig<P> {
	fn clone(&self) -> Self {
		let (issue_clock, relay_clock) = (Arc::clone(&self.issue_clock), Arc::clone(&self.relay_clock));
		let gossip_ingress = self.gossip_ingress.as_ref().map(Arc::clone);
		let (config, audience) = (Arc::clone(&self.config), Arc::clone(&self.audience));
		Self {
			config,
			issue_clock,
			relay_clock,
			gossip_ingress,
			audience,
			protocol: PhantomData,
		}
	}
}

impl<P> Deref for ColonyConfig<P> {
	type Target = ClusterConfig;

	fn deref(&self) -> &ClusterConfig {
		&self.config
	}
}

impl<P: Protocol> ColonyConfig<P> {
	/// Admits a work request or a routed stream open to `target`: it clamps
	/// the `wire` budget to the operator's cap and runs the export gates, which
	/// read whether a peer relayed the request.
	///
	/// The unary work arm and the stream gate both admit through it, so the
	/// two read one clamp of one octet and one export verdict. A refusal that
	/// the caller answers comes back as the inner `Err`.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- `trace` refused the record of the export verdict.
	pub(crate) fn admit_target(
		&self,
		target: &Urn<'_>,
		wire: WireHopBudget,
		session: &SessionContext,
		trace: &TraceCollector,
	) -> Result<Result<HopBudget, TransitStatus>, TightBeamError> {
		let budget = HopBudget::from_wire(wire, self.peer.max_hops);
		let relayed = budget.is_relayed();
		let status = self.evaluate_export_gates(target, session, relayed, trace)?;
		if status != TransitStatus::Ok {
			return Ok(Err(status));
		}

		Ok(Ok(budget))
	}
}

impl<P: ColonyDialProtocol> ColonyConfig<P> {
	/// `builder`, set to digest its frame witness under the colony digest.
	pub(crate) fn witnessed<T>(&self, builder: FrameBuilder<T>) -> FrameBuilder<T>
	where
		T: Message + CheckDigestOid<ColonyDigest<P>>,
	{
		builder.with_witness_hasher::<ColonyDigest<P>>()
	}

	/// The builder of a signed control frame of this gateway: `message` at
	/// V2 under `id`, with network-control priority, the frame witness under
	/// the colony digest, and `issued` in `metadata.order`.
	///
	/// - The replay guard of a receiver refuses a second frame of one signer
	///   at one order, so the order comes from the issue clock of the gateway.
	/// - Priority is a metadata field of V2 or later, so the frame is V2.
	pub(crate) fn control_frame<T>(&self, id: impl AsRef<[u8]>, issued: IssuedOrder, message: T) -> FrameBuilder<T>
	where
		T: Message + CheckDigestOid<ColonyDigest<P>>,
	{
		let builder = Self::control_builder(id, issued).with_message(message);
		self.witnessed(builder)
	}

	/// The builder of a signed control frame of `request`, a lent request, by
	/// the rule of [`Self::control_frame`].
	pub(crate) fn lent_request_frame(
		&self,
		id: impl AsRef<[u8]>,
		issued: IssuedOrder,
		request: &LentRequest<'_>,
	) -> FrameBuilder<ClusterRequest>
	where
		ClusterRequest: CheckDigestOid<ColonyDigest<P>>,
	{
		let builder = Self::control_builder(id, issued).with_lent_message(request);
		self.witnessed(builder)
	}

	/// The builder of a control frame under `id` with `issued` in
	/// `metadata.order`, at V2 with network-control priority.
	fn control_builder<T: Message>(id: impl AsRef<[u8]>, issued: IssuedOrder) -> FrameBuilder<T> {
		let builder = FrameBuilder::from(Version::V2).with_id(id).with_order(issued.instant().get());
		builder.with_priority(MessagePriority::NetworkControl)
	}

	/// The builder of a rumor frame that this gateway signs as its origin:
	/// `body`, a lent rumor, at V2 under `id`, issued at `order`, with `reach`
	/// on its `metadata.lifetime` by the rule of [`GossipRumor`], and the frame
	/// witness under the colony digest.
	pub(crate) fn rumor_frame(
		&self,
		id: impl AsRef<[u8]>,
		order: u64,
		reach: RumorReach,
		body: &impl LentMessage<GossipRumor>,
	) -> FrameBuilder<GossipRumor> {
		let builder = FrameBuilder::from(Version::V2)
			.with_id(id)
			.with_order(order)
			.with_lifetime(reach.lifetime())
			.with_lent_message(body);

		self.witnessed(builder)
	}
}

/// The gateway request contexts that the runtime tests hand frames to.
#[cfg(test)]
pub(crate) mod fixtures {
	use std::sync::Arc;

	use super::{ColonyConfig, ColonyDigest, GatewayRuntimeCtx};
	use crate::builder::frame::{CheckDigestOid, FrameBuilder};
	use crate::builder::TypeBuilder;
	use crate::colony::cluster::gossip::RumorReach;
	use crate::colony::cluster::{Cluster, ClusterConfig, ClusterGateway};
	use crate::colony::protocol::GossipRumor;
	use crate::testing::TestFrame;
	use crate::trace::TraceCollector;
	use crate::transport::TokioListener;
	use crate::urn::Urn;
	use crate::{Frame, Message, Version};

	/// A gateway request context beside the trace and the connection trace
	/// that it records on.
	pub(crate) struct Audited {
		/// The request context, which binds no listener.
		pub(crate) gateway: GatewayRuntimeCtx<TokioListener>,
		/// The trace that records the events of a proven peer.
		pub(crate) trace: Arc<TraceCollector>,
		/// The trace that records the events of an anonymous connection.
		pub(crate) connections: Arc<TraceCollector>,
	}

	impl Audited {
		/// A gateway under `config`, with two traces of its own.
		///
		/// Its connection trace replaces the one that
		/// [`GatewayRuntimeCtx::new`] derives, which shares the assertions of
		/// `trace`, so [`Self::counts`] reads each trace apart.
		pub(crate) fn of(config: ClusterConfig) -> Self {
			let (trace, connections) = (Arc::new(TraceCollector::new()), Arc::new(TraceCollector::new()));
			let gateway = GatewayRuntimeCtx::<TokioListener>::new(config, Arc::clone(&trace));
			let gateway = gateway.expect("a test configuration mints its gossip ingress key");
			let gateway = GatewayRuntimeCtx { connections: Arc::clone(&connections), ..gateway };
			Self { gateway, trace, connections }
		}

		/// The count of `event` on the trace, then on the connection trace.
		pub(crate) fn counts(&self, event: Urn<'static>) -> (usize, usize) {
			(self.trace.recorded(&event), self.connections.recorded(&event))
		}
	}

	impl ColonyConfig<TokioListener> {
		/// `config` as the configuration of a house gateway, whose colony
		/// digest is SHA3-256.
		pub(crate) fn house(config: ClusterConfig) -> Self {
			ColonyConfig::new(config).expect("a test configuration mints its gossip ingress key")
		}

		/// `message` in the V2 frame `id`, issued at the reading of this
		/// gateway's clock, witnessed under its colony digest, and signed by
		/// its own identity.
		pub(crate) fn self_signed<T>(&self, id: impl AsRef<[u8]>, message: T) -> Frame
		where
			T: Message + CheckDigestOid<ColonyDigest<TokioListener>>,
		{
			let issued = FrameBuilder::from(Version::V2).with_id(id).with_order(self.clock.unix().get());
			let built = self.witnessed(issued.with_message(message)).build();
			TestFrame::signed_by(built.expect("a witnessed frame builds"), self.tls.identity())
		}

		/// The rumor of `body` at `reach` in the frame `id` of
		/// [`ColonyConfig::rumor_frame`], issued at the reading of this
		/// gateway's clock and signed by its own identity.
		pub(crate) fn own_rumor(&self, id: impl AsRef<[u8]>, body: GossipRumor, reach: RumorReach) -> Frame {
			let built = self.rumor_frame(id, self.clock.unix().get(), reach, &body).build();
			TestFrame::signed_by(built.expect("a witnessed frame builds"), self.tls.identity())
		}
	}

	impl ClusterGateway<TokioListener> {
		/// A live gateway under `config` on a loopback port, which records on
		/// `trace`.
		pub(crate) async fn started(config: ClusterConfig, trace: Arc<TraceCollector>) -> Self {
			let started = ClusterGateway::start(trace, config).await;
			started.expect("a gateway binds a loopback port")
		}
	}
}

#[cfg(test)]
mod tests {
	use core::time::Duration;
	use std::sync::Arc;

	use super::ColonyConfig;
	use crate::clock::BlockingClock;
	use crate::colony::cluster::{ClusterConfig, ClusterError};
	use crate::testing::fixtures::TestClock;
	use crate::testing::TestResult;
	use crate::transport::TokioListener;

	/// A clock that parks its thread for each sleep runs every bounded wait
	/// unbounded, so the gateway refuses it.
	#[test]
	fn a_gateway_refuses_a_clock_that_parks() {
		let mut config = ClusterConfig::fixture();
		config.clock = Arc::new(BlockingClock::default());

		let refused = ColonyConfig::<TokioListener>::new(config);
		assert!(matches!(refused, Err(ClusterError::ClockParks)));
	}

	/// The relay clock is apart from the issue clock, so a relay order leaves
	/// the next control order where it stood, and the stamps of each clock
	/// start at the reading of the clock.
	#[test]
	fn a_relay_order_moves_no_control_order() -> TestResult {
		let mut config = ClusterConfig::fixture();
		config.clock = TestClock::erased(&TestClock::manual());

		let colony = ColonyConfig::<TokioListener>::new(config)?;
		let first = colony.issue_order().instant();
		let relayed = colony.relay_order().instant();
		let next = colony.issue_order().instant();
		let stamps = (relayed, next);

		assert_eq!(stamps, (first, first.saturating_add(Duration::from_millis(1))));
		Ok(())
	}
}
