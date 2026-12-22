//! The hive's client for the cluster control plane.
//!
//! [`ClusterLink`] carries registration, the anti-entropy re-announce, and
//! the scaling fan-out. All three share one control frame shape, signed when
//! hive TLS is configured, the same transport identity rules, and the hive's
//! trace.

use core::future::Future;
use core::time::Duration;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::builder::TypeBuilder;
use crate::colony::hive::{HiveConfig, ServletRegistry};
use crate::colony::protocol::{
	ClusterRequest, IssueClock, IssuedOrder, LentRegistration, LentRequest, RegisterHiveResponse,
	ServletAddressUpdateResponse, ServletChange,
};
use crate::crypto::x509::utils::SignerIdentifierRef;
use crate::crypto::x509::Certificate;
use crate::instrumentation::events::HIVE_REREGISTERED;
use crate::policy::TransitStatus;
use crate::runtime::{rt, TaskGroup};
use crate::trace::{TraceCollector, TraceHandle};
use crate::transport::accept::ConnectionTerms;
use crate::transport::error::TransportError;
use crate::transport::multiplex::MuxConnector;
use crate::transport::state::{DialableEncryption, EncryptedProtocolState};
use crate::transport::{EndpointConfig, MessageEmitter, Protocol, TransportResult};
use crate::urn::Urn;
use crate::{Frame, TightBeamError, Version};

/// This hive's link to the gateways it registered with.
///
/// # Shared state
///
/// Registration, the anti-entropy re-announce, and the scaling fan-out read
/// one slate, gateway list, control address, and configuration. The link
/// holds all four, so a caller names the operation and the link supplies the
/// state.
///
/// # Poison recovery
///
/// The gateway list changes by one push at a time, so a thread that panicked
/// under the lock left a whole list. The link recovers a poisoned lock, and
/// the announcements go on.
///
/// # Warning
///
/// Each transport the link dials records into the hive's trace, so the trace
/// holds the session of each dial, a failed one included. The default
/// `BoundedMemorySink` drops each event past `max_events`, the hive's own
/// included, so a long-lived hive needs an `EventSink` that forwards each
/// event, or a reader that drains the trace.
pub struct ClusterLink<P: Protocol, R: ServletRegistry> {
	servlets: Arc<R>,
	cluster_addrs: Arc<RwLock<Vec<P::Address>>>,
	/// The bytes of the hive's control address, which each registration
	/// lends.
	hive_addr: Arc<[u8]>,
	config: Arc<HiveConfig>,
	/// The hive's trace, which each announcement records into.
	trace: Arc<TraceCollector>,
	/// The terms the link sets on each transport it dials: the hive's trace,
	/// and no mux offer, because each control exchange is one request.
	terms: ConnectionTerms,
	/// The issue times of the hive's control frames, which the hive shares
	/// with every link it builds.
	issue_clock: Arc<IssueClock>,
}

impl<P: Protocol, R: ServletRegistry> Clone for ClusterLink<P, R>
where
	P::Address: Clone,
{
	fn clone(&self) -> Self {
		Self {
			servlets: Arc::clone(&self.servlets),
			cluster_addrs: Arc::clone(&self.cluster_addrs),
			hive_addr: Arc::clone(&self.hive_addr),
			config: Arc::clone(&self.config),
			trace: Arc::clone(&self.trace),
			terms: self.terms.clone(),
			issue_clock: Arc::clone(&self.issue_clock),
		}
	}
}

/// One scaling change of a hive at its issue order, which the fan-out names
/// for each gateway in turn.
struct ScalingNotice<'a> {
	/// The identity URN of the hive that the update names.
	hive_urn: &'a Urn<'static>,
	/// The change to the slate.
	change: &'a ServletChange,
	/// The order of the change.
	order: IssuedOrder,
}

impl ScalingNotice<'_> {
	/// The address update of this change, named for `gateway`.
	fn request<'b>(&'b self, gateway: SignerIdentifierRef<'b>) -> LentRequest<'b> {
		let update = self.change.update(self.hive_urn, gateway);
		LentRequest::ServletAddressUpdate(update)
	}
}

impl<P, R> ClusterLink<P, R>
where
	P: Protocol + Send + Sync + 'static,
	P::Address: Clone + Copy + Send + Sync + 'static,
	P::Stream: Send + 'static,
	P::Error: Send + 'static,
	P::Transport: MessageEmitter + MuxConnector + EncryptedProtocolState + Send + 'static,
	R: ServletRegistry + 'static,
	TightBeamError: From<P::Error>,
{
	/// Binds the hive's slate, control address, configuration, trace, and
	/// issue clock to its gateway list.
	pub(crate) fn new(
		servlets: Arc<R>,
		cluster_addrs: Arc<RwLock<Vec<P::Address>>>,
		hive_addr: P::Address,
		config: Arc<HiveConfig>,
		trace: Arc<TraceCollector>,
		issue_clock: Arc<IssueClock>,
	) -> Self {
		let handle = TraceHandle::new(Arc::clone(&trace));
		let terms = ConnectionTerms::new(handle, None);
		let hive_addr: Vec<u8> = hive_addr.into();
		let hive_addr = Arc::from(hive_addr);

		Self { servlets, cluster_addrs, hive_addr, config, trace, terms, issue_clock }
	}

	/// Takes the read lock of the gateway list, and recovers a poisoned lock.
	fn addrs(&self) -> RwLockReadGuard<'_, Vec<P::Address>> {
		self.cluster_addrs.read().unwrap_or_else(PoisonError::into_inner)
	}

	/// Takes the write lock of the gateway list, and recovers a poisoned lock.
	fn addrs_mut(&self) -> RwLockWriteGuard<'_, Vec<P::Address>> {
		self.cluster_addrs.write().unwrap_or_else(PoisonError::into_inner)
	}

	/// Returns a copy of the list of gateways that accepted this hive.
	pub fn gateways(&self) -> Vec<P::Address> {
		self.addrs().clone()
	}

	/// Returns whether any gateway accepted this hive.
	pub fn has_gateways(&self) -> bool {
		!self.addrs().is_empty()
	}

	/// Records `gateway` as a gateway that accepted this hive.
	///
	/// Registration is idempotent, so the list holds one row per gateway and
	/// each beat of [`ClusterLink::spawn_reregister`] dials each gateway once.
	pub fn remember(&self, gateway: P::Address) {
		let mut addrs = self.addrs_mut();
		if !addrs.contains(&gateway) {
			addrs.push(gateway);
		}
	}

	/// Sends one registration of the current slate to `gateway`, signed when
	/// hive TLS is configured, and named for the gateway that the dial
	/// authenticated.
	///
	/// # Errors
	///
	/// - [`TightBeamError::MissingResponse`] -- the gateway answers with no frame.
	/// - [`TransportError::MissingEncryption`] -- the dial authenticated no gateway.
	/// - [`TightBeamError`] -- the dial, the handshake, the read of the
	///   identifier of the presented certificate, the frame's build or
	///   signature, the exchange, or the decode of the answer fails.
	pub async fn register(&self, gateway: P::Address) -> Result<RegisterHiveResponse, TightBeamError> {
		let mut transport = self.dial(gateway).await?;
		let presented = Self::presented_certificate(&mut transport).await?;
		let audience = SignerIdentifierRef::try_from(presented.as_ref())?;

		// The order comes before the read of the slate, so a scaling change
		// that the read misses takes a later order, and the gateway applies
		// that change after this slate (CWE-362).
		let (order, servlet_addresses) = self.issue_clock.stamped(|| self.servlets.slate());
		let request = LentRequest::RegisterHive(LentRegistration {
			hive_addr: &self.hive_addr,
			servlet_addresses: &servlet_addresses,
			metadata: Some(b"hive"),
			gateway: audience,
		});

		let frame = self.control_frame(b"hive-registration", order, &request).await?;
		let response_frame = transport.emit(frame, None).await?.ok_or(TightBeamError::MissingResponse)?;
		response_frame.decode_message::<RegisterHiveResponse>()
	}

	/// Announces the current slate to `gateway`, and records the last status
	/// of [`Self::registration_status`] as [`HIVE_REREGISTERED`].
	///
	/// A gateway that answers `Aborted` holds a newer frame of this hive. Only
	/// a later slate carries the changes of a refused frame, so the
	/// announcement stamps the slate again under the notify retry policy
	/// (CWE-362).
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the event, the fault the `testing-fault` feature injects.
	async fn announce_to(&self, gateway: P::Address) -> Result<(), TightBeamError> {
		let max_attempts = self.config.control.notify_retry.max_attempts();
		let mut status = self.registration_status(gateway).await;
		for attempt in 0..max_attempts {
			if status != TransitStatus::Aborted {
				break;
			}

			self.retry_delay(attempt).await;
			status = self.registration_status(gateway).await;
		}

		let label = status.as_str();
		let evidence = || -> Option<Vec<u8>> { Some(gateway.into()) };
		let trace = &self.trace;
		trace.emit_event_with_value_and_rendered_evidence(HIVE_REREGISTERED, label, status, evidence)
	}

	/// The status of one registration of the current slate at `gateway`, or
	/// `Unavailable` for a registration that failed.
	async fn registration_status(&self, gateway: P::Address) -> TransitStatus {
		let outcome = self.register(gateway).await;
		outcome.map(|response| response.status).unwrap_or(TransitStatus::Unavailable)
	}

	/// Re-announces the current slate to every registered gateway, and
	/// records the answer of each one.
	///
	/// Gateway registries are soft state, so a gateway that misses this
	/// announcement stays divergent until the next beat re-announces.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the record of an answer, the
	///   fault the `testing-fault` feature injects. The gateways after it hear
	///   no announcement.
	pub(crate) async fn announce_slate(&self) -> Result<(), TightBeamError> {
		for gateway in self.gateways() {
			self.announce_to(gateway).await?;
		}

		Ok(())
	}

	/// Runs the anti-entropy beat that re-announces the slate on an interval.
	///
	/// The beat runs until the hive stops. A drained hive announces its
	/// emptied slate at each beat, so a gateway that refused the announcement
	/// of the drain retires the routes of the hive at a later beat.
	pub fn spawn_reregister(&self) -> rt::JoinHandle {
		let link = self.clone();
		rt::spawn(async move {
			let Some(interval) = link.config.control.reregister_interval else {
				return;
			};

			let clock = Arc::clone(&link.config.clock);
			let beat: Result<(), TightBeamError> = async move {
				loop {
					clock.sleep(interval).await;
					link.announce_slate().await?;
				}
			}
			.await;

			// A trace fault ends the beat, which is the effect a
			// `testing-fault` injection observes.
			drop(beat);
		})
	}

	/// Fans out one scaling update, an add or a removal that landed in the
	/// slate, to every registered gateway.
	///
	/// - A hive whose URN failed to derive withholds the update, because the update names the hive.
	/// - The update takes its order before this call returns, so the order follows the change (CWE-362).
	/// - The fan-out runs under `tasks`, so a hive stop also stops its retries.
	/// - A spent retry or an unbuilt frame falls back to the full slate, which records each gateway's answer.
	pub(crate) fn notify_scaling(
		&self,
		tasks: &TaskGroup,
		hive_urn: Option<&Arc<Urn<'static>>>,
		change: ServletChange,
	) {
		let Some(hive_urn) = hive_urn.map(Arc::clone) else {
			return;
		};

		tasks.spawn(self.scaling_notice(hive_urn, change));
	}

	/// The fan-out of one scaling update of the hive at `hive_urn`, at an
	/// order that issues in this call.
	///
	/// The fan-out can run after a later change issues its order, so the
	/// order of this change issues before the fan-out runs.
	fn scaling_notice(
		&self,
		hive_urn: Arc<Urn<'static>>,
		change: ServletChange,
	) -> impl Future<Output = ()> + Send + 'static {
		let order = self.issue_clock.issue();
		let link = self.clone();
		async move {
			let gateways = link.gateways();
			if gateways.is_empty() {
				return;
			}

			let notice = ScalingNotice { hive_urn: &hive_urn, change: &change, order };
			let any_failed = link.fanout_scaling_update(&gateways, &notice).await;
			if !any_failed {
				return;
			}

			// A trace fault ends the fallback, which is the effect a
			// `testing-fault` injection observes.
			let announced = link.announce_slate().await;
			drop(announced);
		}
	}

	/// The endpoint configuration of a cluster dial.
	///
	/// A hive dials the cluster, so [`DialableEncryption::new`] checks the
	/// dialer rule here, before the dial writes a frame. A hive identity with
	/// no trust store would present itself to whoever answers the cluster
	/// address (CWE-295). A TLS-registered hive never falls back to cleartext
	/// for a scaling update (CWE-319).
	fn endpoint(&self) -> TransportResult<EndpointConfig<P::CryptoProvider>> {
		let encryption = DialableEncryption::new(self.config.gateway_dial())?;
		Ok(EndpointConfig::new(encryption, Arc::clone(&self.config.clock)))
	}

	/// Opens one transport to `gateway` under this hive's identity.
	async fn dial(&self, gateway: P::Address) -> Result<P::Transport, TightBeamError> {
		let endpoint = self.endpoint()?;
		let transport = self.connect(gateway, endpoint).await?;
		Ok(transport)
	}

	/// Completes the handshake of `transport`, and returns the certificate that
	/// the gateway presented in it, whose `SignerIdentifier` a control frame
	/// names as its audience.
	///
	/// # Errors
	///
	/// - [`TransportError::MissingEncryption`] -- the dial authenticated no gateway.
	/// - [`TightBeamError`] -- the handshake fails.
	async fn presented_certificate(transport: &mut P::Transport) -> Result<Arc<Certificate>, TightBeamError> {
		transport.complete_client_handshake().await?;
		let presented = transport.session_state().peer_certificate_arc();
		Ok(presented.ok_or(TransportError::MissingEncryption)?)
	}

	/// Connects to `gateway` under `endpoint`, within its operation timeout,
	/// and sets the link's terms on the transport before its handshake. Every
	/// dial of the link connects here.
	async fn connect(
		&self,
		gateway: P::Address,
		endpoint: EndpointConfig<P::CryptoProvider>,
	) -> TransportResult<P::Transport> {
		let stream = endpoint.dial::<P>(gateway).await?;
		let transport = P::create_transport(stream, endpoint);
		Ok(self.terms.apply(transport))
	}

	/// Builds the hive-to-cluster control frame of `request` at `order`,
	/// signed when hive TLS is configured.
	async fn control_frame(
		&self,
		id: impl AsRef<[u8]>,
		order: IssuedOrder,
		request: &LentRequest<'_>,
	) -> Result<Frame, TightBeamError> {
		let id = id.as_ref();
		// `metadata.order` is the control freshness binding (CWE-294), and the
		// orders of the hive increase strictly.
		match self.config.hive_tls.as_ref() {
			Some(hive_tls) => {
				// Signatures are a V1 field, so a signed frame is V1.
				let mut signed = Version::V1
					.compose::<ClusterRequest>()
					.with_id(id)
					.with_order(order.instant().get())
					.with_lent_message(request)
					.build()?;
				signed.sign_with_provider(hive_tls.identity()).await?;
				Ok(signed)
			}
			None => {
				let frame = Version::V0
					.compose::<ClusterRequest>()
					.with_id(id)
					.with_order(order.instant().get())
					.with_lent_message(request)
					.build()?;
				Ok(frame)
			}
		}
	}

	/// Sends `notice` to every gateway and returns whether any gateway failed
	/// to accept it.
	async fn fanout_scaling_update(&self, gateways: impl AsRef<[P::Address]>, notice: &ScalingNotice<'_>) -> bool {
		let mut any_failed = false;

		let gateways = gateways.as_ref();
		for gateway in gateways.iter().copied() {
			let accepted = self.emit_scaling_update_with_retry(gateway, notice).await;
			if !accepted {
				any_failed = true;
			}
		}

		any_failed
	}

	/// Sends `notice` to `gateway` under the notify retry policy and returns
	/// whether the gateway accepted it.
	///
	/// Each attempt names the gateway that its own handshake authenticated,
	/// so each frame is signed for the gateway that reads it.
	async fn emit_scaling_update_with_retry(&self, gateway: P::Address, notice: &ScalingNotice<'_>) -> bool {
		// The provisioning holds across attempts, so a refused endpoint is a
		// configuration fault that no retry of this loop repairs.
		let Ok(endpoint) = self.endpoint() else {
			return false;
		};

		let max_attempts = self.config.control.notify_retry.max_attempts();
		for attempt in 0..=max_attempts {
			let Ok(mut transport) = self.connect(gateway, endpoint.clone()).await else {
				self.retry_delay(attempt).await;
				continue;
			};

			let Ok(presented) = Self::presented_certificate(&mut transport).await else {
				self.retry_delay(attempt).await;
				continue;
			};
			let Ok(audience) = SignerIdentifierRef::try_from(presented.as_ref()) else {
				self.retry_delay(attempt).await;
				continue;
			};

			// A frame that fails to build reaches no gateway, so the slate
			// announcement of the caller takes its place.
			let request = notice.request(audience);
			let Ok(frame) = self.control_frame(b"scaling-update", notice.order, &request).await else {
				return false;
			};

			// A transport-level answer is not acceptance, so the body MUST
			// carry `TransitStatus::Ok`.
			match transport.emit(frame, None).await {
				Ok(Some(response)) => {
					let decoded = response.decode_message::<ServletAddressUpdateResponse>();
					if matches!(decoded, Ok(body) if body.status == TransitStatus::Ok) {
						return true;
					}

					self.retry_delay(attempt).await;
				}
				Ok(None) | Err(_) => {
					self.retry_delay(attempt).await;
				}
			}
		}

		false
	}

	/// Waits out the notify retry policy's delay before `attempt`'s retry,
	/// on the hive clock. After the last attempt it returns at once, because
	/// no retry follows.
	async fn retry_delay(&self, attempt: usize) {
		let policy = &self.config.control.notify_retry;
		if attempt < policy.max_attempts() {
			let delay = Duration::from_millis(policy.delay_ms(attempt));
			self.config.clock.sleep(delay).await;
		}
	}
}

#[cfg(test)]
mod tests {
	use std::net::{Ipv4Addr, SocketAddr, TcpListener};

	use super::*;
	use crate::colony::cluster::{Cluster, ClusterConfig, ClusterGateway, ClusterTlsConfig};
	use crate::colony::hive::{HashMapRegistry, HiveTlsConfig};
	use crate::colony::protocol::ServletInfo;
	use crate::colony::urn::ColonyNamespace;
	use crate::crypto::x509::store::CertificateTrust;
	use crate::crypto::x509::KeyPurposes;
	use crate::testing::fixtures::{TestClock, TestIdentity, TestStore};
	use crate::testing::{TestCertificate, TestKey, TestResult};
	use crate::transport::handshake::PeerAuthentication;
	use crate::transport::policy::RestartExponentialBackoff;
	use crate::transport::tcp::TightBeamSocketAddr;
	use crate::transport::TokioListener;

	/// A scaling notice takes its order when it is made, so its order follows
	/// the change it names however late its fan-out runs, and the fan-out
	/// issues no order of its own. The clock stays still, so each order is one
	/// millisecond past the one before it. No dial reaches the one gateway,
	/// so the fan-out ends at its fallback, which stamps nothing.
	#[tokio::test]
	async fn a_scaling_update_takes_its_order_before_its_fan_out_runs() {
		let clock = TestClock::manual();
		let issue_clock = Arc::new(IssueClock::new(TestClock::erased(&clock)));
		let hive_addr = TightBeamSocketAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 7020)));
		let link = ClusterLink::<TokioListener, HashMapRegistry>::new(
			Arc::new(HashMapRegistry::default()),
			Arc::default(),
			hive_addr,
			Arc::new(no_retry_config()),
			Arc::new(TraceCollector::default()),
			Arc::clone(&issue_clock),
		);
		link.remember(closed_gateway());

		let hive_urn = Arc::new(ColonyNamespace::hive_fixture("127.0.0.1:7020"));
		let removed = ServletChange::Removed(ColonyNamespace::instance_fixture("echo", "127.0.0.1:7021"));
		let before = issue_clock.issue().instant();

		let notice = link.scaling_notice(hive_urn, removed);
		let made = issue_clock.issue().instant();
		assert_eq!(made, before.saturating_add(Duration::from_millis(2)));

		notice.await;

		let after = issue_clock.issue().instant();
		assert_eq!(after, made.saturating_add(Duration::from_millis(1)));
	}

	/// A hive names the gateway that the handshake of each dial
	/// authenticated, so a gateway of another identity than the hive applies
	/// the registration and the scaling update that follows it.
	#[tokio::test]
	async fn a_hive_names_the_gateway_its_handshake_authenticated() -> TestResult {
		let hive_key = TestKey::fixed(0x03);
		let hive_certificate = TestCertificate::self_signed(&hive_key);
		let gateway_key = TestKey::fixed(0x02);
		let gateway_certificate = TestCertificate::self_signed(&gateway_key);

		let hive_trust: Arc<dyn CertificateTrust> = Arc::new(TestStore::holding([hive_certificate.clone()]));
		let tls = ClusterTlsConfig::fixture_of(gateway_certificate.clone(), gateway_key).with_hive_trust(hive_trust);
		let gateway = ClusterGateway::<TokioListener>::started(ClusterConfig::new(tls), Arc::default()).await;

		let identity = TestIdentity::presenting(hive_certificate, &hive_key);
		let hive_tls = HiveTlsConfig::from_identity(identity, PeerAuthentication::Anonymous, KeyPurposes::HOUSE)?;
		let gateway_trust: Arc<dyn CertificateTrust> = Arc::new(TestStore::holding([gateway_certificate]));
		let config = HiveConfig {
			hive_tls: Some(Arc::new(hive_tls)),
			trust_store: Some(gateway_trust),
			..no_retry_config()
		};

		let issue_clock = Arc::new(IssueClock::new(Arc::clone(&config.clock)));
		let hive_addr = TightBeamSocketAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 7020)));
		let link = ClusterLink::<TokioListener, HashMapRegistry>::new(
			Arc::new(HashMapRegistry::default()),
			Arc::default(),
			hive_addr,
			Arc::new(config),
			Arc::new(TraceCollector::default()),
			Arc::clone(&issue_clock),
		);

		let registered = link.register(*gateway.addr()).await?.status;

		let hive_urn = ColonyNamespace::hive_fixture("127.0.0.1:7020");
		let added = ServletChange::Added(ServletInfo::fixture("127.0.0.1:7021"));
		let notice = ScalingNotice { hive_urn: &hive_urn, change: &added, order: issue_clock.issue() };
		let any_failed = link.fanout_scaling_update([*gateway.addr()], &notice).await;

		assert_eq!((registered, any_failed), (TransitStatus::Ok, false));
		Ok(())
	}

	/// A hive configuration whose notify policy sends each frame once.
	fn no_retry_config() -> HiveConfig {
		let once = RestartExponentialBackoff { max_attempts: 0, base_delay: Duration::ZERO, jitter: None };
		let mut config = HiveConfig::default();
		config.control.notify_retry = Arc::new(once);
		config
	}

	/// The list of gateways holds one row for each gateway, however often the
	/// hive remembers it.
	#[test]
	fn a_gateway_is_remembered_once() {
		let clock = TestClock::manual();
		let address = |port| TightBeamSocketAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
		let link = ClusterLink::<TokioListener, HashMapRegistry>::new(
			Arc::new(HashMapRegistry::default()),
			Arc::default(),
			address(7030),
			Arc::new(HiveConfig::default()),
			Arc::new(TraceCollector::default()),
			Arc::new(IssueClock::new(TestClock::erased(&clock))),
		);

		let (first, second) = (address(7031), address(7032));
		link.remember(first);
		link.remember(first);
		link.remember(second);
		assert_eq!(link.gateways(), [first, second]);
	}

	/// A loopback address whose port no listener holds, so a dial to it ends
	/// at once.
	fn closed_gateway() -> TightBeamSocketAddr {
		let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback port binds");
		let addr = listener.local_addr().expect("a bound listener has an address");
		drop(listener);

		TightBeamSocketAddr::from(addr)
	}
}
