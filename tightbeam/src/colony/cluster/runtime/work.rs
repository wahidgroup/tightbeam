//! Work routing selects a route, forwards the payload, and updates the
//! pheromone scores.

use std::sync::Arc;

use crate::colony::cluster::runtime::bounds::{ColonyDialProtocol, GatewayRuntimeCtx};
use crate::colony::cluster::runtime::hop::{HivePlane, Hop, PeerPlane};
use crate::colony::cluster::servlet_registry::RoutePlane;
use crate::colony::cluster::{ClusterConfig, ClusterError, DialTarget, HopBudget, ServletEntry, ServletRegistry};
use crate::colony::protocol::{ClusterRequest, ReplyForm};
use crate::colony::urn::ServletTypeKey;
use crate::colony::work::{ClusterWorkRequest, ClusterWorkResponse};
use crate::decode;
use crate::encode;
use crate::instrumentation::events::{
	CLUSTER_WORK_FAILED, CLUSTER_WORK_FORWARDED, CLUSTER_WORK_REFUSED, CLUSTER_WORK_ROUTED, CLUSTER_WORK_UNAVAILABLE,
};
use crate::policy::TransitStatus;
use crate::trace::TraceCollector;
use crate::transport::multiplex::StreamRoute;
use crate::transport::Protocol;
use crate::urn::Urn;
use crate::{Frame, TightBeamError};

/// A route the load balancer chose for a servlet type.
///
/// - `route_key` is the pheromone key to reinforce or weaken.
/// - `dial` is the endpoint to dial.
/// - `plane` is the plane the route dials on, with the gateway a peer route names.
pub(crate) struct RouteChoice {
	pub(crate) route_key: Arc<[u8]>,
	pub(crate) dial: DialTarget,
	pub(crate) plane: RoutePlane,
}

impl RouteChoice {
	/// The choice that forwards through `entry`.
	pub(crate) fn of(entry: &ServletEntry) -> Self {
		Self {
			route_key: Arc::clone(entry.route_key()),
			dial: entry.dial_target().clone(),
			plane: entry.plane(),
		}
	}

	/// Whether the route forwards to a peer gateway.
	pub(crate) fn is_peer(&self) -> bool {
		self.plane.is_peer()
	}

	/// The hop this route dials, on the plane [`RoutePlane::hop`] names.
	pub(crate) fn hop<'p, P: Protocol>(&'p self, hive: &'p HivePlane<P>, peers: &'p PeerPlane<P>) -> Hop<'p, P> {
		let dial = self.dial.clone();
		self.plane.hop(dial, hive, peers)
	}
}

impl RoutePlane {
	/// Whether this plane forwards to a peer gateway.
	pub(crate) fn is_peer(&self) -> bool {
		matches!(self, Self::Peer { .. })
	}

	/// The hop that dials `dial` on this plane: on `hive` bound to the signer
	/// a servlet's registration names, or on `peers` bound to the gateway a
	/// peer route names.
	pub(crate) fn hop<'p, P: Protocol>(
		&'p self,
		dial: DialTarget,
		hive: &'p HivePlane<P>,
		peers: &'p PeerPlane<P>,
	) -> Hop<'p, P> {
		match self {
			Self::Hive { signer } => hive.servlet(dial, Arc::clone(signer)),
			Self::Peer { gateway_id } => peers.hop(dial, gateway_id),
		}
	}

	/// Delivers one forward on `hop`, a hop of this plane, and returns the
	/// frame that answered it.
	///
	/// - A local servlet receives the client's frame on the hive trust plane:
	///   the frame `frame_cache` holds, or the decode of `payload`.
	/// - A peer gateway receives `payload` as a Work envelope with `budget`
	///   decremented, on the peer trust plane.
	async fn deliver<P: ColonyDialProtocol>(
		&self,
		hop: Hop<'_, P>,
		servlet_type: &Urn<'static>,
		payload: Vec<u8>,
		budget: HopBudget,
		frame_cache: &mut Option<Frame>,
	) -> Result<Frame, ClusterError> {
		match self {
			Self::Hive { .. } => {
				let frame = match frame_cache.take() {
					Some(frame) => frame,
					None => decode(&payload)?,
				};
				hop.deliver_frame(frame).await
			}
			Self::Peer { .. } => {
				let work = budget.relayed_work(servlet_type.clone(), payload);
				let envelope = encode(&ClusterRequest::Work(work))?;
				hop.deliver_envelope(envelope).await
			}
		}
	}

	/// Classifies one forward this plane answered with `reply`.
	///
	/// - A local servlet's reply returns encoded whole, so the client verifies
	///   the servlet's envelope end to end.
	/// - A peer gateway's reply is its work response, which the reply carries
	///   ([`Frame::decode_message`]), or a garbled answer.
	///
	/// # Errors
	///
	/// - [`ClusterError::Frame`] -- a local servlet's reply frame does not encode.
	fn classify(&self, reply: Frame) -> Result<ForwardOutcome, ClusterError> {
		let outcome = match self {
			Self::Hive { .. } => ForwardOutcome::Local(encode(&reply)?),
			Self::Peer { .. } => match reply.decode_message::<ClusterWorkResponse>() {
				Ok(peer_response) => ForwardOutcome::Peer(peer_response),
				Err(_) => ForwardOutcome::PeerGarbled,
			},
		};

		Ok(outcome)
	}

	/// The route a splice on this plane stamps on its open: local on the hive
	/// plane, and relayed to `target` with `budget` decremented on the peer
	/// plane.
	pub(crate) fn stream_route(&self, target: &Urn<'static>, budget: HopBudget) -> StreamRoute {
		match self {
			Self::Hive { .. } => StreamRoute::local(),
			Self::Peer { .. } => budget.relayed_route(target),
		}
	}
}

/// The selection a work forward runs: the pheromone choice, or the one retry
/// on the next-best trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selection {
	/// The pheromone choice.
	First,
	/// The retry after a first attempt that proved the frame never ran.
	Retry,
}

impl Selection {
	/// The selection that follows an attempt under this one. `undelivered`
	/// is whether the answer of the attempt proves that the frame never ran,
	/// and `None` settles the forward with that answer.
	fn after(self, undelivered: bool) -> Option<Self> {
		match self {
			Self::First if undelivered => Some(Self::Retry),
			Self::First | Self::Retry => None,
		}
	}
}

/// The decoded outcome of one answered forward.
///
/// The response decodes once, so the failover check and the settle share one
/// parse.
enum ForwardOutcome {
	/// A local servlet answered. The bytes are its encoded reply frame.
	Local(Vec<u8>),
	/// A peer gateway answered with a decoded work response.
	Peer(ClusterWorkResponse),
	/// A peer gateway answered with bytes that do not decode.
	PeerGarbled,
}

impl ForwardOutcome {
	/// Whether the answer proves that the frame never ran, so a retry on
	/// another route runs it at most once.
	///
	/// - A peer's [`TransitStatus::Unavailable`] proves it, because a gateway
	///   answers it only for a frame it proved undelivered
	///   ([`ClusterError::forward_status`]).
	/// - A garbled reply follows a delivered frame, so it proves nothing.
	/// - Every other refusal relays unchanged, so the caller keeps its retryability contract.
	fn proves_undelivered(&self) -> bool {
		match self {
			Self::Local(_) | Self::PeerGarbled => false,
			Self::Peer(peer_response) => peer_response.status == TransitStatus::Unavailable,
		}
	}

	/// The status this forward settles with.
	///
	/// - A local servlet's reply is `Ok`.
	/// - A peer gateway's answer carries its own status.
	/// - A garbled reply is `Unknown`, because the peer read the frame, so it may have run.
	fn status(&self) -> TransitStatus {
		match self {
			Self::Local(_) => TransitStatus::Ok,
			Self::Peer(peer_response) => peer_response.status,
			Self::PeerGarbled => TransitStatus::Unknown,
		}
	}
}

impl<P: Protocol> GatewayRuntimeCtx<P> {
	/// Records on `trace` a work request or a stream splice that the gateway
	/// refuses with `status` before route selection, and returns that status.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the event, the fault the `testing-fault` feature injects.
	pub(crate) fn refuse_work(
		&self,
		status: TransitStatus,
		trace: &TraceCollector,
	) -> Result<TransitStatus, TightBeamError> {
		trace.emit_event_with_value_and_evidence(CLUSTER_WORK_REFUSED, status.as_str(), status, None)?;
		Ok(status)
	}

	/// Records on `trace` a work request or a stream splice whose servlet type
	/// has no live trail at its first route selection.
	///
	/// - `retry_of` is the route key that a failed first selection excludes, or `None` for the first one.
	/// - A retry records nothing, because it traced its failure on the trail it weakened.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the event, the fault the `testing-fault` feature injects.
	pub(crate) fn record_no_trail(
		&self,
		retry_of: Option<&[u8]>,
		trace: &TraceCollector,
	) -> Result<(), TightBeamError> {
		if retry_of.is_some() {
			return Ok(());
		}

		trace.emit_marker(CLUSTER_WORK_UNAVAILABLE)
	}

	/// Weakens the trail that failed, records it on `trace`, and answers the
	/// caller with `status`.
	fn work_trail_fail(
		&self,
		route_key: &Arc<[u8]>,
		frame: &Frame,
		status: TransitStatus,
		trace: &TraceCollector,
	) -> Result<Option<Frame>, TightBeamError> {
		let registry = &self.servlet_registry;
		registry.work_trail_weaken(route_key, status, &self.config, trace)?;
		ReplyForm::Plain.reply(frame.metadata().id(), ClusterWorkResponse::err(status))
	}
}

impl<P: ColonyDialProtocol> GatewayRuntimeCtx<P> {
	/// Forwards along one selected route, as the client's frame to a local
	/// servlet or as a budget-decremented Work envelope to a peer gateway.
	///
	/// `frame_cache` holds the frame that admission decoded from `payload`. A
	/// local forward consumes it, so the first local attempt adds no parse. A
	/// retry on a second local route decodes its copy of the payload again.
	async fn forward_attempt(
		&self,
		choice: &RouteChoice,
		servlet_type: &Urn<'static>,
		payload: impl Into<Vec<u8>>,
		budget: HopBudget,
		frame_cache: &mut Option<Frame>,
	) -> Result<ForwardOutcome, ClusterError> {
		let payload: Vec<u8> = payload.into();
		let hop = choice.hop(&self.hive_plane, &self.peer_plane);

		let reply = choice.plane.deliver(hop, servlet_type, payload, budget, frame_cache).await?;
		choice.plane.classify(reply)
	}

	/// Settles an answered forward: it reinforces or weakens the trail, records
	/// the outcome on `trace`, and replies to the caller with one envelope.
	fn settle_forward(
		&self,
		frame: &Frame,
		choice: &RouteChoice,
		outcome: ForwardOutcome,
		trace: &TraceCollector,
	) -> Result<Option<Frame>, TightBeamError> {
		let status = outcome.status();
		match outcome {
			ForwardOutcome::Local(response_payload) => {
				self.servlet_registry.work_trail_ok(&choice.route_key, &self.config, trace)?;
				ReplyForm::Plain.reply(frame.metadata().id(), ClusterWorkResponse::ok(response_payload))
			}
			ForwardOutcome::Peer(peer_response) => {
				// The gateway relays the peer's own envelope, so the client
				// sees one envelope end to end.
				trace.emit_marker(CLUSTER_WORK_FORWARDED)?;

				let registry = &self.servlet_registry;
				if status == TransitStatus::Ok {
					registry.work_trail_ok(&choice.route_key, &self.config, trace)?;
				} else {
					registry.work_trail_weaken(&choice.route_key, status, &self.config, trace)?;
				}

				ReplyForm::Plain.reply(frame.metadata().id(), peer_response)
			}
			ForwardOutcome::PeerGarbled => self.work_trail_fail(&choice.route_key, frame, status, trace),
		}
	}

	/// Routes one work request to a local servlet or a peer gateway, and
	/// records each step on `trace`.
	///
	/// `budget` is the export gate's parse of this request's wire count, so
	/// routing and the gate read one clamp of one octet.
	pub(crate) async fn handle_work(
		self,
		frame: Frame,
		request: ClusterWorkRequest,
		budget: HopBudget,
		trace: &TraceCollector,
	) -> Result<Option<Frame>, TightBeamError> {
		// The target must be a servlet URN of this namespace. A foreign
		// authority or realm fails before the registry lookup.
		let Some(type_key) = self.config.namespace.servlet_type_key(&request.servlet_type) else {
			let status = self.refuse_work(TransitStatus::PermissionDenied, trace)?;
			let refusal = ClusterWorkResponse::err(status);
			return ReplyForm::Plain.reply(frame.metadata().id(), refusal);
		};

		// A payload that is not the client's frame is a permanent caller fault,
		// so it never weakens a healthy trail, spends the failover retry, or
		// reads as a retryable infrastructure fault.
		let client_frame: Frame = match decode(&request.payload) {
			Ok(client_frame) => client_frame,
			Err(_) => {
				let status = self.refuse_work(TransitStatus::InvalidArgument, trace)?;
				let refusal = ClusterWorkResponse::err(status);
				return ReplyForm::Plain.reply(frame.metadata().id(), refusal);
			}
		};

		let mut frame_cache = Some(client_frame);
		let servlet_type = request.servlet_type;
		let mut attempt_payload = request.payload;
		let mut selection = Selection::First;
		let mut excluded: Option<Arc<[u8]>> = None;

		// At most two selections run: the pheromone choice, and one retry on
		// the next-best trail after an outcome that proves the frame never ran.
		loop {
			let choice = match self
				.servlet_registry
				.select_route(&self.config, &type_key, budget, excluded.as_deref())
			{
				Some(choice) => choice,
				None => {
					self.record_no_trail(excluded.as_deref(), trace)?;

					let refusal = ClusterWorkResponse::err(TransitStatus::Unavailable);
					return ReplyForm::Plain.reply(frame.metadata().id(), refusal);
				}
			};

			// The forward consumes its payload, so the loop keeps a copy while
			// a retry is open.
			let retry_payload = (selection == Selection::First).then(|| attempt_payload.clone());
			let forward_result = self
				.forward_attempt(&choice, &servlet_type, attempt_payload, budget, &mut frame_cache)
				.await;

			// The outcome feeds the pheromone scores, which steer selection
			// toward instances that answer and away from those that fail.
			match forward_result {
				Ok(outcome) => {
					// A live peer that cannot serve the type takes the same
					// bounded failover as a fault before the write, so the
					// trail weakens and the next-best one gets the retry.
					let undelivered = outcome.proves_undelivered();
					let next = selection.after(undelivered);
					if let (Some(next), Some(retry)) = (next, retry_payload) {
						let status = outcome.status();
						let registry = &self.servlet_registry;
						registry.work_trail_weaken(&choice.route_key, status, &self.config, trace)?;

						excluded = Some(choice.route_key);
						attempt_payload = retry;
						selection = next;
						continue;
					}

					return self.settle_forward(&frame, &choice, outcome, trace);
				}
				Err(error) => {
					let status = error.forward_status();

					// A trail that proved the frame never ran weakens at once,
					// and a frame that may have run goes back to the caller as
					// a failure, so it runs at most once.
					let undelivered = error.proves_undelivered();
					let next = selection.after(undelivered);
					if let (Some(next), Some(retry)) = (next, retry_payload) {
						let registry = &self.servlet_registry;
						registry.work_trail_weaken(&choice.route_key, status, &self.config, trace)?;
						excluded = Some(choice.route_key);
						attempt_payload = retry;
						selection = next;
						continue;
					}

					return self.work_trail_fail(&choice.route_key, &frame, status, trace);
				}
			}
		}
	}
}

impl ServletRegistry {
	/// Selects one route for `type_key` over its live pheromone trails.
	///
	/// The relay budget decides which trail kinds are eligible:
	///
	/// - `hops_remaining == 0` selects `Local` only.
	/// - A live budget selects `Local` and `Peer`, so pheromone prefers nearby
	///   nests and can fail over across the colony.
	/// - A relay trail spends one hop at the relay, so it needs a budget of two forwards or more.
	///
	/// `exclude` removes the failed attempt's route key, so a retry picks the
	/// next-best trail. `None` means no entry serves the type, the balancer
	/// declined, or the route registry is poisoned. The caller answers each
	/// case as [`TransitStatus::Unavailable`].
	pub(crate) fn select_route(
		&self,
		config: &ClusterConfig,
		type_key: &ServletTypeKey,
		budget: HopBudget,
		exclude: Option<&[u8]>,
	) -> Option<RouteChoice> {
		let servlet_registry = self;
		let entries = if budget.allows_forward() {
			servlet_registry.entries_for_type(type_key)
		} else {
			servlet_registry.local_entries_for_type(type_key)
		};
		let entries = match entries {
			Ok(entries) => entries,
			Err(_) => return None,
		};

		let entries: Vec<_> = entries
			.into_iter()
			.filter(|entry| budget.affords(entry.route_kind()))
			.filter(|entry| match exclude {
				Some(failed) => entry.route_key().as_ref() != failed,
				None => true,
			})
			.collect();
		if entries.is_empty() {
			return None;
		}

		// An out-of-range balancer answer degrades to `Unavailable` instead of
		// a panic on the request path (see [`ClusterConfig::pick_instance`]).
		let selected_entry = config.pick_instance(&entries)?;
		Some(RouteChoice::of(selected_entry))
	}

	/// Reinforces a trail that answered, and records the routing event.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the routing event, the fault
	///   the `testing-fault` feature injects.
	pub(crate) fn work_trail_ok(
		&self,
		route_key: &Arc<[u8]>,
		config: &ClusterConfig,
		trace: &TraceCollector,
	) -> Result<(), TightBeamError> {
		// A score is feedback on a request that already holds its answer, so
		// a registry fault leaves the trail unscored and the reply stands.
		let _ = self.reinforce(route_key, config.pheromone.reinforcement_boost);
		trace.emit_marker(CLUSTER_WORK_ROUTED)?;
		Ok(())
	}

	/// Weakens a trail that failed with `status`, and records the failure
	/// event.
	///
	/// # Errors
	///
	/// - [`TightBeamError`] -- the trace refused the failure event, the fault
	///   the `testing-fault` feature injects.
	pub(crate) fn work_trail_weaken(
		&self,
		route_key: &Arc<[u8]>,
		status: TransitStatus,
		config: &ClusterConfig,
		trace: &TraceCollector,
	) -> Result<(), TightBeamError> {
		// A score is feedback on a request that already holds its answer, so
		// a registry fault leaves the trail unscored and the reply stands.
		let _ = self.weaken_with_penalty(route_key, config.pheromone.weakening_penalty);
		trace.emit_event_with_value_and_evidence(CLUSTER_WORK_FAILED, status.as_str(), status, None)?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::colony::cluster::SharedId;
	use crate::colony::protocol::ServletInfo;
	use crate::colony::urn::ColonyNamespace;
	use crate::tb_cases;
	use crate::testing::TestResult;

	fn ping_type() -> Urn<'static> {
		ColonyNamespace::servlet_fixture("ping")
	}

	/// The route key for the fixture servlet type, created as production
	/// creates it.
	fn ping_key() -> ServletTypeKey {
		ColonyNamespace::default()
			.servlet_type_key(&ping_type())
			.expect("the fixture type is bare in the default namespace")
	}

	/// The route of `ping` through the peer gateway `peer` at the fixture
	/// socket `dial`.
	fn peer_entry(peer: &[u8], dial: &str) -> ServletEntry {
		ServletEntry::peer_fixture(ping_type().canonical_bytes(), peer, dial)
	}

	/// The route of `ping` through the peer gateway `first`.
	fn first_peer() -> ServletEntry {
		peer_entry(b"first", "192.0.2.1:9001")
	}

	/// The route of `ping` from the gateway `origin` through the relay
	/// `relay`, at the fixture socket `192.0.2.3:9001`.
	fn relay_entry() -> ServletEntry {
		ServletEntry::relay_fixture(b"origin", b"relay", ping_type().canonical_bytes(), "192.0.2.3:9001")
	}

	/// The reply frame of a gateway that answers with `response`.
	fn work_reply(response: &ClusterWorkResponse) -> Frame {
		let body = encode(response).expect("test responses satisfy the codec");
		Frame::v0(b"work-forward", body)
	}

	/// The plane of a local route, bound to the fixture servlet's signer.
	fn local_plane() -> RoutePlane {
		RoutePlane::Hive { signer: Arc::new(ServletInfo::fixture_signer()) }
	}

	/// The plane of a direct peer route.
	fn peer_plane() -> RoutePlane {
		first_peer().plane()
	}

	/// The plane of a relay trail, which names its relay.
	fn relay_plane() -> RoutePlane {
		relay_entry().plane()
	}

	/// A local servlet's reply returns encoded whole, so the client verifies
	/// the servlet's envelope.
	#[test]
	fn forward_outcome_local_reply_never_fails_over() -> TestResult {
		let reply = Frame::v0(b"pong", b"pong".to_vec());
		let encoded = encode(&reply)?;

		let outcome = local_plane().classify(reply)?;
		assert!(!outcome.proves_undelivered());
		assert!(matches!(outcome, ForwardOutcome::Local(payload) if payload == encoded));
		Ok(())
	}

	// A reply of a peer or a relay proves the frame undelivered when it
	// answers `Unavailable`, and it settles when it answers `Ok` or relays a
	// refusal of the far end unchanged.
	tb_cases! {
		fn a_forwarded_reply_proves_undelivered_by_plane_and_status(
			(plane, status, undelivered): (RoutePlane, TransitStatus, bool)
		) -> TestResult {
			let reply = work_reply(&ClusterWorkResponse { status, payload: None });

			let outcome = plane.classify(reply)?;
			assert_eq!(outcome.proves_undelivered(), undelivered);
			Ok(())
		}
		cases {
			peer_unavailable => (peer_plane(), TransitStatus::Unavailable, true),
			relay_unavailable => (relay_plane(), TransitStatus::Unavailable, true),
			peer_ok => (peer_plane(), TransitStatus::Ok, false),
			peer_refusal => (peer_plane(), TransitStatus::PermissionDenied, false),
		}
	}

	/// A garbled reply follows a frame the peer read, so it proves nothing, and
	/// the frame stays with its first route.
	#[test]
	fn forward_outcome_garbled_peer_reply_never_fails_over() -> TestResult {
		let reply = Frame::v0(b"work-forward", b"not-a-response".to_vec());
		let outcome = peer_plane().classify(reply)?;
		assert!(matches!(outcome, ForwardOutcome::PeerGarbled));
		assert!(!outcome.proves_undelivered());
		Ok(())
	}

	/// A local splice opens a local route on the hive plane.
	#[test]
	fn a_local_splice_opens_a_local_route() {
		let route = local_plane().stream_route(&ping_type(), HopBudget::for_test(2));
		assert_eq!(route, StreamRoute::local());
	}

	/// A peer splice relays its route to the same target with one forward
	/// spent.
	#[test]
	fn a_peer_splice_relays_its_route_with_one_forward_spent() {
		let route = peer_plane().stream_route(&ping_type(), HopBudget::for_test(2));
		assert_eq!((route.hops_remaining(), route.target()), (1, Some(&ping_type())));
	}

	/// A route selection withholds a relay trail from a budget below two hops,
	/// and offers it at two.
	#[test]
	fn select_route_withholds_relay_trails_below_two_hops() -> TestResult {
		let config = ClusterConfig::fixture();
		let registry = ServletRegistry::fixture();
		registry.add(relay_entry())?;

		let type_key = ping_key();
		let below = registry.select_route(&config, &type_key, HopBudget::for_test(1), None);
		let at_gate = registry.select_route(&config, &type_key, HopBudget::for_test(2), None);
		assert!(below.is_none());

		let relay = RoutePlane::Peer { gateway_id: SharedId::from(b"relay".as_slice()) };
		assert_eq!(at_gate.map(|choice| choice.plane), Some(relay));
		Ok(())
	}

	/// A retry of a route selection excludes the route key that failed.
	#[test]
	fn select_route_excludes_the_failed_route_key() -> TestResult {
		let config = ClusterConfig::fixture();
		let registry = ServletRegistry::fixture();
		registry.add(first_peer())?;
		registry.add(peer_entry(b"second", "192.0.2.2:9001"))?;

		let type_key = ping_key();
		let failed = registry
			.select_route(&config, &type_key, HopBudget::for_test(1), None)
			.map(|choice| choice.route_key);

		let failed = failed.as_deref();
		let retry = registry.select_route(&config, &type_key, HopBudget::for_test(1), failed);
		assert!(matches!((failed, &retry), (Some(first), Some(next)) if next.route_key.as_ref() != first));
		Ok(())
	}
}

/// Code proofs of the selection of a work forward, which `cargo kani` runs
/// over every run of answers.
///
/// An answer is the outcome of an answered forward, or a fault of the forward.
/// The proofs leave out a fault that holds a transport fault or a crate error,
/// because a proof that builds one passes the 12 GB cap of a run. Each proof
/// forgets its answers, so it leaves out the drop of a [`ClusterError`], which
/// reaches the recursive drop of [`TightBeamError`].
#[cfg(kani)]
mod proofs {
	use super::*;
	use crate::urn::UrnValidationError;

	/// The answer of one forward attempt: the outcome of an answered forward,
	/// or the fault of a forward that failed.
	type Answer = Result<ForwardOutcome, ClusterError>;

	/// Any answer of one forward attempt in the domain of the proofs, and
	/// whether it proves that the frame never ran, as the docs of
	/// [`ForwardOutcome::proves_undelivered`] and
	/// [`ClusterError::proves_undelivered`] state it:
	///
	/// - A peer's [`TransitStatus::Unavailable`] proves it.
	/// - A refused connect, an answer from another identity, and an address
	///   that the protocol cannot dial prove it.
	/// - A local servlet's reply, a garbled reply, a peer's other statuses, and
	///   each other fault can follow a frame that ran.
	///
	/// Each fault takes the smallest payload that its variant allows, in the
	/// order of [`ClusterError`].
	fn any_answer() -> (Answer, bool) {
		let status: TransitStatus = kani::any();
		let response = ClusterWorkResponse { status, payload: None };

		match kani::any::<u8>() {
			0 => (Ok(ForwardOutcome::Local(Vec::new())), false),
			1 => (Ok(ForwardOutcome::PeerGarbled), false),
			2 => (Ok(ForwardOutcome::Peer(response)), status == TransitStatus::Unavailable),
			3 => (Err(ClusterError::LockPoisoned), false),
			4 => (Err(ClusterError::InvalidPeerAddress), false),
			5 => (Err(ClusterError::AdvertiseAddressRequired), false),
			6 => (Err(ClusterError::ClockParks), false),
			7 => (Err(ClusterError::UnknownServletType(Vec::new())), false),
			8 => (Err(ClusterError::NoHivesAvailable(Vec::new())), false),
			9 => (Err(ClusterError::ConnectFailed), true),
			10 => (Err(ClusterError::PeerMismatch), true),
			11 => (Err(ClusterError::NoResponse), false),
			12 => (Err(ClusterError::MalformedResponse), false),
			13 => (Err(ClusterError::RegistrationFailed), false),
			14 => (Err(ClusterError::InvalidAddress(Vec::new())), true),
			15 => (Err(ClusterError::ServletNotOwned), false),
			16 => (Err(ClusterError::ServletNotFound), false),
			17 => (Err(ClusterError::SignerMismatch), false),
			18 => (Err(ClusterError::PeerSlateConflict), false),
			19 => (Err(ClusterError::PeerCapExceeded), false),
			20 => (Err(ClusterError::StalePeerAd), false),
			21 => (Err(ClusterError::GossipJournalAtCapacity), false),
			22 => (Err(ClusterError::GossipJournalUnavailable), false),
			23 => (Err(ClusterError::OversizedReconcileReply), false),
			_ => (Err(ClusterError::InvalidUrn(UrnValidationError::NidMismatch)), false),
		}
	}

	/// The selection that follows `selection` after `answer`, as the forward
	/// loop of [`GatewayRuntimeCtx::handle_work`] reads each answer: an
	/// outcome through [`ForwardOutcome::proves_undelivered`], and a fault
	/// through [`ClusterError::proves_undelivered`].
	fn after_answer(selection: Selection, answer: &Answer) -> Option<Selection> {
		let undelivered = match answer {
			Ok(outcome) => outcome.proves_undelivered(),
			Err(error) => error.proves_undelivered(),
		};

		selection.after(undelivered)
	}

	/// The rule of the selection of a work forward over any run of answers, as
	/// [`after_answer`] and its controls decide it:
	///
	/// - A forward runs at most two attempts: the pheromone choice and one retry.
	/// - An attempt after the first follows only an answer that proves that the frame never ran.
	/// - A first answer that proves that the frame never ran takes the retry.
	///
	/// So the frame runs at most once, and a frame that never ran fails over
	/// once.
	fn fails_over_once_and_only_when_the_frame_never_ran(next: impl Fn(Selection, &Answer) -> Option<Selection>) {
		let mut selection = Some(Selection::First);
		let mut attempts = 0;
		for _ in 0..3 {
			let Some(current) = selection else {
				break;
			};

			attempts += 1;

			let (answer, never_ran) = any_answer();
			let first = current == Selection::First;
			let peer = matches!(answer, Ok(ForwardOutcome::Peer(_)));
			let fault = answer.is_err();

			kani::cover!(first && never_ran, "a first answer that proves the frame never ran");
			kani::cover!(first && !never_ran, "a first answer after which the frame may have run");
			kani::cover!(!first && never_ran, "an answer to the retry that proves the frame never ran");
			kani::cover!(
				!first && !never_ran,
				"an answer to the retry after which the frame may have run"
			);
			kani::cover!(peer && never_ran, "a peer that answers unavailable");
			kani::cover!(peer && !never_ran, "a peer that answers another status");
			kani::cover!(fault && never_ran, "a fault that proves the frame never ran");
			kani::cover!(fault && !never_ran, "a fault that can follow a frame that ran");

			selection = next(current, &answer);
			core::mem::forget(answer);

			assert!(selection.is_none() || never_ran);
			assert!(selection.is_some() || !(first && never_ran));
		}

		assert!(attempts <= 2);
	}

	/// A work forward holds the rule of
	/// [`fails_over_once_and_only_when_the_frame_never_ran`].
	#[kani::proof]
	#[kani::unwind(4)]
	fn a_forward_retries_once_and_only_after_an_undelivered_answer() {
		fails_over_once_and_only_when_the_frame_never_ran(after_answer);
	}

	/// The control: a forward that retries after a reply that never came, a
	/// fault that can follow a frame that ran, breaks the rule.
	#[kani::proof]
	#[kani::unwind(4)]
	#[kani::should_panic]
	fn a_forward_that_retries_after_a_reply_that_never_came_breaks_the_rule() {
		fails_over_once_and_only_when_the_frame_never_ran(|selection: Selection, answer: &Answer| match answer {
			Err(ClusterError::NoResponse) => selection.after(true),
			_ => after_answer(selection, answer),
		});
	}

	/// The control: a forward that settles at a refused connect, a fault that
	/// proves the frame never ran, breaks the rule.
	#[kani::proof]
	#[kani::unwind(4)]
	#[kani::should_panic]
	fn a_forward_that_settles_at_a_refused_connect_breaks_the_rule() {
		fails_over_once_and_only_when_the_frame_never_ran(|selection: Selection, answer: &Answer| match answer {
			Err(ClusterError::ConnectFailed) => selection.after(false),
			_ => after_answer(selection, answer),
		});
	}

	/// The control: a forward that reads each attempt as the first, so that
	/// the retry takes a retry of its own, breaks the rule.
	#[kani::proof]
	#[kani::unwind(4)]
	#[kani::should_panic]
	fn a_retry_that_takes_a_retry_of_its_own_breaks_the_rule() {
		fails_over_once_and_only_when_the_frame_never_ran(|_: Selection, answer: &Answer| {
			after_answer(Selection::First, answer)
		});
	}
}
