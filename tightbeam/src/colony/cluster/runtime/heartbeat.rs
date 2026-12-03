//! The gateway's hive heartbeat and its pheromone evaporation loop.
//!
//! [`HiveBeat`] sends one signed probe to a hive. The gateway runtime spawns
//! the loop that beats every registered hive and settles each beat against
//! the registries. It also spawns the loop that evaporates pheromone and
//! prunes stale relay trails.

use core::future::Future;
use core::num::NonZeroUsize;
use core::pin::pin;
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tokio::task::{self, JoinSet};

use crate::builder::TypeBuilder;
use crate::clock::Clock;
use crate::colony::cluster::registry::BeatOutcome;
use crate::colony::cluster::runtime::bounds::{ColonyConfig, ColonyDialProtocol, GatewayRuntimeCtx};
use crate::colony::cluster::runtime::hop::HivePlane;
use crate::colony::cluster::runtime::LoopFault;
use crate::colony::cluster::{ClusterError, HeartbeatEvent, HiveEntry, SharedId};
use crate::colony::protocol::{
	ClusterCommand, ClusterCommandResponse, ClusterStatus, HeartbeatParams, HeartbeatResult,
};
use crate::instrumentation::events::{
	CLUSTER_HEARTBEAT_FAILED, CLUSTER_HIVE_EVICTED, CLUSTER_PEER_ROUTES_WITHDRAWN, CLUSTER_RELAY_TRAIL_PRUNED,
};
use crate::runtime::rt;
use crate::transport::Protocol;
use crate::TightBeamError;

/// The dial half of a heartbeat: the signing key and the plane to send on.
///
/// Both the background beat and [`ClusterHeartbeat::send_heartbeat`]
/// reach a hive through this one composer, so a probe from either side
/// carries the same command, version, freshness binding, and [`BoundDial`].
///
/// [`ClusterHeartbeat::send_heartbeat`]: crate::colony::cluster::ClusterHeartbeat::send_heartbeat
/// [`BoundDial`]: crate::colony::bound_dial::BoundDial
pub(crate) struct HiveBeat<P: Protocol> {
	config: ColonyConfig<P>,
	/// The plane the probe dials on, which records a dial the hive's answer
	/// refused.
	plane: HivePlane<P>,
}

impl<P: ColonyDialProtocol> HiveBeat<P> {
	/// A composer that signs with `config`'s identity and dials on `plane`.
	pub(crate) fn new(config: &ColonyConfig<P>, plane: &HivePlane<P>) -> Self {
		Self { config: config.clone(), plane: plane.clone() }
	}

	/// Sends one signed heartbeat command to `hive` and decodes its answer.
	///
	/// The dial is [`HivePlane::hive`], so the command leaves only toward the
	/// identity that signed the hive's registration (CWE-346).
	///
	/// # Errors
	///
	/// - [`ClusterError::PeerMismatch`] -- another identity answered at the hive's address.
	/// - [`ClusterError::InvalidAddress`] -- the hive's address does not parse
	///   as an address of this protocol.
	/// - [`ClusterError::ConnectFailed`] -- the dial or the handshake failed.
	/// - [`ClusterError::NoResponse`] -- the hive closed before it answered.
	/// - [`ClusterError::MalformedResponse`] -- the answer carried no heartbeat result.
	/// - [`ClusterError::Transport`] -- the emit failed.
	/// - [`ClusterError::Frame`] -- the frame failed to build, sign, or decode,
	///   or the trace refused the event of a refused dial.
	pub(crate) async fn send(self, hive: &HiveEntry) -> Result<HeartbeatResult, ClusterError> {
		let cmd = ClusterCommand::Heartbeat(HeartbeatParams { cluster_status: ClusterStatus::Healthy });

		// `metadata.order` is the command freshness binding (CWE-294).
		let builder = self.config.control_frame(b"heartbeat", self.config.issue_order(), cmd);
		let mut signed_frame = builder.build()?;

		signed_frame.sign_with_provider(self.config.tls.identity()).await?;

		let mut client = self.plane.hive(hive).connect().await?;
		let response = client.emit(signed_frame, None).await?.ok_or(ClusterError::NoResponse)?;

		let cmd_response: ClusterCommandResponse = response.decode_message()?;
		match cmd_response {
			ClusterCommandResponse::Heartbeat(result) => Ok(result),
			ClusterCommandResponse::Manage(_) => Err(ClusterError::MalformedResponse),
		}
	}

	/// Sends one heartbeat to `hive` as [`Self::send`] does, and waits for
	/// its answer for the heartbeat timeout on the gateway clock.
	async fn beat(self, hive: &HiveEntry) -> BeatAnswer {
		let clock = Arc::clone(&self.config.clock);
		let timeout = self.config.heartbeat.timeout;

		answer_within(&*clock, timeout, self.send(hive)).await
	}
}

/// Waits for `answer` for `timeout` on `clock`.
///
/// - The answer takes each poll before the timeout does, so an answer that
///   arrives in the wake where the timeout passes counts.
/// - A lapse fails the beat as the transport reports it, so a beat that the
///   timeout ends forwards as `DeadlineExceeded`.
async fn answer_within(clock: &dyn Clock, timeout: Duration, answer: impl Future<Output = BeatAnswer>) -> BeatAnswer {
	let bounded = clock.within(timeout, pin!(answer)).await;
	bounded.unwrap_or_else(|lapse| Err(ClusterError::Transport(lapse.into())))
}

impl<P: ColonyDialProtocol> GatewayRuntimeCtx<P> {
	/// Settles one ended beat against the registration it dialed.
	///
	/// - A live answer refreshes the lease and the utilization.
	/// - Any other end counts one failure and traces it as [`CLUSTER_HEARTBEAT_FAILED`].
	/// - The failure that ends the lease retires the hive and traces [`CLUSTER_HIVE_EVICTED`].
	/// - A beat of a registration that holds no lease traces nothing.
	/// - The configured heartbeat callback fires for every beat.
	///
	/// The trail of a retired hive therefore ends at its eviction. A dial fault
	/// is the answer of its hive and settles as a failed beat, so the other
	/// hives of the cycle still settle and a later cycle retries this one.
	///
	/// # Errors
	///
	/// - [`LoopFault::Registry`] -- a registry lock is poisoned, which ends the heartbeat.
	/// - [`LoopFault::Runtime`] -- the trace refused the failure or the eviction event.
	fn settle_heartbeat(&self, ended: Ended) -> Result<(), LoopFault> {
		let Ended { dialed, answer: result } = ended;

		// A dial, an exchange, or a timeout fault fails the beat with the
		// status it forwards as.
		let answer = match &result {
			Ok(heartbeat) => heartbeat.liveness(),
			Err(error) => Err(error.forward_status()),
		};

		self.report_heartbeat(&dialed.address, &result, answer.is_ok());

		let outcome = self.membership().settle_beat(&dialed, answer)?;
		let (Err(status), BeatOutcome::Counted(_) | BeatOutcome::Retired { .. }) = (answer, outcome) else {
			return Ok(());
		};

		let trace = &self.trace;
		let label = status.as_str();
		let evidence = Some(dialed.address.as_ref());
		trace.emit_event_with_value_and_evidence(CLUSTER_HEARTBEAT_FAILED, label, status, evidence)?;

		if let BeatOutcome::Retired { remaining } = outcome {
			trace.emit_event_with_value_and_evidence(CLUSTER_HIVE_EVICTED, "", remaining, evidence)?;
		}

		Ok(())
	}

	/// Frees the slot of one beat that ended, and settles it.
	///
	/// # Errors
	///
	/// - [`LoopFault::Runtime`] -- the beat task panicked, or the trace refused an event.
	/// - [`LoopFault::Registry`] -- a registry lock is poisoned.
	fn settle_joined(&self, beats: &mut Beats, joined: Joined) -> Result<(), LoopFault> {
		let ended = beats.joined(joined)?;
		self.settle_heartbeat(ended)
	}

	/// Reports the outcome to the operator's configured callback.
	fn report_heartbeat(&self, hive_addr: &Arc<[u8]>, result: &BeatAnswer, alive: bool) {
		let Some(ref callback) = self.config.heartbeat.on_heartbeat else {
			return;
		};

		callback(HeartbeatEvent {
			hive_addr: Arc::clone(hive_addr),
			success: alive,
			utilization: result.as_ref().ok().map(|r| r.utilization),
		});
	}

	/// Runs the heartbeat of every registered hive in one task:
	///
	/// - Each hive with no beat in flight waits for one of `max_concurrent` slots.
	/// - A waiting hive keeps its place across cycles, so each hive gets a slot in turn.
	/// - A beat ends at its answer or at the heartbeat timeout, and frees its slot when it ends.
	/// - Only the end of a beat moves a lease, so a hive keeps its lease while it waits for a slot.
	///
	/// A poisoned registry lock never clears, so it ends the heartbeat, which
	/// records it as [`CLUSTER_LOOP_POISONED`].
	///
	/// [`CLUSTER_LOOP_POISONED`]: crate::instrumentation::events::CLUSTER_LOOP_POISONED
	pub(crate) fn spawn_heartbeat(self) -> rt::JoinHandle {
		let trace = Arc::clone(&self.trace);

		rt::spawn(async move {
			let ended = self.run_heartbeat().await;

			// A trace fault ends the heartbeat silently, which is the effect a
			// `testing-fault` injection observes. A poisoned registry ends it
			// on the record.
			if let Err(fault) = ended {
				fault.record(&trace);
			}
		})
	}

	/// The loop of [`Self::spawn_heartbeat`], which returns only on a fault.
	///
	/// Each beat settles in this loop, so the registry moves and the events of
	/// the beats follow one order.
	async fn run_heartbeat(self) -> Result<(), LoopFault> {
		let interval = self.config.heartbeat.interval;
		let mut beats = Beats::new(self.config.heartbeat.max_concurrent);

		loop {
			// 1. The cycle runs one interval from here, so a slow beat delays no later cycle.
			let mut tick = self.config.clock.sleep(interval);

			// 2. Each beat that ended settles, and each hive with no beat in flight waits for a slot.
			while let Some(joined) = beats.try_next() {
				self.settle_joined(&mut beats, joined)?;
			}

			beats.queue(self.registry.all_hives()?);
			beats.start(&self);

			// 3. Each beat settles as it ends, and its slot goes to the next hive, until the cycle ends.
			loop {
				tokio::select! {
					() = &mut tick => break,
					Some(joined) = beats.next() => {
						self.settle_joined(&mut beats, joined)?;
						beats.start(&self);
					}
				}
			}
		}
	}

	/// Runs the pheromone evaporation loop, which also retires abandoned
	/// routes and relay trails older than `relay_trail_ttl`.
	///
	/// A poisoned registry lock never clears, so it ends the loop, and the loop
	/// records it as [`CLUSTER_LOOP_POISONED`].
	///
	/// [`CLUSTER_LOOP_POISONED`]: crate::instrumentation::events::CLUSTER_LOOP_POISONED
	pub(crate) fn spawn_evaporation(self, relay_trail_ttl: Duration) -> rt::JoinHandle {
		let evaporation_interval = self.config.pheromone.evaporation_interval;
		let clock = Arc::clone(&self.config.clock);
		let GatewayRuntimeCtx { servlet_registry, trace, .. } = self;

		rt::spawn(async move {
			let sweep: Result<(), LoopFault> = async {
				loop {
					clock.sleep(evaporation_interval).await;
					servlet_registry.evaporate()?;

					// The sweep drops each route at its abandonment limit, and
					// the traced count of the peer routes among them keeps a
					// vanished peer route diagnosable (ISO 27001 A.8.15).
					if let Some(count) = servlet_registry.remove_abandoned()? {
						let cause = "evaporated";
						trace.emit_event_with_value_and_evidence(CLUSTER_PEER_ROUTES_WITHDRAWN, cause, count, None)?;
					}

					// Relay trails refresh through relayed rumors, so age
					// retires an unpicked fallback. The traced count keeps
					// a vanished route diagnosable (ISO 27001 A.8.15).
					if let Some(pruned) = servlet_registry.prune_stale_relay_trails(relay_trail_ttl)? {
						trace.emit_event_with_value_and_evidence(CLUSTER_RELAY_TRAIL_PRUNED, "", pruned, None)?;
					}
				}
			}
			.await;

			// A trace fault ends the sweep silently, which is the effect a
			// `testing-fault` injection observes. A poisoned registry ends
			// it on the record.
			if let Err(fault) = sweep {
				fault.record(&trace);
			}
		})
	}
}

/// What a beat answered: the heartbeat result, or the fault that ended its
/// dial, its exchange, or its wait.
type BeatAnswer = Result<HeartbeatResult, ClusterError>;

/// One ended beat task, as its join reports it.
type Joined = Result<(task::Id, Ended), rt::JoinError>;

/// The answer of one beat, beside the registration that it dialed.
struct Ended {
	dialed: HiveEntry,
	answer: BeatAnswer,
}

/// The beats of a gateway in flight, and the hives that wait for a slot.
struct Beats {
	/// Each beat in flight, which ends with the registration it dialed.
	running: JoinSet<Ended>,
	/// The registration that each beat in flight dialed, by the task of the
	/// beat.
	dialed: HashMap<task::Id, HiveEntry>,
	/// The hives that wait for a slot, in the order they take one.
	waiting: VecDeque<HiveEntry>,
	/// The most beats in flight at once.
	cap: NonZeroUsize,
}

impl Beats {
	fn new(cap: NonZeroUsize) -> Self {
		Self { running: JoinSet::new(), dialed: HashMap::new(), waiting: VecDeque::new(), cap }
	}

	/// Whether a beat of the registration `hive` is in flight.
	fn in_flight(&self, hive: &HiveEntry) -> bool {
		self.dialed.values().any(|dialed| dialed.same_registration(hive))
	}

	/// Queues each of `hives` with no beat in flight.
	///
	/// A hive that still waits from an earlier cycle keeps its place, with the
	/// entry of this cycle, ahead of each hive that this cycle adds. The added
	/// hives keep the order of `hives`, and a hive that left the registry
	/// loses its place.
	fn queue(&mut self, hives: Vec<HiveEntry>) {
		let waited = self.waiting.iter().enumerate();
		let places: HashMap<SharedId, usize> = waited.map(|(place, hive)| (Arc::clone(&hive.address), place)).collect();

		let idle = hives.into_iter().filter(|hive| !self.in_flight(hive));
		let mut placed: Vec<(Option<usize>, HiveEntry)> =
			idle.map(|hive| (places.get(&hive.address).copied(), hive)).collect();

		// The sort is stable, so the hives without a place keep their order.
		placed.sort_by_key(|(place, _)| (place.is_none(), *place));
		self.waiting = placed.into_iter().map(|(_, hive)| hive).collect();
	}

	/// Starts the beat of each waiting hive while a slot is free.
	fn start<P: ColonyDialProtocol>(&mut self, ctx: &GatewayRuntimeCtx<P>) {
		while self.running.len() < self.cap.get() {
			let Some(hive) = self.waiting.pop_front() else {
				return;
			};

			let target = hive.clone();
			let probe = HiveBeat::new(&ctx.config, &ctx.hive_plane);
			self.launch(hive, async move { probe.beat(&target).await });
		}
	}

	/// Starts `beat`, the beat of `hive`, in a slot.
	fn launch(&mut self, hive: HiveEntry, beat: impl Future<Output = BeatAnswer> + Send + 'static) {
		let dialed = hive.clone();
		let handle = self.running.spawn(async move { Ended { dialed, answer: beat.await } });
		self.dialed.insert(handle.id(), hive);
	}

	/// The next beat to end, or `None` while no beat is in flight.
	async fn next(&mut self) -> Option<Joined> {
		self.running.join_next_with_id().await
	}

	/// A beat that ended before this call, or `None` while none did.
	fn try_next(&mut self) -> Option<Joined> {
		self.running.try_join_next_with_id()
	}

	/// Frees the slot of one ended beat, and answers how it ended beside the
	/// registration it dialed.
	///
	/// # Errors
	///
	/// - [`LoopFault::Runtime`] -- the beat task panicked.
	fn joined(&mut self, joined: Joined) -> Result<Ended, LoopFault> {
		let id = match &joined {
			Ok((id, _)) => *id,
			Err(error) => error.id(),
		};
		self.dialed.remove(&id);

		let (_, ended) = joined.map_err(|_| LoopFault::Runtime(TightBeamError::JoinError))?;
		Ok(ended)
	}
}

#[cfg(test)]
mod tests {
	use core::future::{pending, ready};
	use core::task::{Context, Poll, Waker};

	use tokio::sync::oneshot;

	use super::*;
	use crate::basis_points::BasisPoints;
	use crate::clock::ManualClock;
	use crate::policy::TransitStatus;
	use crate::tb_cases;

	/// The registration of `addr` under the signer that `signer` names.
	fn hive(addr: &[u8], signer: &[u8]) -> HiveEntry {
		HiveEntry::fixture(addr, signer)
	}

	/// Three hives under one signer, in the order of each registry snapshot.
	fn snapshot() -> Vec<HiveEntry> {
		let addrs: [&[u8]; 3] = [b"hive-a", b"hive-b", b"hive-c"];
		addrs.iter().map(|addr| hive(addr, b"signer")).collect()
	}

	/// The addresses of the waiting hives, in the order they take a slot.
	fn waiting(beats: &Beats) -> Vec<SharedId> {
		beats.waiting.iter().map(|hive| Arc::clone(&hive.address)).collect()
	}

	/// Starts `beat` for the hive that waits first.
	fn launch_first(beats: &mut Beats, beat: impl Future<Output = BeatAnswer> + Send + 'static) {
		let first = beats.waiting.pop_front().expect("a hive waits for a slot");
		beats.launch(first, beat);
	}

	/// A hive that waited through a cycle takes a slot ahead of a hive whose
	/// beat ended, so each hive of a full queue gets a slot in turn.
	#[tokio::test]
	async fn a_waiting_hive_keeps_its_place_across_cycles() -> Result<(), LoopFault> {
		let mut beats = Beats::new(NonZeroUsize::MIN);
		beats.queue(snapshot());
		launch_first(&mut beats, ready(Err(ClusterError::NoResponse)));
		beats.queue(snapshot());

		let joined = beats.next().await.expect("the beat in flight ends");
		let freed = beats.joined(joined)?.dialed.address;
		launch_first(&mut beats, pending());
		beats.queue(snapshot());

		let hive_a = SharedId::from(b"hive-a".as_slice());
		let queued = vec![SharedId::from(b"hive-c".as_slice()), Arc::clone(&hive_a)];
		assert_eq!((freed, waiting(&beats)), (hive_a, queued));
		Ok(())
	}

	/// A beat in flight holds back its own registration alone, so another
	/// signer that holds the address waits for a slot of its own.
	#[tokio::test]
	async fn a_beat_in_flight_holds_back_its_own_registration_alone() {
		let mut beats = Beats::new(NonZeroUsize::MIN);
		beats.launch(hive(b"hive-a", b"first"), pending());
		beats.queue(vec![hive(b"hive-a", b"second")]);

		let rebound = beats.waiting.len();
		beats.queue(vec![hive(b"hive-a", b"first")]);

		let held = beats.waiting.len();
		assert_eq!((rebound, held), (1, 0));
	}

	/// The heartbeat timeout of a fixture beat.
	const BEAT_TIMEOUT: Duration = Duration::from_secs(1);

	/// The answer of a hive that is alive and idle.
	fn alive() -> HeartbeatResult {
		HeartbeatResult {
			status: TransitStatus::Ok,
			utilization: BasisPoints::default(),
			active_servlets: 0,
		}
	}

	/// What a fixture beat holds after its second poll: the answer of the
	/// hive, the status that its fault forwards as, or no end yet.
	type Settled = Poll<Result<HeartbeatResult, TransitStatus>>;

	/// Polls a beat bounded by [`BEAT_TIMEOUT`] on a manual clock once, moves
	/// the clock by `advanced`, lets the hive answer when `answers` holds, and
	/// polls the beat again. Answers whether the first poll waited, and what
	/// the second poll found.
	fn beat_after(advanced: Duration, answers: bool) -> (bool, Settled) {
		let manual = ManualClock::default();
		let (responder, response) = oneshot::channel();
		let reply = async { response.await.unwrap_or(Err(ClusterError::NoResponse)) };
		let mut beat = pin!(answer_within(&manual, BEAT_TIMEOUT, reply));
		let mut context = Context::from_waker(Waker::noop());

		let first = beat.as_mut().poll(&mut context);
		manual.advance(advanced);

		// The hive that stays quiet keeps its sender until the second poll,
		// so the beat reads no closed channel as an answer.
		let quiet = match answers {
			true => {
				responder.send(Ok(alive())).expect("the beat holds its receiver");
				None
			}
			false => Some(responder),
		};

		let second = beat.as_mut().poll(&mut context);
		drop(quiet);
		(
			first.is_pending(),
			second.map(|answer| answer.map_err(|fault| fault.forward_status())),
		)
	}

	/// One race of a fixture beat: the milliseconds the clock moves, whether
	/// the hive answers, and what the second poll finds.
	type Race = (u64, bool, Settled);

	// A beat ends at the first of its answer and its timeout. An answer and
	// the timeout in one wake settle as the answer, so a beat that the hive
	// answered never fails at its timeout.
	tb_cases! {
		fn a_beat_ends_at_the_first_of_its_answer_and_its_timeout((advanced_ms, answers, expected): Race) {
			let advanced = Duration::from_millis(advanced_ms);
			assert_eq!(beat_after(advanced, answers), (true, expected));
		}
		cases {
			answered_within_the_timeout_is_answered => (500, true, Poll::Ready(Ok(alive()))),
			answered_in_the_wake_where_the_timeout_passes_is_answered => (2_000, true, Poll::Ready(Ok(alive()))),
			unanswered_within_the_timeout_waits => (500, false, Poll::Pending),
			unanswered_past_the_timeout_fails_as_deadline_exceeded => (2_000, false, Poll::Ready(Err(TransitStatus::DeadlineExceeded))),
		}
	}
}
