//! The gateway's hive heartbeat and its pheromone evaporation loop.
//!
//! [`HiveBeat`] sends one signed probe to a hive. The gateway runtime spawns
//! the loop that retires each hive whose lease expired, beats every registered
//! hive, and settles each answer against the registries. It also spawns the
//! loop that evaporates pheromone and prunes stale relay trails.

use core::future::Future;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tokio::task::{self, AbortHandle, JoinSet};

use crate::builder::TypeBuilder;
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
}

impl<P: ColonyDialProtocol> GatewayRuntimeCtx<P> {
	/// Settles the answer of one beat against the registration it dialed.
	///
	/// - A live answer refreshes the lease and the utilization.
	/// - A dead or refused answer counts one failure and traces it as [`CLUSTER_HEARTBEAT_FAILED`].
	/// - The failure that reaches the bound retires the hive and traces [`CLUSTER_HIVE_EVICTED`].
	/// - An answer for a registration that holds no lease traces nothing.
	/// - The configured heartbeat callback fires for every answer.
	///
	/// The trail of a retired hive therefore ends at its eviction. A dial fault
	/// is the answer of its hive and settles as a failed beat, so the other
	/// hives of the cycle still settle and a later cycle retries this one.
	///
	/// # Errors
	///
	/// - [`LoopFault::Registry`] -- a registry lock is poisoned, which ends the heartbeat.
	/// - [`LoopFault::Runtime`] -- the trace refused the failure or the eviction event.
	fn settle_heartbeat(&self, answered: Answered) -> Result<(), LoopFault> {
		let Answered { dialed, answer: result } = answered;

		// A dial or an exchange fault fails the beat with the status it
		// forwards as.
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

	/// Frees the slot of one beat that ended, and settles its answer. A beat
	/// that the sweep aborted answers nothing.
	///
	/// # Errors
	///
	/// - [`LoopFault::Runtime`] -- the beat task panicked, or the trace refused an event.
	/// - [`LoopFault::Registry`] -- a registry lock is poisoned.
	fn settle_joined(&self, beats: &mut Beats, joined: Joined) -> Result<(), LoopFault> {
		let Some(answered) = beats.joined(joined)? else {
			return Ok(());
		};

		self.settle_heartbeat(answered)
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

	/// Retires every hive whose lease expired, and answers the entry of each.
	///
	/// Each hive that lost its lease gets its own [`CLUSTER_HIVE_EVICTED`] that
	/// names it, so an expiry stays attributable after the fact.
	///
	/// # Errors
	///
	/// - [`LoopFault::Registry`] -- a registry lock is poisoned, which ends the heartbeat.
	/// - [`LoopFault::Runtime`] -- the trace refused an eviction event.
	fn sweep_leases(&self) -> Result<Vec<HiveEntry>, LoopFault> {
		let retired = self.membership().retire_stale()?;
		for hive in &retired {
			let evidence = Some(hive.entry.address.as_ref());
			self.trace
				.emit_event_with_value_and_evidence(CLUSTER_HIVE_EVICTED, "", hive.remaining, evidence)?;
		}

		Ok(retired.into_iter().map(|hive| hive.entry).collect())
	}

	/// Runs the heartbeat of every registered hive, and the sweep of their
	/// leases, in one task:
	///
	/// - Each cycle starts with the sweep, so no sweep waits on a beat.
	/// - The sweep ends the beat of each hive it retires, so a hive that left frees its slot.
	/// - Each hive with no beat in flight then waits for one of `max_concurrent` slots.
	/// - A waiting hive keeps its place across cycles, so each hive gets a slot in turn.
	/// - A beat frees its slot when it ends, so a slow beat holds one slot and no more.
	/// - The beats and the sweep end together, so no sweep runs on leases that no beat renews.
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
	/// the beats and the sweep follow one order.
	async fn run_heartbeat(self) -> Result<(), LoopFault> {
		let interval = self.config.heartbeat.interval;
		let mut beats = Beats::new(self.config.heartbeat.max_concurrent);

		loop {
			// 1. The sweep comes first, so a beat in flight delays no expiry.
			let retired = self.sweep_leases()?;
			beats.abort(&retired);

			// 2. The cycle runs one interval from here, so a slow beat delays no later cycle.
			let mut tick = self.config.clock.sleep(interval);

			// 3. Each beat that ended settles, and each hive with no beat in flight waits for a slot.
			while let Some(joined) = beats.try_next() {
				self.settle_joined(&mut beats, joined)?;
			}

			beats.queue(self.registry.all_hives()?);
			beats.start(&self);

			// 4. Each beat settles as it ends, and its slot goes to the next hive, until the cycle ends.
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
/// dial or its exchange.
type BeatAnswer = Result<HeartbeatResult, ClusterError>;

/// One ended beat task, as its join reports it.
type Joined = Result<(task::Id, BeatAnswer), rt::JoinError>;

/// The answer of one beat, beside the registration that it dialed.
struct Answered {
	dialed: HiveEntry,
	answer: BeatAnswer,
}

/// The beats of a gateway in flight, and the hives that wait for a slot.
struct Beats {
	/// Each beat in flight.
	running: JoinSet<BeatAnswer>,
	/// The registration that each beat in flight dialed, beside the handle
	/// that aborts the beat, by the task of the beat.
	dialed: HashMap<task::Id, (HiveEntry, AbortHandle)>,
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
		self.dialed.values().any(|(dialed, _)| dialed.same_registration(hive))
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
			let beat = HiveBeat::new(&ctx.config, &ctx.hive_plane);
			self.launch(hive, async move { beat.send(&target).await });
		}
	}

	/// Starts `beat`, the beat of `hive`, in a slot.
	fn launch(&mut self, hive: HiveEntry, beat: impl Future<Output = BeatAnswer> + Send + 'static) {
		let handle = self.running.spawn(beat);
		self.dialed.insert(handle.id(), (hive, handle));
	}

	/// Ends the beat of each registration in `retired`, so a hive that left
	/// frees its slot.
	fn abort(&self, retired: &[HiveEntry]) {
		let left = |dialed: &HiveEntry| retired.iter().any(|hive| hive.same_registration(dialed));
		let ended = self.dialed.values().filter(|(dialed, _)| left(dialed));
		ended.for_each(|(_, handle)| handle.abort());
	}

	/// The next beat to end, or `None` while no beat is in flight.
	async fn next(&mut self) -> Option<Joined> {
		self.running.join_next_with_id().await
	}

	/// A beat that ended before this call, or `None` while none did.
	fn try_next(&mut self) -> Option<Joined> {
		self.running.try_join_next_with_id()
	}

	/// Frees the slot of one ended beat, and answers what the beat answered. A
	/// beat that the sweep aborted answers nothing.
	///
	/// # Errors
	///
	/// - [`LoopFault::Runtime`] -- the beat task panicked.
	fn joined(&mut self, joined: Joined) -> Result<Option<Answered>, LoopFault> {
		let (id, answer) = match joined {
			Ok(ended) => ended,
			Err(error) => {
				self.dialed.remove(&error.id());
				return match error.is_cancelled() {
					true => Ok(None),
					false => Err(LoopFault::Runtime(TightBeamError::JoinError)),
				};
			}
		};

		let answered = self.dialed.remove(&id).map(|(dialed, _)| Answered { dialed, answer });
		Ok(answered)
	}
}

#[cfg(test)]
mod tests {
	use core::future::pending;

	use super::*;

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

	/// Starts a beat that never ends for the hive that waits first.
	fn launch_first(beats: &mut Beats) {
		let first = beats.waiting.pop_front().expect("a hive waits for a slot");
		beats.launch(first, pending());
	}

	/// Ends the beat of `retired`, as the sweep does, and frees its slot.
	async fn end_beat_of(beats: &mut Beats, retired: HiveEntry) -> bool {
		beats.abort(&[retired]);

		let joined = tokio::time::timeout(Duration::from_secs(5), beats.next()).await;
		let joined = joined.expect("the aborted beat ends at once").expect("the aborted beat joins");
		matches!(beats.joined(joined), Ok(None))
	}

	/// A hive that waited through a cycle takes a slot ahead of a hive whose
	/// beat ended, so each hive of a full queue gets a slot in turn.
	#[tokio::test]
	async fn a_waiting_hive_keeps_its_place_across_cycles() {
		let mut beats = Beats::new(NonZeroUsize::MIN);
		beats.queue(snapshot());
		launch_first(&mut beats);
		beats.queue(snapshot());

		let freed = end_beat_of(&mut beats, hive(b"hive-a", b"signer")).await;
		launch_first(&mut beats);
		beats.queue(snapshot());

		let expected = [SharedId::from(b"hive-c".as_slice()), SharedId::from(b"hive-a".as_slice())];
		assert_eq!((freed, waiting(&beats)), (true, expected.to_vec()));
	}

	/// The sweep ends the beat of a hive it retired, so the hive frees its
	/// slot.
	#[tokio::test]
	async fn the_sweep_frees_the_slot_of_a_hive_it_retired() {
		let mut beats = Beats::new(NonZeroUsize::MIN);
		beats.queue(snapshot());
		launch_first(&mut beats);

		let freed = end_beat_of(&mut beats, hive(b"hive-a", b"signer")).await;
		assert_eq!((freed, beats.in_flight(&hive(b"hive-a", b"signer"))), (true, false));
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
}
