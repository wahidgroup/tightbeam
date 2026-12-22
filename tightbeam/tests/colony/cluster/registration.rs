//! The tests of registration, control-plane refusal, and the hive lifecycle.

use std::net::TcpListener;

use tokio::sync::Notify;

use tightbeam::colony::cluster::{ClusterHeartbeat, HeartbeatCallback, HeartbeatConfigBuilder, HeartbeatEvent};
use tightbeam::colony::hive::ServletDrainFuture;
use tightbeam::constants::DEFAULT_HANDSHAKE_TIMEOUT;
use tightbeam::crypto::x509::store::TrustVerification;
use tightbeam::testing::TestFrame;
use tightbeam::trace::AssertionValue;
use tightbeam::transport::policy::RestartExponentialBackoff;
use tightbeam::transport::{TransportError, TransportFailure};

#[cfg(feature = "instrument")]
use tightbeam::testing::fixtures::TestTrace;

use crate::common::clock::ParkingClock;
use crate::common::result::TestResult;

#[cfg(feature = "instrument")]
use crate::colony::trace::{bounded_trace, payload_digests, payload_trace, signer_digest, TraceWaiter};
#[cfg(feature = "instrument")]
use crate::common::hive::issue_order;
#[cfg(feature = "instrument")]
use crate::common::trace::recorded_labels;

use super::common::*;

tb_assert_spec! {
	pub ClusterTeardownSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(SERVLET_STOPPED, exactly!(1))
		]
	}
}

/// A servlet that records its teardown call and serves no traffic, because
/// `stop_boxed` is the observable under test.
struct StopProbeServlet {
	trace: TraceCollector,
}

impl ServletBox for StopProbeServlet {
	fn addr_bytes(&self) -> std::sync::Arc<[u8]> {
		std::sync::Arc::from(b"127.0.0.1:0".as_slice())
	}

	fn stop_boxed(self: Box<Self>) {
		self.trace
			.event(SERVLET_STOPPED)
			.expect("recording the servlet stop is what this probe exists to do");
	}

	fn signer(&self) -> Option<&SignerIdentifier> {
		None
	}
}

// Environment teardown releases each hive before the grade, which stops its
// registered servlets through `stop_boxed`.
tb_scenario! {
	name: cluster_env_teardown_stops_hive_servlets,
	spec: ClusterTeardownSpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, routing_cluster_conf(&certs, None)).await
		},
		hives: |SetupEnv { trace, context: certs }| vec![async move {
			let mut hive = ClusterTestHive::new(Some(hive_tls_config(&certs)))?;
			hive.register(servlet_urn("probe"), StopProbeServlet { trace: trace.share() }, |t| async move {
				Ok(StopProbeServlet { trace: t.share() })
			})?;
			hive.establish(Arc::new(trace.share())).await?;

			Ok::<_, TightBeamError>(hive)
		}],
		client: |ClusterEnv { cluster, .. }| async move {
			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterPolicySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_GATE_BLOCKED, exactly!(1), equals!(TransitStatus::PermissionDenied))
		]
	}
}

tb_scenario! {
	name: cluster_policy_gate_blocks,
	spec: ClusterPolicySpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			let cluster_conf = ClusterConfig::builder(cluster_tls_config(&certs))
				.with_gate_policy(Arc::new(RejectAllPolicy))
				.build();

			start_cluster(&trace, cluster_conf).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let inner = signed_work_frame(&certs.key, b"policy-test").await?;

			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs, cluster_addr).await?;

			let refused_work = client.submit_work_to(servlet_urn("ping"), &inner).await;
			check_work_refusal(refused_work, TransitStatus::PermissionDenied)?;

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterUnsignedRegistrationSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::Unauthenticated))
		]
	}
}

tb_scenario! {
	name: cluster_rejects_unsigned_registration,
	spec: ClusterUnsignedRegistrationSpec,
	environment Cluster {
		context: cluster_certs(),
		// Registration itself is under test, so the environment has no
		// `hives:` key. The client drives it, and the spec asserts the
		// rejection.
		start: |SetupEnv { trace, context: certs }| async move {
			// The cluster requires signed hive-origin frames because
			// `hive_trust` is set.
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs, cluster_addr).await?;

			// The frame is unsigned by construction. A hive cannot drive this
			// case: with no signing identity it binds no control plane, so it
			// has no address to register and refuses before it dials.
			let unsigned = Version::V0
				.compose()
				.with_id(b"unsigned-reg")
				.with_order(UnixMillis::now().get())
				.with_message(registration_request(&certs, b"127.0.0.1:65200"))
				.build()?;

			let response_frame = emit_frame(&mut client, unsigned).await?;
			let response: RegisterHiveResponse = response_frame.decode_message()?;
			assert!(response.hive_id.is_none(), "a refused registration assigns no hive id");
			assert_eq!(cluster.hive_count()?, 0, "a refused registration installs no hive");

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterRefusedRegNotQueuedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied)),
			(events::CLUSTER_HIVE_REGISTERED, exactly!(2)),
			(events::HIVE_REREGISTERED, exactly!(1), equals!(TransitStatus::Ok))
		]
	}
}

/// The hive's own signing identity and the trust store that admits it.
///
/// The identity is absent from the shared gateway trust, so the refusing
/// gateway turns it away, and present here, so the accepting gateway
/// admits it.
fn untrusted_hive_identity() -> (Arc<HiveTlsConfig>, Arc<dyn CertificateTrust>) {
	let (hive_cert, hive_key) = colony_identity("CN=Untrusted Hive", &test_colony_urn());
	let admits_hive: Arc<dyn CertificateTrust> = Arc::new(
		CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation)
			.with_certificate(hive_cert.to_owned())
			.expect("the hive certificate builds a trust store")
			.build(),
	);
	let hive_tls = HiveTlsConfig::new(
		CertificateSpec::Built(Box::new(hive_cert)),
		Arc::new(Secp256k1KeyProvider::from(hive_key)),
		PeerAuthentication::Anonymous,
	)
	.expect("the hive TLS material must decode");

	(Arc::new(hive_tls), admits_hive)
}

// A refused registration must not queue the gateway, or the hive's beat
// calls a peer that refused it. A second gateway admits the hive, so its beat
// re-registers once with `Ok`, and the refusal count stays at one.
tb_scenario! {
	name: cluster_refused_registration_does_not_queue_gateway,
	spec: ClusterRefusedRegNotQueuedSpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { trace, context: certs, cluster }| async move {
			let clock = Arc::new(ManualClock::default());
			let (hive_tls, admits_hive) = untrusted_hive_identity();

			// The accepting gateway's own heartbeat never fires inside this
			// run, because it reads the clock the test advances.
			let mut accepting_conf = ClusterConfig::new(cluster_tls_config_with_trust(&certs, Some(admits_hive)));
			accepting_conf.clock = Arc::clone(&clock) as Arc<dyn Clock>;

			let accepting = start_cluster(&trace, accepting_conf).await?;
			let mut hive_conf = HiveConfig {
				trust_store: Some(Arc::clone(&certs.trust)),
				hive_tls: Some(hive_tls),
				clock: Arc::clone(&clock) as Arc<dyn Clock>,
				..Default::default()
			};
			hive_conf.control.reregister_interval = Some(Duration::from_millis(50));
			let mut hive = ClusterTestHive::new(Some(hive_conf))?;
			hive.establish(Arc::new(trace.share())).await?;

			let response = hive.register_with_cluster(cluster.addr()).await?;
			assert!(response.hive_id.is_none(), "a refused registration assigns no hive id");
			assert_eq!(cluster.hive_count()?, 0, "a refused registration installs no hive");

			hive.register_with_cluster(accepting.addr()).await?;

			// The hive's beat re-announces to every gateway it queued, and
			// records the answer of each one.
			clock.advance(Duration::from_millis(50));
			let reregistered = || trace.recorded(events::HIVE_REREGISTERED) >= 1;
			poll_until(50, Duration::from_millis(20), reregistered).await;

			hive.stop();
			accepting.stop();
			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterNoTrustStoreSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied))
		]
	}
}

tb_scenario! {
	name: cluster_without_hive_trust_rejects_control_frames,
	spec: ClusterNoTrustStoreSpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			// A gateway without `hive_trust` cannot authenticate control
			// frames and must fail closed, so it rejects even a validly
			// signed registration.
			let tls = ClusterTlsConfig::new(CertificateSpec::Built(Box::new(certs.cert.to_owned())), Arc::new(Secp256k1KeyProvider::from(certs.key.to_owned())))
				.expect("the test certificate must decode");
			start_cluster(&trace, ClusterConfig::new(tls)).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs, cluster_addr).await?;
			let signed = signed_control_frame(
				&certs,
				b"no-trust-reg",
				registration_request(&certs, b"127.0.0.1:65000"),
			)
			.await?;

			let response_frame = emit_frame(&mut client, signed).await?;
			let response: RegisterHiveResponse = response_frame.decode_message()?;
			assert!(response.hive_id.is_none(), "a refused registration assigns no hive id");
			assert_eq!(cluster.hive_count()?, 0, "a refused registration installs no hive");

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterServletLocatorAlignSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1)),
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_UPDATE_REFUSED, exactly!(1))
		]
	}
}

// Alignment ordering: the gateway refuses the mismatched registration before
// the clean one lands, and refuses the mismatched update only after the hive
// registered. A count cannot prove which registration the gateway refused.
tb_process_spec! {
	pub ClusterLocatorAlignProcess,
	events {
		observable {
			events::CLUSTER_REGISTER_REFUSED,
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_UPDATE_REFUSED
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_REGISTER_REFUSED => MisalignRefused },
		MisalignRefused => { events::CLUSTER_HIVE_REGISTERED => Registered },
		Registered => { events::CLUSTER_UPDATE_REFUSED => UpdateRefused },
		UpdateRefused => { }
	}
	terminal { UpdateRefused }
}

// Register and update must refuse a `ServletInfo` whose instance locator
// disagrees with the announced address. Routes key by address and remove by
// URN locator, so a mismatch leaves ghost or orphan routes (CWE-639).
tb_scenario! {
	name: cluster_rejects_mismatched_servlet_locator,
	config: ScenarioConfig::builder()
		.with_spec(ClusterServletLocatorAlignSpec::latest())
		.with_csp(ClusterLocatorAlignProcess)
		.build(),
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs, cluster_addr).await?;
			let hive_addr = b"127.0.0.1:65100";

			let mismatch = servlet_info_mismatched(&certs, "ping", b"127.0.0.1:65101", b"127.0.0.1:65199");
			let refused_reg = signed_control_frame(
				&certs,
				b"misalign-reg",
				ClusterRequest::RegisterHive(RegisterHiveRequest {
					hive_addr: hive_addr.to_vec(),
					servlet_addresses: vec![mismatch],
					metadata: None,
					gateway: signer_of(&certs.cert),
				}),
			)
			.await?;

			let response_frame = emit_frame(&mut client, refused_reg).await?;
			let _: RegisterHiveResponse = response_frame.decode_message()?;

			// After a clean registration lands, a mismatched add must refuse.
			let ok_reg = signed_control_frame(
				&certs,
				b"align-reg",
				registration_request(&certs, hive_addr),
			)
			.await?;

			let response_frame = emit_frame(&mut client, ok_reg).await?;
			let _: RegisterHiveResponse = response_frame.decode_message()?;

			let bad_add = servlet_address_update(
				&certs,
				hive_addr,
				vec![servlet_info_mismatched(&certs, "ping", b"127.0.0.1:65102", b"127.0.0.1:65198")],
				vec![],
			);

			let refused_update = signed_control_frame(&certs, b"misalign-update", bad_add).await?;
			let response_frame = emit_frame(&mut client, refused_update).await?;
			let _: ServletAddressUpdateResponse = response_frame.decode_message()?;

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterReplaySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_REGISTER_REFUSED, exactly!(2)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(1)),
			(events::CLUSTER_UPDATE_REFUSED, exactly!(1))
		]
	}
}

// Anti-replay ordering: the gateway can refuse a registration's replay (then
// a stale resend) only after the registration lands, and an update's replay
// only after the fresh update lands. A count alone cannot prove that the
// refusals follow the acceptances.
tb_process_spec! {
	pub ClusterReplayProcess,
	events {
		observable {
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_REGISTER_REFUSED,
			events::CLUSTER_UPDATE_ACCEPTED,
			events::CLUSTER_UPDATE_REFUSED
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_HIVE_REGISTERED => Registered },
		Registered => { events::CLUSTER_REGISTER_REFUSED => ReplayRefused },
		ReplayRefused => { events::CLUSTER_REGISTER_REFUSED => StaleRefused },
		StaleRefused => { events::CLUSTER_UPDATE_ACCEPTED => UpdateAccepted },
		UpdateAccepted => { events::CLUSTER_UPDATE_REFUSED => Done },
		Done => { }
	}
	terminal { Done }
}

tb_scenario! {
	name: cluster_rejects_replayed_and_stale_control_frames,
	config: ScenarioConfig::builder()
		.with_spec(ClusterReplaySpec::latest())
		.with_csp(ClusterReplayProcess)
		.build(),
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs, cluster_addr).await?;

			// The gateway accepts a fresh signed registration.
			let fresh = signed_control_frame(
				&certs,
				b"replay-reg",
				registration_request(&certs, b"127.0.0.1:65000"),
			)
			.await?;
			let replayed = fresh.to_owned();

			let response_frame = emit_frame(&mut client, fresh).await?;
			let _: RegisterHiveResponse = response_frame.decode_message()?;

			// A byte-identical resend carries an already-seen signature.
			let response_frame = emit_frame(&mut client, replayed).await?;
			let _: RegisterHiveResponse = response_frame.decode_message()?;

			// The signature is valid but the order lies outside the
			// freshness window.
			let stale_ts = UnixMillis::now().get() - 2 * DEFAULT_COMMAND_FRESHNESS_WINDOW_MS;
			let stale = signed_control_frame_with_order(
				&certs.key,
				b"stale-reg",
				registration_request(&certs, b"127.0.0.1:65000"),
				stale_ts,
			)
			.await?;

			let response_frame = emit_frame(&mut client, stale).await?;
			let _: RegisterHiveResponse = response_frame.decode_message()?;

			// The same enforcement applies to servlet address updates.
			let update = servlet_address_update(
				&certs,
				b"127.0.0.1:65000",
				vec![servlet_info(&certs, "ping", b"127.0.0.1:65001")],
				vec![],
			);
			let fresh_update = signed_control_frame(&certs, b"replay-update", update).await?;
			let replayed_update = fresh_update.to_owned();

			let response_frame = emit_frame(&mut client, fresh_update).await?;
			let _: ServletAddressUpdateResponse = response_frame.decode_message()?;

			let response_frame = emit_frame(&mut client, replayed_update).await?;
			let _: ServletAddressUpdateResponse = response_frame.decode_message()?;

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterFlippedReplaySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied))
		]
	}
}

// A capture with `s` flipped to `n - s` verifies to the value of its original
// (SEC 1 v2.0 §4.1.4). The replay ledger keys on that value, so the gateway
// refuses the capture as a replay of the spent slot, not a forgery (CWE-294).
tb_scenario! {
	name: cluster_refuses_registration_replayed_with_its_s_flipped,
	spec: ClusterFlippedReplaySpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let mut client = connect_cluster(&certs, cluster.addr()).await?;
			let request = registration_request(&certs, b"127.0.0.1:65000");
			let fresh = signed_control_frame(&certs, b"flipped-reg", request).await?;
			let flipped = TestFrame::with_flipped_s(&fresh);
			let original = certs.trust.verify_frame(&fresh);
			let twin = certs.trust.verify_frame(&flipped);
			let verified = (original, twin);
			let twin_verifies =
				matches!(verified, (TrustVerification::Verified(_, a), TrustVerification::Verified(_, b)) if a == b);
			assert!(twin_verifies, "the s-flipped capture verifies under the hive trust to the value of its original");

			// The gateway counts the accepted registration as
			// CLUSTER_HIVE_REGISTERED, so its reply needs no record here.
			let accepted_frame = emit_frame(&mut client, fresh).await?;
			accepted_frame.decode_message::<RegisterHiveResponse>()?;

			let response_frame = emit_frame(&mut client, flipped).await?;
			let response: RegisterHiveResponse = response_frame.decode_message()?;
			assert!(response.hive_id.is_none(), "a refused registration assigns no hive id");
			assert_eq!(cluster.hive_count()?, 1, "the replay refusal keeps the one registration");

			cluster.stop();

			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterHeartbeatRejectionSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_HEARTBEAT_FAILED, exactly!(1), equals!(TransitStatus::PermissionDenied)),
			(events::CLUSTER_HIVE_EVICTED, exactly!(1), equals!(0u64))
		]
	}
}

// Eviction ordering: the gateway can evict a hive only after it registered,
// and only after it counted the failed heartbeat that reached
// `max_failures`.
tb_process_spec! {
	pub ClusterEvictionProcess,
	events {
		observable {
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_HEARTBEAT_FAILED,
			events::CLUSTER_HIVE_EVICTED
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_HIVE_REGISTERED => Registered },
		Registered => { events::CLUSTER_HEARTBEAT_FAILED => Failed },
		Failed => { events::CLUSTER_HIVE_EVICTED => Evicted },
		Evicted => { }
	}
	terminal { Evicted }
}

/// Polls until the gateway records an eviction or the attempts run out. The
/// eviction empties the registry, so the wait ends on that decision, and the
/// spec judges the count.
async fn wait_for_eviction(trace: &TraceCollector) {
	let evicted = || trace.recorded(events::CLUSTER_HIVE_EVICTED) >= 1;
	poll_until(50, Duration::from_millis(100), evicted).await;
}

// The hive answers the heartbeat with `PermissionDenied`, so the failure
// carries the status the hive answered, which a transport fault would not.
tb_scenario! {
	name: cluster_evicts_hive_on_rejected_heartbeats,
	config: ScenarioConfig::builder()
		.with_spec(ClusterHeartbeatRejectionSpec::latest())
		.with_csp(ClusterEvictionProcess)
		.build(),
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			let heartbeat = HeartbeatConfig::builder()
				.with_interval(Duration::from_millis(100))
				.with_max_failures(1)
				.build();

			let cluster_conf = ClusterConfig::builder(cluster_tls_config(&certs))
				.with_heartbeat_config(heartbeat)
				.build();
			start_cluster(&trace, cluster_conf).await
		},
		client: |ClusterEnv { trace, context: certs, cluster }| async move {
			let certs = certs.as_ref();
			let cluster_addr = cluster.addr();

			// The hive serves the shared certificate (the cluster trusts it
			// for TLS) but configures no trust store for inbound commands.
			let mut hive = ClusterTestHive::new(Some(hive_tls_config_no_trust(certs)))?;
			hive.establish(Arc::new(trace.share())).await?;

			// Register the hive out-of-band with a validly signed frame.
			let hive_addr_bytes = hive
				.addr()
				.ok_or(TightBeamError::NotEstablished)?
				.to_string()
				.into_bytes();
			let registration = signed_control_frame(
				certs,
				b"hb-reject-reg",
				registration_request(certs, &hive_addr_bytes),
			)
			.await?;

			let mut client = connect_cluster(certs, cluster_addr).await?;
			let response_frame = emit_frame(&mut client, registration).await?;
			let response: RegisterHiveResponse = response_frame.decode_message()?;
			assert!(response.hive_id.is_some(), "an accepted registration names the hive");

			// Heartbeats run every 100ms with `max_failures = 1`, so the
			// first PermissionDenied heartbeat must evict the hive.
			wait_for_eviction(&trace).await;

			hive.stop();
			cluster.stop();

			Ok(())
		}
	}
}

// Two hive identities under one gateway prove `ServletAddressUpdate` is
// signer-bound, so one hive cannot tamper with another's routes.
struct DualHiveCerts {
	gateway: ClusterTestCerts,
	hive_a: (Certificate, Secp256k1SigningKey),
	hive_b: (Certificate, Secp256k1SigningKey),
	hive_trust: Arc<dyn CertificateTrust>,
}

fn dual_hive_certs() -> DualHiveCerts {
	use tightbeam::random::OsRng;
	use tightbeam::testing::fixtures::TestCertificate;

	let gateway = cluster_certs();
	let raw_a = k256::ecdsa::SigningKey::random(&mut OsRng);
	let raw_b = k256::ecdsa::SigningKey::random(&mut OsRng);
	let cert_a = TestCertificate::self_signed(&raw_a);
	let cert_b = TestCertificate::self_signed(&raw_b);
	let key_a = Secp256k1SigningKey::from(raw_a);
	let key_b = Secp256k1SigningKey::from(raw_b);
	let hive_trust: Arc<dyn CertificateTrust> = Arc::new(
		CertificateTrustBuilder::new(Secp256k1Policy::default(), KeyCurves::HOUSE, NoRevocation)
			.with_certificate(cert_a.to_owned())
			.expect("hive A trust")
			.with_certificate(cert_b.to_owned())
			.expect("hive B trust")
			.build(),
	);

	DualHiveCerts { gateway, hive_a: (cert_a, key_a), hive_b: (cert_b, key_b), hive_trust }
}

/// Starts a hive whose control plane answers under hive B's identity and
/// admits the gateway's commands, so it answers a heartbeat that reaches it.
async fn start_hive_b(certs: &DualHiveCerts, trace: &TraceCollector) -> Result<ClusterTestHive, TightBeamError> {
	let (cert, key) = &certs.hive_b;
	let spec = CertificateSpec::Built(Box::new(cert.to_owned()));
	let provider = Arc::new(Secp256k1KeyProvider::from(key.to_owned()));
	let hive_tls = HiveTlsConfig::new(spec, provider, PeerAuthentication::Anonymous)?;
	let trust_store = Some(Arc::clone(&certs.gateway.trust));
	let conf = HiveConfig { hive_tls: Some(Arc::new(hive_tls)), trust_store, ..Default::default() };

	let mut hive = ClusterTestHive::new(Some(conf))?;
	hive.establish(Arc::new(trace.share())).await?;
	Ok(hive)
}

/// Registers the control address of `hive` under hive A's signature, so the
/// registration names an identity other than the one that answers there.
async fn register_under_hive_a(
	certs: &DualHiveCerts,
	cluster: &ClusterGateway,
	hive: &ClusterTestHive,
) -> Result<RegisterHiveResponse, TightBeamError> {
	let hive_addr = hive.addr().ok_or(TightBeamError::NotEstablished)?.to_string();
	let mut client = connect_cluster(&certs.gateway, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs.gateway, &certs.hive_a.1, b"reg-b-as-a", hive_addr).await
}

tb_assert_spec! {
	pub ClusterHeartbeatBindingSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_DIAL_REFUSED, at_least!(1))
		]
	}
}

// A heartbeat binds to the identity that signed the hive's registration
// (CWE-346). Hive A registers the address where hive B answers, so the
// heartbeat finds another identity and ends before its command leaves.
tb_scenario! {
	name: cluster_heartbeat_refuses_a_hive_answering_under_another_identity,
	spec: ClusterHeartbeatBindingSpec,
	environment Cluster {
		context: dual_hive_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			let tls = cluster_tls_config_with_trust(&certs.gateway, Some(Arc::clone(&certs.hive_trust)));
			start_cluster(&trace, ClusterConfig::new(tls)).await
		},
		client: |ClusterEnv { trace, context: certs, cluster }| async move {
			let hive = start_hive_b(&certs, &trace).await?;
			let hive_addr = *hive.addr().ok_or(TightBeamError::NotEstablished)?;
			register_under_hive_a(&certs, &cluster, &hive).await?;

			let refused = cluster.send_heartbeat(hive_addr).await;
			let mismatched = matches!(refused, Err(ClusterError::PeerMismatch));
			assert!(mismatched, "the heartbeat refuses a hive that answers under another identity");

			hive.stop();
			cluster.stop();
			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterHeartbeatUnregisteredSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1)),
			(events::CLUSTER_DIAL_REFUSED, exactly!(0))
		]
	}
}

// A heartbeat names the hive by its registration, so one to an unregistered
// address refuses as an invalid address. The registered hive proves the trace
// reaches the gateway, so the refused dial count of 0 is the gateway's own
// record.
tb_scenario! {
	name: cluster_heartbeat_refuses_an_address_no_hive_registered,
	spec: ClusterHeartbeatUnregisteredSpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		hives: |SetupEnv { trace, context: certs }| vec![start_ping_hive(trace, certs, None)],
		client: |ClusterEnv { cluster, .. }| async move {
			let unregistered = *cluster.addr();

			let refused = cluster.send_heartbeat(unregistered).await;
			let unregistered_refused = matches!(refused, Err(ClusterError::InvalidAddress(_)));
			assert!(unregistered_refused, "a heartbeat to an address no hive registered refuses as invalid");

			cluster.stop();
			Ok(())
		}
	}
}

/// The address type of a [`ClusterGateway`] and its hives.
#[cfg(feature = "instrument")]
type ColonyAddress = <TokioListener as tightbeam::transport::Protocol>::Address;

/// The pick of the address that a heartbeat of a quiet gateway names.
#[cfg(feature = "instrument")]
type HeartbeatTarget = fn(&QuietRegistration) -> ColonyAddress;

/// The control address of the hive that registered with the gateway.
#[cfg(feature = "instrument")]
fn registered_hive(registration: &QuietRegistration) -> ColonyAddress {
	*registration.hive.addr().expect("an established hive binds its control plane")
}

/// The address of the gateway itself, which no hive registered.
#[cfg(feature = "instrument")]
fn unregistered_address(registration: &QuietRegistration) -> ColonyAddress {
	*registration.cluster.addr()
}

/// The count of dials that a quiet gateway records as it sends one heartbeat
/// to the address that `target` picks.
#[cfg(feature = "instrument")]
async fn heartbeat_dials(target: HeartbeatTarget) -> usize {
	let registration = QuietRegistration::start().await;
	let address = target(&registration);
	let gateway_trace = registration.gateway_trace.share();

	// The trail of the gateway's dials is the observation, so the answer goes
	// unread.
	let _answer = registration.cluster.send_heartbeat(address).await;
	registration.stop();

	TestTrace::trail(&gateway_trace, &[events::POOL_DIAL]).len()
}

// A heartbeat resolves its target in the registry before it dials, so a
// gateway dials the hives that registered and no other address.
#[cfg(feature = "instrument")]
tightbeam::tb_cases! {
	async fn a_heartbeat_dials_only_a_registered_hive((target, dials): (HeartbeatTarget, usize)) {
		let recorded = heartbeat_dials(target).await;
		assert_eq!(recorded, dials);
	}
	cases {
		/// The registered hive takes the one dial of its heartbeat.
		the_address_of_a_registered_hive => (registered_hive, 1),
		/// An address no hive registered takes no dial.
		an_address_no_hive_registered => (unregistered_address, 0),
	}
}

tb_assert_spec! {
	pub ClusterHeartbeatBindingEvictionSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_HEARTBEAT_FAILED, exactly!(1), equals!(TransitStatus::Unavailable)),
			(events::CLUSTER_DIAL_REFUSED, at_least!(1)),
			(events::CLUSTER_HIVE_EVICTED, exactly!(1), equals!(0u64))
		]
	}
}

// The background beat keeps a hive alive on its own identity's answer alone.
// Hive B admits the heartbeat, but the beat ends each dial before the command
// leaves, so the hive leaves at its first failed beat. The failure carries
// `Unavailable`, the status of a beat that never reached the hive.
tb_scenario! {
	name: cluster_heartbeat_keeps_no_hive_alive_on_another_identity,
	spec: ClusterHeartbeatBindingEvictionSpec,
	environment Cluster {
		context: dual_hive_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			let heartbeat = HeartbeatConfig::builder()
				.with_interval(Duration::from_millis(100))
				.with_max_failures(1)
				.build();

			let hive_trust = Some(Arc::clone(&certs.hive_trust));
			let tls = cluster_tls_config_with_trust(&certs.gateway, hive_trust);
			let conf = ClusterConfig::builder(tls).with_heartbeat_config(heartbeat).build();
			start_cluster(&trace, conf).await
		},
		client: |ClusterEnv { trace, context: certs, cluster }| async move {
			let hive = start_hive_b(&certs, &trace).await?;
			register_under_hive_a(&certs, &cluster, &hive).await?;

			wait_for_eviction(&trace).await;

			hive.stop();
			cluster.stop();
			Ok(())
		}
	}
}

/// The heartbeat interval of [`silence_beat`], on the test's manual clock.
const LEASE_BEAT: Duration = Duration::from_millis(100);

/// The heartbeat timeout of the gateways that the silence tests start. A
/// beat that waits for it ends in the second cycle after the cycle that
/// dialed it.
const BEAT_TIMEOUT: Duration = Duration::from_millis(150);

/// The heartbeat of a gateway that beats every [`LEASE_BEAT`], and whose
/// beats wait `timeout` for an answer. No count of failed beats evicts a
/// hive, so a failure past the timeout alone retires one.
fn silence_beat(timeout: Duration) -> HeartbeatConfigBuilder {
	let heartbeat = HeartbeatConfig::builder().with_interval(LEASE_BEAT);
	heartbeat.with_timeout(timeout).with_max_failures(u32::MAX)
}

/// A gateway of `certs` that beats as `heartbeat` on `clock`, which only the
/// test moves.
fn silence_conf(
	certs: &ClusterTestCerts,
	clock: &Arc<ParkingClock>,
	heartbeat: HeartbeatConfigBuilder,
) -> ClusterConfig {
	let clock = Arc::clone(clock) as Arc<dyn Clock>;
	let builder = ClusterConfig::builder(certs.cluster_tls()).with_clock(clock);

	builder.with_heartbeat_config(heartbeat.build()).build()
}

/// A listener that takes each connection and never answers, beside the
/// address that a hive registers it at.
fn mute_listener() -> std::io::Result<(TcpListener, String)> {
	let mute = TcpListener::bind("127.0.0.1:0")?;
	let addr = mute.local_addr()?.to_string();
	Ok((mute, addr))
}

/// Ends the cycle that the heartbeat of a gateway on `clock` sleeps in, and
/// waits until the next cycle sleeps.
///
/// The test runtime runs one task at a time, and a cycle queues and starts
/// its beats before it yields, so the beats of the next cycle have started
/// when the wait ends. The heartbeat is the one loop that sleeps
/// [`LEASE_BEAT`].
async fn next_cycle(clock: &ParkingClock) {
	clock.advance(LEASE_BEAT);
	clock.parked(LEASE_BEAT).await;
}

/// A beat that its hive leaves unanswered for the timeout fails, and the
/// failure retires the hive, whose silence passed the timeout. The listener
/// takes the connection and never answers, and the handshake deadline lies
/// past every advance.
#[tokio::test]
async fn a_beat_left_unanswered_for_the_timeout_retires_its_hive() -> TestResult {
	let certs = cluster_certs();
	let clock = Arc::new(ParkingClock::default());
	let trace = TraceCollector::default();
	let cluster = start_cluster(&trace, silence_conf(&certs, &clock, silence_beat(BEAT_TIMEOUT))).await?;
	clock.parked(LEASE_BEAT).await;

	let (mute, mute_addr) = mute_listener()?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute", mute_addr).await?;

	// 1. The next cycle dials the hive, and the beat waits for its timeout from there.
	next_cycle(&clock).await;
	clock.parked(BEAT_TIMEOUT).await;

	// 2. One cycle later the beat still waits within its timeout.
	next_cycle(&clock).await;
	let held = trace.recorded(events::CLUSTER_HIVE_EVICTED);

	// 3. The cycle after passes the timeout, so the beat fails and retires the hive.
	next_cycle(&clock).await;
	let evicted = || trace.recorded(events::CLUSTER_HIVE_EVICTED);
	poll_until(50, Duration::from_millis(10), || evicted() > 0).await;

	let failed = trace.recorded(events::CLUSTER_HEARTBEAT_FAILED);
	cluster.stop();

	assert_eq!((held, evicted(), failed), (0, 1, 1));
	drop(mute);
	Ok(())
}

/// Two beats that fail at their timeout in one wake retire their hives one
/// after the other, and each eviction names the count of hives that its own
/// retire left, so the two counts step down to 0.
#[tokio::test]
async fn each_silent_hive_names_the_count_its_retire_leaves() -> TestResult {
	let certs = cluster_certs();
	let clock = Arc::new(ParkingClock::default());
	let trace = TraceCollector::default();
	let cluster = start_cluster(&trace, silence_conf(&certs, &clock, silence_beat(BEAT_TIMEOUT))).await?;
	clock.parked(LEASE_BEAT).await;

	let (first, first_addr) = mute_listener()?;
	let (second, second_addr) = mute_listener()?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute-a", first_addr).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute-b", second_addr).await?;

	// 1. The next cycle dials both hives, and each beat waits for its timeout.
	next_cycle(&clock).await;
	clock.parked(BEAT_TIMEOUT).await;
	clock.parked(BEAT_TIMEOUT).await;

	// 2. The second cycle after passes both timeouts in one wake.
	next_cycle(&clock).await;
	next_cycle(&clock).await;
	let retired = || trace.recorded(events::CLUSTER_HIVE_EVICTED);
	poll_until(50, Duration::from_millis(10), || retired() == 2).await;
	cluster.stop();

	let evicted = recorded_values(&trace, events::CLUSTER_HIVE_EVICTED);
	assert_eq!(evicted, [Some(AssertionValue::U64(1)), Some(AssertionValue::U64(0))]);
	drop((first, second));
	Ok(())
}

/// A hive that waits for the slot of a beat in flight keeps its lease.
///
/// The gateway beats one hive at a time, and the beat of a mute hive holds
/// the slot from the cycle before the live hive registers. The failure of
/// the mute beat retires the mute hive alone, and the live hive answers the
/// beat of the slot it frees.
#[tokio::test]
async fn a_hive_that_waits_for_a_slot_keeps_its_lease() -> TestResult {
	let certs = Arc::new(cluster_certs());
	let clock = Arc::new(ParkingClock::default());
	let trace = TraceCollector::default();
	let live_beats = Arc::new(AtomicU64::new(0));
	let counted = Arc::clone(&live_beats);
	let callback: HeartbeatCallback = Arc::new(move |beat: HeartbeatEvent| {
		if beat.success {
			counted.fetch_add(1, Ordering::SeqCst);
		}
	});

	let capped = silence_beat(BEAT_TIMEOUT).with_max_concurrent(NonZeroUsize::MIN);
	let heartbeat = capped.with_callback(callback);
	let cluster = start_cluster(&trace, silence_conf(&certs, &clock, heartbeat)).await?;
	clock.parked(LEASE_BEAT).await;

	let (mute, mute_addr) = mute_listener()?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute", &mute_addr).await?;

	// 1. The next cycle gives the one slot to the mute hive, whose beat waits for its timeout.
	next_cycle(&clock).await;
	clock.parked(BEAT_TIMEOUT).await;

	// 2. The live hive registers, and its lease starts while it waits for the slot.
	let hive = start_ping_hive(TraceCollector::new(), Arc::clone(&certs), None).await?;
	hive.register_with_cluster(cluster.addr()).await?;

	// 3. The second cycle from here ends the mute beat, and the live hive takes the slot it frees.
	next_cycle(&clock).await;
	next_cycle(&clock).await;
	let answered = poll_until(500, Duration::from_millis(10), || live_beats.load(Ordering::SeqCst) > 0).await;

	let evicted = trace.recorded(events::CLUSTER_HIVE_EVICTED);
	let registered = cluster.registry().len()?;
	hive.stop();
	cluster.stop();

	assert_eq!((answered, evicted, registered), (true, 1, 1));
	drop(mute);
	Ok(())
}

/// A heartbeat timeout past the handshake allowance of the transport.
const LONG_TIMEOUT: Duration = Duration::from_secs(15);

/// A transport deadline that ends a beat before its timeout fails the beat.
/// The first such failure comes within the timeout and counts, and the next
/// comes past it and retires the hive. The listener takes each connection and
/// never answers, so each handshake ends at its allowance.
#[tokio::test]
async fn a_failure_past_the_timeout_retires_a_hive_whose_dial_a_deadline_ends() -> TestResult {
	let certs = cluster_certs();
	let clock = Arc::new(ParkingClock::default());
	let trace = TraceCollector::default();
	let cluster = start_cluster(&trace, silence_conf(&certs, &clock, silence_beat(LONG_TIMEOUT))).await?;
	clock.parked(LEASE_BEAT).await;

	let (mute, mute_addr) = mute_listener()?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute", mute_addr).await?;

	// 1. The next cycle dials the hive, and its handshake waits for its allowance.
	next_cycle(&clock).await;
	clock.parked(DEFAULT_HANDSHAKE_TIMEOUT).await;

	// 2. The allowance passes within the timeout, so the failure counts and the hive stays.
	clock.advance(DEFAULT_HANDSHAKE_TIMEOUT);
	let failed = || trace.recorded(events::CLUSTER_HEARTBEAT_FAILED);
	poll_until(50, Duration::from_millis(10), || failed() == 1).await;
	let held = trace.recorded(events::CLUSTER_HIVE_EVICTED);

	// 3. A later cycle dials the hive again, and its allowance passes past the timeout.
	next_cycle(&clock).await;
	clock.parked(DEFAULT_HANDSHAKE_TIMEOUT).await;
	clock.advance(DEFAULT_HANDSHAKE_TIMEOUT + LEASE_BEAT);
	let evicted = || trace.recorded(events::CLUSTER_HIVE_EVICTED);
	poll_until(50, Duration::from_millis(10), || evicted() > 0).await;
	cluster.stop();

	assert_eq!((held, failed(), evicted()), (0, 2, 1));
	drop(mute);
	Ok(())
}

/// The count of the connections that `listener` holds and never took.
fn dials_held_by(listener: &TcpListener) -> std::io::Result<usize> {
	listener.set_nonblocking(true)?;

	let taken = core::iter::from_fn(|| listener.accept().ok());
	Ok(taken.count())
}

/// Ends the current cycle of a gateway on `clock`, and waits until `trace`
/// holds more failed beats than `before`. Answers the count that it holds
/// when the wait ends.
async fn failed_beats_after_next_cycle(clock: &ParkingClock, trace: &TraceCollector, before: usize) -> usize {
	next_cycle(clock).await;

	let failed = || trace.recorded(events::CLUSTER_HEARTBEAT_FAILED);
	poll_until(50, Duration::from_millis(10), || failed() > before).await;
	failed()
}

/// Cycle after cycle, a hive whose dial fails at once fails more beats while
/// the one beat of a mute hive waits, so no beat waits on the beat of another
/// hive, and no hive takes a second beat while its first is in flight. The
/// mute beat settles nothing before its heartbeat timeout, which lies past
/// every advance, so each failed beat is a beat of the other hive.
#[tokio::test]
async fn each_cycle_beats_a_hive_while_the_beat_of_another_waits() -> TestResult {
	let certs = cluster_certs();
	let clock = Arc::new(ParkingClock::default());
	let trace = TraceCollector::default();
	let cluster = start_cluster(&trace, silence_conf(&certs, &clock, silence_beat(Duration::from_secs(5)))).await?;

	let (mute, mute_addr) = mute_listener()?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"mute", mute_addr).await?;
	register_signed_hive(&mut client, &certs, &certs.key, b"dead", b"127.0.0.1:1").await?;

	clock.parked(LEASE_BEAT).await;

	let first = failed_beats_after_next_cycle(&clock, &trace, 0).await;
	let second = failed_beats_after_next_cycle(&clock, &trace, first).await;
	let third = failed_beats_after_next_cycle(&clock, &trace, second).await;

	cluster.stop();

	let mute_dials = dials_held_by(&mute)?;
	let failing = 0 < first && first < second && second < third;
	assert_eq!(
		(failing, mute_dials),
		(true, 1),
		"failed beats by cycle: {first}, {second}, {third}"
	);

	drop(mute);
	Ok(())
}

/// Registers two hives at addresses where no party answers with `cluster`, as
/// the identity of `certs`.
#[cfg(feature = "instrument")]
async fn register_two_dead_hives(certs: &ClusterTestCerts, cluster: &ClusterGateway) {
	let client = connect_cluster(certs, cluster.addr()).await;
	let mut client = client.expect("a client connects to its gateway");
	let first = register_signed_hive(&mut client, certs, &certs.key, b"dead-a", b"127.0.0.1:1").await;
	first.expect("the gateway answers the registration of the first hive");
	let second = register_signed_hive(&mut client, certs, &certs.key, b"dead-b", b"127.0.0.1:2").await;
	second.expect("the gateway answers the registration of the second hive");
}

/// The beat of [`capped_beat_conf`], on its manual clock.
#[cfg(feature = "instrument")]
const CAPPED_BEAT: Duration = Duration::from_millis(100);

/// A gateway on `clock` that dials at most `max_concurrent` hives at once in
/// each beat, beats every [`CAPPED_BEAT`] of the clock, and evicts a hive at
/// its first failed beat.
#[cfg(feature = "instrument")]
fn capped_beat_conf(
	certs: &ClusterTestCerts,
	max_concurrent: NonZeroUsize,
	clock: &Arc<ParkingClock>,
) -> ClusterConfig {
	let heartbeat = HeartbeatConfig::builder()
		.with_interval(CAPPED_BEAT)
		.with_max_failures(1)
		.with_max_concurrent(max_concurrent)
		.build();
	let clock = Arc::clone(clock) as Arc<dyn Clock>;

	ClusterConfig::builder(certs.cluster_tls())
		.with_heartbeat_config(heartbeat)
		.with_clock(clock)
		.build()
}

/// The count of the hives that one beat of a gateway capped at one dial
/// evicts within the hang guard, from two hives at addresses where no party
/// answers.
///
/// The hives register while the first beat sleeps, so the beat that the
/// advance of the clock starts is the one beat that finds them.
#[cfg(feature = "instrument")]
async fn evictions_of_a_beat_capped_at_one_dial() -> usize {
	let certs = cluster_certs();
	let clock = Arc::new(ParkingClock::default());
	let (trace, waiter) = TraceWaiter::trace();
	let conf = capped_beat_conf(&certs, NonZeroUsize::MIN, &clock);
	let cluster = start_cluster(&trace, conf).await.expect("a gateway starts on a free port");
	clock.parked(CAPPED_BEAT).await;
	register_two_dead_hives(&certs, &cluster).await;

	clock.advance(CAPPED_BEAT);
	// A wait that runs out leaves the count short of the two hives, which the
	// test then shows.
	waiter.until(events::CLUSTER_HIVE_EVICTED, 2).await;
	cluster.stop();

	trace.recorded(events::CLUSTER_HIVE_EVICTED)
}

/// A beat that dials one hive at a time reaches every hive of its cycle. No
/// party answers at either registered address, so each hive leaves at its
/// first beat (CWE-835).
///
/// The gateway runs on a runtime of its own, with two workers, which the test
/// shuts down in the background. A beat that spins with no yield holds one
/// worker alone, so the wait fails at its hang guard and the run goes on.
#[cfg(feature = "instrument")]
#[test]
fn a_beat_capped_at_one_dial_reaches_every_hive() -> TestResult {
	let mut builder = tokio::runtime::Builder::new_multi_thread();
	let runtime = builder.worker_threads(2).enable_all().build()?;
	let evicted = runtime.block_on(evictions_of_a_beat_capped_at_one_dial());

	runtime.shutdown_background();

	assert_eq!(evicted, 2);
	Ok(())
}

/// A gateway that records the payload digest of each event on its trace, and
/// a client of it that signs as the gateway identity.
#[cfg(feature = "instrument")]
struct AuditedGateway {
	/// The identity that the gateway presents and the client signs with.
	certs: ClusterTestCerts,
	/// The trace that the gateway records on.
	trace: TraceCollector,
	/// The gateway.
	cluster: ClusterGateway,
	/// The client of the gateway.
	client: GenericClient<TokioListener>,
}

#[cfg(feature = "instrument")]
impl AuditedGateway {
	/// Starts the gateway on a payload trace, and connects its client.
	async fn start() -> Self {
		let certs = cluster_certs();
		let trace = payload_trace();
		let cluster = start_cluster(&trace, routing_cluster_conf(&certs, None)).await;
		let cluster = cluster.expect("a gateway starts on a free port");
		let client = connect_cluster(&certs, cluster.addr()).await;
		let client = client.expect("a client connects to its gateway");

		Self { certs, trace, cluster, client }
	}
}

/// A control frame that a gateway decides on after the signature verifies.
#[cfg(feature = "instrument")]
#[derive(Clone, Copy, Debug)]
enum AuditedAct {
	/// A registration that the gateway admits.
	AdmittedRegistration,
	/// An address update that the gateway admits.
	AdmittedUpdate,
	/// A registration whose hive address is not UTF-8, which the gateway
	/// refuses as `PermissionDenied`.
	RefusedRegistration,
	/// An address update that removes a bare servlet type where an instance
	/// belongs, which the gateway refuses as `PermissionDenied`.
	RefusedUpdate,
	/// A registration sent twice, whose resend the freshness gate refuses.
	ReplayedRegistration,
}

#[cfg(feature = "instrument")]
impl AuditedAct {
	/// Sends the frames of this act to `gateway`, signed as its identity.
	async fn perform(self, gateway: &mut AuditedGateway) {
		let AuditedGateway { certs, client, .. } = gateway;
		let key = &certs.key;
		match self {
			Self::AdmittedRegistration => {
				let reply = register_signed_hive(client, certs, key, b"named-reg", b"127.0.0.1:65210").await;
				reply.expect("the gateway answers a registration");
			}
			Self::AdmittedUpdate => {
				let reply = register_signed_hive(client, certs, key, b"update-reg", b"127.0.0.1:65211").await;
				reply.expect("the gateway answers a registration");
				let added = servlet_info(certs, "ping", b"127.0.0.1:65212");
				let update = servlet_address_update(certs, b"127.0.0.1:65211", vec![added], vec![]);
				let reply = emit_servlet_update(client, key, b"named-update", update).await;
				reply.expect("the gateway answers an address update");
			}
			Self::RefusedRegistration => {
				let reply = register_signed_hive(client, certs, key, b"named-refusal", [0xff, 0xfe, 0xfd]).await;
				reply.expect("the gateway answers a registration");
			}
			Self::RefusedUpdate => {
				let update = servlet_address_update(certs, b"127.0.0.1:65214", vec![], vec![servlet_urn("ping")]);
				let reply = emit_servlet_update(client, key, b"named-update-refusal", update).await;
				reply.expect("the gateway answers an address update");
			}
			Self::ReplayedRegistration => {
				let request = registration_request(certs, b"127.0.0.1:65215");
				let fresh = signed_control_frame(certs, b"named-replay", request).await;
				let fresh = fresh.expect("a registration frame signs");
				let reply = emit_frame(client, fresh.to_owned()).await;
				reply.expect("the gateway answers a registration");
				emit_frame(client, fresh).await.expect("the gateway answers a replay");
			}
		}
	}
}

// A control decision that a gateway reaches after the signature verifies
// names the signer whose signature the gateway verified, so the audit trail
// answers who sent the frame (CWE-778).
#[cfg(feature = "instrument")]
tightbeam::tb_cases! {
	async fn the_audit_record_names_the_signer_of((act, event): (AuditedAct, Urn<'static>)) {
		let mut gateway = AuditedGateway::start().await;

		act.perform(&mut gateway).await;
		gateway.cluster.stop();
		let principals = payload_digests(&gateway.trace, event);
		assert_eq!(principals, [Some(signer_digest(&gateway.certs.cert))]);
	}
	cases {
		/// An admitted registration answers who registered the hive.
		an_admitted_registration => (AuditedAct::AdmittedRegistration, events::CLUSTER_HIVE_REGISTERED),
		/// An admitted address update answers who moved a servlet route.
		an_admitted_update => (AuditedAct::AdmittedUpdate, events::CLUSTER_UPDATE_ACCEPTED),
		/// A refused registration answers who sent it.
		a_refused_registration => (AuditedAct::RefusedRegistration, events::CLUSTER_REGISTER_REFUSED),
		/// A refused address update answers who sent it.
		a_refused_update => (AuditedAct::RefusedUpdate, events::CLUSTER_UPDATE_REFUSED),
		/// A replay names the signer that the gateway verified before its
		/// freshness gate refused the replay.
		a_replayed_registration => (AuditedAct::ReplayedRegistration, events::CLUSTER_REGISTER_REFUSED),
	}
}

tb_assert_spec! {
	pub ClusterCrossHiveUpdateSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(2)),
			(events::CLUSTER_REGISTER_REFUSED, absent!()),
			(events::CLUSTER_UPDATE_REFUSED, exactly!(1)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(1))
		]
	}
}

// Tamper ordering: the gateway refuses the cross-hive poison update before the
// owner's update lands. A count cannot prove that the refusal hit the poison
// rather than the owner's own update.
tb_process_spec! {
	pub ClusterCrossUpdateProcess,
	events {
		observable {
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_UPDATE_REFUSED,
			events::CLUSTER_UPDATE_ACCEPTED
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_HIVE_REGISTERED => OneRegistered },
		OneRegistered => { events::CLUSTER_HIVE_REGISTERED => TwoRegistered },
		TwoRegistered => { events::CLUSTER_UPDATE_REFUSED => CrossRefused },
		CrossRefused => { events::CLUSTER_UPDATE_ACCEPTED => OwnerLanded },
		OwnerLanded => { }
	}
	terminal { OwnerLanded }
}

tb_scenario! {
	name: cluster_rejects_cross_hive_servlet_address_update,
	config: ScenarioConfig::builder()
		.with_spec(ClusterCrossHiveUpdateSpec::latest())
		.with_csp(ClusterCrossUpdateProcess)
		.build(),
	environment Cluster {
		context: dual_hive_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config_with_trust(
				&certs.gateway,
				Some(Arc::clone(&certs.hive_trust)),
			)))
			.await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let cluster_addr = cluster.addr();
			let mut client = connect_cluster(&certs.gateway, cluster_addr).await?;

			let hive_a_addr = b"127.0.0.1:65010".as_slice();
			let hive_b_addr = b"127.0.0.1:65011".as_slice();

			register_signed_hive(&mut client, &certs.gateway, &certs.hive_a.1, b"reg-a", hive_a_addr).await?;
			register_signed_hive(&mut client, &certs.gateway, &certs.hive_b.1, b"reg-b", hive_b_addr).await?;
			assert_eq!(cluster.hive_count()?, 2, "both hives register");

			// The process pins the order: hive B's update of hive A's routes
			// refuses, and then the owner's own update lands.
			let poison = vec![servlet_info(&certs.gateway, "poison", b"127.0.0.1:65099")];
			let cross_update = servlet_address_update(&certs.gateway, hive_a_addr, poison, vec![]);
			emit_servlet_update(&mut client, &certs.hive_b.1, b"cross-update", cross_update).await?;

			let owned = vec![servlet_info(&certs.gateway, "ping", b"127.0.0.1:65012")];
			let owner_update = servlet_address_update(&certs.gateway, hive_a_addr, owned, vec![]);
			emit_servlet_update(&mut client, &certs.hive_a.1, b"owner-update", owner_update).await?;

			cluster.stop();
			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterServletTakeoverSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1)),
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(1))
		]
	}
}

// A second hive that registers a servlet address the first hive serves meets
// a whole refusal, so the first keeps its route (CWE-639). Only the route's
// owner may remove it, so the accepted removal proves the first hive kept it.
tb_scenario! {
	name: cluster_rejects_a_registration_that_takes_another_hives_servlet,
	spec: ClusterServletTakeoverSpec,
	environment Cluster {
		context: dual_hive_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config_with_trust(
				&certs.gateway,
				Some(Arc::clone(&certs.hive_trust)),
			)))
			.await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let mut client = connect_cluster(&certs.gateway, cluster.addr()).await?;
			let servlet_addr = b"127.0.0.1:65020".as_slice();

			let owner = [servlet_info(&certs.gateway, "calc", servlet_addr)];
			register_signed_hive_serving(&mut client, &certs.gateway, &certs.hive_a.1, b"reg-a", b"127.0.0.1:65021", owner).await?;

			let takeover = [servlet_info(&certs.gateway, "calc", servlet_addr)];
			register_signed_hive_serving(&mut client, &certs.gateway, &certs.hive_b.1, b"reg-b", b"127.0.0.1:65022", takeover).await?;
			assert_eq!(cluster.hive_count()?, 1, "a refused takeover installs no second hive");

			let owned_instance = servlet_info(&certs.gateway, "calc", servlet_addr).servlet_id;
			let removal = servlet_address_update(&certs.gateway, b"127.0.0.1:65021", vec![], vec![owned_instance]);
			emit_servlet_update(&mut client, &certs.hive_a.1, b"owner-removes", removal).await?;

			cluster.stop();
			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterRegistrationHijackSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(1))
		]
	}
}

tb_process_spec! {
	// Hijack ordering: the owner registers first, the gateway refuses the
	// hijacker's registration, and only then does the owner's update land.
	pub ClusterHijackProcess,
	events {
		observable {
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_REGISTER_REFUSED,
			events::CLUSTER_UPDATE_ACCEPTED
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_HIVE_REGISTERED => OwnerRegistered },
		OwnerRegistered => { events::CLUSTER_REGISTER_REFUSED => HijackRefused },
		HijackRefused => { events::CLUSTER_UPDATE_ACCEPTED => OwnerBindIntact },
		OwnerBindIntact => { }
	}
	terminal { OwnerBindIntact }
}

tb_scenario! {
	name: cluster_rejects_cross_hive_registration_hijack,
	config: ScenarioConfig::builder()
		.with_spec(ClusterRegistrationHijackSpec::latest())
		.with_csp(ClusterHijackProcess)
		.build(),
	environment Cluster {
		context: dual_hive_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config_with_trust(
				&certs.gateway,
				Some(Arc::clone(&certs.hive_trust)),
			)))
			.await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let mut client = connect_cluster(&certs.gateway, cluster.addr()).await?;
			let hive_a_addr = b"127.0.0.1:65020".as_slice();

			register_signed_hive(&mut client, &certs.gateway, &certs.hive_a.1, b"owner-reg", hive_a_addr).await?;
			register_signed_hive(&mut client, &certs.gateway, &certs.hive_b.1, b"hijack-reg", hive_a_addr).await?;

			// After the refused hijack, the registry holds the owner alone,
			// because the failed takeover must not disturb the binding.
			assert_eq!(cluster.hive_count()?, 1, "a refused hijack keeps the owner alone");

			// The owner's update lands afterward, so the failed hijack left
			// the signer binding intact.
			emit_servlet_update(
				&mut client,
				&certs.hive_a.1,
				b"owner-still-bound",
				servlet_address_update(&certs.gateway, hive_a_addr, vec![servlet_info(&certs.gateway, "ping", b"127.0.0.1:65021")], vec![]),
			)
			.await?;

			cluster.stop();
			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterRemovalSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_WORK_ROUTED, exactly!(1)),
			(events::CLUSTER_UPDATE_REFUSED, exactly!(1)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(2)),
			(events::CLUSTER_WORK_UNAVAILABLE, exactly!(1))
		]
	}
}

tb_process_spec! {
	// Removal ordering: work routes only between the add and the removal,
	// the foreign-realm refusal lands between them, and unavailability
	// follows the accepted removal. A count cannot tell "routed then
	// removed" from "removed then routed".
	pub ClusterRemovalProcess,
	events {
		observable {
			events::CLUSTER_HIVE_REGISTERED,
			events::CLUSTER_UPDATE_ACCEPTED,
			events::CLUSTER_UPDATE_REFUSED,
			events::CLUSTER_WORK_ROUTED,
			events::CLUSTER_WORK_UNAVAILABLE
		}
		hidden { }
	}
	states {
		Idle => { events::CLUSTER_HIVE_REGISTERED => Registered },
		Registered => { events::CLUSTER_UPDATE_ACCEPTED => InstanceAdded },
		InstanceAdded => { events::CLUSTER_WORK_ROUTED => Routed },
		Routed => { events::CLUSTER_UPDATE_REFUSED => ForeignRefused },
		ForeignRefused => { events::CLUSTER_UPDATE_ACCEPTED => InstanceRemoved },
		InstanceRemoved => { events::CLUSTER_WORK_UNAVAILABLE => Unrouted },
		Unrouted => { }
	}
	terminal { Unrouted }
}

// A signed update that removes an instance URN unroutes it: work for
// the type routed before the removal and is Unavailable after. The
// gateway refuses the whole of a removal that names a foreign realm.
tb_scenario! {
	name: cluster_removal_update_unroutes_instance,
	config: ScenarioConfig::builder()
		.with_spec(ClusterRemovalSpec::latest())
		.with_csp(ClusterRemovalProcess)
		.build(),
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			let conf = routing_cluster_conf(&certs, None);
			start_cluster(&trace, conf).await
		},
		client: |ClusterEnv { trace, context: certs, cluster }| async move {
			let trace = Arc::new(trace.share());
			let config = servlet_tls_config(&certs)?;
			let servlet = ClusterTestServlet::start(trace, config).await?;
			let servlet_addr = servlet.addr().to_string();
			let hive_addr = b"127.0.0.1:65200".as_slice();

			let mut client = connect_cluster(&certs, cluster.addr()).await?;

			register_signed_hive(&mut client, &certs, &certs.key, b"removal-reg", hive_addr).await?;

			let added = vec![servlet_info(&certs, "ping", servlet_addr.as_bytes())];
			let request = servlet_address_update(&certs, hive_addr, added, vec![]);
			emit_servlet_update(&mut client, &certs.key, b"removal-add", request).await?;

			emit_ping_work(&mut client, &certs.key, b"pre-removal-work").await?;

			let removed = vec![foreign_realm_instance(&servlet_addr)];
			let request = servlet_address_update(&certs, hive_addr, vec![], removed);
			emit_servlet_update(&mut client, &certs.key, b"removal-foreign", request).await?;

			let removed = vec![servlet_urn("ping").servlet_instance(&servlet_addr).expect("a servlet type URN yields an instance URN")];
			let request = servlet_address_update(&certs, hive_addr, vec![], removed);
			emit_servlet_update(&mut client, &certs.key, b"removal-remove", request).await?;

			// The removed instance has stopped routing, so the submission must
			// resolve to a refusal.
			let refused_work = emit_ping_work(&mut client, &certs.key, b"post-removal-work").await;
			work_refusal_status(refused_work)?;

			servlet.stop();
			cluster.stop();
			Ok(())
		}
	}
}

tb_assert_spec! {
	pub ClusterUndialableHiveSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_REGISTER_REFUSED, exactly!(1), equals!(TransitStatus::PermissionDenied))
		]
	}
}

// The gateway refuses a hive whose control address the heartbeat cannot
// dial, because an admitted one would leave only by its failed heartbeats,
// with no refusal to show for it.
tb_scenario! {
	name: cluster_refuses_a_hive_whose_control_address_the_protocol_cannot_dial,
	spec: ClusterUndialableHiveSpec,
	environment Cluster {
		context: cluster_certs(),
		start: |SetupEnv { trace, context: certs }| async move {
			start_cluster(&trace, ClusterConfig::new(cluster_tls_config(&certs))).await
		},
		client: |ClusterEnv { context: certs, cluster, .. }| async move {
			let mut client = connect_cluster(&certs, cluster.addr()).await?;

			register_signed_hive(&mut client, &certs, &certs.key, b"reg-undialable", b"hive.example:9000").await?;
			assert_eq!(cluster.hive_count()?, 0, "an undialable hive registers no entry");

			cluster.stop();
			Ok(())
		}
	}
}

// A registration files a record on the trace of each party. The hive files
// the session of its dial to the gateway, and the gateway files the
// registration it admits in its audit sink, under the URN of the event.
#[cfg(feature = "instrument")]
tightbeam::tb_cases! {
	async fn a_registration_files_its_record_on_the_trace_of(
		(trace_of, event): (fn(&QuietRegistration) -> &TraceCollector, Urn<'static>)
	) {
		let registration = QuietRegistration::start().await;
		let trace = trace_of(&registration).share();

		registration.stop();
		let kept = [event];
		let trail = TestTrace::trail(&trace, &kept);
		assert_eq!(trail, kept);
	}
	cases {
		/// A hive records the session of each dial to a gateway on its own
		/// trace.
		the_hive_that_dials => (|registration| &registration.hive_trace, events::SESSION_HANDSHAKE_COMPLETE),
		/// A gateway files a registration in its audit sink under the URN of
		/// the event, apart from a test assertion.
		the_gateway_that_admits => (|registration| &registration.gateway_trace, events::CLUSTER_HIVE_REGISTERED),
	}
}

/// The count of strangers that fail the handshake of a gateway's colony
/// plane, and the bound of the gateway's trace, in the test of that bound.
#[cfg(feature = "instrument")]
const REFUSED_STRANGERS: usize = 4;

/// Dials `gateway` as `stranger`, whose certificate the client validator of
/// the gateway leaves out, and sends one frame. The client trusts the
/// certificate of `certs`, which the gateway presents.
#[cfg(feature = "instrument")]
async fn dial_as_stranger(
	certs: &ClusterTestCerts,
	stranger: &ClusterTestCerts,
	gateway: &ClusterGateway,
) -> Result<Frame, TightBeamError> {
	let mut client = connect_with_identity(Arc::clone(&certs.trust), stranger, gateway.addr()).await?;
	emit_frame(&mut client, TestFrame::v0(Some("stranger"), None)).await
}

/// A quiet gateway on `trace` whose colony plane refused the handshakes of
/// [`REFUSED_STRANGERS`] strangers. The trace drains after the start, so its
/// store keeps the records that follow the start alone, and a drain keeps
/// the overflow latch.
#[cfg(feature = "instrument")]
async fn gateway_refusing_strangers(trace: &TraceCollector) -> ClusterGateway {
	let certs = cluster_certs();
	let stranger = cluster_certs();
	let gateway = start_cluster(trace, quiet_conf(mutual_tls(&certs))).await;
	let gateway = gateway.expect("a gateway starts on a free port");
	let _started = trace.drain_events();

	for _ in 0..REFUSED_STRANGERS {
		// The gateway refuses the certificate of the stranger, so the frame
		// fails, and the test reads the refusal from the trace instead.
		let _refused = dial_as_stranger(&certs, &stranger, &gateway).await;
	}

	gateway
}

/// What a gateway records after [`REFUSED_STRANGERS`] strangers fail the
/// handshake of its colony plane, then one event of its own: its own events in
/// its trace, that trace's overflow latch, and the refused certificates on its
/// connection trace. Each trace holds [`REFUSED_STRANGERS`] events.
#[cfg(feature = "instrument")]
async fn gateway_traces_after_refused_strangers() -> (Vec<Urn<'static>>, bool, usize) {
	let trace = bounded_trace(REFUSED_STRANGERS as u32);
	let gateway = gateway_refusing_strangers(&trace).await;
	let connections = gateway.connection_trace();

	// The test measures the default sink of the connection trace, which wakes
	// no wait on a record, so a bounded poll waits for the refusals. A wait
	// that runs out leaves the connection trace short of the strangers, which
	// the count of refused certificates then shows.
	let refused = || connections.recorded(events::SESSION_CERT_REJECTED) >= REFUSED_STRANGERS;
	poll_until(50, Duration::from_millis(100), refused).await;
	let own = trace.emit_event(events::CLUSTER_HIVE_EVICTED);
	own.expect("a trace records a house event");
	gateway.stop();

	let kept = TestTrace::trail(&trace, &[events::CLUSTER_HIVE_EVICTED]);
	(kept, trace.overflowed(), connections.recorded(events::SESSION_CERT_REJECTED))
}

/// Strangers that never authenticate record on a gateway's connection trace,
/// so the gateway's own bounded trace keeps its next event and sets no
/// overflow latch.
#[cfg(feature = "instrument")]
#[tokio::test]
async fn refused_strangers_leave_the_trace_of_a_gateway_to_its_own_events() {
	let recorded = gateway_traces_after_refused_strangers().await;
	assert_eq!(recorded, (vec![events::CLUSTER_HIVE_EVICTED], false, REFUSED_STRANGERS));
}

/// The count of work requests that a client with no certificate sends, and the
/// bound of the gateway's trace, in the test of that bound.
#[cfg(feature = "instrument")]
const ANONYMOUS_REQUESTS: usize = 4;

/// What a gateway keeps after [`ANONYMOUS_REQUESTS`] anonymous work requests
/// for a type no hive serves, then one event of its own: its own events in the
/// sink of its trace, the overflow latch, and the refused requests.
#[cfg(feature = "instrument")]
async fn gateway_traces_after_anonymous_work() -> (Vec<Urn<'static>>, bool, usize) {
	let trace = bounded_trace(ANONYMOUS_REQUESTS as u32);
	let certs = cluster_certs();
	let gateway = start_cluster(&trace, quiet_conf(certs.cluster_tls())).await;
	let gateway = gateway.expect("a gateway starts on a free port");
	let connections = gateway.connection_trace();
	// The start records into the trace, so a drain gives every slot to the
	// requests. A drain keeps the latch.
	let _started = trace.drain_events();

	let client = connect_cluster(&certs, gateway.addr()).await;
	let mut client = client.expect("a client connects to its gateway");
	let work = TestFrame::v0(Some("anonymous"), Some("work"));
	for _ in 0..ANONYMOUS_REQUESTS {
		// No hive serves the type, so the gateway refuses each request.
		let _refused = client.submit_work_to(servlet_urn("nobody"), &work).await;
	}

	let own = trace.emit_event(events::CLUSTER_HIVE_EVICTED);
	own.expect("a trace records a house event");
	gateway.stop();

	let kept = TestTrace::trail(&trace, &[events::CLUSTER_HIVE_EVICTED]);
	(kept, trace.overflowed(), connections.recorded(events::CLUSTER_WORK_UNAVAILABLE))
}

/// Anonymous work leaves the bounded trace of a gateway to its own events.
#[cfg(feature = "instrument")]
#[tokio::test]
async fn anonymous_work_leaves_the_trace_of_a_gateway_to_its_own_events() {
	let recorded = gateway_traces_after_anonymous_work().await;
	assert_eq!(recorded, (vec![events::CLUSTER_HIVE_EVICTED], false, ANONYMOUS_REQUESTS));
}

/// The records of one work request for a type no hive serves, from a client
/// whose certificate the gateway validates: the count in the sink of the
/// gateway's trace, then the count in the sink of its connection trace.
#[cfg(feature = "instrument")]
async fn records_of_certified_work() -> (usize, usize) {
	let trace = TraceCollector::new();
	let certs = cluster_certs();

	let gateway = start_cluster(&trace, ClusterConfig::new(mutual_tls(&certs))).await;
	let gateway = gateway.expect("a gateway starts on a free port");
	let connections = gateway.connection_trace();
	let client = connect_with_identity(Arc::clone(&certs.trust), &certs, gateway.addr()).await;
	let mut client = client.expect("a certified client connects to its gateway");

	let work = TestFrame::v0(Some("certified"), Some("work"));
	let _refused = client.submit_work_to(servlet_urn("nobody"), &work).await;
	gateway.stop();

	let unavailable = [events::CLUSTER_WORK_UNAVAILABLE];
	let audited = TestTrace::trail(&trace, &unavailable).len();
	let connected = TestTrace::trail(&connections, &unavailable).len();
	(audited, connected)
}

/// Work from a certified client records on the trace of the gateway.
#[cfg(feature = "instrument")]
#[tokio::test]
async fn certified_work_records_on_the_trace_of_a_gateway() {
	assert_eq!(records_of_certified_work().await, (1, 0));
}

/// A gateway records on its connection trace the gate verdict of each
/// request its colony plane answers, and its own trace records none.
#[cfg(feature = "instrument")]
#[tokio::test]
async fn a_gateway_records_the_gate_verdicts_of_its_colony_plane_on_its_connection_trace() -> TestResult {
	let certs = cluster_certs();
	let conf = with_mux_offer(ClusterConfig::new(certs.cluster_tls()));
	let gateway = start_cluster(&TraceCollector::new(), conf).await?;
	let types: Vec<Urn<'static>> = Vec::new();
	advertise_peer(&certs, &gateway, b"127.0.0.1:1", types).await?;

	let kept = [events::GATE_ACCEPT, events::GATE_REJECT];
	let own = TestTrace::trail(&gateway.trace(), &kept);
	let connections = TestTrace::trail(&gateway.connection_trace(), &kept);
	gateway.stop();

	assert_eq!((own, connections), (vec![], vec![events::GATE_ACCEPT]));
	Ok(())
}

/// The refused certificates that reach the sink of a gateway's trace after
/// [`REFUSED_STRANGERS`] strangers fail the handshake of its colony plane.
#[cfg(feature = "instrument")]
async fn forwarded_refusals_of_strangers() -> usize {
	let (trace, waiter) = TraceWaiter::trace();
	let gateway = gateway_refusing_strangers(&trace).await;

	// A wait that runs out leaves the count short of the strangers, which the
	// test then shows.
	waiter.until(events::SESSION_CERT_REJECTED, REFUSED_STRANGERS).await;
	gateway.stop();

	waiter.count(events::SESSION_CERT_REJECTED)
}

/// A refused handshake reaches the sink of a gateway's trace (CWE-778).
#[cfg(feature = "instrument")]
#[tokio::test]
async fn a_refused_handshake_reaches_the_sink_of_the_trace_of_a_gateway() {
	assert_eq!(forwarded_refusals_of_strangers().await, REFUSED_STRANGERS);
}

/// A drain announces the emptied slate to each gateway, and records the
/// answer of each one, so a gateway that refuses it leaves a record
/// (CWE-778). The gateway's hive trust turns to a store that holds a stranger
/// alone, so it refuses the drain's registration.
#[tokio::test]
async fn a_drain_whose_gateway_refuses_the_emptied_slate_records_it() -> TestResult {
	let certs = cluster_certs();
	let switch = SwitchTrust::new(Arc::clone(&certs.trust), stranger_gateway_certs().trust);
	let hive_trust: Arc<dyn CertificateTrust> = switch.clone();
	let gateway_conf = ClusterConfig::new(certs.cluster_tls().with_hive_trust(hive_trust));
	let cluster = start_cluster(&TraceCollector::new(), gateway_conf).await?;

	let trace = TraceCollector::new();
	let mut hive = ClusterTestHive::new(Some(hive_tls_config(&certs)))?;
	hive.establish(Arc::new(trace.share())).await?;
	hive.register_with_cluster(cluster.addr()).await?;

	switch.switch();
	hive.drain().await?;
	hive.stop();
	cluster.stop();

	let answers = recorded_values(&trace, events::HIVE_REREGISTERED);
	assert_eq!(answers, [Some(AssertionValue::TransitStatus(TransitStatus::PermissionDenied))]);
	Ok(())
}

/// The drain timeout of the hive whose servlet never ends its drain, on the
/// hive's manual clock. The gateway reads the system clock, so a short timeout
/// keeps the hive's signed slate inside the freshness window of the gateway.
const STALLED_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// A [`ServletBox`] whose drain never ends. Its drain wakes `entered` once the
/// hive calls it.
///
/// A house servlet ends its drain once its work ends, so this box stands in
/// for one whose drain outlasts the drain timeout.
struct StalledDrain {
	entered: Arc<Notify>,
}

impl ServletBox for StalledDrain {
	fn addr_bytes(&self) -> Arc<[u8]> {
		Arc::from(b"127.0.0.1:7090".as_slice())
	}

	fn stop_boxed(self: Box<Self>) {}

	fn drain_boxed(self: Box<Self>) -> ServletDrainFuture {
		Box::pin(async move {
			self.entered.notify_one();
			core::future::pending::<Result<(), TightBeamError>>().await
		})
	}

	fn signer(&self) -> Option<&SignerIdentifier> {
		None
	}
}

/// A drain past its timeout still announces the emptied slate, so each
/// gateway retires the routes of the hive at once. The one servlet of the hive
/// never ends its drain, and the hive clock moves past the timeout once that
/// drain begins.
#[tokio::test]
async fn a_drain_past_its_timeout_still_announces_the_emptied_slate() -> TestResult {
	let certs = cluster_certs();
	let cluster = start_cluster(&TraceCollector::new(), ClusterConfig::new(certs.cluster_tls())).await?;

	let trace = TraceCollector::new();
	let clock = Arc::new(ManualClock::default());
	let entered = Arc::new(Notify::new());
	let mut hive_conf = hive_tls_config(&certs);
	hive_conf.clock = Arc::clone(&clock) as Arc<dyn Clock>;
	hive_conf.control.drain_timeout = STALLED_DRAIN_TIMEOUT;
	let mut hive = ClusterTestHive::new(Some(hive_conf))?;
	let servlet = StalledDrain { entered: Arc::clone(&entered) };
	let spawner = |_| async { Ok(StalledDrain { entered: Arc::default() }) };
	hive.register(servlet_urn("stalled"), servlet, spawner)?;
	hive.establish(Arc::new(trace.share())).await?;
	hive.register_with_cluster(cluster.addr()).await?;

	let expire = async {
		entered.notified().await;
		clock.advance(STALLED_DRAIN_TIMEOUT);
	};
	let (drained, ()) = tokio::join!(hive.drain(), expire);

	hive.stop();
	cluster.stop();

	let expired = matches!(
		drained,
		Err(TightBeamError::TransportError(TransportError::OperationFailed(
			TransportFailure::DeadlineExceeded
		)))
	);

	let answers = recorded_values(&trace, events::HIVE_REREGISTERED);
	let announced = (true, vec![Some(AssertionValue::TransitStatus(TransitStatus::Ok))]);
	assert_eq!((expired, answers), announced);
	Ok(())
}

/// The delay of the one retry of the slate of the restarted hive, a span that
/// no other loop of the hive sleeps on its clock.
const RESTART_RETRY: Duration = Duration::from_millis(2_500);

/// How far the clock of the run before the restart read ahead of the clock of
/// the restarted hive, less than [`RESTART_RETRY`].
const EARLIER_RUN_AHEAD: Duration = Duration::from_secs(1);

/// A hive that restarts with its clock behind the order of its last frame is
/// answered `Aborted` and keeps its gateway. Its drain stamps the slate again
/// past that order, so the gateway drops the routes of the hive (CWE-362).
#[tokio::test]
async fn a_restarted_hive_behind_its_last_order_lands_its_drain_on_a_retry() -> TestResult {
	let certs = cluster_certs();
	let cluster = start_cluster(&TraceCollector::new(), ClusterConfig::new(certs.cluster_tls())).await?;

	let trace = TraceCollector::new();
	let clock = Arc::new(ParkingClock::default());
	let retry = RestartExponentialBackoff { max_attempts: 1, base_delay: RESTART_RETRY, jitter: None };
	let mut hive_conf = hive_tls_config(&certs);
	hive_conf.clock = Arc::clone(&clock) as Arc<dyn Clock>;
	hive_conf.control.notify_retry = Arc::new(retry);

	let mut hive = ClusterTestHive::new(Some(hive_conf))?;
	hive.establish(Arc::new(trace.share())).await?;

	// The run before the restart registered the hive at an order that its
	// clock read ahead of the clock of this run.
	let hive_addr = hive.addr().ok_or(TightBeamError::NotEstablished)?.to_string();
	let last_order = clock.unix().saturating_add(EARLIER_RUN_AHEAD);
	let request = registration_request(&certs, &hive_addr);

	let earlier = signed_control_frame_with_order(&certs.key, b"earlier-run", request, last_order.get()).await?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	emit_frame(&mut client, earlier).await?;

	let registered = hive.register_with_cluster(cluster.addr()).await?;
	let passes = async {
		clock.parked(RESTART_RETRY).await;
		clock.advance(RESTART_RETRY);
	};

	let (drained, ()) = tokio::join!(hive.drain(), passes);
	drained?;

	hive.stop();
	cluster.stop();

	let answers = recorded_values(&trace, events::HIVE_REREGISTERED);
	let landed = (
		TransitStatus::Aborted,
		vec![Some(AssertionValue::TransitStatus(TransitStatus::Ok))],
	);
	assert_eq!((registered.status, answers), landed);
	Ok(())
}

/// The beat interval of the restarted hive whose notify retry is spent, a
/// span that no other loop of the hive sleeps on its clock.
const RESTART_BEAT: Duration = Duration::from_millis(3_500);

/// A hive that restarts with its clock behind the order of its last frame, by
/// more than its notify retry covers, ends its drain answered `Aborted`. The
/// re-announce beat runs past the drain, so the gateway takes the emptied
/// slate once the clock of the hive passes that order (CWE-362).
#[tokio::test]
async fn a_restarted_hive_past_its_retry_lands_its_drained_slate_at_a_beat() -> TestResult {
	let certs = cluster_certs();
	let cluster = start_cluster(&TraceCollector::new(), ClusterConfig::new(certs.cluster_tls())).await?;

	let trace = TraceCollector::new();
	let clock = Arc::new(ParkingClock::default());
	let no_retry = RestartExponentialBackoff { max_attempts: 0, base_delay: RESTART_RETRY, jitter: None };
	let mut hive_conf = hive_tls_config(&certs);
	hive_conf.clock = Arc::clone(&clock) as Arc<dyn Clock>;
	hive_conf.control.notify_retry = Arc::new(no_retry);
	hive_conf.control.reregister_interval = Some(RESTART_BEAT);

	let mut hive = ClusterTestHive::new(Some(hive_conf))?;
	hive.establish(Arc::new(trace.share())).await?;

	let hive_addr = hive.addr().ok_or(TightBeamError::NotEstablished)?.to_string();
	let last_order = clock.unix().saturating_add(EARLIER_RUN_AHEAD);
	let request = registration_request(&certs, &hive_addr);
	let earlier = signed_control_frame_with_order(&certs.key, b"earlier-run", request, last_order.get()).await?;
	let mut client = connect_cluster(&certs, cluster.addr()).await?;
	emit_frame(&mut client, earlier).await?;

	let registered = hive.register_with_cluster(cluster.addr()).await?;

	hive.drain().await?;

	let drained = recorded_values(&trace, events::HIVE_REREGISTERED);

	// The beat sleeps from the establish, so its next announcement takes an
	// order past the order of the earlier run.
	clock.parked(RESTART_BEAT).await;
	clock.advance(RESTART_BEAT);

	let beat = || trace.recorded(events::HIVE_REREGISTERED) >= 1;
	poll_until(50, Duration::from_millis(20), beat).await;

	hive.stop();
	cluster.stop();

	let at_beat = recorded_values(&trace, events::HIVE_REREGISTERED);
	let aborted = vec![Some(AssertionValue::TransitStatus(TransitStatus::Aborted))];
	let landed = vec![Some(AssertionValue::TransitStatus(TransitStatus::Ok))];
	assert_eq!((registered.status, drained, at_beat), (TransitStatus::Aborted, aborted, landed));
	Ok(())
}

/// An address update that names a hive outside the namespace refuses with its
/// cause in the label, so the trail tells a foreign identity from a refused
/// route (CWE-778).
#[cfg(feature = "instrument")]
#[tokio::test]
async fn an_address_update_outside_the_namespace_refuses_with_its_cause() -> TestResult {
	let AuditedGateway { certs, trace, cluster, mut client } = AuditedGateway::start().await;
	let hive_id = foreign_namespace().hive("127.0.0.1:65216")?;
	let gateway = signer_of(&certs.cert);
	let update = ServletAddressUpdate { hive_id, added: Vec::new(), removed: Vec::new(), gateway };

	let request = ClusterRequest::ServletAddressUpdate(update);
	emit_servlet_update(&mut client, &certs.key, b"foreign-update", request).await?;
	cluster.stop();

	let labels = recorded_labels(&trace, events::CLUSTER_UPDATE_REFUSED);
	assert_eq!(labels, [Some(String::from("PermissionDenied/invalid-urn"))]);
	Ok(())
}

/// A registration and an address update that a hive stamped below the newest
/// frame that the gateway applied for it are answered `Aborted`, and each
/// record names the stale order as its cause (CWE-362, CWE-778). The refused
/// frame keeps its replay slot, so its capture refuses as a replay (CWE-294).
#[cfg(feature = "instrument")]
#[tokio::test]
async fn a_hive_frame_below_its_newest_order_is_aborted_with_its_cause() -> TestResult {
	let AuditedGateway { certs, trace, cluster, mut client } = AuditedGateway::start().await;
	let hive_addr = b"127.0.0.1:65217";
	let newest = issue_order();

	let request = registration_request(&certs, hive_addr);
	let registered = signed_control_frame_with_order(&certs.key, b"newest", request, newest).await?;
	emit_frame(&mut client, registered).await?;

	// Each read drains the trace, so each step reads the records of its own
	// frames.
	let request = registration_request(&certs, hive_addr);
	let older = signed_control_frame_with_order(&certs.key, b"older-reg", request, newest - 2).await?;
	let registration: RegisterHiveResponse = emit_frame(&mut client, older.clone()).await?.decode_message()?;
	let replayed: RegisterHiveResponse = emit_frame(&mut client, older).await?.decode_message()?;
	let registration_labels = recorded_labels(&trace, events::CLUSTER_REGISTER_REFUSED);

	let added = servlet_info(&certs, "ping", b"127.0.0.1:65218");
	let request = servlet_address_update(&certs, hive_addr, [added], []);
	let older = signed_control_frame_with_order(&certs.key, b"older-update", request, newest - 1).await?;
	let update: ServletAddressUpdateResponse = emit_frame(&mut client, older).await?.decode_message()?;
	let update_labels = recorded_labels(&trace, events::CLUSTER_UPDATE_REFUSED);

	cluster.stop();

	let stale = Some(String::from("Aborted/stale-hive-control"));
	let replay = Some(String::from("PermissionDenied"));
	let answered = (registration.status, replayed.status, update.status);
	let aborted = TransitStatus::Aborted;
	assert_eq!(answered, (aborted, TransitStatus::PermissionDenied, aborted));
	assert_eq!(registration_labels, [stale.clone(), replay]);
	assert_eq!(update_labels, [stale]);
	Ok(())
}
