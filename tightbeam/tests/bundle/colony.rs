//! A Frame that arrives in a bundle is work for a colony.
//!
//! The ground is the gateway of a colony and a node for bundles, under one
//! certificate. It checks the source of each bundle, and hands the payload to
//! its gateway. The servlet gets the octets that the station signed, and knows
//! nothing of bundles.

use core::time::Duration;
use std::sync::Arc;

use tightbeam::builder::FrameBuilder;
use tightbeam::bundle::security::{Arrival, Demand, RulePolicy};
use tightbeam::bundle::{Birth, BundleBuilder, BundleRefusal};
use tightbeam::colony::cluster::ClusterConfig;
use tightbeam::colony::hive::{Hive, HiveConfig};
use tightbeam::colony::servlet::ServletConfig;
use tightbeam::colony::work::{ClusterWorkRequest, ClusterWorkResponse};
use tightbeam::crypto::sign::SigningIdentity;
use tightbeam::crypto::x509::store::CertificateTrust;
use tightbeam::der::Decode;
use tightbeam::instrumentation::events;
use tightbeam::policy::TransitStatus;
use tightbeam::testing::{ClusterEnv, SetupEnv, TestCertificate, TestIdentity, TestKey, TestMessage};
use tightbeam::trace::TraceCollector;
use tightbeam::transport::tcp::r#async::TokioListener;
use tightbeam::transport::ConnectionBuilder;
use tightbeam::urn::Urn;
use tightbeam::{
	cluster, compose, exactly, hive, servlet, tb_assert_spec, tb_scenario, Frame, TightBeamError, Version,
};

use super::decode;
use crate::common::hive::{anonymous_hive_tls, scenario_hive_config, servlet_urn};
use crate::common::security::{combined_trust, fixed_signing_key, SignatureGate};
use crate::common::transport::pinned_client;
use crate::common::x509::GatewayCerts;

const READING_STORED: Urn<'static> = tightbeam::urn!("test", "event:bundle/reading-stored");

/// The colony that the certificate of the ground names.
const COLONY: &str = "urn:tightbeam::colony:ground";

servlet! {
	/// Stores a reading of the station, and answers with what it stored.
	ReadingServlet<TestMessage, EnvConfig = ()>,
	protocol: TokioListener,
	handle: |reading, frame, ctx| async move {
		ctx.trace().event(READING_STORED)?;
		let answer = TestMessage { content: format!("stored {}", reading.content) };
		Ok(Some(compose! { V0: id: frame.metadata().id(), message: answer }?))
	}
}

hive! {
	GroundHive,
	protocol: TokioListener
}

cluster! {
	GroundGateway,
	protocol: TokioListener
}

/// The station, whose certificate names the node `ipn:10.0`.
fn station() -> SigningIdentity {
	let key = fixed_signing_key(10);
	TestIdentity::presenting(TestCertificate::with_bundle_endpoints(&key, &["ipn:10.0"]), &key)
}

/// The ground, whose certificate names its colony and the node `ipn:20.0`.
fn ground() -> GatewayCerts {
	let key = fixed_signing_key(20);
	let cert = TestCertificate::with_uri_sans_and_bundle_endpoints(&key, &[COLONY], &["ipn:20.0"]);
	let trust = combined_trust(&[&cert]);
	GatewayCerts { cert, key, trust }
}

/// Starts the hive of the ground, with a servlet that takes the frames of the
/// station alone and can decrypt their messages.
async fn start_hive(trace: TraceCollector, ground: Arc<GatewayCerts>) -> Result<GroundHive, TightBeamError> {
	let (_, cipher) = TestKey::insecure_fixed_cipher();
	let conf = ServletConfig::<TokioListener, TestMessage>::builder()
		.with_identity(ground.identity(), [])
		.with_collector_gate(SignatureGate::of(station().certificate().clone()))
		.with_message_decryptor(cipher)
		.with_config(Arc::new(()))
		.build();

	let servlet = ReadingServlet::start(Arc::new(trace.share()), conf).await?;
	let hive_tls = Some(Arc::new(anonymous_hive_tls(ground.identity())));
	let trust_store = Some(Arc::clone(&ground.trust));
	let conf = HiveConfig { hive_tls, trust_store, ..scenario_hive_config() };

	let mut hive = GroundHive::new(Some(conf))?;
	hive.register(servlet_urn("reading"), servlet, |trace| {
		ReadingServlet::start(trace, ServletConfig::cleartext())
	})?;
	hive.establish(Arc::new(trace.share())).await?;
	Ok(hive)
}

/// The octets on a link of the bundle that carries `frame` from `source` to
/// `destination`, under one signature of `identity`.
async fn sent(
	identity: &SigningIdentity,
	(source, destination): (&str, &str),
	frame: FrameBuilder<TestMessage>,
) -> Result<Vec<u8>, TightBeamError> {
	let birth = Birth::Unclocked { sequence: 0, age: Duration::ZERO };
	let bundle = BundleBuilder::new(destination.parse()?, birth)
		.with_source(source.parse()?)
		.with_frame(frame)
		.build(identity)
		.await?;

	let node = bundle.source().node().ok_or(BundleRefusal::NotANode)?;
	Ok(bundle.departure(&node, Duration::ZERO)?.to_vec())
}

/// The policy that takes a bundle only when a signer of `trust` is its source.
fn signed_under(trust: Arc<dyn CertificateTrust>) -> RulePolicy {
	RulePolicy::new().with_demand(Demand::signature()).with_frame_trust(trust)
}

/// A frame of the version that a bundle needs, up to its message.
fn frame_of(id: &[u8]) -> FrameBuilder<TestMessage> {
	Version::V2.compose().with_id(id).with_order(1).with_lifetime(3_600)
}

tb_assert_spec! {
	pub WorkFromABundleSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(READING_STORED, exactly!(1)),
			(events::CLUSTER_WORK_ROUTED, exactly!(1)),
			(events::CLUSTER_DIAL_REFUSED, exactly!(0))
		]
	}
}

// The station encrypts its message for the servlet, so the ground checks the
// source of a message that it cannot read. The servlet refuses a frame of
// another signer. The answer goes back in a bundle of the ground.
tb_scenario! {
	name: a_frame_from_a_bundle_is_work_for_a_colony,
	spec: WorkFromABundleSpec,
	environment Cluster {
		context: ground(),
		start: |SetupEnv { trace, context: ground }| async move {
			let conf = ClusterConfig::new(ground.cluster_tls());
			assert_eq!(conf.colony_urn().map(ToString::to_string).as_deref(), Some(COLONY));
			GroundGateway::start(Arc::new(trace.share()), conf).await
		},
		hives: |SetupEnv { trace, context: ground }| vec![start_hive(trace, ground)],
		client: |ClusterEnv { context: ground, cluster, .. }| async move {
			let station = station();
			let (_, cipher) = TestKey::insecure_fixed_cipher();
			let reading = frame_of(b"reading-7").with_message(TestMessage { content: "20 C".into() });
			let link = sent(&station, ("ipn:10.1", "ipn:20.1"), reading.with_encryptor(cipher)).await?;

			let policy = signed_under(combined_trust(&[station.certificate()]));
			let opened = decode(&link)?.open(&policy, Arrival::Link).await?;
			let payload = opened.bundle().payload();
			assert!(Frame::from_der(payload)?.decode_message::<TestMessage>().is_err());

			let work = ClusterWorkRequest::transport_frame_from_der(servlet_urn("reading"), payload)?;
			let mut client = pinned_client(&ground.cert).build().connect(cluster.addr().to_owned()).await?;
			let reply = ClusterWorkResponse::served_reply(client.emit(work, None).await?)?;

			let (_, cipher) = TestKey::insecure_fixed_cipher();
			let other = frame_of(b"reading-8").with_message(TestMessage { content: "90 C".into() });
			let other = other.with_encryptor(cipher).build_and_sign_with_provider(&ground.identity()).await?;
			let work = ClusterWorkRequest::transport_frame(servlet_urn("reading"), &other)?;
			let refused = ClusterWorkResponse::served_reply(client.emit(work, None).await?);
			assert!(matches!(
				refused,
				Err(TightBeamError::WorkRefused(TransitStatus::PermissionDenied))
			));

			let answer = frame_of(reply.metadata().id()).with_message(reply.decode_message()?);
			let link = sent(&ground.identity(), ("ipn:20.1", "ipn:10.1"), answer).await?;

			let policy = signed_under(Arc::clone(&ground.trust));
			let opened = decode(&link)?.open(&policy, Arrival::Link).await?;
			let answer: TestMessage = Frame::from_der(opened.bundle().payload())?.decode_message()?;
			assert_eq!(answer.content, "stored 20 C");

			cluster.stop();
			Ok(())
		}
	}
}
