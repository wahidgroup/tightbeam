//! Multi-instance topology scenarios and the load balancers they route through.

use tightbeam::{compose, servlet};

use super::common::*;

servlet! {
	/// A ping instance that records the marker of its environment as a frame
	/// reaches its handler, so a spec reads which instance receives the work.
	InstanceProbeServlet<PingRequest, EnvConfig = Urn<'static>>,
	protocol: TokioListener,
	handle: |req, frame, ctx| async move {
		ctx.trace().event(ctx.env_config())?;

		Ok(Some(compose! {
			V0: id: frame.metadata().id(),
				message: PingResponse { doubled: req.value * 2 }
		}?))
	}
}

/// The shared fixture of the topology scenarios: the gateway certificates and
/// the selection set that the [`RecordingBalancer`] fills. The scenario checks
/// that the set holds both indices, and the spec reads that each instance
/// receives work.
struct TopologyCtx {
	certs: Arc<GatewayCerts>,
	selected: Arc<Mutex<HashSet<usize>>>,
}

impl TopologyCtx {
	fn new() -> Self {
		Self { certs: Arc::new(cluster_certs()), selected: Arc::new(Mutex::new(HashSet::new())) }
	}

	fn selected_indices(&self) -> HashSet<usize> {
		self.selected.lock().map(|guard| guard.clone()).unwrap_or_default()
	}
}

/// Wraps any strategy to prove that the gateway consults the
/// `Arc<dyn LoadBalancer>` and that a custom strategy threads through
/// [`ClusterConfigBuilder::with_load_balancer`].
///
/// It records every offer as a `BALANCER_OFFERED` event valued with the slate
/// width, and the shared selection set holds the picks of the strategy.
struct RecordingBalancer<L: LoadBalancer> {
	inner: L,
	trace: TraceCollector,
	selected: Arc<Mutex<HashSet<usize>>>,
}

impl<L: LoadBalancer> RecordingBalancer<L> {
	fn new(inner: L, trace: &TraceCollector, ctx: &TopologyCtx) -> Self {
		Self { inner, trace: trace.share(), selected: Arc::clone(&ctx.selected) }
	}
}

impl<L: LoadBalancer> LoadBalancer for RecordingBalancer<L> {
	fn select(&self, candidates: &[InstanceMetrics]) -> Option<usize> {
		let value = candidates.len() as u64;
		self.trace
			.event_with(BALANCER_OFFERED, &[], value)
			.expect("the spec grades the offered count, so losing it would pass a stale run");
		let pick = self.inner.select(candidates);
		if let (Some(index), Ok(mut chosen)) = (pick, self.selected.lock()) {
			chosen.insert(index);
		}
		pick
	}
}

fn topology_cluster_conf(
	trace: &TraceCollector,
	ctx: &TopologyCtx,
	inner: impl LoadBalancer + 'static,
) -> ClusterConfig {
	let tls = cluster_tls_config(ctx.certs.as_ref());
	let load_balancer = RecordingBalancer::new(inner, trace, ctx);
	ClusterConfig::builder(tls).with_load_balancer(load_balancer).build()
}

/// Starts one ping instance on the fixture identity, which records `marker`
/// for each frame that reaches its handler.
async fn start_instance(
	trace: &Arc<TraceCollector>,
	ctx: &TopologyCtx,
	marker: Urn<'static>,
) -> Result<InstanceProbeServlet, TightBeamError> {
	let config = servlet_tls_builder(ctx.certs.as_ref())?.with_config(Arc::new(marker)).build();

	InstanceProbeServlet::start(Arc::clone(trace), config).await
}

/// Registers two live ping servlets as instances of one type and routes
/// `routes` work requests through the gateway. Every submission must
/// serve a response frame, which proves that the gateway reports
/// [`TransitStatus::Ok`], and the gateway counts each routed request.
async fn drive_topology_routes(
	trace: &TraceCollector,
	ctx: &TopologyCtx,
	cluster: &ClusterGateway,
	routes: usize,
) -> Result<(), TightBeamError> {
	let trace = Arc::new(trace.share());
	let servlet_a = start_instance(&trace, ctx, FIRST_INSTANCE_RECEIVED).await?;
	let servlet_b = start_instance(&trace, ctx, SECOND_INSTANCE_RECEIVED).await?;
	let addr_a = servlet_a.addr().to_string();
	let addr_b = servlet_b.addr().to_string();
	let hive_addr = b"127.0.0.1:65210".as_slice();

	let mut client = connect_cluster(ctx.certs.as_ref(), cluster.addr()).await?;

	register_signed_hive(&mut client, &ctx.certs, &ctx.certs.key, b"topo-reg", hive_addr).await?;

	let added = vec![
		servlet_info(&ctx.certs, "ping", addr_a.as_bytes()),
		servlet_info(&ctx.certs, "ping", addr_b.as_bytes()),
	];

	let removed = vec![];
	let request = servlet_address_update(&ctx.certs, hive_addr, added, removed);
	emit_servlet_update(&mut client, &ctx.certs.key, b"topo-add", request).await?;

	for round in 0..routes {
		let id = format!("topo-work-{round}");
		emit_ping_work(&mut client, &ctx.certs.key, id.as_bytes()).await?;
	}

	servlet_a.stop();
	servlet_b.stop();
	Ok(())
}

/// Drives `routes` requests, and returns the indices of the instances that
/// the strategy selected. Every topology scenario shares this function, so
/// they differ only in strategy and volume. The offer widths travel as
/// `BALANCER_OFFERED` events whose values the spec asserts.
async fn topology_spread(
	trace: &TraceCollector,
	ctx: &TopologyCtx,
	cluster: &ClusterGateway,
	routes: usize,
) -> Result<HashSet<usize>, TightBeamError> {
	drive_topology_routes(trace, ctx, cluster, routes).await?;

	Ok(ctx.selected_indices())
}

tb_assert_spec! {
	pub TopologySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(events::CLUSTER_HIVE_REGISTERED, exactly!(1), equals!(1u64)),
			(events::CLUSTER_UPDATE_ACCEPTED, exactly!(1)),
			(events::CLUSTER_WORK_ROUTED, at_least!(4)),
			(BALANCER_OFFERED, at_least!(4), equals!(2u64)),
			(FIRST_INSTANCE_RECEIVED, at_least!(1)),
			(SECOND_INSTANCE_RECEIVED, at_least!(1))
		]
	}
}

// A pluggable `RoundRobin` threads through the builder and deterministically
// spreads work across both registered instances of one type.
tb_scenario! {
	name: cluster_round_robin_spreads_work_across_instances,
	spec: TopologySpec,
	environment Cluster {
		context: TopologyCtx::new(),
		start: |SetupEnv { trace, context: ctx }| async move {
			let inner = RoundRobin::default();
			let conf = topology_cluster_conf(&trace, &ctx, inner);
			start_cluster(&trace, conf).await
		},
		client: |ClusterEnv { trace, context: ctx, cluster }| async move {
			let selected = topology_spread(&trace, &ctx, &cluster, 4).await?;
			assert_eq!(selected, HashSet::from([0, 1]), "the strategy picks both instances");
			cluster.stop();
			Ok(())
		}
	}
}

// The default pheromone forager, seeded through `with_seed` for a
// reproducible stream, explores both instances and spreads work across them
// by stigmergy.
tb_scenario! {
	name: cluster_default_forager_spreads_work_across_instances,
	spec: TopologySpec,
	environment Cluster {
		context: TopologyCtx::new(),
		start: |SetupEnv { trace, context: ctx }| async move {
			let inner = StochasticForager::with_seed(0x7B_EA_11);
			let conf = topology_cluster_conf(&trace, &ctx, inner);
			start_cluster(&trace, conf).await
		},
		client: |ClusterEnv { trace, context: ctx, cluster }| async move {
			let selected = topology_spread(&trace, &ctx, &cluster, 12).await?;
			assert_eq!(selected, HashSet::from([0, 1]), "the strategy picks both instances");
			cluster.stop();
			Ok(())
		}
	}
}
