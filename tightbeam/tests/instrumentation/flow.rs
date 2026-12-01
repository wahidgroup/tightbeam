//! A ServiceClient scenario whose client and server record both events of
//! one exchange meets its spec and the CSP process of the flow.
//!
//! It runs under a `server!` and under a `servlet!`.

#![cfg(all(
	feature = "testing-csp",
	feature = "tcp",
	feature = "tokio",
	feature = "transport-hpke"
))]

#[cfg(feature = "colony")]
use std::sync::Arc;

use tightbeam::testing::{ClientEnv, ScenarioConfig, SetupEnv, TestFrame};
use tightbeam::trace::{Exchange, TraceCollector};
use tightbeam::transport::tcp::r#async::TokioListener;
use tightbeam::transport::tcp::TightBeamSocketAddr;
use tightbeam::transport::Protocol;
use tightbeam::urn::Urn;
use tightbeam::{exactly, server, tb_assert_spec, tb_process_spec, tb_scenario, TightBeamError};

#[cfg(feature = "colony")]
use tightbeam::colony::servlet::ServletConfig;
#[cfg(feature = "colony")]
use tightbeam::servlet;
#[cfg(feature = "colony")]
use tightbeam::testing::TestMessage;

use crate::common::transport::send_one;

const RECEIVED: Urn<'static> = tightbeam::urn!("test", "event:csp/received");
const RESPONDED: Urn<'static> = tightbeam::urn!("test", "event:csp/responded");

// The assertion spec counts the events that the run must record, and
// requires the answer of the server.
tb_assert_spec! {
	pub ClientServerFlowSpec,
	V(1,0,0): {
		mode: Accept,
		response: Present,
		assertions: [
			(RECEIVED, exactly!(2)),
			(RESPONDED, exactly!(2))
		]
	},
}

// The CSP process models the client and server events of one
// request-response flow.
tb_process_spec! {
	pub ClientServerFlowProc,
	events {
		observable { RECEIVED, RESPONDED }
		hidden { }
	}
	states {
		S0 => { RESPONDED => S1 },
		S1 => { RECEIVED => S2 },
		S2 => { RESPONDED => S3 },
		S3 => { RECEIVED => S4 }
	}
	terminal { S4 }
	annotations { description: "Client-server request-response with 2 client + 2 server assertions" }
}

/// Sends one request to the server at `addr`, records `RESPONDED` before
/// it and `RECEIVED` after the answer, and records the exchange.
async fn send_one_and_record(trace: TraceCollector, addr: TightBeamSocketAddr) -> Result<(), TightBeamError> {
	let request = TestFrame::v0(None, Some("test"));

	// The client records its first event before it sends.
	trace.event(RESPONDED)?;

	let response = send_one(addr, request.clone()).await?;

	// The client records its second event after the reply arrives.
	trace.event(RECEIVED)?;
	trace.record_exchange(Exchange::Accepted { request, response: response.map(Box::new) });
	Ok(())
}

// A client and a server that each record both events of one exchange meet
// the spec and the process of the flow.
tb_scenario! {
	name: a_client_and_server_run_meets_its_spec_and_process,
	config: ScenarioConfig::builder()
		.with_spec(ClientServerFlowSpec::latest())
		.with_csp(ClientServerFlowProc)
		.build(),
	environment ServiceClient {
		worker_threads: 2,
		server: |SetupEnv { trace, .. }| async move {
			let loopback = <TokioListener as Protocol>::default_bind_address()?;
			let (listener, addr) = <TokioListener as Protocol>::bind_cleartext(loopback).await?;

			let handle = server! {
				protocol TokioListener: listener,
				assertions: trace.share(),
				handle: |frame, trace| async move {
					// The server records both events of the request.
					trace.event(RECEIVED)?;
					trace.event(RESPONDED)?;
					Ok(Some(frame))
				}
			};

			Ok((handle, addr))
		},
		client: |ClientEnv { trace, addr, .. }| send_one_and_record(trace, addr)
	}
}

// The servlet scenario below starts this servlet.
#[cfg(feature = "colony")]
servlet! {
	pub TestServletForScenario<TestMessage, EnvConfig = ()>,
	protocol: TokioListener,
	handle: |_msg, frame, ctx| async move {
		let trace = ctx.trace();
		// The server records both events of the request.
		trace.event(RECEIVED)?;
		trace.event(RESPONDED)?;
		Ok(Some(frame))
	}
}

// The scenario serves the flow from the servlet in the ServiceClient
// environment, and the run meets the spec and the process of the flow.
#[cfg(feature = "colony")]
tb_scenario! {
	name: a_servlet_run_meets_its_spec_and_process,
	config: ScenarioConfig::builder()
		.with_spec(ClientServerFlowSpec::latest())
		.with_csp(ClientServerFlowProc)
		.build(),
	environment ServiceClient {
		worker_threads: 1,
		server: |SetupEnv { trace, .. }| async move {
			let servlet = TestServletForScenario::start(Arc::new(trace), ServletConfig::cleartext()).await?;
			let addr = servlet.addr().to_owned();
			let server_handle = tokio::spawn(servlet.join());
			Ok((server_handle, addr))
		},
		client: |ClientEnv { trace, addr, .. }| send_one_and_record(trace, addr)
	}
}
