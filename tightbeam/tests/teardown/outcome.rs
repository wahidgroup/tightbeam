//! A ServiceClient scenario grades the answer of its server, and fails with
//! the failure or the panic of its server task.

#![cfg(all(feature = "tcp", feature = "transport-hpke"))]

use core::future::Future;
use std::sync::Arc;

use tokio::sync::Notify;

use tightbeam::runtime::rt::JoinHandle;
use tightbeam::testing::macros::ServerOutcome;
use tightbeam::testing::{ClientEnv, Expect, Layer, ScenarioConfig, SetupEnv, TestFrame};
use tightbeam::trace::{Exchange, TraceCollector};
use tightbeam::transport::tcp::r#async::TokioListener;
use tightbeam::transport::tcp::TightBeamSocketAddr;
use tightbeam::transport::Protocol;
use tightbeam::urn::Urn;
use tightbeam::{exactly, server, tb_assert_spec, tb_scenario, Frame, TightBeamError};

use crate::common::transport::send_one;

const STEP: Urn<'static> = tightbeam::urn!("test", "event:outcome/step");

tb_assert_spec! {
	pub AnsweredSpec,
	V(1,0,0): {
		mode: Accept,
		response: Present,
		assertions: [
			(STEP, exactly!(1))
		]
	}
}

tb_assert_spec! {
	pub UnansweredSpec,
	V(1,0,0): {
		mode: Accept,
		response: Absent,
		assertions: [
			(STEP, exactly!(1))
		]
	}
}

tb_assert_spec! {
	pub SteppedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(STEP, exactly!(1))
		]
	}
}

/// Starts a server that answers each request with the request itself.
async fn echo_server() -> Result<(JoinHandle, TightBeamSocketAddr), TightBeamError> {
	let loopback = <TokioListener as Protocol>::default_bind_address()?;
	let (listener, addr) = <TokioListener as Protocol>::bind_cleartext(loopback).await?;
	let handle = server! {
		protocol TokioListener: listener,
		handle: |frame: Frame| async move { Ok(Some(frame)) }
	};

	Ok((handle, addr))
}

/// Sends one request to the server at `addr`, records `STEP`, and records
/// into `trace` how the server answered.
async fn echo_exchange(trace: TraceCollector, addr: TightBeamSocketAddr) -> Result<(), TightBeamError> {
	let request = TestFrame::v0(None, Some("request"));
	let response = send_one(addr, request.clone()).await?;

	trace.event(STEP)?;
	trace.record_exchange(Exchange::Accepted { request, response: response.map(Box::new) });
	Ok(())
}

/// Starts a server task that signals `ended` and then fails.
///
/// A house server fails only on a fault of its transport, which a test
/// cannot raise on demand, so this stand-in fails at once.
async fn failed_server(
	ended: Arc<Notify>,
) -> Result<(tokio::task::JoinHandle<Result<(), TightBeamError>>, TightBeamSocketAddr), TightBeamError> {
	let loopback = <TokioListener as Protocol>::default_bind_address()?;
	let (_listener, addr) = <TokioListener as Protocol>::bind_cleartext(loopback).await?;
	let handle = tokio::spawn(async move {
		ended.notify_one();
		Err(TightBeamError::MissingConfiguration)
	});

	Ok((handle, addr))
}

/// Starts a server task that signals `ended` and then panics.
///
/// A house server panics only on a defect of its own, so this stand-in
/// panics at once.
async fn panicked_server(ended: Arc<Notify>) -> Result<(JoinHandle, TightBeamSocketAddr), TightBeamError> {
	let loopback = <TokioListener as Protocol>::default_bind_address()?;
	let (_listener, addr) = <TokioListener as Protocol>::bind_cleartext(loopback).await?;
	let handle = tokio::spawn(async move {
		ended.notify_one();
		panic!("the scenario server broke");
	});

	Ok((handle, addr))
}

/// Waits until the server task signals `ended`, and then records `STEP`.
async fn stepped_after(trace: TraceCollector, ended: Arc<Notify>) -> Result<(), TightBeamError> {
	ended.notified().await;
	trace.event(STEP)?;
	Ok(())
}

// A response that arrives breaks a spec that forbids one.
tb_scenario! {
	name: a_response_that_arrives_breaks_a_spec_that_forbids_one,
	config: ScenarioConfig::builder()
		.with_spec(UnansweredSpec::latest())
		.with_expect(Expect::Violation(Layer::Assertion))
		.build(),
	environment ServiceClient {
		server: |_env: SetupEnv| echo_server(),
		client: |ClientEnv { trace, addr, .. }| echo_exchange(trace, addr)
	}
}

// A response that arrives meets a spec that requires one.
tb_scenario! {
	name: a_response_that_arrives_meets_a_spec_that_requires_one,
	config: ScenarioConfig::builder().with_spec(AnsweredSpec::latest()).build(),
	environment ServiceClient {
		server: |_env: SetupEnv| echo_server(),
		client: |ClientEnv { trace, addr, .. }| echo_exchange(trace, addr)
	}
}

/// The text that a ServiceClient scenario panics with over the server
/// that `server` starts.
async fn panic_of<S, F, T>(server: S) -> String
where
	S: FnOnce(Arc<Notify>) -> F + Send + 'static,
	F: Future<Output = Result<(tokio::task::JoinHandle<T>, TightBeamSocketAddr), TightBeamError>> + Send,
	T: ServerOutcome + Send + 'static,
{
	let run = tokio::spawn(async move {
		tb_scenario!(@run_service_client
			config: ScenarioConfig::builder().with_spec(SteppedSpec::latest()).build(),
			context: [ Notify::new() ],
			server: move |SetupEnv { context, .. }| server(context),
			client: |ClientEnv { trace, context, .. }| stepped_after(trace, context)
		)
	});

	let joined = run.await.expect_err("the scenario ends in a panic");
	let payload = joined.try_into_panic().expect("the scenario task runs to its panic");
	let borrowed = payload.downcast_ref::<&str>().map(|text| text.to_string());

	let text = borrowed.or_else(|| payload.downcast_ref::<String>().cloned());
	text.expect("the panic payload holds text")
}

/// A server that failed fails the scenario with its failure.
#[tokio::test]
async fn a_server_that_failed_fails_the_scenario_with_its_failure() {
	let payload = panic_of(failed_server).await;
	assert_eq!(payload, "the server of the scenario failed: MissingConfiguration");
}

/// A server that panicked fails the scenario with its own panic.
#[tokio::test]
async fn a_server_that_panicked_fails_the_scenario_with_its_own_panic() {
	let payload = panic_of(panicked_server).await;
	assert_eq!(payload, "the scenario server broke");
}
