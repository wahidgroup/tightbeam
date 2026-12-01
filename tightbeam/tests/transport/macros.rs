//! The integration tests of the `server!` and `client!` macros on the tokio
//! transport, each against a cleartext server on loopback.
//!
//! - Both `bind_cleartext` arms of `server!` bind, with policies and with none.
//! - A client carries a frame to the handler of the server.
//! - A single-flight call records the span of its handler under the detail flag alone.

#![cfg(all(feature = "tcp", feature = "tokio", feature = "testing"))]

use tightbeam::testing::TestFrame;
use tightbeam::transport::Protocol;

#[cfg(feature = "instrument")]
use tightbeam::transport::TransportResult;

use crate::common::result::TestResult;

/// Both `bind_cleartext` arms of `server!` expand and bind on the tokio
/// runtime, with policies and with none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bind_cleartext_arms_of_the_server_macro_bind() -> TestResult {
	use tightbeam::asn1::Frame;
	use tightbeam::transport::tcp::r#async::TokioListener;

	let addr = <TokioListener as Protocol>::default_bind_address()?;
	let plain = tightbeam::server! {
		protocol TokioListener: bind_cleartext addr,
		handle: |frame: Frame| async move { Ok(Some(frame)) }
	};
	let capped = tightbeam::server! {
		protocol TokioListener: bind_cleartext addr,
		policies: { max_connections: [ 4 ] },
		handle: |frame: Frame| async move { Ok(Some(frame)) }
	};

	plain.abort();
	capped.abort();
	Ok(())
}

/// The server and client macros carry a frame from the client to the
/// handler of the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_and_client_macros_carry_a_frame() -> TestResult {
	use tightbeam::asn1::Frame;
	use tightbeam::crypto::profiles::DefaultCryptoProvider;
	use tightbeam::transport::policy::RestartLinearBackoff;
	use tightbeam::transport::tcp::r#async::TokioListener;
	use tightbeam::transport::tcp::TightBeamSocketAddr;

	let listener = TokioListener::<DefaultCryptoProvider>::bind_cleartext("127.0.0.1:0").await?;
	let addr = TightBeamSocketAddr(listener.local_addr()?);
	let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
	let server_handle = tightbeam::server! {
		protocol TokioListener: listener,
		handle: move |message: Frame| {
			let tx = tx.clone();
			async move {
				// The receiver lives for the whole test, so a refused send
				// surfaces as a missing message at the assertion.
				let _ = tx.send(message);
				Ok(None)
			}
		}
	};

	let mut client = tightbeam::client! {
		connect TokioListener: addr,
		cleartext,
		policies: {
			restart_policy: RestartLinearBackoff::default(),
		}
	};

	let message = TestFrame::v0(None, None);

	client.emit(message.clone(), None).await?;

	assert_eq!(rx.recv().await, Some(message));
	server_handle.abort();

	Ok(())
}

/// The handler events that one call to a cleartext server records on the
/// trail of its connection, in order, under a trace whose config sets
/// `enable_internal_detail` to `detail`. The `client!` macro raises its
/// dial error with `?`, so the span comes back as a result.
#[cfg(feature = "instrument")]
async fn single_flight_handler_span(detail: bool) -> TransportResult<Vec<tightbeam::urn::Urn<'static>>> {
	use tightbeam::asn1::Frame;
	use tightbeam::crypto::profiles::DefaultCryptoProvider;
	use tightbeam::instrumentation::events;
	use tightbeam::testing::fixtures::TestTrace;
	use tightbeam::transport::policy::RestartLinearBackoff;
	use tightbeam::transport::tcp::r#async::TokioListener;
	use tightbeam::transport::tcp::TightBeamSocketAddr;

	let trace = TestTrace::with_detail(detail);
	let served = trace.share();
	let listener = TokioListener::<DefaultCryptoProvider>::bind_cleartext("127.0.0.1:0").await?;
	let addr = TightBeamSocketAddr(listener.local_addr()?);

	let server_handle = tightbeam::server! {
		protocol TokioListener: listener,
		policies: { with_trace: [ served.share() ] },
		handle: |frame: Frame| async move { Ok(Some(frame)) }
	};
	let mut client = tightbeam::client! {
		connect TokioListener: addr,
		cleartext,
		policies: {
			restart_policy: RestartLinearBackoff::default(),
		}
	};

	// The server records the exit of its handler before it sends the
	// answer, so the answer orders the span ahead of the drain below.
	client.emit(TestFrame::v0(None, None), None).await?;
	server_handle.abort();

	Ok(TestTrace::trail(&trace, &[events::HANDLER_ENTER, events::HANDLER_EXIT]))
}

// A single-flight call records the span of its handler when, and only
// when, the trace config sets the detail flag.
#[cfg(feature = "instrument")]
tightbeam::tb_cases! {
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn a_single_flight_call_records_its_handler_span_under_the_detail_flag_alone(
		(detail, expected): (bool, Vec<tightbeam::urn::Urn<'static>>)
	) -> TestResult {
		let span = single_flight_handler_span(detail).await?;
		assert_eq!(span, expected);
		Ok(())
	}
	cases {
		detailed => (
			true,
			vec![tightbeam::instrumentation::events::HANDLER_ENTER, tightbeam::instrumentation::events::HANDLER_EXIT],
		),
		plain => (false, vec![]),
	}
}
