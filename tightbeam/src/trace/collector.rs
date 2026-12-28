use core::cell::Cell;
use core::fmt;
use core::time::Duration;
use std::borrow::Cow;
use std::sync::Arc;

#[cfg(any(test, feature = "testing", feature = "testing-fault", feature = "instrument"))]
use std::sync::Mutex;
#[cfg(feature = "instrument")]
use std::sync::MutexGuard;
#[cfg(feature = "testing-fault")]
use std::sync::OnceLock;
#[cfg(any(test, feature = "testing", feature = "instrument"))]
use std::sync::PoisonError;
#[cfg(feature = "instrument")]
use std::sync::{Once, RwLock};

use crate::trace::AssertionValue;
use crate::urn::Urn;

#[cfg(all(feature = "instrument", host_clock))]
use crate::clock::SystemClock;
#[cfg(all(feature = "logging", not(feature = "instrument")))]
use crate::clock::UnixMillis;
#[cfg(feature = "instrument")]
use crate::clock::{Clock, MonotonicInstant, UnixMillis};
#[cfg(all(pooled_mux, feature = "instrument"))]
use crate::crypto::hash::DigestWriter;
#[cfg(feature = "instrument")]
use crate::crypto::hash::{Digest, Sha3_256};
#[cfg(all(pooled_mux, feature = "instrument"))]
use crate::der::Encode;
#[cfg(any(test, feature = "testing"))]
use crate::error::TightBeamError;
#[cfg(feature = "instrument")]
use crate::instrumentation::{events, BoundedMemorySink, EventSink, TbEvent, TbInstrumentationConfig};
#[cfg(all(feature = "policy", any(test, feature = "testing")))]
use crate::policy::TransitStatus;
#[cfg(feature = "testing-fault")]
use crate::testing::fdr::{FaultModel, StrategyDraw};
#[cfg(feature = "logging")]
use crate::trace::logging::TraceLogger;
#[cfg(any(test, feature = "testing"))]
use crate::trace::{Assertion, AssertionLabel, Presence};
#[cfg(any(test, feature = "testing"))]
use crate::Frame;

/// Converts a type into an event label.
///
/// Event identity is a URN, so only URN forms implement this trait. A raw
/// string fails to compile, so every emitted label resolves to an entry in a
/// URN inventory such as [`crate::instrumentation::events`].
pub trait IntoEventLabel {
	/// Renders the URN as the label text.
	fn into_label(self) -> Cow<'static, str>;
}

impl IntoEventLabel for Urn<'_> {
	fn into_label(self) -> Cow<'static, str> {
		Cow::Owned(self.to_string())
	}
}

impl IntoEventLabel for &Urn<'_> {
	fn into_label(self) -> Cow<'static, str> {
		Cow::Owned(self.to_string())
	}
}

/// An internal event: a step inside the request path, which a trace records
/// when its config sets [`enable_internal_detail`].
///
/// The set is closed, so [`TraceCollector::emit_internal_event`], the one
/// reader of the flag, gates these events alone. Each variant maps to its URN
/// in [`events`] and to its label, the name the event taxonomy gives the step.
///
/// [`enable_internal_detail`]: crate::instrumentation::TbInstrumentationConfig::enable_internal_detail
// `colony` turns on the emit sites in the transport, the mux, and the servlet.
// A build without it leaves out some sites, and one without `instrument` reads
// the labels alone, so some variants and the reader have no caller there.
#[cfg(any(feature = "instrument", feature = "testing-fdr"))]
#[cfg_attr(not(all(feature = "colony", feature = "instrument")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InternalEvent {
	/// The entry into the application handler of an admitted call.
	HandlerEnter,
	/// The exit from the application handler of an admitted call.
	HandlerExit,
	/// A frame body that a servlet decrypted for typed delivery.
	CryptoStep,
	/// A cleartext frame body that a servlet inflated for typed delivery.
	CompressStep,
	/// A peer stream that the mux responder routed to the method of its kind.
	RouteStep,
	/// A collector gate that evaluated one inbound call.
	PolicyEval,
}

// As on `InternalEvent`, a build without `colony` or `instrument` leaves out
// some callers.
#[cfg(any(feature = "instrument", feature = "testing-fdr"))]
#[cfg_attr(not(all(feature = "colony", feature = "instrument")), allow(dead_code))]
impl InternalEvent {
	/// Every internal event, which [`Self::of`] reads as the closed set.
	#[cfg(all(feature = "instrument", feature = "testing-fdr"))]
	const ALL: [Self; 6] = [
		Self::HandlerEnter,
		Self::HandlerExit,
		Self::CryptoStep,
		Self::CompressStep,
		Self::RouteStep,
		Self::PolicyEval,
	];

	/// The internal event that `urn` names, or [`None`] when `urn` names an
	/// event outside the set.
	///
	/// The trace analysis of FDR reads it to project a trace onto its hidden
	/// steps, so an event that the flag gates is a hidden step there too.
	#[cfg(all(feature = "instrument", feature = "testing-fdr"))]
	pub(crate) fn of(urn: &Urn<'_>) -> Option<Self> {
		Self::ALL.into_iter().find(|event| event.urn() == *urn)
	}

	/// The URN of this event in the inventory.
	#[cfg(feature = "instrument")]
	fn urn(self) -> Urn<'static> {
		match self {
			Self::HandlerEnter => events::HANDLER_ENTER,
			Self::HandlerExit => events::HANDLER_EXIT,
			Self::CryptoStep => events::CRYPTO_STEP,
			Self::CompressStep => events::COMPRESS_STEP,
			Self::RouteStep => events::ROUTE_STEP,
			Self::PolicyEval => events::POLICY_EVAL,
		}
	}

	/// The label of this event, which the trace analysis of FDR reads as the
	/// name of a hidden step and offers in its acceptance sets.
	pub(crate) const fn label(self) -> &'static str {
		match self {
			Self::HandlerEnter => "handler_enter",
			Self::HandlerExit => "handler_exit",
			Self::CryptoStep => "crypto_step",
			Self::CompressStep => "compress_step",
			Self::RouteStep => "route_step",
			Self::PolicyEval => "policy_eval",
		}
	}
}

/// The configuration of trace collection, which a [`TraceCollector`] takes
/// through [`From`].
///
/// - A collector of the [`Default`] configuration records under the default settings into a bounded sink.
/// - [`Self::with_instrumentation`] starts a configuration of the given settings.
/// - [`Self::with_sink`] and [`Self::with_logger`] set the sink and the log backend.
///
/// # Examples
///
/// ```
/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend, TraceCollector, TraceConfig};
///
/// let logger = LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Error));
/// let trace = TraceCollector::from(TraceConfig::default().with_logger(logger));
/// trace.event(tightbeam::instrumentation::events::GATE_ACCEPT)?.emit();
/// # Ok::<(), tightbeam::TightBeamError>(())
/// ```
#[derive(Default)]
pub struct TraceConfig {
	/// The instrumentation settings. `None` uses the default settings.
	#[cfg(feature = "instrument")]
	instrumentation: Option<TbInstrumentationConfig>,
	/// The sink that retains and exports events. `None` uses the default
	/// bounded in-memory buffer ([`BoundedMemorySink`]) sized by
	/// `instrumentation.max_events`.
	#[cfg(feature = "instrument")]
	sink: Option<Arc<dyn EventSink>>,
	/// The log backend configuration. `None` leaves events off the log backend.
	#[cfg(feature = "logging")]
	logger: Option<super::logging::LoggerConfig>,
}

impl fmt::Debug for TraceConfig {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let mut s = f.debug_struct("TraceConfig");
		#[cfg(feature = "instrument")]
		s.field("instrumentation", &self.instrumentation);
		#[cfg(feature = "instrument")]
		s.field("sink", &self.sink.as_ref().map(|_| "<dyn EventSink>"));
		#[cfg(feature = "logging")]
		s.field("logger", &self.logger);
		s.finish()
	}
}

impl TraceConfig {
	/// A configuration of `config` as its instrumentation settings, with the
	/// default sink and no log backend.
	///
	/// It starts a configuration, so [`Self::with_sink`] and
	/// [`Self::with_logger`] follow it.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::{events, TbInstrumentationConfig};
	/// use tightbeam::trace::{TraceCollector, TraceConfig};
	///
	/// let settings = TbInstrumentationConfig { max_events: 1, ..Default::default() };
	/// let trace = TraceCollector::from(TraceConfig::with_instrumentation(settings));
	/// trace.emit(events::GATE_ACCEPT, "kept");
	/// trace.emit(events::GATE_ACCEPT, "replaced");
	/// trace.emit(events::GATE_ACCEPT, "dropped");
	///
	/// // The sink keeps one event, then the overflow warning in place of the next.
	/// let urns: Vec<_> = trace.drain_events().into_iter().map(|event| event.urn).collect();
	/// assert_eq!(urns, [events::GATE_ACCEPT, events::WARN]);
	/// ```
	#[cfg(feature = "instrument")]
	pub fn with_instrumentation(config: TbInstrumentationConfig) -> Self {
		Self {
			instrumentation: Some(config),
			sink: None,
			#[cfg(feature = "logging")]
			logger: None,
		}
	}

	/// The instrumentation settings of this configuration. A configuration
	/// that names none, such as the [`Default`] one, has the default settings.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::TbInstrumentationConfig;
	/// use tightbeam::trace::TraceConfig;
	///
	/// let settings = TbInstrumentationConfig { max_events: 8, ..Default::default() };
	///
	/// assert_eq!(TraceConfig::with_instrumentation(settings).instrumentation().max_events, 8);
	/// assert_eq!(TraceConfig::default().instrumentation().max_events, 1024);
	/// ```
	#[cfg(feature = "instrument")]
	pub fn instrumentation(&self) -> TbInstrumentationConfig {
		self.instrumentation.unwrap_or_default()
	}

	/// This configuration with `sink` in place of the default bounded
	/// in-memory buffer, so the sink decides which events the trace retains.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::instrumentation::{events, BoundedMemorySink, EventSink, TbEvent};
	/// use tightbeam::trace::{TraceCollector, TraceConfig};
	///
	/// /// A sink that forwards each event to a shared destination.
	/// struct Forwarding(Arc<BoundedMemorySink>);
	///
	/// impl EventSink for Forwarding {
	///     fn emit(&self, event: TbEvent) {
	///         self.0.emit(event);
	///     }
	///
	///     fn drain(&self) -> Vec<TbEvent> {
	///         Vec::new()
	///     }
	///
	///     fn overflowed(&self) -> bool {
	///         self.0.overflowed()
	///     }
	/// }
	///
	/// let destination = Arc::new(BoundedMemorySink::default());
	/// let config = TraceConfig::default().with_sink(Forwarding(Arc::clone(&destination)));
	/// TraceCollector::from(config).emit(events::GATE_ACCEPT, "Ok");
	///
	/// assert_eq!(destination.drain().len(), 1);
	/// ```
	#[cfg(feature = "instrument")]
	pub fn with_sink(mut self, sink: impl EventSink + 'static) -> Self {
		self.sink = Some(Arc::new(sink));
		self
	}

	/// This configuration with `config` as the log backend of the trace.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend, TraceCollector, TraceConfig};
	///
	/// let logger = LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Warning));
	/// let config = TraceConfig::default().with_logger(logger.with_default_level(LogLevel::Informational));
	/// let trace = TraceCollector::from(config);
	/// ```
	#[cfg(feature = "logging")]
	pub fn with_logger(mut self, config: super::logging::LoggerConfig) -> Self {
		self.logger = Some(config);
		self
	}
}

#[cfg(feature = "instrument")]
impl From<TbInstrumentationConfig> for TraceConfig {
	fn from(config: TbInstrumentationConfig) -> Self {
		Self {
			instrumentation: Some(config),
			sink: None,
			#[cfg(feature = "logging")]
			logger: None,
		}
	}
}

/// A builder that constructs and emits one trace event.
///
/// The timing and the payload are optional calls that chain onto the builder.
/// `V` is the value the event carries: `()` for an event from
/// [`TraceCollector::event`], and [`EventValue`] for one from
/// [`TraceCollector::event_with`].
///
/// # Examples
///
/// ```rust
/// # use core::time::Duration;
/// # use tightbeam::error::TightBeamError;
/// # use tightbeam::trace::{TraceCollector, EventValue};
/// # use tightbeam::urn::Urn;
/// # const ROUTE_STEP: Urn<'static> = tightbeam::urn!("tightbeam", "event:route/step");
/// # fn example() -> Result<(), TightBeamError> {
/// # let trace = TraceCollector::default();
/// trace.event(ROUTE_STEP)?
///     .with_timing(Duration::from_millis(5))
///     .with_payload(b"payload")
///     .emit();
/// # Ok(())
/// # }
/// ```
pub struct EventBuilder<'a, V: Into<EventValue> = ()> {
	collector: &'a TraceCollector,
	label: Cow<'static, str>,
	tags: Option<Cow<'static, [&'static str]>>,
	value: Option<V>,
	#[cfg(any(feature = "instrument", feature = "logging"))]
	duration_ns: Option<u64>,
	#[cfg(feature = "instrument")]
	payload: Option<&'a [u8]>,
	/// Whether the builder writes the instrument record of its event. A
	/// dual-write stamps that record itself, so its builder writes the
	/// assertion alone.
	#[cfg(feature = "instrument")]
	instrumented: bool,
	#[cfg(feature = "logging")]
	log_level: Option<super::logging::LogLevel>,
	/// The component that the log record of the event names.
	#[cfg(feature = "logging")]
	component: Option<Cow<'static, str>>,
	emitted: Cell<bool>,
}

impl<'a, V: Into<EventValue>> EventBuilder<'a, V> {
	fn new(
		collector: &'a TraceCollector,
		label: Cow<'static, str>,
		tags: Option<Cow<'static, [&'static str]>>,
		value: Option<V>,
	) -> Self {
		Self {
			collector,
			label,
			tags,
			value,
			#[cfg(any(feature = "instrument", feature = "logging"))]
			duration_ns: None,
			#[cfg(feature = "instrument")]
			payload: None,
			#[cfg(feature = "instrument")]
			instrumented: true,
			#[cfg(feature = "logging")]
			log_level: None,
			#[cfg(feature = "logging")]
			component: None,
			emitted: Cell::new(false),
		}
	}

	/// Adds timing information to the event.
	#[cfg(any(feature = "instrument", feature = "logging"))]
	pub fn with_timing(mut self, duration: Duration) -> Self {
		self.duration_ns = Some(saturating_nanos(duration));
		self
	}

	#[cfg(not(any(feature = "instrument", feature = "logging")))]
	pub fn with_timing(self, _duration: Duration) -> Self {
		self
	}

	/// Sets the log level of this event, so the event also goes to the log
	/// backend when the collector has one and its filter admits the level.
	#[cfg(feature = "logging")]
	pub fn with_log_level(mut self, level: super::logging::LogLevel) -> Self {
		self.log_level = Some(level);
		self
	}

	#[cfg(not(feature = "logging"))]
	pub fn with_log_level(self, _level: ()) -> Self {
		self
	}

	/// Names the component of this event. The log record of the event carries
	/// it, and the logger's filter reads the level against the override of
	/// that component.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend, TraceCollector};
	/// use tightbeam::urn::Urn;
	///
	/// const LOGIN: Urn<'static> = tightbeam::urn!("doc", "event:security/login");
	///
	/// let filter = LogFilter::new(LogLevel::Warning).with_component("security", LogLevel::Debug);
	/// let trace = TraceCollector::default().with_logger(LoggerConfig::new(StdoutBackend, filter))?;
	///
	/// // The override of `security` admits this debug record.
	/// let login = trace.event(LOGIN)?.with_component("security");
	/// login.with_log_level(LogLevel::Debug).emit();
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	#[cfg(feature = "logging")]
	pub fn with_component(mut self, component: impl Into<Cow<'static, str>>) -> Self {
		self.component = Some(component.into());
		self
	}

	/// Names the component of this event, which a build with `logging`
	/// carries to the log record of the event.
	#[cfg(not(feature = "logging"))]
	pub fn with_component(self, _component: impl Into<Cow<'static, str>>) -> Self {
		self
	}

	/// Emits the event to the assertion log and to instrumentation, when each
	/// is enabled. The builder also emits the event on drop.
	///
	/// The assertion lands before the instrument record, so a reader that the
	/// sink wakes finds the assertion.
	pub fn emit(mut self) {
		self.emit_internal();
	}

	fn emit_internal(&mut self) {
		// An event emits once, whether through `emit` or through drop.
		if self.emitted.get() {
			return;
		}

		self.emitted.set(true);

		// The log backend reads the label before the label moves out below.
		#[cfg(feature = "logging")]
		if let Some(logger) = &self.collector.state.logger_config {
			let component = self.component.as_deref();
			let message = match &self.label {
				Cow::Borrowed(s) => *s,
				Cow::Owned(s) => s.as_str(),
			};
			let timestamp = || self.collector.log_timestamp();

			// The trace is the evidence and the log a convenience, so a
			// refused log record still leaves the event on the trace. The log
			// outcome stops here, because `emit` and drop return `()`.
			let _unlogged = logger.log(self.log_level, component, message, timestamp);
		}

		let label = core::mem::take(&mut self.label);
		let value: Option<EventValue> = self.value.take().map(Into::into);

		#[cfg(feature = "testing-fuzz")]
		self.collector.dispatch_csp_event(&label);

		// The record renders from the label and the value before the
		// assertion takes them, and it reaches the sink after the assertion.
		// A testing build copies the label for the record, and only when the
		// sink retains it. Any other build moves the label into the record.
		#[cfg(all(feature = "instrument", any(test, feature = "testing")))]
		let record_label = || Some(label.clone());
		#[cfg(all(feature = "instrument", not(any(test, feature = "testing"))))]
		let record_label = move || Some(label);

		#[cfg(feature = "instrument")]
		let record = match (self.instrumented, &value) {
			(false, _) => None,
			(true, Some(EventValue::None) | None) => {
				let urn = if self.duration_ns.is_some() {
					events::TIMING_WCET
				} else {
					events::ASSERT_LABEL
				};

				let payload = self.payload;
				self.collector
					.event_record(urn, record_label, || payload, self.duration_ns, None, 0)
			}
			(true, Some(EventValue::Value(assertion_value))) => {
				// An event with a value takes no payload, so the rendered
				// value fills the one payload of the record.
				let rendered = || Some(assertion_value.render());
				self.collector
					.event_record(events::ASSERT_PAYLOAD, record_label, rendered, self.duration_ns, None, 0)
			}
		};

		#[cfg(any(test, feature = "testing"))]
		{
			// One lock gives the assertion its sequence number and its place
			// in the list. A record only appends, so a poisoned lock holds a
			// whole list, and the record reads through the poison.
			let mut assertions = self.collector.state.assertions.lock().unwrap_or_else(PoisonError::into_inner);
			let seq = assertions.len();
			let tags = self.tags.take().map(|t| t.into_owned()).unwrap_or_default();
			let assertion = match value {
				Some(EventValue::None) | None => Assertion::new(seq, AssertionLabel::Custom(label), tags, None),
				Some(EventValue::Value(assertion_value)) => {
					Assertion::with_value(seq, AssertionLabel::Custom(label), tags, None, assertion_value)
				}
			};

			assertions.push(assertion);
		}

		#[cfg(feature = "instrument")]
		if let Some(record) = record {
			self.collector.emit_record(record);
		}

		#[cfg(not(any(test, feature = "testing")))]
		let _ = (value, self.tags.take(), self.collector);
		#[cfg(not(any(test, feature = "testing", feature = "instrument")))]
		let _ = label;
	}
}

impl<'a> EventBuilder<'a> {
	/// Adds payload data to the event.
	///
	/// Only an event with no value takes a payload. The instrument record holds
	/// one payload, and an event with a value fills it with the rendered value.
	///
	/// # Examples
	///
	/// ```compile_fail
	/// # use tightbeam::error::TightBeamError;
	/// # use tightbeam::trace::TraceCollector;
	/// # use tightbeam::urn::Urn;
	/// # const ROUTE_STEP: Urn<'static> = tightbeam::urn!("tightbeam", "event:route/step");
	/// # fn example() -> Result<(), TightBeamError> {
	/// # let trace = TraceCollector::default();
	/// trace.event_with(ROUTE_STEP, &[], 3u64)?.with_payload(b"payload").emit();
	/// # Ok(())
	/// # }
	/// ```
	#[cfg(feature = "instrument")]
	pub fn with_payload(mut self, payload: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
		let payload = payload.as_ref();
		self.payload = Some(payload);
		self
	}

	#[cfg(not(feature = "instrument"))]
	pub fn with_payload(self, _payload: &'a (impl AsRef<[u8]> + ?Sized)) -> Self {
		self
	}
}

impl<'a, V: Into<EventValue>> Drop for EventBuilder<'a, V> {
	fn drop(&mut self) {
		self.emit_internal();
	}
}

/// Collects the trace events and assertions of one run.
///
/// It builds with `std` alone, so a production build records a trace.
///
/// Every handle [`TraceCollector::share`] makes records into the same state.
#[derive(Debug)]
pub struct TraceCollector {
	state: Arc<TraceState>,
}

#[cfg(feature = "testing-fdr")]
#[doc(hidden)]
impl TraceCollector {
	/// The state that each handle records into, which the trace collector model
	/// reads.
	pub fn state(&self) -> &TraceState {
		&self.state
	}
}

/// A Debug-opaque handle around the configured event sink.
#[cfg(feature = "instrument")]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
struct SinkHandle(
	/// The sink that each event goes to.
	pub Arc<dyn EventSink>,
);

#[cfg(feature = "instrument")]
impl fmt::Debug for SinkHandle {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("<dyn EventSink>")
	}
}

#[cfg(feature = "instrument")]
impl Default for SinkHandle {
	fn default() -> Self {
		Self(Arc::new(BoundedMemorySink::default()))
	}
}

#[cfg(all(feature = "instrument", feature = "colony"))]
impl SinkHandle {
	/// The sink of a connection trace: the named one, or a bounded buffer.
	fn sibling(&self, max_events: u32) -> Self {
		let named = self.0.sibling();
		Self(named.unwrap_or_else(|| Arc::new(BoundedMemorySink::new(max_events))))
	}
}

/// The nanoseconds of `span`, saturated to the range of a `u64`.
#[cfg(any(feature = "instrument", feature = "logging"))]
fn saturating_nanos(span: Duration) -> u64 {
	u64::try_from(span.as_nanos()).unwrap_or(u64::MAX)
}

/// A clock beside the readings it gave when a collector adopted it, and
/// whether an event recorded them.
#[cfg(feature = "instrument")]
#[derive(Debug)]
struct TraceOrigin {
	/// The clock each event offset reads.
	clock: Arc<dyn Clock>,
	/// The monotonic reading each offset counts from.
	monotonic: MonotonicInstant,
	/// The Unix time of the same instant, in milliseconds.
	unix: UnixMillis,
	/// Completes once the first event on this origin has recorded it, and
	/// holds each other event on the origin until then.
	recorded: Once,
}

#[cfg(feature = "instrument")]
impl TraceOrigin {
	/// The origin that `clock` reads at the call, which its first event
	/// records.
	fn of(clock: Arc<dyn Clock>) -> Self {
		let monotonic = clock.monotonic();
		let unix = clock.unix();
		Self { clock, monotonic, unix, recorded: Once::new() }
	}

	/// The nanoseconds on the clock since the origin, saturated to the range of
	/// a `u64`.
	fn offset_ns(&self) -> u64 {
		let since = self.clock.monotonic().saturating_duration_since(self.monotonic);
		saturating_nanos(since)
	}

	/// The origin as Unix-epoch nanoseconds, at the millisecond precision of
	/// the clock.
	fn unix_ns(&self) -> u128 {
		u128::from(self.unix.get()).saturating_mul(1_000_000)
	}
}

/// The trace clock: each event timestamp counts nanoseconds since the origin
/// that the adopted clock gave. The collector records each origin once
/// ([`TRACE_CLOCK_ORIGIN`]), before the first event that counts from it, so
/// one Unix reading per origin gives the absolute time of every event.
///
/// - A collector adopts [`SystemClock`] where the host has one, and
///   [`TraceCollector::with_clock`] adopts another.
/// - A build with no host clock stamps its events once a clock is adopted.
///
/// [`TRACE_CLOCK_ORIGIN`]: events::TRACE_CLOCK_ORIGIN
#[cfg(feature = "instrument")]
#[derive(Debug)]
struct TraceClock {
	/// The adopted clock with its origin, which each event clones out from
	/// under the read guard.
	origin: RwLock<Option<Arc<TraceOrigin>>>,
}

#[cfg(feature = "instrument")]
impl Default for TraceClock {
	fn default() -> Self {
		#[cfg(host_clock)]
		let origin = Some(Arc::new(TraceOrigin::of(Arc::new(SystemClock))));
		#[cfg(not(host_clock))]
		let origin = None;
		Self { origin: RwLock::new(origin) }
	}
}

#[cfg(feature = "instrument")]
impl TraceClock {
	/// The clock that this trace clock adopted, if any.
	#[cfg(any(feature = "testing-fdr", feature = "colony"))]
	fn clock(&self) -> Option<Arc<dyn Clock>> {
		let guard = self.origin.read().unwrap_or_else(PoisonError::into_inner);
		guard.as_ref().map(|origin| Arc::clone(&origin.clock))
	}

	/// The Unix time on the adopted clock, or `None` with no clock adopted.
	#[cfg(feature = "logging")]
	fn unix_now(&self) -> Option<UnixMillis> {
		let guard = self.origin.read().unwrap_or_else(PoisonError::into_inner);
		guard.as_ref().map(|origin| origin.clock.unix())
	}

	/// A trace clock on the clock of this one, with an origin of its own.
	#[cfg(any(feature = "testing-fdr", feature = "colony"))]
	fn split(&self) -> Self {
		let origin = self.clock().map(TraceOrigin::of);
		Self { origin: RwLock::new(origin.map(Arc::new)) }
	}

	/// Adopts `clock` with a new origin, which the next event records.
	///
	/// A write under the lock replaces the origin whole, so a poisoned lock
	/// takes the new origin too.
	fn adopt(&self, clock: Arc<dyn Clock>) {
		let origin = Arc::new(TraceOrigin::of(clock));
		let mut slot = self.origin.write().unwrap_or_else(PoisonError::into_inner);
		*slot = Some(origin);
	}

	/// Stamps one event on the adopted clock.
	///
	/// - `record` receives the origin as Unix-epoch nanoseconds when the event is the first on it.
	/// - `emit` then receives the nanoseconds on the clock since the origin, or `None` with no clock adopted.
	///
	/// # Order
	///
	/// - The event stamps on the origin it clones under the read guard, which
	///   drops before `record` and `emit`.
	/// - The `Once` of the origin lands its record before the event, and holds
	///   each other event on it until then.
	/// - An adoption between the clone and the event moves the origin of later events alone.
	fn stamp(&self, record: impl FnOnce(u128), emit: impl FnOnce(Option<u64>)) {
		let guard = self.origin.read().unwrap_or_else(PoisonError::into_inner);
		let origin = guard.as_ref().map(Arc::clone);
		drop(guard);

		let Some(origin) = origin else {
			emit(None);
			return;
		};

		// A record that panicked leaves the origin unrecorded, so the next
		// event on it records it.
		origin.recorded.call_once_force(|_| record(origin.unix_ns()));
		emit(Some(origin.offset_ns()));
	}
}

/// An event that the collector built and has not numbered.
#[cfg(feature = "instrument")]
#[derive(Debug)]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
struct PendingEvent {
	urn: Urn<'static>,
	label: Option<Cow<'static, str>>,
	payload_hash: Option<[u8; 32]>,
	duration_ns: Option<u64>,
	timestamp_ns: Option<u64>,
	flags: u32,
}

#[cfg(feature = "instrument")]
impl PendingEvent {
	/// The event with the sequence number `seq`.
	fn numbered(self, seq: u64) -> TbEvent {
		let Self { urn, label, payload_hash, duration_ns, timestamp_ns, flags } = self;
		TbEvent { seq, urn, label, payload_hash, duration_ns, timestamp_ns, flags, extras: None }
	}
}

/// The sequence of one trace: the number of the next event.
///
/// One lock takes each number and hands each numbered event to the sink, so
/// the sink receives the events of its collector in sequence order. A built
/// event takes its number as the collector hands it to the sink, and a
/// refused event takes its number at once.
#[cfg(feature = "instrument")]
#[derive(Debug, Default)]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
struct TraceSequence {
	next: Mutex<u64>,
}

#[cfg(feature = "instrument")]
impl TraceSequence {
	/// Takes the number of an event that the sink refused, so a gap in `seq`
	/// marks where the truncation occurred.
	fn skip(&self) {
		Self::take(&mut self.lock());
	}

	/// Numbers `event` and hands it to `sink` under one lock.
	///
	/// The lock stays held while the sink runs [`EventSink::emit`], which is
	/// amortized O(1) and does not block on I/O by the contract of the trait.
	fn push(&self, event: PendingEvent, sink: &dyn EventSink) {
		let mut next = self.lock();
		let event = event.numbered(Self::take(&mut next));

		sink.emit(event);
	}

	/// The count of the numbers taken, the events the sink dropped included.
	#[cfg(any(test, feature = "testing"))]
	fn taken(&self) -> u64 {
		*self.lock()
	}

	/// Numbers `event` apart from its hand-off to a sink, as the control of
	/// the trace model numbers it.
	#[cfg(feature = "testing-fdr")]
	pub fn number_apart(&self, event: PendingEvent) -> TbEvent {
		event.numbered(Self::take(&mut self.lock()))
	}

	/// Takes the number that `next` holds, and moves it on to the number
	/// after it.
	fn take(next: &mut u64) -> u64 {
		let seq = *next;
		*next = next.wrapping_add(1);
		seq
	}

	/// The lock of the next number. A poisoned lock still holds a whole
	/// number, because each change writes it in one step.
	fn lock(&self) -> MutexGuard<'_, u64> {
		self.next.lock().unwrap_or_else(PoisonError::into_inner)
	}
}

/// The runtime fault model of a collector, beside the draw state of its
/// injection strategy.
///
/// [`Self::new`] starts the strategy from its initial state, so one model
/// injects the same faults on each run.
#[cfg(feature = "testing-fault")]
#[derive(Debug)]
struct RuntimeFaults {
	/// The model whose runtime injection points [`Self::draw`] reads.
	model: FaultModel,
	/// The draw state of the model's strategy.
	strategy: StrategyDraw,
}

#[cfg(feature = "testing-fault")]
impl RuntimeFaults {
	/// Creates the faults of `model`, with its strategy at its start.
	fn new(model: FaultModel) -> Self {
		let strategy = model.strategy_draw();
		Self { model, strategy }
	}

	/// Draws the fault the model injects at this record of `label`, or `None`.
	///
	/// The label stays the `Cow` that the count keys
	/// ([`TraceCollector::check_runtime_fault_injection`]).
	#[allow(clippy::ptr_arg)]
	fn draw(&mut self, label: &Cow<'static, str>) -> Option<crate::TightBeamError> {
		let injection = self.model.runtime_injection(label)?;
		let inject = self.strategy.injects(label, injection);

		inject.then(|| (injection.error_factory)())
	}
}

/// The faults of the default model, whose set of injection points is empty.
#[cfg(feature = "testing-fault")]
impl Default for RuntimeFaults {
	fn default() -> Self {
		Self::new(FaultModel::default())
	}
}

#[derive(Debug, Default)]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
struct TraceState {
	/// The assertions of the run. A connection trace shares the log, so a
	/// scenario spec reads each record of its run.
	#[cfg(any(test, feature = "testing"))]
	assertions: Arc<Mutex<Vec<Assertion>>>,
	/// The frames of the exchanges that a scenario reported. Each frame slot
	/// keeps the first frame that an exchange gives it, as it arrives.
	#[cfg(any(test, feature = "testing"))]
	exchanges: Mutex<ExchangeRecord>,
	/// The sink owns event retention. The default is a bounded in-memory
	/// buffer ([`BoundedMemorySink`]), and consumers may inject their own
	/// through [`TraceConfig::with_sink`].
	#[cfg(feature = "instrument")]
	pub sink: SinkHandle,
	#[cfg(feature = "instrument")]
	config: TbInstrumentationConfig,
	/// The sequence of the events of this trace.
	#[cfg(feature = "instrument")]
	pub sequence: TraceSequence,
	#[cfg(feature = "instrument")]
	clock: TraceClock,
	#[cfg(feature = "testing-fuzz")]
	oracle: Option<crate::testing::fuzz::FuzzContext>,
	/// The runtime fault model with the draw state of its strategy. The slot
	/// is empty until [`TraceCollector::with_fault_model`] installs a model,
	/// and an event reads an empty slot with one atomic load.
	///
	/// A connection trace shares the slot of the trace it splits from.
	#[cfg(feature = "testing-fault")]
	runtime_faults: Arc<OnceLock<Mutex<RuntimeFaults>>>,
	/// The log backend of the state. A connection trace shares it.
	#[cfg(feature = "logging")]
	logger_config: Option<Arc<TraceLogger>>,
}

impl TraceState {
	#[cfg(feature = "instrument")]
	fn with_config(config: TbInstrumentationConfig, sink: Option<Arc<dyn EventSink>>) -> Self {
		let sink = SinkHandle(sink.unwrap_or_else(|| Arc::new(BoundedMemorySink::new(config.max_events))));

		Self {
			#[cfg(any(test, feature = "testing"))]
			assertions: Arc::default(),
			#[cfg(any(test, feature = "testing"))]
			exchanges: Mutex::default(),
			sink,
			config,
			sequence: TraceSequence::default(),
			clock: TraceClock::default(),
			#[cfg(feature = "testing-fuzz")]
			oracle: None,
			#[cfg(feature = "testing-fault")]
			runtime_faults: Arc::default(),
			#[cfg(feature = "logging")]
			logger_config: None,
		}
	}

	/// The state of [`TraceCollector::connections`], for the connections of a
	/// plane that this state audits.
	#[cfg(feature = "colony")]
	fn for_connections(&self) -> Self {
		Self {
			#[cfg(any(test, feature = "testing"))]
			assertions: Arc::clone(&self.assertions),
			#[cfg(any(test, feature = "testing"))]
			exchanges: Mutex::default(),
			#[cfg(feature = "instrument")]
			sink: self.sink.sibling(self.config.max_events),
			#[cfg(feature = "instrument")]
			config: self.config,
			#[cfg(feature = "instrument")]
			sequence: TraceSequence::default(),
			#[cfg(feature = "instrument")]
			clock: self.clock.split(),
			#[cfg(feature = "testing-fuzz")]
			oracle: None,
			#[cfg(feature = "testing-fault")]
			runtime_faults: Arc::clone(&self.runtime_faults),
			#[cfg(feature = "logging")]
			logger_config: self.logger_config.as_ref().map(Arc::clone),
		}
	}

	#[cfg(feature = "testing-fuzz")]
	fn with_oracle(oracle: crate::testing::fuzz::FuzzContext) -> Self {
		Self {
			// The `testing-fuzz` feature implies `testing`, so the fields exist
			// here.
			assertions: Arc::default(),
			exchanges: Mutex::default(),
			#[cfg(feature = "instrument")]
			sink: SinkHandle::default(),
			#[cfg(feature = "instrument")]
			config: TbInstrumentationConfig::default(),
			#[cfg(feature = "instrument")]
			sequence: TraceSequence::default(),
			#[cfg(feature = "instrument")]
			clock: TraceClock::default(),
			oracle: Some(oracle),
			#[cfg(feature = "testing-fault")]
			runtime_faults: Arc::default(),
			#[cfg(feature = "logging")]
			logger_config: None,
		}
	}
}

impl Default for TraceCollector {
	fn default() -> Self {
		Self { state: Arc::new(TraceState::default()) }
	}
}

/// The exploration events that the instrumentation settings of a trace ask
/// FDR exploration to record. [`TraceCollector::exploration_asks`] copies
/// these three flags out of the settings.
#[cfg(all(feature = "instrument", feature = "testing-fdr"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExplorationAsks {
	/// Whether each visited state records the observable events it offers, as
	/// [`TbInstrumentationConfig::sample_enabled_sets`] asks.
	pub(crate) enabled_sets: bool,
	/// Whether each visited stable or accepting state records its refusal set,
	/// as [`TbInstrumentationConfig::sample_refusals`] asks.
	pub(crate) refusals: bool,
	/// Whether each state where a seed diverged records the run of the
	/// divergence, as [`TbInstrumentationConfig::divergence_heuristics`] asks.
	pub(crate) divergences: bool,
}

impl TraceCollector {
	/// Creates an empty trace collector with the default config.
	pub fn new() -> Self {
		Self::default()
	}

	/// Creates another handle that records into the same state.
	pub fn share(&self) -> Self {
		Self { state: Arc::clone(&self.state) }
	}

	/// The exploration events that the instrumentation settings of this
	/// collector ask for.
	#[cfg(all(feature = "instrument", feature = "testing-fdr"))]
	pub(crate) fn exploration_asks(&self) -> ExplorationAsks {
		let settings = &self.state.config;
		ExplorationAsks {
			enabled_sets: settings.sample_enabled_sets,
			refusals: settings.sample_refusals,
			divergences: settings.divergence_heuristics,
		}
	}

	/// The Unix time in milliseconds that a log record of this collector
	/// carries: the reading of the adopted clock, or of the host clock in a
	/// build with no trace clock.
	#[cfg(feature = "logging")]
	fn log_timestamp(&self) -> Option<u64> {
		#[cfg(feature = "instrument")]
		let now = self.state.clock.unix_now();
		#[cfg(all(not(feature = "instrument"), host_clock))]
		let now = Some(UnixMillis::now());
		#[cfg(all(not(feature = "instrument"), not(host_clock)))]
		let now: Option<UnixMillis> = None;

		now.map(UnixMillis::get)
	}

	/// A collector with a state and a default sink of its own, under the
	/// instrumentation settings and the clock of this one.
	#[cfg(all(feature = "instrument", feature = "testing-fdr"))]
	pub(crate) fn sibling(&self) -> Self {
		let mut state = TraceState::with_config(self.state.config, None);
		state.clock = self.state.clock.split();

		Self { state: Arc::new(state) }
	}

	/// A collector with a state of its own, which a build without
	/// `instrument` gives the default settings.
	#[cfg(all(not(feature = "instrument"), feature = "testing-fdr"))]
	pub(crate) fn sibling(&self) -> Self {
		Self::default()
	}

	/// A collector for the connections of a plane that this trace audits.
	///
	/// It shares the logger, the fault slot, the assertions, and the clock of
	/// this trace. Its sink is the one that [`EventSink::sibling`] names.
	#[cfg(feature = "colony")]
	pub(crate) fn connections(&self) -> Self {
		Self { state: Arc::new(self.state.for_connections()) }
	}

	/// Configures the log backend of this trace collector.
	///
	/// [`EventBuilder::with_log_level`] sends an event to the log backend. A
	/// default level of the logger config applies to every other event.
	///
	/// Only the sole owner of the state can set the config, so call this
	/// before [`TraceCollector::share`].
	///
	/// # Errors
	///
	/// - [`TraceStateShared`] -- another handle shares the state of this
	///   collector. The call drops the config, and the refusal holds this
	///   handle ([`TraceStateShared::into_collector`]).
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend};
	/// use tightbeam::trace::{TraceCollector, TraceStateShared};
	///
	/// let config = || LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Error));
	/// let trace = TraceCollector::new().with_logger(config())?;
	/// let _shared = trace.share();
	///
	/// assert!(matches!(trace.with_logger(config()), Err(TraceStateShared { .. })));
	/// # Ok::<(), TraceStateShared>(())
	/// ```
	#[cfg(feature = "logging")]
	pub fn with_logger(mut self, config: super::logging::LoggerConfig) -> Result<Self, TraceStateShared> {
		let Some(state) = Arc::get_mut(&mut self.state) else {
			return Err(TraceStateShared { collector: self });
		};

		state.logger_config = Some(Arc::new(TraceLogger::from(config)));
		Ok(self)
	}

	/// Flushes the log backend of this trace, so a backend that buffers its
	/// records writes them out. On a trace with no log backend, it returns
	/// `Ok(())`.
	///
	/// The last handle of the trace flushes the backend when it drops, and
	/// drops the outcome. This call returns the outcome to its caller.
	///
	/// # Errors
	///
	/// - [`LogError`] -- the backend fails to flush, as [`LogBackend::flush`] reports.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend, TraceCollector, TraceConfig};
	///
	/// let logger = LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Error));
	/// let trace = TraceCollector::from(TraceConfig::default().with_logger(logger));
	/// trace.event(tightbeam::instrumentation::events::ERROR)?.with_log_level(LogLevel::Error).emit();
	///
	/// trace.flush_log()?;
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	///
	/// [`LogError`]: super::logging::LogError
	/// [`LogBackend::flush`]: super::logging::LogBackend::flush
	#[cfg(feature = "logging")]
	pub fn flush_log(&self) -> Result<(), super::logging::LogError> {
		let Some(logger) = &self.state.logger_config else {
			return Ok(());
		};

		logger.flush()
	}

	/// Whether this collector records instrumentation events, which a build
	/// with the `instrument` feature does.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::events;
	/// use tightbeam::trace::TraceCollector;
	///
	/// let trace = TraceCollector::new();
	/// trace.emit(events::GATE_ACCEPT, "Ok");
	///
	/// // A collector that instruments holds the event it recorded.
	/// assert_eq!(trace.instrumented(), trace.drain_events().len() == 1);
	/// ```
	pub fn instrumented(&self) -> bool {
		cfg!(feature = "instrument")
	}

	/// Adopts `clock` as the clock this collector stamps its events on, with
	/// an origin it reads from `clock` at the call.
	///
	/// - Every handle that shares the state reads the clock.
	/// - The next event records the origin as
	///   [`TRACE_CLOCK_ORIGIN`](events::TRACE_CLOCK_ORIGIN), in Unix-epoch
	///   nanoseconds at the millisecond precision of the clock.
	/// - The `timestamp_ns` of each event counts nanoseconds on the clock from the origin.
	/// - [`Default`] adopts [`SystemClock`] where the host has one.
	///
	/// # Examples
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use tightbeam::clock::{Clock, SystemClock};
	/// use tightbeam::trace::TraceCollector;
	///
	/// const POOL_DIAL: tightbeam::urn::Urn<'static> = tightbeam::urn!("tightbeam", "event:pool/dial");
	///
	/// let clock: Arc<dyn Clock> = Arc::new(SystemClock);
	/// let trace = TraceCollector::new().with_clock(clock);
	/// trace.emit_event(POOL_DIAL)?;
	///
	/// // The event carries its timestamp on the clock.
	/// let events = trace.drain_events();
	/// let dial = events.iter().find(|event| event.urn == POOL_DIAL);
	/// assert!(dial.is_some_and(|event| event.timestamp_ns.is_some()));
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	#[cfg(feature = "instrument")]
	pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
		self.state.clock.adopt(clock);
		self
	}

	/// Creates a trace collector that steps `oracle` live as it records each
	/// event.
	#[cfg(feature = "testing-fuzz")]
	pub(crate) fn with_fuzz_context(oracle: crate::testing::fuzz::FuzzContext) -> Self {
		Self { state: Arc::new(TraceState::with_oracle(oracle)) }
	}

	/// Installs `model` as the runtime fault model of the state this
	/// collector shares, so [`Self::event`] and [`Self::event_with`] inject
	/// the faults that [`FaultModel::with_event_fault`] keys.
	///
	/// - Every handle that shares the state injects by the model, and so does each connection trace of it.
	/// - The model starts its strategy with the count of each label at zero and the generator at its seed.
	/// - A model installed later replaces this one.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::FaultModel;
	/// use tightbeam::trace::TraceCollector;
	/// use tightbeam::urn::Urn;
	/// use tightbeam::TightBeamError;
	///
	/// const SEND: Urn<'static> = tightbeam::urn!("test", "event:example/send");
	///
	/// // At 5000 bps (50%), the deterministic strategy injects on the second
	/// // record of two.
	/// let fault = || TightBeamError::ChannelClosed;
	/// let model = FaultModel::default().with_event_fault(SEND, fault, tightbeam::bps!(5000));
	/// let trace = TraceCollector::new().with_fault_model(model);
	/// assert!(trace.event(SEND).is_ok());
	/// assert!(matches!(trace.event(SEND), Err(TightBeamError::ChannelClosed)));
	/// ```
	#[cfg(feature = "testing-fault")]
	pub fn with_fault_model(self, model: FaultModel) -> Self {
		let faults = RuntimeFaults::new(model);

		// The first install fills the slot, and each install replaces the model
		// whole under the lock. A panic under the lock leaves a whole model, so
		// a poisoned lock takes the new model too.
		let slot = self.state.runtime_faults.get_or_init(Mutex::default);
		let mut installed = slot.lock().unwrap_or_else(PoisonError::into_inner);
		*installed = faults;
		drop(installed);
		self
	}

	/// Checks whether the runtime fault model injects a fault at `label_cow`.
	///
	/// # Errors
	///
	/// - The injection point's error, when the model injects a fault.
	///
	/// # Why `&Cow<'static, str>` instead of `&str`
	///
	/// The parameter trips clippy's `ptr_arg` lint, and the lint is allowed
	/// because the zero-copy counters need the `Cow` itself:
	///
	/// - The fault injection counters key a `HashMap<Cow<'static, str>, u32>` by the label.
	/// - `Cow::clone()` on `Cow::Borrowed` copies only the pointer.
	/// - A `&str` parameter would force a `Cow::Borrowed(label)` construction.
	/// - Static labels stay allocation-free, and dynamic labels work too.
	#[allow(clippy::ptr_arg)]
	#[cfg(feature = "testing-fault")]
	fn check_runtime_fault_injection(&self, label_cow: &Cow<'static, str>) -> Result<(), crate::TightBeamError> {
		let Some(slot) = self.state.runtime_faults.get() else {
			return Ok(());
		};

		// A panic under the lock leaves a whole model, as `with_fault_model`
		// states, so the draw reads through a poisoned lock.
		let mut faults = slot.lock().unwrap_or_else(PoisonError::into_inner);
		let fault = faults.draw(label_cow);
		fault.map_or(Ok(()), Err)
	}

	/// Records an event with no tags or value, and returns an
	/// [`EventBuilder`] that chains the optional calls.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `label`.
	pub fn event(&self, label: impl IntoEventLabel) -> Result<EventBuilder<'_>, crate::TightBeamError> {
		let label_cow = label.into_label();

		#[cfg(feature = "testing-fault")]
		self.check_runtime_fault_injection(&label_cow)?;

		Ok(EventBuilder::new(self, label_cow, None, None))
	}

	/// Records an event with explicit tags and an optional value, and returns
	/// an [`EventBuilder`] that chains the optional calls.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `label`.
	///
	/// # Zero-allocation option
	///
	/// A static slice of tags avoids an allocation:
	///
	/// ```rust
	/// # use tightbeam::error::TightBeamError;
	/// # use tightbeam::trace::TraceCollector;
	/// # use tightbeam::urn::Urn;
	/// # const ROUTE_STEP: Urn<'static> = tightbeam::urn!("tightbeam", "event:route/step");
	/// # fn main() -> Result<(), TightBeamError> {
	/// # let trace = TraceCollector::default();
	/// const TAGS: &[&str] = &["critical", "network"];
	/// trace.event_with(ROUTE_STEP, TAGS, 3u64)?.emit();
	/// # Ok(())
	/// # }
	/// ```
	pub fn event_with<V>(
		&self,
		label: impl IntoEventLabel,
		tags: impl Into<Cow<'static, [&'static str]>>,
		value: V,
	) -> Result<EventBuilder<'_, EventValue>, crate::TightBeamError>
	where
		V: Into<EventValue>,
	{
		let label_cow = label.into_label();

		#[cfg(feature = "testing-fault")]
		self.check_runtime_fault_injection(&label_cow)?;

		Ok(EventBuilder::new(self, label_cow, Some(tags.into()), Some(value.into())))
	}

	/// Records `event` with `value` as the assertion of a dual-write, as
	/// [`Self::event_with`] records it with no tags.
	///
	/// The dual-write stamps the one instrument record of `event` on the
	/// trace clock, so the assertion builder writes none.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(all(feature = "testing", any(feature = "instrument", feature = "colony")))]
	fn assert_dual_write<V>(
		&self,
		event: &Urn<'static>,
		tags: &'static [&'static str],
		value: V,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
	{
		#[cfg_attr(not(feature = "instrument"), expect(unused_mut))]
		let mut builder = self.event_with(event, tags, value)?;
		#[cfg(feature = "instrument")]
		{
			builder.instrumented = false;
		}

		builder.emit();
		Ok(())
	}

	/// Steps the fuzz CSP oracle live when the recorded label is in the
	/// alphabet.
	///
	/// - Labels are full URN renderings, and their identity matches
	///   [`crate::testing::specs::csp::Event`] through the shared intern pool,
	///   so structure-aware and simple harnesses both step on the label as
	///   rendered.
	/// - The dispatch discards the step result, because a label that is
	///   disabled or outside the process alphabet fails the step, and
	///   end-of-run CSP validation owns hard acceptance.
	#[cfg(feature = "testing-fuzz")]
	fn dispatch_csp_event(&self, label: impl AsRef<str>) {
		let label = label.as_ref();
		let Some(oracle) = self.state.oracle.as_ref() else {
			return;
		};

		use crate::testing::specs::csp::{intern, Event};

		let event = Event(intern(label));
		let _ = oracle.step_event(&event);
	}

	/// Writes one event to the sink. `label` renders its label, and runs only
	/// when the sink retains the event. `evidence` renders its payload, and
	/// runs only when the sink retains the event and the config keeps payloads.
	#[cfg(feature = "instrument")]
	fn emit_internal<E: AsRef<[u8]>>(
		&self,
		urn: Urn<'static>,
		label: impl FnOnce() -> Option<Cow<'static, str>>,
		evidence: impl FnOnce() -> Option<E>,
		duration_ns: Option<u64>,
		timestamp_ns: Option<u64>,
	) {
		self.write_record(urn, label, evidence, duration_ns, timestamp_ns, 0);
	}

	/// Writes one event to the sink with `flags`, as [`Self::emit_internal`]
	/// writes one with every flag clear. The event API sets
	/// [`TbEvent::FROM_EVENT_API`] through it, in every build.
	#[cfg(feature = "instrument")]
	fn write_record<E: EventEvidence>(
		&self,
		urn: Urn<'static>,
		label: impl FnOnce() -> Option<Cow<'static, str>>,
		evidence: impl FnOnce() -> Option<E>,
		duration_ns: Option<u64>,
		timestamp_ns: Option<u64>,
		flags: u32,
	) {
		if let Some(record) = self.event_record(urn, label, evidence, duration_ns, timestamp_ns, flags) {
			self.emit_record(record);
		}
	}

	/// The event that [`Self::write_record`] writes, or [`None`] when the sink
	/// refuses it.
	///
	/// - A refused event takes a sequence number too, so gaps in `seq` show where truncation occurred.
	/// - The record asks the sink before it builds the event, so an event that
	///   the sink refuses costs no allocation.
	#[cfg(feature = "instrument")]
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	fn event_record<E: EventEvidence>(
		&self,
		urn: Urn<'static>,
		label: impl FnOnce() -> Option<Cow<'static, str>>,
		evidence: impl FnOnce() -> Option<E>,
		duration_ns: Option<u64>,
		timestamp_ns: Option<u64>,
		flags: u32,
	) -> Option<PendingEvent> {
		if !self.state.sink.0.retains() {
			self.state.sequence.skip();
			return None;
		}

		let cfg = self.state.config;
		let label = label();

		let payload_hash = if cfg.enable_payloads {
			evidence().and_then(|evidence| evidence.payload_hash())
		} else {
			None
		};

		Some(PendingEvent {
			urn,
			label,
			payload_hash,
			duration_ns: if cfg.record_durations {
				duration_ns
			} else {
				None
			},
			timestamp_ns,
			flags,
		})
	}

	/// Hands `record` to the sink through [`TraceSequence::push`].
	#[cfg(feature = "instrument")]
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	fn emit_record(&self, record: PendingEvent) {
		self.state.sequence.push(record, self.state.sink.0.as_ref());
	}

	#[cfg(feature = "instrument")]
	pub fn emit(&self, event_urn: Urn<'static>, label: impl Into<Cow<'static, str>>) {
		self.emit_with_payload(event_urn, label, None);
	}

	/// Emits `urn` stamped on the adopted clock, with `label` and `evidence`
	/// rendered as [`Self::write_record`] renders them.
	///
	/// - The first event on an origin records that origin first, so relative
	///   `timestamp_ns` values reconstruct to absolute times.
	/// - The event API is the one caller, so the record of `urn` carries [`TbEvent::FROM_EVENT_API`].
	/// - The origin record has every flag clear.
	#[cfg(feature = "instrument")]
	fn emit_stamped<E: EventEvidence>(
		&self,
		urn: Urn<'static>,
		label: impl FnOnce() -> Option<Cow<'static, str>>,
		evidence: impl FnOnce() -> Option<E>,
	) {
		let record = |origin_unix_ns: u128| {
			let origin = || Some(Cow::Owned(origin_unix_ns.to_string()));
			self.emit_internal(events::TRACE_CLOCK_ORIGIN, origin, no_evidence, None, Some(0));
		};
		let emit = |timestamp_ns| self.write_record(urn, label, evidence, None, timestamp_ns, TbEvent::FROM_EVENT_API);
		self.state.clock.stamp(record, emit);
	}

	/// Dual-writes a production control-plane event. The URN goes into the
	/// instrument log, and under the `testing` feature the same URN becomes
	/// the assertion label for spec assertions and CSP alphabets.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	///
	/// # Examples
	///
	/// ```rust
	/// # use tightbeam::trace::TraceCollector;
	/// # const POOL_DIAL: tightbeam::urn::Urn<'static> = tightbeam::urn!("tightbeam", "event:pool/dial");
	/// let trace = TraceCollector::default();
	/// trace.emit_event(POOL_DIAL)?;
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	#[cfg(feature = "instrument")]
	pub fn emit_event(&self, event: Urn<'static>) -> Result<(), crate::TightBeamError> {
		self.dual_write(event, &[], (), || None, no_evidence)
	}

	/// Dual-writes `event` with no label or value, and with the payload that
	/// `evidence` renders. The trace runs `evidence` only when its sink retains
	/// the event and its config keeps payloads.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(all(feature = "instrument", feature = "tokio"))]
	pub(crate) fn emit_event_with_rendered_evidence<E: AsRef<[u8]>>(
		&self,
		event: Urn<'static>,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError> {
		self.dual_write(event, &[], (), || None, evidence)
	}

	/// Dual-writes a production control-plane event that carries evidence.
	/// The label records why, such as the refusal status. The payload
	/// records who, such as the peer's SPKI DER, as its SHA3-256 hash when
	/// payload capture is enabled.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	///
	/// # Examples
	///
	/// ```rust
	/// # use tightbeam::trace::TraceCollector;
	/// # const GATE_REJECT: tightbeam::urn::Urn<'static> = tightbeam::urn!("tightbeam", "event:gate/reject");
	/// let trace = TraceCollector::default();
	/// trace.emit_event_with_evidence(GATE_REJECT, "PermissionDenied", Some(b"peer key"))?;
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	#[cfg(feature = "instrument")]
	pub fn emit_event_with_evidence(
		&self,
		event: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		payload: Option<&[u8]>,
	) -> Result<(), crate::TightBeamError> {
		self.emit_event_with_value_and_evidence(event, label, (), payload)
	}

	/// Dual-writes a production control-plane event that carries a
	/// spec-assertable value. The label records why, such as the GoAway
	/// reason name, and the value carries its wire code for `equals!`
	/// assertions.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	///
	/// # Examples
	///
	/// ```rust
	/// # use tightbeam::trace::TraceCollector;
	/// # const GOAWAY_SENT: tightbeam::urn::Urn<'static> = tightbeam::urn!("tightbeam", "event:mux/goaway");
	/// let trace = TraceCollector::default();
	/// trace.emit_event_with_value(GOAWAY_SENT, "Shutdown", 0u32)?;
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	#[cfg(feature = "instrument")]
	pub fn emit_event_with_value<V>(
		&self,
		event: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		value: V,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
	{
		self.emit_event_with_value_and_evidence(event, label, value, None)
	}

	/// Dual-writes `event`, an internal event, when the config of this trace
	/// sets [`enable_internal_detail`].
	///
	/// It is the one reader of the flag. With the flag off, it returns at its
	/// first branch, before any allocation, so an emit site costs that branch
	/// alone. With the flag on, the event carries its label and the trace clock
	/// stamp ([`Self::emit_event_with_evidence`]).
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	///
	/// [`enable_internal_detail`]: TbInstrumentationConfig::enable_internal_detail
	// As on `InternalEvent`, a build without `colony` leaves out some callers.
	#[cfg(feature = "instrument")]
	#[cfg_attr(not(feature = "colony"), allow(dead_code))]
	#[inline]
	pub(crate) fn emit_internal_event(&self, event: InternalEvent) -> Result<(), crate::TightBeamError> {
		if !self.state.config.enable_internal_detail {
			return Ok(());
		}

		self.emit_event_with_evidence(event.urn(), event.label(), None)
	}

	/// Dual-writes a production control-plane event that carries a
	/// spec-assertable value and evidence. The value reaches the assertion
	/// for `equals!` checks. The label records why, and the payload records
	/// who, as its SHA3-256 hash when payload capture is enabled.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(any(feature = "instrument", feature = "colony"))]
	pub(crate) fn emit_event_with_value_and_evidence<V>(
		&self,
		event: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		value: V,
		payload: Option<&[u8]>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
	{
		self.emit_event_with_value_and_rendered_evidence(event, label, value, || payload)
	}

	/// Dual-writes `event` with `value` and the payload that `evidence`
	/// renders, as [`Self::emit_event_with_value_and_evidence`] writes a
	/// payload in hand.
	///
	/// The trace runs `evidence` only when its sink retains the event and its
	/// config keeps payloads.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(any(feature = "instrument", feature = "colony"))]
	pub(crate) fn emit_event_with_value_and_rendered_evidence<V, E>(
		&self,
		event: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		value: V,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		E: AsRef<[u8]>,
	{
		self.emit_rendered_event(event, || label, value, evidence)
	}

	/// Dual-writes `event` with `value` and the DER of the value that
	/// `evidence` lends as its payload, as
	/// [`Self::emit_event_with_value_and_rendered_evidence`] writes rendered
	/// octets.
	///
	/// The encode streams into the payload hash, so no buffer holds the DER. A
	/// value that does not encode names no one, so its event carries no hash.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(all(pooled_mux, feature = "instrument"))]
	pub(crate) fn emit_event_with_value_and_encoded_evidence<'e, V, T>(
		&self,
		event: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		value: V,
		evidence: impl FnOnce() -> Option<&'e T>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		T: Encode + 'e,
	{
		self.emit_rendered_event(event, || label, value, || evidence().map(EncodedEvidence))
	}

	/// Dual-writes `event` with `value`, and with the label that `label`
	/// renders, as [`Self::emit_event_with_value`] writes a label in hand.
	///
	/// The trace runs `label` only when its sink retains the event.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	// The audit of a refused handshake is the one emit site, so a build with no
	// handshake protocol leaves out the caller.
	#[cfg(feature = "instrument")]
	#[cfg_attr(
		not(any(feature = "transport-cms", feature = "transport-hpke")),
		allow(dead_code)
	)]
	pub(crate) fn emit_event_with_value_and_rendered_label<V, L>(
		&self,
		event: Urn<'static>,
		label: impl FnOnce() -> L,
		value: V,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		L: Into<Cow<'static, str>>,
	{
		self.emit_rendered_event(event, label, value, no_evidence)
	}

	/// Dual-writes `event` with `value`, the label that `label` renders, and
	/// the payload that `evidence` renders.
	///
	/// The trace runs `label` only when its sink retains the event, and runs
	/// `evidence` only when its sink retains the event and its config keeps
	/// payloads.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(any(feature = "instrument", feature = "colony"))]
	pub(crate) fn emit_rendered_event<V, L, E>(
		&self,
		event: Urn<'static>,
		label: impl FnOnce() -> L,
		value: V,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		L: Into<Cow<'static, str>>,
		E: EventEvidence,
	{
		self.emit_tagged_event(event, &[], label, value, evidence)
	}

	/// Dual-writes `event` with `value` and `tags`, which an assertion of a
	/// spec grades, with the label and the payload of
	/// [`Self::emit_rendered_event`].
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(any(feature = "instrument", feature = "colony"))]
	pub(crate) fn emit_tagged_event<V, L, E>(
		&self,
		event: Urn<'static>,
		tags: &'static [&'static str],
		label: impl FnOnce() -> L,
		value: V,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		L: Into<Cow<'static, str>>,
		E: EventEvidence,
	{
		self.dual_write(event, tags, value, || Some(label().into()), evidence)
	}

	/// Dual-writes `event`: the assertion of `tags` and `value` first, and
	/// then the instrument record of the label that `label` renders and the
	/// payload that `evidence` renders, so a reader that the sink wakes finds
	/// the assertion.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(any(feature = "instrument", feature = "colony"))]
	fn dual_write<V, E>(
		&self,
		event: Urn<'static>,
		tags: &'static [&'static str],
		value: V,
		label: impl FnOnce() -> Option<Cow<'static, str>>,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError>
	where
		V: Into<EventValue>,
		E: EventEvidence,
	{
		#[cfg(feature = "testing")]
		self.assert_dual_write(&event, tags, value)?;
		#[cfg(not(feature = "testing"))]
		let _ = (tags, value);

		#[cfg(feature = "instrument")]
		self.emit_stamped(event, label, evidence);
		#[cfg(not(feature = "instrument"))]
		let _ = (event, label, evidence);

		Ok(())
	}

	/// Dual-writes `event`, a colony event that carries no label, no value,
	/// and no payload, through [`Self::emit_event_with_value_and_evidence`].
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(feature = "colony")]
	pub(crate) fn emit_marker(&self, event: Urn<'static>) -> Result<(), crate::TightBeamError> {
		self.emit_event_with_value_and_evidence(event, "", (), None)
	}

	/// Dual-writes `event`, a colony event with no label and no value whose
	/// payload records who, through
	/// [`Self::emit_event_with_value_and_rendered_evidence`]. The trace runs
	/// `evidence` only when its sink retains the event and its config keeps
	/// payloads.
	///
	/// # Errors
	///
	/// - The injected error, when the runtime fault model injects a fault at `event`.
	#[cfg(feature = "colony")]
	pub(crate) fn emit_marker_with_evidence<E: AsRef<[u8]>>(
		&self,
		event: Urn<'static>,
		evidence: impl FnOnce() -> Option<E>,
	) -> Result<(), crate::TightBeamError> {
		self.emit_event_with_value_and_rendered_evidence(event, "", (), evidence)
	}

	#[cfg(feature = "instrument")]
	pub fn emit_with_payload(
		&self,
		event_urn: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		payload: Option<&[u8]>,
	) {
		self.emit_internal(event_urn, || Some(label.into()), || payload, None, None);
	}

	#[cfg(feature = "instrument")]
	pub fn emit_with_timing(&self, event_urn: Urn<'static>, label: impl Into<Cow<'static, str>>, duration: Duration) {
		self.emit_internal(
			event_urn,
			|| Some(label.into()),
			no_evidence,
			Some(saturating_nanos(duration)),
			None,
		);
	}

	/// Emits an event stamped with a point-in-time instant relative to the
	/// trace clock origin, such as a deadline start or end marker.
	///
	/// Durations and timestamps are distinct fields of [`TbEvent`]. A duration
	/// is a span length, and a timestamp is when the event occurred.
	#[cfg(feature = "instrument")]
	pub fn emit_with_timestamp(
		&self,
		event_urn: Urn<'static>,
		label: impl Into<Cow<'static, str>>,
		timestamp: Duration,
	) {
		self.emit_internal(
			event_urn,
			|| Some(label.into()),
			no_evidence,
			None,
			Some(saturating_nanos(timestamp)),
		);
	}

	/// Counts the recorded events that carry `label`, and leaves them recorded.
	///
	/// A test that waits on a background task polls this, so the wait ends on
	/// the event it expects and not on elapsed time. A record only appends to
	/// the list, so a poisoned lock holds a whole list, which the count reads.
	#[cfg(any(test, feature = "testing"))]
	pub fn recorded(&self, label: impl IntoEventLabel) -> usize {
		let label = AssertionLabel::Custom(label.into_label());
		let assertions = self.state.assertions.lock().unwrap_or_else(PoisonError::into_inner);
		assertions.iter().filter(|assertion| assertion.label.matches(&label)).count()
	}

	/// Records how the peer of the run answered one request.
	///
	/// The record keeps the first frame of each slot
	/// ([`ConsumedTrace::record_accepted`]), so the collector drops the frames
	/// of a later exchange as it arrives.
	/// [`ConsumedTrace::populate_from_collector`] moves the record into the
	/// trace.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::{ConsumedTrace, Exchange, TraceCollector};
	///
	/// let response = TestFrame::v0(None, Some("response"));
	/// let collector = TraceCollector::new();
	/// let request = TestFrame::v0(None, Some("request"));
	/// collector.record_exchange(Exchange::Accepted { request, response: Some(Box::new(response.clone())) });
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.populate_from_collector(&collector);
	///
	/// assert_eq!(trace.response(), Some(&response));
	/// ```
	#[cfg(any(test, feature = "testing"))]
	pub fn record_exchange(&self, exchange: Exchange) {
		// A record fills empty slots alone, so a poisoned lock holds a whole
		// record.
		let mut record = self.state.exchanges.lock().unwrap_or_else(PoisonError::into_inner);
		record.record(exchange);
	}

	/// Drains the recorded assertions into a vector.
	///
	/// A record only appends to the list, so a poisoned lock holds a whole
	/// list, and the drain takes it as is.
	#[cfg(any(test, feature = "testing"))]
	pub fn drain_assertions(&self) -> Vec<Assertion> {
		let mut assertions = self.state.assertions.lock().unwrap_or_else(PoisonError::into_inner);
		core::mem::take(&mut *assertions)
	}

	/// Drains the retained events from the configured sink.
	#[cfg(feature = "instrument")]
	pub fn drain_events(&self) -> Vec<TbEvent> {
		self.state.sink.0.drain()
	}

	/// Reports whether the configured sink dropped any event, as a sticky flag.
	///
	/// [`ConsumedTrace::populate_from_collector`] reads it, so the evidence of
	/// a truncated trace ([`crate::instrumentation::EvidenceArtifact::of`])
	/// reports `overflow = true`.
	#[cfg(feature = "instrument")]
	pub fn overflowed(&self) -> bool {
		self.state.sink.0.overflowed()
	}

	/// The count of the events that this collector has sequenced, the ones its
	/// sink dropped included.
	///
	/// [`ConsumedTrace::populate_from_collector`] compares it with the events
	/// that it drains.
	#[cfg(all(feature = "instrument", any(test, feature = "testing")))]
	#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
	fn sequenced(&self) -> u64 {
		self.state.sequence.taken()
	}
}

impl From<TraceConfig> for TraceCollector {
	fn from(config: TraceConfig) -> Self {
		#[cfg(any(feature = "instrument", feature = "logging"))]
		{
			let mut state = TraceState::default();

			#[cfg(feature = "instrument")]
			if config.instrumentation.is_some() || config.sink.is_some() {
				state = TraceState::with_config(config.instrumentation.unwrap_or_default(), config.sink);
			}

			// The conversion is the sole owner of the state, so the state takes
			// the logger config in place.
			#[cfg(feature = "logging")]
			if let Some(logger) = config.logger {
				state.logger_config = Some(Arc::new(TraceLogger::from(logger)));
			}

			Self { state: Arc::new(state) }
		}

		#[cfg(not(any(feature = "instrument", feature = "logging")))]
		{
			let _ = config;
			Self::default()
		}
	}
}

/// The render of an event that carries no evidence.
#[cfg(feature = "instrument")]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
fn no_evidence() -> Option<&'static [u8]> {
	None
}

#[cfg(feature = "instrument")]
fn hash_payload(payload: impl AsRef<[u8]>) -> [u8; 32] {
	let payload = payload.as_ref();
	let mut hasher = Sha3_256::new();
	hasher.update(payload);

	let out = hasher.finalize();
	let mut arr = [0u8; 32];
	arr.copy_from_slice(&out);
	arr
}

/// The payload of an event, which the trace records as its SHA3-256 hash.
///
/// Octets hash as they are, and the DER of a value streams into the hasher
/// as it encodes.
#[cfg(any(feature = "instrument", feature = "colony"))]
#[cfg_attr(any(test, feature = "testing-fdr"), visibility::make(pub), doc(hidden))]
pub(crate) trait EventEvidence {
	/// The SHA3-256 hash of the payload, or `None` for a payload that does
	/// not render.
	#[cfg(feature = "instrument")]
	fn payload_hash(&self) -> Option<[u8; 32]>;
}

#[cfg(any(feature = "instrument", feature = "colony"))]
impl<T: AsRef<[u8]>> EventEvidence for T {
	#[cfg(feature = "instrument")]
	fn payload_hash(&self) -> Option<[u8; 32]> {
		Some(hash_payload(self))
	}
}

/// The DER of a value as the payload of an event. Its encode streams into
/// the hasher, so no buffer holds the DER.
#[cfg(all(pooled_mux, feature = "instrument"))]
struct EncodedEvidence<'a, T>(&'a T);

#[cfg(all(pooled_mux, feature = "instrument"))]
impl<T: Encode> EventEvidence for EncodedEvidence<'_, T> {
	/// A value that does not encode names no one, so it renders no hash.
	fn payload_hash(&self) -> Option<[u8; 32]> {
		let mut writer = DigestWriter(Sha3_256::new());
		self.0.encode(&mut writer).ok()?;

		let mut hash = [0u8; 32];
		hash.copy_from_slice(&writer.0.finalize());
		Some(hash)
	}
}

/// How the peer of a scenario answered one request, as the client saw it.
///
/// The client closure of a scenario records it with
/// [`TraceCollector::record_exchange`], and the spec reads the frames from the
/// [`ConsumedTrace`]. A `response:` constraint decides on the response that the
/// client received, and refuses a run that records no exchange.
///
/// # Examples
///
/// ```
/// use tightbeam::testing::TestFrame;
/// use tightbeam::trace::{ConsumedTrace, Exchange, TraceCollector};
///
/// let request = TestFrame::v0(None, Some("request"));
/// let response = TestFrame::v0(None, Some("response"));
/// let collector = TraceCollector::new();
/// let answered = Some(Box::new(response.clone()));
/// collector.record_exchange(Exchange::Accepted { request: request.clone(), response: answered });
///
/// let mut trace = ConsumedTrace::new();
/// trace.populate_from_collector(&collector);
///
/// assert_eq!(trace.accepted_frame(), Some(&request));
/// assert_eq!(trace.response(), Some(&response));
/// ```
#[cfg(any(test, feature = "testing"))]
#[derive(Clone, Debug, PartialEq)]
pub enum Exchange {
	/// The peer accepted `request`.
	Accepted {
		/// The request that the peer accepted.
		request: Frame,
		/// The response of the peer, or `None` when it answered with no frame.
		///
		/// The box keeps the two variants near one size.
		response: Option<Box<Frame>>,
	},
	/// The peer refused `request`.
	Rejected {
		/// The request that the peer refused.
		request: Frame,
	},
}

/// The frames that the exchanges of one run report.
///
/// Each frame slot keeps the first frame that an exchange gives it, so a later
/// exchange leaves every filled slot as it is. A response comes only with an
/// accepted request, so a record that holds a response holds that request.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
struct ExchangeRecord {
	/// The first request that the peer accepted.
	accepted: Option<Frame>,
	/// The first request that the peer refused.
	rejected: Option<Frame>,
	/// The first response that the client received.
	response: Option<Frame>,
}

#[cfg(any(test, feature = "testing"))]
impl ExchangeRecord {
	/// Puts `frame` in `slot` when the slot holds no frame.
	fn keep_first(slot: &mut Option<Frame>, frame: Option<Frame>) {
		if slot.is_none() {
			*slot = frame;
		}
	}

	/// Records that the peer accepted `request` and answered with `response`.
	fn accept(&mut self, request: Frame, response: Option<Frame>) {
		Self::keep_first(&mut self.accepted, Some(request));
		Self::keep_first(&mut self.response, response);
	}

	/// Records that the peer refused `request`.
	fn reject(&mut self, request: Frame) {
		Self::keep_first(&mut self.rejected, Some(request));
	}

	/// Records the frames of `exchange` in the slot of its kind.
	fn record(&mut self, exchange: Exchange) {
		match exchange {
			Exchange::Accepted { request, response } => self.accept(request, response.map(|frame| *frame)),
			Exchange::Rejected { request } => self.reject(request),
		}
	}

	/// Takes the frames of `later`, a record of exchanges that arrived after
	/// the exchanges of this one.
	fn merge(&mut self, later: Self) {
		Self::keep_first(&mut self.accepted, later.accepted);
		Self::keep_first(&mut self.rejected, later.rejected);
		Self::keep_first(&mut self.response, later.response);
	}

	/// Whether the client received a response, or `None` when no exchange
	/// reported how the peer answered.
	fn response_presence(&self) -> Option<Presence> {
		let reported = self.accepted.is_some() || self.rejected.is_some();
		reported.then(|| Presence::of_option(&self.response))
	}
}

/// The refusal of a count over an instrumentation record that misses events
/// of its run.
///
/// [`ConsumedTrace::count_event_urn`] returns it when
/// [`ConsumedTrace::is_complete`] reads `false`, because a count over a
/// record that lacks events is a lower bound and decides no exact count.
///
/// # Examples
///
/// ```
/// use tightbeam::instrumentation::{events, TbInstrumentationConfig};
/// use tightbeam::trace::{ConsumedTrace, EventRecordTruncated, TraceCollector, TraceConfig};
///
/// let config = TbInstrumentationConfig { max_events: 1, ..Default::default() };
/// let collector = TraceCollector::from(TraceConfig::with_instrumentation(config));
/// collector.emit(events::GATE_ACCEPT, "Ok");
/// collector.emit(events::GATE_ACCEPT, "Ok");
///
/// let mut trace = ConsumedTrace::new();
/// trace.populate_from_collector(&collector);
///
/// assert_eq!(trace.count_event_urn(events::GATE_ACCEPT), Err(EventRecordTruncated));
/// ```
#[cfg(all(feature = "instrument", any(test, feature = "testing")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRecordTruncated;

#[cfg(all(feature = "instrument", any(test, feature = "testing")))]
impl fmt::Display for EventRecordTruncated {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("the instrumentation record misses events of its run, so it decides no count")
	}
}

#[cfg(all(feature = "instrument", any(test, feature = "testing")))]
impl core::error::Error for EventRecordTruncated {}

/// The refusal of [`TraceCollector::with_logger`] on a collector whose state
/// another handle shares ([`TraceCollector::share`]).
///
/// The logger config sits in the state that every handle reads, and only the
/// sole owner of that state can set it. The refusal holds the collector it
/// refused, which [`Self::into_collector`] hands back.
///
/// # Examples
///
/// ```
/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend};
/// use tightbeam::trace::{TraceCollector, TraceStateShared};
///
/// let trace = TraceCollector::new();
/// let _shared = trace.share();
/// let config = LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Error));
///
/// assert!(matches!(trace.with_logger(config), Err(TraceStateShared { .. })));
/// ```
#[cfg(feature = "logging")]
#[derive(Debug)]
pub struct TraceStateShared {
	/// The collector that the call refused.
	collector: TraceCollector,
}

#[cfg(feature = "logging")]
impl TraceStateShared {
	/// The collector that [`TraceCollector::with_logger`] refused, which still
	/// shares its state with the other handles.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{LogFilter, LogLevel, LoggerConfig, StdoutBackend, TraceCollector};
	///
	/// const SEND: tightbeam::urn::Urn<'static> = tightbeam::urn!("doc", "event:example/send");
	///
	/// let trace = TraceCollector::new();
	/// let shared = trace.share();
	/// let config = LoggerConfig::new(StdoutBackend, LogFilter::new(LogLevel::Error));
	///
	/// let refused = trace.with_logger(config).err().ok_or("a shared state refuses the config")?;
	/// refused.into_collector().event(SEND)?.emit();
	///
	/// assert_eq!(shared.recorded(SEND), 1);
	/// # Ok::<(), Box<dyn core::error::Error>>(())
	/// ```
	pub fn into_collector(self) -> TraceCollector {
		self.collector
	}
}

#[cfg(feature = "logging")]
impl fmt::Display for TraceStateShared {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("another handle shares the trace state, so the state takes no logger config")
	}
}

#[cfg(feature = "logging")]
impl core::error::Error for TraceStateShared {}

/// The execution trace a scenario consumes once the awaited run completes.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
pub struct ConsumedTrace {
	/// The assertions the run recorded, which [`Self::assertions`] lends.
	assertions: Vec<Assertion>,
	/// The frames of the exchanges that the run reported, which
	/// [`Self::record_accepted`] and [`Self::record_rejected`] fill.
	exchanges: ExchangeRecord,

	/// The instrumentation events the run emitted, which
	/// [`Self::instrument_events`] lends.
	#[cfg(feature = "instrument")]
	instrument_events: Vec<TbEvent>,
	/// Whether the record of a collector that this trace drained misses
	/// events, which [`Self::is_complete`] reads.
	#[cfg(feature = "instrument")]
	truncated: bool,
	/// The gate's decision, when the run passed through a gate.
	#[cfg(feature = "policy")]
	pub gate_decision: Option<TransitStatus>,
}

#[cfg(any(test, feature = "testing"))]
impl ConsumedTrace {
	pub fn new() -> Self {
		Self {
			assertions: Vec::new(),
			exchanges: ExchangeRecord::default(),
			#[cfg(feature = "instrument")]
			instrument_events: Vec::new(),
			#[cfg(feature = "instrument")]
			truncated: false,
			#[cfg(feature = "policy")]
			gate_decision: None,
		}
	}

	/// Moves the collector's assertions, exchanges, and events into this trace.
	///
	/// The trace reads as incomplete ([`Self::is_complete`]) when the drained
	/// record misses an event that the collector sequenced:
	///
	/// - The sink dropped the event.
	/// - The sink forwards each event and keeps none.
	/// - A reader drained the collector first, a second drain of one collector included.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::{events, TbInstrumentationConfig};
	/// use tightbeam::trace::{ConsumedTrace, TraceCollector, TraceConfig};
	///
	/// let config = TbInstrumentationConfig { max_events: 1, ..Default::default() };
	/// let collector = TraceCollector::from(TraceConfig::with_instrumentation(config));
	/// collector.emit(events::GATE_ACCEPT, "Ok");
	/// collector.emit(events::GATE_ACCEPT, "Ok");
	///
	/// let mut consumed = ConsumedTrace::new();
	/// consumed.populate_from_collector(&collector);
	///
	/// assert!(!consumed.is_complete());
	/// ```
	pub fn populate_from_collector(&mut self, collector: &TraceCollector) {
		self.assertions.extend(collector.drain_assertions());

		let exchanges = core::mem::take(&mut *collector.state.exchanges.lock().unwrap_or_else(PoisonError::into_inner));
		self.exchanges.merge(exchanges);

		#[cfg(feature = "instrument")]
		{
			// The count reads before the drain, and only the drained events
			// numbered below it count, so the comparison covers the same
			// events whatever another task sequences during the drain.
			let sequenced = collector.sequenced();
			let drained = collector.drain_events();
			let held = drained.iter().filter(|event| event.seq < sequenced).count();
			let whole = u64::try_from(held) == Ok(sequenced) && !collector.overflowed();

			self.truncated |= !whole;
			self.instrument_events.extend(drained);
		}
	}

	/// Records that the peer of the run accepted `request` and answered with
	/// `response`, or with no frame when `response` is `None`.
	///
	/// Each frame slot keeps its first frame, so the response of a run with
	/// more than one exchange is the first that arrived.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::ConsumedTrace;
	///
	/// let (first, second) = (TestFrame::v0(None, Some("first")), TestFrame::v0(None, Some("second")));
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.record_accepted(first.clone(), Some(first.clone()));
	/// trace.record_accepted(second.clone(), Some(second));
	///
	/// assert_eq!(trace.response(), Some(&first));
	/// ```
	pub fn record_accepted(&mut self, request: Frame, response: Option<Frame>) {
		self.exchanges.accept(request, response);
	}

	/// Records that the peer of the run refused `request`.
	///
	/// The slot keeps the first refused request, as
	/// [`Self::record_accepted`] keeps the first of its frames.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::{ConsumedTrace, Presence};
	///
	/// let request = TestFrame::v0(None, Some("request"));
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.record_rejected(request.clone());
	///
	/// assert_eq!(trace.rejected_frame(), Some(&request));
	/// assert_eq!(trace.response_presence(), Some(Presence::Absent));
	/// ```
	pub fn record_rejected(&mut self, request: Frame) {
		self.exchanges.reject(request);
	}

	/// The first request that the peer of the run accepted, when the run
	/// reported one.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::ConsumedTrace;
	///
	/// let request = TestFrame::v0(None, Some("request"));
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.record_accepted(request.clone(), None);
	///
	/// assert_eq!(trace.accepted_frame(), Some(&request));
	/// ```
	pub fn accepted_frame(&self) -> Option<&Frame> {
		self.exchanges.accepted.as_ref()
	}

	/// The first request that the peer of the run refused, when the run
	/// reported one.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::ConsumedTrace;
	///
	/// assert_eq!(ConsumedTrace::new().rejected_frame(), None);
	/// ```
	pub fn rejected_frame(&self) -> Option<&Frame> {
		self.exchanges.rejected.as_ref()
	}

	/// The first response that the client of the run received, when the run
	/// reported one.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::ConsumedTrace;
	///
	/// let (request, response) = (TestFrame::v0(None, Some("request")), TestFrame::v0(None, Some("response")));
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.record_accepted(request, Some(response.clone()));
	///
	/// assert_eq!(trace.response(), Some(&response));
	/// ```
	pub fn response(&self) -> Option<&Frame> {
		self.exchanges.response.as_ref()
	}

	/// Whether the client of the run received a response, or `None` when the
	/// run reported no exchange.
	///
	/// Such a run holds no evidence of how the peer answered, which either
	/// [`Presence::Present`] or [`Presence::Absent`] would claim.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::testing::TestFrame;
	/// use tightbeam::trace::{ConsumedTrace, Presence};
	///
	/// let mut trace = ConsumedTrace::new();
	/// assert_eq!(trace.response_presence(), None);
	///
	/// trace.record_accepted(TestFrame::v0(None, Some("request")), None);
	/// assert_eq!(trace.response_presence(), Some(Presence::Absent));
	/// ```
	pub fn response_presence(&self) -> Option<Presence> {
		self.exchanges.response_presence()
	}

	pub fn has_response(&self) -> bool {
		self.exchanges.response.is_some()
	}

	/// The assertions that the run recorded, in the order it recorded them.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::trace::{ConsumedTrace, TraceCollector};
	///
	/// const SEND: tightbeam::urn::Urn<'static> = tightbeam::urn!("doc", "event:example/send");
	///
	/// let collector = TraceCollector::new();
	/// collector.event(SEND)?.emit();
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.populate_from_collector(&collector);
	///
	/// assert_eq!(trace.assertions().len(), 1);
	/// # Ok::<(), tightbeam::TightBeamError>(())
	/// ```
	pub fn assertions(&self) -> &[Assertion] {
		&self.assertions
	}

	/// The instrumentation events that the run emitted, in the order that
	/// the trace drained them.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::events;
	/// use tightbeam::trace::{ConsumedTrace, TraceCollector};
	///
	/// let collector = TraceCollector::new();
	/// collector.emit(events::GATE_ACCEPT, "Ok");
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.populate_from_collector(&collector);
	///
	/// let urns: Vec<_> = trace.instrument_events().iter().map(|event| &event.urn).collect();
	/// assert_eq!(urns, [&events::GATE_ACCEPT]);
	/// ```
	#[cfg(feature = "instrument")]
	pub fn instrument_events(&self) -> &[TbEvent] {
		&self.instrument_events
	}

	/// Whether the instrumentation record of this trace holds every event of
	/// its run.
	///
	/// The record is complete when the sink of each drained collector dropped
	/// no event (by its drop latch), and the trace drained every event that the
	/// collector sequenced. A build without `instrument` holds an empty record,
	/// which is complete.
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::{events, EventSink, TbEvent};
	/// use tightbeam::trace::{ConsumedTrace, TraceCollector, TraceConfig};
	///
	/// // A sink that forwards each event and keeps none.
	/// struct Forwarding;
	///
	/// impl EventSink for Forwarding {
	///     fn emit(&self, _event: TbEvent) {}
	///
	///     fn drain(&self) -> Vec<TbEvent> {
	///         Vec::new()
	///     }
	///
	///     fn overflowed(&self) -> bool {
	///         false
	///     }
	/// }
	///
	/// let collector = TraceCollector::from(TraceConfig::default().with_sink(Forwarding));
	/// collector.emit(events::GATE_ACCEPT, "Ok");
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.populate_from_collector(&collector);
	///
	/// assert!(!trace.is_complete());
	/// ```
	pub fn is_complete(&self) -> bool {
		#[cfg(feature = "instrument")]
		{
			!self.truncated
		}

		#[cfg(not(feature = "instrument"))]
		{
			true
		}
	}

	/// Marks the trace as one whose sink dropped events, so a test of a
	/// reader can refuse an incomplete record without a dropping sink.
	#[cfg(all(test, feature = "testing-timing"))]
	pub(crate) fn mark_truncated(&mut self) {
		self.truncated = true;
	}

	pub fn count_assertions(&self, label: &AssertionLabel, tags: Option<&[&'static str]>) -> usize {
		self.assertions
			.iter()
			.filter(|a| {
				// `matches` accepts the tightbeam URN shorthand, which
				// plain equality would miss.
				a.label.matches(label)
					&& if let Some(filter_tags) = tags {
						filter_tags.iter().all(|tag| a.tags.contains(tag))
					} else {
						true
					}
			})
			.count()
	}

	/// The count of the instrumentation events of `event_urn` in this trace.
	///
	/// # Errors
	///
	/// - [`EventRecordTruncated`] -- the record misses events ([`Self::is_complete`]).
	///
	/// # Examples
	///
	/// ```
	/// use tightbeam::instrumentation::{events, TbInstrumentationConfig};
	/// use tightbeam::trace::{ConsumedTrace, TraceCollector, TraceConfig};
	///
	/// let collector = TraceCollector::from(TraceConfig::with_instrumentation(TbInstrumentationConfig::default()));
	/// collector.emit(events::GATE_ACCEPT, "Ok");
	///
	/// let mut trace = ConsumedTrace::new();
	/// trace.populate_from_collector(&collector);
	///
	/// assert_eq!(trace.count_event_urn(events::GATE_ACCEPT), Ok(1));
	/// ```
	#[cfg(feature = "instrument")]
	pub fn count_event_urn(&self, event_urn: Urn<'static>) -> Result<usize, EventRecordTruncated> {
		if !self.is_complete() {
			return Err(EventRecordTruncated);
		}

		Ok(self.instrument_events.iter().filter(|e| e.urn == event_urn).count())
	}
}

/// The value an event carries into its assertion.
#[derive(Debug, Clone)]
pub enum EventValue {
	/// The event carries no value.
	None,
	/// The event carries an assertable value.
	Value(AssertionValue),
}

impl From<()> for EventValue {
	fn from(_: ()) -> Self {
		Self::None
	}
}

impl<T> From<T> for EventValue
where
	AssertionValue: From<T>,
{
	fn from(value: T) -> Self {
		Self::Value(AssertionValue::from(value))
	}
}

/// The way a recorded run ended, as specs classify it.
#[cfg(any(test, feature = "testing"))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
	/// The body returned and no gate decision refused the run.
	Accept,
	/// A gate decision other than `Ok` refused the run.
	Reject,
	/// The body returned an error.
	Error,
}

#[cfg(any(test, feature = "testing"))]
impl ExecutionMode {
	/// Reads what the run did from the body's own result and the trace.
	///
	/// A run with no gate decision took no gate, so it reads as accepted.
	#[cfg_attr(not(feature = "policy"), expect(unused_variables))]
	pub fn of(execution: &Result<(), TightBeamError>, trace: &ConsumedTrace) -> Self {
		if execution.is_err() {
			return Self::Error;
		}

		#[cfg(feature = "policy")]
		if matches!(trace.gate_decision, Some(status) if status != TransitStatus::Ok) {
			return Self::Reject;
		}

		Self::Accept
	}

	pub fn as_str(&self) -> &'static str {
		match self {
			Self::Accept => "accept",
			Self::Reject => "reject",
			Self::Error => "error",
		}
	}
}

#[cfg(test)]
mod tests {
	use crate::urn::Urn;
	use crate::{exactly, tb_assert_spec, tb_scenario, testing::SetupEnv};

	const ALPHA: Urn<'static> = crate::urn!("test", "event:collector/alpha");
	const BETA: Urn<'static> = crate::urn!("test", "event:collector/beta");

	/// One emit path, which writes at [`ALPHA`] in a trace.
	#[cfg(feature = "instrument")]
	type Emit = fn(&crate::trace::TraceCollector) -> Result<(), crate::TightBeamError>;

	/// The error each fault of these tests injects.
	#[cfg(feature = "testing-fault")]
	fn closed() -> crate::TightBeamError {
		crate::TightBeamError::ChannelClosed
	}

	tb_assert_spec! {
		pub TraceCollectorSpec,
		V(1,0,0): {
			mode: Accept,
			assertions: [
				(ALPHA, exactly!(1)),
				(BETA, exactly!(1)),
			]
		}
	}

	// The trace that a scenario hands its body records into the state that
	// its spec reads, so each event of the body counts once against the spec.
	tb_scenario! {
		name: trace_collector_records_shared_state,
		spec: TraceCollectorSpec,
		environment Bare {
			exec: |SetupEnv { trace, .. }| {
				trace.event(ALPHA)?;
				trace.event(BETA)?;
				Ok(())
			}
		}
	}

	/// The render of the evidence of an event, which the trace runs only when
	/// it keeps the payload.
	#[cfg(feature = "instrument")]
	mod evidence {
		use core::cell::Cell;

		use super::ALPHA;
		use crate::instrumentation::TbInstrumentationConfig;
		use crate::testing::fixtures::TestTrace;
		use crate::testing::TestResult;

		#[cfg(pooled_mux)]
		use super::super::{EncodedEvidence, EventEvidence};
		#[cfg(pooled_mux)]
		use crate::der::asn1::OctetString;
		#[cfg(pooled_mux)]
		use crate::der::Encode;

		/// The hash of an encoded value is the hash of its DER, so the event
		/// records what an event that carries the DER records.
		#[cfg(pooled_mux)]
		#[test]
		fn an_encoded_value_hashes_as_its_der() -> TestResult {
			let value = OctetString::new([7u8; 4])?;
			let der = value.to_der()?;

			assert_eq!(EncodedEvidence(&value).payload_hash(), der.payload_hash());
			Ok(())
		}

		// A trace whose config keeps payloads renders the evidence of an emit,
		// and a trace whose config drops them renders nothing.
		crate::tb_cases! {
			fn an_emit_renders_its_evidence_when_the_trace_keeps_payloads((enable_payloads, rendered): (bool, bool))
				-> TestResult
			{
				let trace = TestTrace::with_config(TbInstrumentationConfig { enable_payloads, ..Default::default() });
				let ran = Cell::new(false);
				let evidence = || {
					ran.set(true);
					Some(b"evidence")
				};

				trace.emit_event_with_value_and_rendered_evidence(ALPHA, "label", (), evidence)?;
				assert_eq!(ran.get(), rendered);
				Ok(())
			}
			cases {
				kept => (true, true),
				dropped => (false, false),
			}
		}
	}

	mod poison {
		use super::ALPHA;
		use crate::testing::fixtures::poison;
		use crate::testing::TestResult;
		use crate::trace::TraceCollector;

		/// Each write leaves the assertion list whole, so an event that records
		/// after a panic poisoned the lock drains too.
		#[test]
		fn an_event_recorded_after_a_poisoning_panic_drains() -> TestResult {
			let collector = TraceCollector::new();
			poison(&collector.state.assertions);

			collector.event(ALPHA)?.emit();
			assert_eq!(collector.drain_assertions().len(), 1);
			Ok(())
		}
	}

	#[cfg(feature = "testing-fault")]
	mod faults {
		use std::panic::{catch_unwind, AssertUnwindSafe};

		use super::{closed, ALPHA, BETA};
		use crate::testing::fdr::{FaultModel, InjectionStrategy};
		use crate::testing::TestResult;
		use crate::trace::TraceCollector;
		use crate::TightBeamError;

		#[cfg(feature = "instrument")]
		use super::Emit;
		#[cfg(feature = "instrument")]
		use crate::testing::fixtures::TestTrace;

		/// The seed of the random strategy in these tests.
		const SEED: u64 = 7;

		/// The records at which the random strategy injects at 5000 bps from
		/// [`SEED`], computed outside the crate from the generator's LCG.
		const SEED_DRAWS: [bool; 32] = [
			true, true, true, true, false, false, true, true, true, false, true, true, true, true, false, true, false,
			false, false, true, false, true, true, false, false, true, false, true, true, false, true, false,
		];

		/// Whether each of `count` records of [`ALPHA`] on `collector` drew a
		/// fault, in the order of the records.
		fn draws(collector: &TraceCollector, count: usize) -> Vec<bool> {
			(0..count).map(|_| collector.event(ALPHA).is_err()).collect()
		}

		/// A model installed through one handle injects at every handle that
		/// shares its state.
		#[test]
		fn a_model_installed_through_one_handle_injects_at_its_shares() {
			let collector = TraceCollector::new();
			let shared = collector.share();
			let model = FaultModel::default().with_event_fault(ALPHA, closed, crate::bps!(10000));
			let _collector = collector.with_fault_model(model);

			assert!(matches!(shared.event(ALPHA), Err(TightBeamError::ChannelClosed)));
		}

		/// At 5000 bps the deterministic strategy injects on the second record
		/// of each label, and it counts each label apart.
		#[test]
		fn the_deterministic_strategy_counts_each_label_apart() -> TestResult {
			let model = FaultModel::default().with_event_fault(ALPHA, closed, crate::bps!(5000));
			let model = model.with_event_fault(BETA, closed, crate::bps!(5000));
			let collector = TraceCollector::new().with_fault_model(model);

			collector.event(ALPHA)?;
			collector.event(BETA)?;
			assert!(matches!(collector.event(ALPHA), Err(TightBeamError::ChannelClosed)));
			assert!(matches!(collector.event(BETA), Err(TightBeamError::ChannelClosed)));
			Ok(())
		}

		/// A model installed later replaces the model the state holds.
		#[test]
		fn a_model_installed_later_replaces_the_first() -> TestResult {
			let first = FaultModel::default().with_event_fault(ALPHA, closed, crate::bps!(10000));
			let second = FaultModel::default().with_event_fault(BETA, closed, crate::bps!(10000));

			let collector = TraceCollector::new().with_fault_model(first).with_fault_model(second);
			collector.event(ALPHA)?;
			assert!(matches!(collector.event(BETA), Err(TightBeamError::ChannelClosed)));
			Ok(())
		}

		/// An error factory that panics, so the draw that calls it panics while
		/// it holds the fault-state lock.
		fn panicking() -> TightBeamError {
			panic!("the error factory panics under the fault-state lock")
		}

		/// Poisons the fault-state lock of `collector`, as a draw whose error
		/// factory panics under the lock does.
		fn poison_fault_state(collector: &TraceCollector) {
			let model = FaultModel::default().with_event_fault(ALPHA, panicking, crate::bps!(10000));
			let faulting = collector.share().with_fault_model(model);

			let panicked = catch_unwind(AssertUnwindSafe(|| faulting.event(ALPHA)));
			assert!(panicked.is_err());
			assert!(collector.state.runtime_faults.get().is_some_and(|faults| faults.is_poisoned()));
		}

		/// A panic under the fault-state lock leaves a whole model, so a model
		/// installed after it injects at its own label.
		#[test]
		fn a_model_installed_after_a_panic_under_the_lock_injects() {
			let collector = TraceCollector::new();
			poison_fault_state(&collector);

			let model = FaultModel::default().with_event_fault(BETA, closed, crate::bps!(10000));
			let collector = collector.with_fault_model(model);
			assert!(matches!(collector.event(BETA), Err(TightBeamError::ChannelClosed)));
		}

		// A dual-write emit returns the fault that the trace injects at its
		// event, so its caller fails, on each emit path.
		#[cfg(feature = "instrument")]
		crate::tb_cases! {
			fn an_emit_returns_the_fault_injected_at_its_event(emit: Emit) {
				let trace = TestTrace::faulting(ALPHA, closed, crate::bps!(10000));
				let refused = emit(&trace);
				assert!(matches!(refused, Err(TightBeamError::ChannelClosed)));
			}
			cases {
				emit_event => |trace| trace.emit_event(ALPHA),
				emit_event_with_evidence => |trace| trace.emit_event_with_evidence(ALPHA, "refused", None),
				emit_event_with_value => |trace| trace.emit_event_with_value(ALPHA, "refused", 7u32),
			}
		}

		/// The random strategy draws as the FDR generator of the model's seed,
		/// so the seed decides each fault.
		#[test]
		fn the_random_strategy_draws_from_the_seed_of_the_model() {
			let model = FaultModel::from(InjectionStrategy::Random).with_seed(SEED);
			let model = model.with_event_fault(ALPHA, closed, crate::bps!(5000));
			let collector = TraceCollector::new().with_fault_model(model);

			let drawn = draws(&collector, SEED_DRAWS.len());
			assert_eq!(drawn, SEED_DRAWS);
		}
	}

	#[cfg(feature = "instrument")]
	mod overflow {
		use crate::instrumentation::{events, TbInstrumentationConfig};
		use crate::testing::fixtures::TestTrace;
		use crate::trace::{EventRecordTruncated, TraceCollector};

		/// A trace whose sink holds `max_events` events, after it records
		/// `count` events: one [`events::START`], then [`events::END`] for each
		/// other one.
		fn emitted(max_events: u32, count: usize) -> TraceCollector {
			let trace = TestTrace::with_config(TbInstrumentationConfig { max_events, ..Default::default() });
			trace.emit(events::START, "first");
			(1..count).for_each(|_| trace.emit(events::END, "later"));
			trace
		}

		// A trace within the bound of its sink keeps every event, and a trace
		// past it latches the overflow and keeps one warning past the bound.
		crate::tb_cases! {
			fn a_bounded_trace_latches_past_its_bound((emits, overflowed, drained): (usize, bool, usize)) {
				let trace = emitted(2, emits);
				assert_eq!((trace.overflowed(), trace.drain_events().len()), (overflowed, drained));
			}
			cases {
				within_bound => (2, false, 2),
				past_bound => (4, true, 3),
			}
		}

		/// A sink past its bound keeps one `core/warn` record in place of the
		/// first event it drops, under the sequence number of that event, and
		/// drops each later event.
		#[test]
		fn the_first_event_past_the_bound_becomes_one_warning() {
			let trace = emitted(1, 3);
			let records = TestTrace::drained(&trace, |event| (event.seq, event.urn));
			assert_eq!(records, [(0, events::START), (1, events::WARN)]);
		}

		/// An event that a full sink drops after its warning takes its sequence
		/// number too, so the gap marks where the sink cut the record.
		#[test]
		fn a_dropped_event_still_takes_its_sequence_number() {
			let trace = emitted(1, 3);
			let before = TestTrace::drained(&trace, |event| event.seq);

			trace.emit(events::END, "after the drain");

			let after = TestTrace::drained(&trace, |event| event.seq);
			assert_eq!([before, after], [vec![0, 1], vec![3]]);
		}

		// A trace that drains every event of its run is complete, and a trace
		// whose sink dropped an event is not.
		crate::tb_cases! {
			fn a_drained_trace_is_complete_unless_its_sink_dropped((max_events, complete): (u32, bool)) {
				let trace = TestTrace::drained_from(&emitted(max_events, 2));
				assert_eq!(trace.is_complete(), complete);
			}
			cases {
				every_event_drained => (2, true),
				sink_dropped_one => (1, false),
			}
		}

		/// A reader that drained the collector first leaves the drop latch
		/// clear, and the sequence count shows the events that the trace lacks.
		#[test]
		fn a_trace_that_drains_after_another_reader_is_incomplete() {
			let collector = emitted(2, 1);
			let _taken = collector.drain_events();

			collector.emit(events::END, "left");

			let trace = TestTrace::drained_from(&collector);
			assert_eq!((collector.overflowed(), trace.is_complete()), (false, false));
		}

		/// A trace whose sink dropped an event refuses to count the records of
		/// any event.
		#[test]
		fn a_truncated_trace_counts_no_event() {
			let trace = TestTrace::drained_from(&emitted(1, 2));
			assert_eq!(trace.count_event_urn(events::START), Err(EventRecordTruncated));
		}
	}

	#[cfg(feature = "instrument")]
	mod sink {
		use std::sync::{Arc, Mutex, OnceLock, PoisonError};

		use super::{Emit, ALPHA};
		use crate::instrumentation::{events, BoundedMemorySink, EventSink, TbEvent, TbInstrumentationConfig};
		use crate::testing::fixtures::TestTrace;
		use crate::testing::TestResult;
		use crate::trace::{ConsumedTrace, TraceCollector, TraceConfig};

		/// A sink of its own replaces the bounded buffer that the config of the
		/// trace sizes, so a loss-free sink keeps each event past that size.
		#[test]
		fn a_sink_of_its_own_replaces_the_bounded_buffer() {
			let config = TbInstrumentationConfig { max_events: 1, ..Default::default() };
			let config = TraceConfig::with_instrumentation(config);
			let collector = TraceCollector::from(config.with_sink(BoundedMemorySink::new(u32::MAX)));
			collector.emit(events::START, "first");
			collector.emit(events::END, "second");
			collector.emit(events::END, "third");
			assert_eq!((collector.overflowed(), collector.drain_events().len()), (false, 3));
		}

		/// A trace config with a sink and no instrumentation settings records
		/// into that sink, so a sink of one event keeps the warning in place of
		/// the second.
		#[test]
		fn sink_without_instrumentation_config_still_receives_events() {
			let collector = TraceCollector::from(TraceConfig::default().with_sink(BoundedMemorySink::new(1)));
			collector.emit(events::START, "kept");
			collector.emit(events::END, "replaced");
			assert_eq!(TestTrace::drained(&collector, |event| event.urn), [events::START, events::WARN]);
		}

		/// A sink that forwards each event and keeps none, or keeps each event
		/// and reports a drop.
		///
		/// The house sink reports a drop only past its bound, where it keeps
		/// its warning, so a test of a sink that loses events another way
		/// holds this double.
		struct Lossy {
			/// Whether the sink keeps each event it receives.
			keeps: bool,
			/// The events that the sink keeps.
			kept: BoundedMemorySink,
		}

		impl EventSink for Lossy {
			fn emit(&self, event: TbEvent) {
				if self.keeps {
					self.kept.emit(event);
				}
			}

			fn drain(&self) -> Vec<TbEvent> {
				self.kept.drain()
			}

			fn overflowed(&self) -> bool {
				self.keeps
			}
		}

		/// The trace that drains a collector over a [`Lossy`] sink that keeps
		/// each event when `keeps` is set, after one event.
		fn consumed_over(keeps: bool) -> ConsumedTrace {
			let sink = Lossy { keeps, kept: BoundedMemorySink::new(u32::MAX) };
			let collector = TraceCollector::from(TraceConfig::default().with_sink(sink));
			collector.emit(events::START, "only");
			TestTrace::drained_from(&collector)
		}

		// A trace over a sink that keeps no event, or over one that reports a
		// drop, misses events of its run.
		crate::tb_cases! {
			fn a_trace_over_a_lossy_sink_is_incomplete(keeps: bool) {
				let trace = consumed_over(keeps);
				assert!(!trace.is_complete());
			}
			cases {
				keeps_no_event => false,
				/// The drop latch of a sink that a collector shares decides as
				/// the sequence count does, so a sink that reports a drop
				/// leaves the trace incomplete with every event of its
				/// collector drained.
				reports_a_drop => true,
			}
		}

		/// A sink receives the sequence numbers of the events of its collector
		/// with no gap.
		#[test]
		fn a_sink_receives_contiguous_sequence_numbers() {
			let collector = TraceCollector::from(TraceConfig::default().with_sink(BoundedMemorySink::new(u32::MAX)));
			collector.emit(events::START, "first");
			collector.emit(events::END, "second");
			assert_eq!(TestTrace::drained(&collector, |event| event.seq), [0, 1]);
		}

		/// The sequence number counts past `u32::MAX`, so the events of a
		/// long-lived trace stay in strictly increasing order.
		#[test]
		fn the_sequence_number_counts_past_u32_max() {
			let collector = TraceCollector::from(TraceConfig::default().with_sink(BoundedMemorySink::new(u32::MAX)));
			*collector.state.sequence.lock() = u64::from(u32::MAX);
			collector.emit(events::START, "the last number of a u32");
			collector.emit(events::END, "the first number past it");

			let seqs = TestTrace::drained(&collector, |event| event.seq);
			assert_eq!(seqs, [u64::from(u32::MAX), u64::from(u32::MAX) + 1]);
		}

		/// The state that a [`Witnessing`] sink shares with its test.
		#[derive(Default)]
		struct Witness {
			/// The collector whose assertions the sink counts.
			trace: OnceLock<TraceCollector>,
			/// The count that the sink read at each record, in order.
			counts: Mutex<Vec<usize>>,
		}

		/// A sink that counts the assertions of [`ALPHA`] on its collector as
		/// each record reaches it, as a test that the record wakes does.
		///
		/// The house sink keeps its records and reads no assertion, so a test
		/// of what a woken reader finds holds this double.
		struct Witnessing(Arc<Witness>);

		impl EventSink for Witnessing {
			// The first stamped record of a trace follows the record of its
			// clock origin, which the count skips.
			fn emit(&self, event: TbEvent) {
				if event.urn == events::TRACE_CLOCK_ORIGIN {
					return;
				}

				let Some(trace) = self.0.trace.get() else {
					return;
				};

				let count = trace.recorded(ALPHA);
				self.0.counts.lock().unwrap_or_else(PoisonError::into_inner).push(count);
			}

			fn drain(&self) -> Vec<TbEvent> {
				Vec::new()
			}

			fn overflowed(&self) -> bool {
				false
			}
		}

		// A record reaches the sink after its assertion on the builder and on
		// the dual-write, so a reader that the record wakes finds the
		// assertion.
		crate::tb_cases! {
			fn a_record_reaches_the_sink_after_its_assertion(emit: Emit) -> TestResult {
				let witness = Arc::new(Witness::default());
				let trace = TraceCollector::from(TraceConfig::default().with_sink(Witnessing(Arc::clone(&witness))));

				witness.trace.get_or_init(|| trace.share());

				emit(&trace)?;

				let counts = witness.counts.lock().unwrap_or_else(PoisonError::into_inner).clone();
				assert_eq!(counts, [1]);
				Ok(())
			}
			cases {
				event => |trace| {
					trace.event(ALPHA)?.emit();
					Ok(())
				},
				event_with_a_value => |trace| {
					trace.event_with(ALPHA, &[], 7u32)?.emit();
					Ok(())
				},
				/// A dual-write asserts under `testing` alone.
				#[cfg(feature = "testing")]
				emit_event => |trace| trace.emit_event(ALPHA),
			}
		}
	}

	/// The trace clock reads the clock its collector adopts.
	#[cfg(feature = "instrument")]
	mod clock {
		use core::time::Duration;
		use std::sync::{Arc, Mutex, OnceLock, PoisonError};

		use crate::clock::{Clock, ManualClock};
		use crate::instrumentation::{events, EventSink, TbEvent};
		use crate::testing::fixtures::{TestClock, TestTrace};
		use crate::testing::TestResult;
		use crate::trace::{TraceCollector, TraceConfig};
		use crate::urn::Urn;

		/// A manual clock an hour past its start, so its readings differ from
		/// those of the system clock.
		fn advanced_clock() -> Arc<ManualClock> {
			let clock = TestClock::manual();
			clock.advance(Duration::from_secs(3600));
			clock
		}

		/// A collector records as its origin the reading of the clock it
		/// adopts, in Unix-epoch nanoseconds at the clock's millisecond
		/// precision.
		#[test]
		fn a_collector_stamps_its_origin_at_the_reading_of_its_clock() -> TestResult {
			// The clock reads 4,000,000,001 seconds past the epoch.
			let trace = TestTrace::on(&TestClock::past(4_000_000_000));
			trace.emit_event(events::START)?;
			let origin = TestTrace::labels(&trace, events::TRACE_CLOCK_ORIGIN);
			assert_eq!(origin, [Some(String::from("4000000001000000000"))]);
			Ok(())
		}

		/// The timestamp of an event is the span the adopted clock moved since
		/// the origin, which records at zero.
		#[test]
		fn an_event_stamps_the_span_its_clock_moved() -> TestResult {
			let clock = advanced_clock();
			let trace = TestTrace::on(&clock);
			clock.advance(Duration::from_secs(5));
			trace.emit_event(events::START)?;

			let stamps = TestTrace::drained(&trace, |event| (event.urn, event.timestamp_ns));
			assert_eq!(
				stamps,
				[(events::TRACE_CLOCK_ORIGIN, Some(0)), (events::START, Some(5_000_000_000))]
			);
			Ok(())
		}

		/// A collector records each origin it adopts once, before the first
		/// event that counts from it.
		#[test]
		fn each_adopted_origin_is_recorded_before_its_events() -> TestResult {
			let trace = TestTrace::on(&advanced_clock());
			trace.emit_event(events::START)?;
			trace.emit_event(events::START)?;

			let trace = trace.with_clock(advanced_clock() as Arc<dyn Clock>);
			trace.emit_event(events::END)?;

			let urns = TestTrace::drained(&trace, |event| event.urn);
			let trail = [
				events::TRACE_CLOCK_ORIGIN,
				events::START,
				events::START,
				events::TRACE_CLOCK_ORIGIN,
				events::END,
			];
			assert_eq!(urns, trail);
			Ok(())
		}

		/// The events that an [`AdoptingSink`] keeps, and the handle of the
		/// collector whose clock it adopts on the first event it receives.
		#[derive(Default)]
		struct Adoption {
			/// A handle of the collector that the sink adopts a clock for.
			trace: OnceLock<TraceCollector>,
			/// The events that the sink kept, in the order they landed.
			kept: Mutex<Vec<TbEvent>>,
		}

		/// A sink that keeps each event, and adopts an advanced clock on its
		/// collector when it receives its first event.
		///
		/// The house sink keeps its events and leaves the clock of its
		/// collector as it is, so a test of a sink that adopts a clock holds
		/// this double.
		struct AdoptingSink(Arc<Adoption>);

		impl EventSink for AdoptingSink {
			fn emit(&self, event: TbEvent) {
				let mut kept = self.0.kept.lock().unwrap_or_else(PoisonError::into_inner);
				kept.push(event);
				let first = kept.len() == 1;
				drop(kept);

				if let Some(trace) = self.0.trace.get().filter(|_| first) {
					let _adopted = trace.share().with_clock(advanced_clock() as Arc<dyn Clock>);
				}
			}

			fn drain(&self) -> Vec<TbEvent> {
				let mut kept = self.0.kept.lock().unwrap_or_else(PoisonError::into_inner);
				core::mem::take(&mut *kept)
			}

			fn overflowed(&self) -> bool {
				false
			}
		}

		/// A collector on an advanced clock whose sink adopts another clock on
		/// its first event.
		fn adopting_collector() -> TraceCollector {
			let adoption = Arc::new(Adoption::default());
			let config = TraceConfig::default().with_sink(AdoptingSink(Arc::clone(&adoption)));
			let trace = TraceCollector::from(config).with_clock(advanced_clock() as Arc<dyn Clock>);
			let watched = adoption.trace.set(trace.share());
			assert!(watched.is_ok());
			trace
		}

		/// The emit of two events on `trace`, on a thread of its own, and the
		/// URNs the trace then drained, or `None` when the emit did not return
		/// within ten seconds.
		fn emitted_within_a_bound(trace: TraceCollector) -> Option<Vec<Urn<'static>>> {
			let (sent, received) = std::sync::mpsc::channel();
			std::thread::spawn(move || {
				let start = trace.emit_event(events::START);
				let end = trace.emit_event(events::END);
				let recorded = TestTrace::drained(&trace, |event| event.urn);
				let _receiver_left = sent.send(start.and(end).map(|()| recorded));
			});

			received.recv_timeout(Duration::from_secs(10)).ok()?.ok()
		}

		/// A sink that adopts a clock on the first event it receives runs after
		/// the trace clock releases its lock, so the adoption returns, and the
		/// later event counts from the adopted origin.
		#[test]
		fn a_sink_that_adopts_a_clock_on_its_first_event_does_not_deadlock() {
			let trace = adopting_collector();
			let recorded = emitted_within_a_bound(trace);

			let urns = vec![
				events::TRACE_CLOCK_ORIGIN,
				events::START,
				events::TRACE_CLOCK_ORIGIN,
				events::END,
			];
			assert_eq!(recorded, Some(urns));
		}
	}

	/// The payload of an event reaches its instrument record.
	#[cfg(feature = "instrument")]
	mod payload {
		use super::ALPHA;
		use crate::crypto::hash::{Digest, Sha3_256};
		use crate::instrumentation::events;
		use crate::testing::fixtures::TestTrace;
		use crate::testing::TestResult;

		/// An event with no value records the SHA3-256 hash of its payload, on
		/// the label record that it writes.
		#[test]
		fn an_event_records_the_hash_of_its_payload() -> TestResult {
			let trace = TestTrace::with_payloads();
			trace.event(ALPHA)?.with_payload(b"evidence").emit();
			let expected: [u8; 32] = Sha3_256::digest(b"evidence").into();
			assert_eq!(TestTrace::payloads(&trace, events::ASSERT_LABEL), [Some(expected)]);
			Ok(())
		}
	}

	/// The flag of the trace config gates each internal event.
	#[cfg(feature = "instrument")]
	mod internal {
		use std::borrow::Cow;

		use super::super::InternalEvent;
		use crate::instrumentation::events;
		use crate::testing::fixtures::TestTrace;
		use crate::urn::Urn;

		/// The URN and the label of one record.
		type Entry = (Urn<'static>, Option<Cow<'static, str>>);

		/// The URN and the label of each event that one handler entry records
		/// under a trace whose config sets `enable_internal_detail` to
		/// `detail`.
		fn recorded_entries(detail: bool) -> Vec<Entry> {
			let trace = TestTrace::with_detail(detail);
			let entered = trace.emit_internal_event(InternalEvent::HandlerEnter);
			entered.expect("the trace injects no fault");

			let records = TestTrace::records(&trace, events::HANDLER_ENTER).into_iter();
			records.map(|event| (event.urn, event.label)).collect()
		}

		// An internal event records its URN and its label when the trace config
		// sets the detail flag, and nothing when it clears the flag.
		crate::tb_cases! {
			fn an_internal_event_records_under_the_detail_flag((detail, expected): (bool, Vec<Entry>)) {
				assert_eq!(recorded_entries(detail), expected);
			}
			cases {
				set => (true, vec![(events::HANDLER_ENTER, Some(Cow::Borrowed("handler_enter")))]),
				cleared => (false, vec![]),
			}
		}

		/// The record of an internal event borrows the static label of the
		/// event, so the record copies no label.
		#[test]
		fn the_record_of_an_internal_event_borrows_its_label() {
			let recorded = recorded_entries(true);
			assert!(matches!(recorded.as_slice(), [(_, Some(Cow::Borrowed("handler_enter")))]));
		}

		// The URN of each internal event names that event, and the URN of an
		// event outside the set names none.
		#[cfg(feature = "testing-fdr")]
		crate::tb_cases! {
			fn the_urn_of_an_event_names_it_in_the_internal_set(
				(urn, expected): (Urn<'static>, Option<InternalEvent>)
			) {
				assert_eq!(InternalEvent::of(&urn), expected);
			}
			cases {
				handler_enter => (events::HANDLER_ENTER, Some(InternalEvent::HandlerEnter)),
				handler_exit => (events::HANDLER_EXIT, Some(InternalEvent::HandlerExit)),
				crypto_step => (events::CRYPTO_STEP, Some(InternalEvent::CryptoStep)),
				compress_step => (events::COMPRESS_STEP, Some(InternalEvent::CompressStep)),
				route_step => (events::ROUTE_STEP, Some(InternalEvent::RouteStep)),
				policy_eval => (events::POLICY_EVAL, Some(InternalEvent::PolicyEval)),
				gate_accept_is_outside => (events::GATE_ACCEPT, None),
			}
		}
	}

	/// The sink records that one event takes.
	#[cfg(feature = "instrument")]
	mod records {
		use super::ALPHA;
		use crate::instrumentation::events;
		use crate::testing::fixtures::{TestClock, TestTrace};
		use crate::testing::TestResult;

		/// A dual-write takes one sink record of its own, after the record of
		/// the clock origin, whether or not the build asserts it.
		#[test]
		fn a_dual_write_takes_one_sink_record() -> TestResult {
			let trace = TestTrace::on(&TestClock::manual());
			trace.emit_event_with_evidence(ALPHA, "refused", None)?;
			let urns = TestTrace::drained(&trace, |event| event.urn);
			assert_eq!(urns, [events::TRACE_CLOCK_ORIGIN, ALPHA]);
			Ok(())
		}
	}

	/// Whether a collector instruments, which its build decides.
	mod instrumented {
		use crate::trace::TraceCollector;

		/// A build with `instrument` records the events of a collector.
		#[cfg(feature = "instrument")]
		#[test]
		fn a_collector_reports_whether_it_instruments() {
			assert!(TraceCollector::new().instrumented());
		}

		/// A build without `instrument` records no event of a collector.
		#[cfg(not(feature = "instrument"))]
		#[test]
		fn a_collector_reports_whether_it_instruments() {
			assert!(!TraceCollector::new().instrumented());
		}
	}

	/// The span that an event records.
	#[cfg(feature = "instrument")]
	mod spans {
		use core::time::Duration;

		use super::ALPHA;
		use crate::instrumentation::TbInstrumentationConfig;
		use crate::testing::fixtures::TestTrace;

		/// A span past the `u64` range of nanoseconds records as `u64::MAX`.
		#[test]
		fn a_span_past_u64_nanoseconds_saturates() {
			let config = TbInstrumentationConfig { record_durations: true, ..Default::default() };
			let trace = TestTrace::with_config(config);
			trace.emit_with_timing(ALPHA, "long", Duration::from_secs(u64::MAX));
			assert_eq!(TestTrace::drained(&trace, |event| event.duration_ns), [Some(u64::MAX)]);
		}
	}

	/// The record that an event hands to the log backend.
	#[cfg(all(feature = "instrument", feature = "logging"))]
	mod log_records {
		use core::time::Duration;

		use super::ALPHA;
		use crate::testing::fixtures::{TestClock, TestTrace};
		use crate::testing::TestResult;
		use crate::trace::logging::fixtures::CaptureBackend;
		use crate::trace::{LogFilter, LogLevel, LoggerConfig};

		/// A timed event logs the Unix time of the trace clock in
		/// milliseconds, not the duration it measured.
		#[test]
		fn a_timed_event_logs_the_unix_time_of_the_trace_clock() -> TestResult {
			let backend = CaptureBackend::default();
			let config = LoggerConfig::new(backend.clone(), LogFilter::new(LogLevel::Debug));

			// The clock reads 4,000,000,001 seconds past the epoch.
			let trace = TestTrace::on(&TestClock::past(4_000_000_000));
			let trace = trace.with_logger(config.with_default_level(LogLevel::Informational))?;
			trace.event(ALPHA)?.with_timing(Duration::from_millis(5)).emit();
			assert_eq!(backend.timestamps(), [Some(4_000_000_001_000)]);
			Ok(())
		}
	}

	/// The label that each emit path writes into its record.
	#[cfg(feature = "instrument")]
	mod labels {
		use core::cell::Cell;
		use core::time::Duration;
		use std::borrow::Cow;

		use super::{Emit, ALPHA};
		use crate::instrumentation::{TbEvent, TbInstrumentationConfig};
		use crate::testing::fixtures::TestTrace;
		use crate::testing::TestResult;
		use crate::trace::TraceCollector;

		/// The static label that each emit path writes.
		const LABEL: &str = "refused";

		// The record that a trace keeps of a static label borrows the label on
		// every emit path, so the record copies no label.
		crate::tb_cases! {
			fn the_record_of_a_static_label_borrows_it(emit: Emit) -> TestResult {
				let trace = TraceCollector::new();
				emit(&trace)?;

				let recorded = TestTrace::records(&trace, ALPHA);
				assert!(matches!(recorded.as_slice(), [TbEvent { label: Some(Cow::Borrowed(LABEL)), .. }]));
				Ok(())
			}
			cases {
				emit => |trace| {
					trace.emit(ALPHA, LABEL);
					Ok(())
				},
				emit_with_payload => |trace| {
					trace.emit_with_payload(ALPHA, LABEL, None);
					Ok(())
				},
				emit_with_timing => |trace| {
					trace.emit_with_timing(ALPHA, LABEL, Duration::from_millis(5));
					Ok(())
				},
				emit_with_timestamp => |trace| {
					trace.emit_with_timestamp(ALPHA, LABEL, Duration::from_millis(5));
					Ok(())
				},
				emit_event_with_evidence => |trace| trace.emit_event_with_evidence(ALPHA, LABEL, None),
				emit_event_with_value => |trace| trace.emit_event_with_value(ALPHA, LABEL, 7u32),
				emit_event_with_value_and_evidence => |trace| {
					trace.emit_event_with_value_and_evidence(ALPHA, LABEL, (), None)
				},
				emit_event_with_value_and_rendered_evidence => |trace| {
					trace.emit_event_with_value_and_rendered_evidence(ALPHA, LABEL, (), || Some(b"evidence"))
				},
				emit_event_with_value_and_rendered_label => |trace| {
					trace.emit_event_with_value_and_rendered_label(ALPHA, || LABEL, ())
				},
			}
		}

		// A trace renders the label of an emit when its sink keeps the record,
		// and renders nothing when its sink drops the record.
		crate::tb_cases! {
			fn an_emit_renders_its_label_when_the_sink_keeps_the_record((max_events, rendered): (u32, bool))
				-> TestResult
			{
				let trace = TestTrace::with_config(TbInstrumentationConfig { max_events, ..Default::default() });
				let ran = Cell::new(false);
				let label = || {
					ran.set(true);
					LABEL
				};

				trace.emit_event_with_value_and_rendered_label(ALPHA, label, ())?;
				assert_eq!(ran.get(), rendered);
				Ok(())
			}
			cases {
				kept => (u32::MAX, true),
				dropped => (0, false),
			}
		}
	}

	/// The state that a connection trace shares with the trace it splits from.
	#[cfg(feature = "colony")]
	mod connections {
		use super::ALPHA;
		use crate::trace::TraceCollector;

		#[cfg(any(feature = "instrument", feature = "logging"))]
		use crate::testing::TestResult;

		/// A model installed after the split injects on the connection trace.
		#[cfg(feature = "testing-fault")]
		#[test]
		fn a_connection_trace_injects_the_faults_of_its_parent() {
			use super::closed;
			use crate::testing::fdr::FaultModel;
			use crate::TightBeamError;

			let parent = TraceCollector::new();
			let connections = parent.connections();
			let model = FaultModel::default().with_event_fault(ALPHA, closed, crate::bps!(10000));
			let _faulted = parent.with_fault_model(model);

			assert!(matches!(connections.event(ALPHA), Err(TightBeamError::ChannelClosed)));
		}

		/// A connection trace logs its events through the logger of its parent.
		#[cfg(feature = "logging")]
		#[test]
		fn a_connection_trace_logs_through_the_logger_of_its_parent() -> TestResult {
			use crate::trace::logging::fixtures::CaptureBackend;
			use crate::trace::{LogFilter, LogLevel, LoggerConfig};

			let backend = CaptureBackend::default();
			let filter = LogFilter::new(LogLevel::Debug);
			let config = LoggerConfig::new(backend.clone(), filter).with_default_level(LogLevel::Informational);
			let parent = TraceCollector::new().with_logger(config)?;

			parent.connections().event(ALPHA)?.emit();

			assert_eq!(backend.records(), [(LogLevel::Informational, ALPHA.to_string(), None)]);
			Ok(())
		}

		/// A connection trace records into the sink its parent's sink names.
		#[cfg(feature = "instrument")]
		#[test]
		fn a_connection_trace_records_into_the_sink_its_parent_names() -> TestResult {
			use std::sync::Arc;

			use crate::instrumentation::{BoundedMemorySink, EventSink, TbEvent};
			use crate::trace::TraceConfig;

			/// A sink that forwards each event to a shared destination.
			///
			/// The house sink keeps its events in a buffer of its own, so a
			/// test of a sink that names its destination as the sibling holds
			/// this double.
			struct Forwarding(Arc<BoundedMemorySink>);

			impl EventSink for Forwarding {
				fn emit(&self, event: TbEvent) {
					self.0.emit(event);
				}

				fn drain(&self) -> Vec<TbEvent> {
					Vec::new()
				}

				fn overflowed(&self) -> bool {
					self.0.overflowed()
				}

				fn sibling(&self) -> Option<Arc<dyn EventSink>> {
					Some(Arc::clone(&self.0) as Arc<dyn EventSink>)
				}
			}

			let destination = Arc::new(BoundedMemorySink::default());
			let config = TraceConfig::default().with_sink(Forwarding(Arc::clone(&destination)));
			let parent = TraceCollector::from(config);

			parent.connections().emit_event(ALPHA)?;

			let forwarded = destination.drain().into_iter().filter(|event| event.urn == ALPHA).count();
			assert_eq!(forwarded, 1);
			Ok(())
		}
	}

	/// The exchanges that a client records, and the response that a trace
	/// reads from them.
	mod exchanges {
		use crate::testing::fixtures::TestTrace;
		use crate::testing::TestFrame;
		use crate::trace::{ConsumedTrace, Exchange, Presence, TraceCollector};
		use crate::Frame;

		/// The request and the response of one exchange, as distinct frames.
		fn frames() -> (Frame, Frame) {
			(TestFrame::v0(None, Some("request")), TestFrame::v0(None, Some("response")))
		}

		/// The exchange in which `response` answered `request`.
		fn answered(request: &Frame, response: &Frame) -> Exchange {
			Exchange::Accepted { request: request.clone(), response: Some(Box::new(response.clone())) }
		}

		/// The trace of a run whose client recorded `exchanges` in order.
		fn traced(exchanges: Vec<Exchange>) -> ConsumedTrace {
			let collector = TraceCollector::new();
			exchanges.into_iter().for_each(|exchange| collector.record_exchange(exchange));
			TestTrace::drained_from(&collector)
		}

		/// An accepted exchange records its request and its response.
		#[test]
		fn an_accepted_exchange_records_its_request_and_its_response() {
			let (request, response) = frames();
			let trace = traced(vec![answered(&request, &response)]);
			assert_eq!((trace.accepted_frame(), trace.response()), (Some(&request), Some(&response)));
		}

		/// A rejected exchange records its request as the rejected frame alone.
		#[test]
		fn a_rejected_exchange_records_its_request() {
			let (request, _) = frames();
			let trace = traced(vec![Exchange::Rejected { request: request.clone() }]);
			assert_eq!((trace.rejected_frame(), trace.accepted_frame()), (Some(&request), None));
		}

		/// The response of a run is the first response that arrived.
		#[test]
		fn the_response_of_a_run_is_the_first_that_arrived() {
			let (request, response) = frames();
			let trace = traced(vec![answered(&request, &response), answered(&request, &request)]);
			assert_eq!(trace.response(), Some(&response));
		}

		/// A trace that already holds a response keeps it over the response of
		/// the collector it drains.
		#[test]
		fn a_trace_keeps_its_own_response_over_a_drained_one() {
			let (request, response) = frames();
			let collector = TraceCollector::new();
			collector.record_exchange(answered(&request, &request));

			let mut trace = ConsumedTrace::new();
			trace.record_accepted(response.clone(), Some(response.clone()));
			trace.populate_from_collector(&collector);
			assert_eq!(trace.response(), Some(&response));
		}

		// A run reports whether a response arrived from the exchanges that its
		// client recorded.
		crate::tb_cases! {
			fn a_run_reports_the_presence_of_its_response((exchanges, presence): (Vec<Exchange>, Option<Presence>)) {
				let trace = traced(exchanges);
				let reported = trace.response_presence();
				assert_eq!(reported, presence);
			}

			cases {
				with_no_exchange => (Vec::new(), None),
				after_a_refused_request => (vec![Exchange::Rejected { request: frames().0 }], Some(Presence::Absent)),
			}
		}
	}
}
