//! The sequence and the sink of one trace, which the house checker reads as a
//! model.
//!
//! The model is the state graph of one [`TraceCollector`] on a
//! [`BoundedMemorySink`] of two events, or on a sink that forwards each event
//! and retains none, which two emitters write to and one drainer reads:
//!
//! - From each state it reaches, a search calls each step.
//! - An emitter builds its next event in one step, and hands it to the sink in
//!   a later step, as the collector builds an event before its push. Each
//!   emitter writes two events.
//! - The drainer reads the trace once, as a scenario does at its end, and the
//!   drain ends the path.
//!
//! These properties hold at each drain:
//!
//! - The drained events come in sequence order.
//! - The sink keeps the oldest events: each event it keeps precedes its overflow warning.
//! - The drain holds at most one overflow warning, and at most one event past the bound.
//! - A trace that reads as complete holds every sequence number that the collector took, once each.
//!
//! The control numbers each event as it builds it, apart from its push, and the
//! check finds the drain whose events come out of order.
//!
//! [`BoundedMemorySink`]: tightbeam::instrumentation::BoundedMemorySink

use tightbeam::instrumentation::{events, EventSink, TbEvent, TbInstrumentationConfig};
use tightbeam::tb_cases;
use tightbeam::testing::fdr::{Graph, Model};
use tightbeam::trace::{no_evidence, ConsumedTrace, PendingEvent, TraceCollector, TraceConfig};

/// The bound of the sink.
const MAX_EVENTS: u32 = 2;

/// The count of the emitters.
const EMITTERS: usize = 2;

/// The events each emitter writes.
const EVENTS_EACH: u8 = 2;

/// The most states that the search finds before it fails.
const MAX_STATES: usize = 10_000;

/// One step of an emitter or the drainer.
#[derive(Debug, Clone, Copy)]
enum Step {
	/// The emitter builds its next event.
	Build(usize),
	/// The emitter hands the event it built to the sink.
	Push(usize),
	/// The drainer reads the trace.
	Drain,
}

/// When an event takes its sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Numbering {
	/// At its push, under the lock of the push, as the collector numbers it.
	AtPush,
	/// At its build, apart from its push.
	AtBuild,
}

/// The sink of the collector of one model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkKind {
	/// The bounded buffer of [`MAX_EVENTS`] events.
	Bounded,
	/// A sink that forwards each event and retains none.
	Forwarding,
}

/// A sink that forwards each event elsewhere and retains none, so its drain
/// is empty and it never overflows.
struct Forwarding;

impl EventSink for Forwarding {
	fn emit(&self, _event: TbEvent) {}

	fn drain(&self) -> Vec<TbEvent> {
		Vec::new()
	}

	fn overflowed(&self) -> bool {
		false
	}
}

/// The event that an emitter built and has not handed to the sink.
#[derive(Debug)]
enum Waiting {
	/// The sink refused the event, so the emitter hands nothing to it.
	Refused,
	/// The event takes its number at its push.
	Pending(PendingEvent),
	/// The event took its number at its build.
	Numbered(TbEvent),
}

/// One emitter: the events it built, and the event that waits for its push.
#[derive(Debug, Default)]
struct Emitter {
	built: u8,
	waiting: Option<Waiting>,
}

/// What one drain read: the sequence number of each event in order, the
/// numbers of its overflow warnings, the count of the numbers the collector
/// took, and whether the trace reads as complete.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Drained {
	seqs: Vec<u64>,
	warnings: Vec<u64>,
	sequenced: u64,
	complete: bool,
}

impl Drained {
	/// Whether the events come in sequence order.
	fn in_order(&self) -> bool {
		self.seqs.is_sorted()
	}

	/// Whether each event that the sink kept precedes its first overflow
	/// warning.
	fn keeps_the_oldest(&self) -> bool {
		let Some(&warning) = self.warnings.iter().min() else {
			return true;
		};

		self.seqs.iter().all(|&seq| seq <= warning)
	}

	/// Whether the drain holds every sequence number that the collector took,
	/// once each, from zero.
	fn whole(&self) -> bool {
		let expected: Vec<u64> = (0..self.sequenced).collect();
		let mut held = self.seqs.clone();
		held.sort_unstable();
		held == expected
	}
}

/// What a state holds of the event that waits for its push.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum WaitingFact {
	Refused,
	Pending,
	Numbered(u64),
}

/// What one state holds: what each emitter built, which events wait, the
/// emitters in the order of their builds, each with whether the sink took it,
/// and of their pushes, and the drain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Snapshot {
	built: Vec<u8>,
	waiting: Vec<Option<WaitingFact>>,
	builds: Vec<(usize, bool)>,
	pushes: Vec<usize>,
	drained: Option<Drained>,
}

impl Snapshot {
	/// Whether an emitter that built before another pushed after it.
	fn crossed(&self) -> bool {
		let kept = self.builds.iter().filter(|(_, kept)| *kept).map(|(emitter, _)| emitter);
		self.pushes.iter().zip(kept).any(|(pushed, built)| pushed != built)
	}
}

/// One collector, its emitters, and its drain.
struct TraceModel {
	numbering: Numbering,
	collector: TraceCollector,
	emitters: Vec<Emitter>,
	builds: Vec<(usize, bool)>,
	pushes: Vec<usize>,
	drained: Option<Drained>,
}

impl TraceModel {
	/// A collector on a sink of `kind` whose events take their numbers by
	/// `numbering`.
	fn fresh(numbering: Numbering, kind: SinkKind) -> Self {
		let config = TbInstrumentationConfig { max_events: MAX_EVENTS, ..Default::default() };
		let config = match kind {
			SinkKind::Bounded => TraceConfig::with_instrumentation(config),
			SinkKind::Forwarding => TraceConfig::with_instrumentation(config).with_sink(Forwarding),
		};

		let collector = TraceCollector::from(config);
		let emitters = (0..EMITTERS).map(|_| Emitter::default()).collect();

		Self {
			numbering,
			collector,
			emitters,
			builds: Vec::new(),
			pushes: Vec::new(),
			drained: None,
		}
	}

	/// The emitter at `index` builds its next event.
	fn build(&mut self, index: usize) {
		let (collector, numbering) = (&self.collector, self.numbering);
		let Some(emitter) = self.emitters.get_mut(index) else {
			return;
		};
		if emitter.waiting.is_some() || emitter.built == EVENTS_EACH {
			return;
		}

		let record = collector.event_record(events::GATE_ACCEPT, || None, no_evidence, None, None, 0);
		let waiting = match (record, numbering) {
			(None, _) => Waiting::Refused,
			(Some(pending), Numbering::AtPush) => Waiting::Pending(pending),
			(Some(pending), Numbering::AtBuild) => Waiting::Numbered(collector.state().sequence.number_apart(pending)),
		};

		let kept = !matches!(waiting, Waiting::Refused);
		self.builds.push((index, kept));

		emitter.waiting = Some(waiting);
		emitter.built += 1;
	}

	/// The emitter at `index` hands the event it built to the sink.
	fn push(&mut self, index: usize) {
		let Some(waiting) = self.emitters.get_mut(index).and_then(|emitter| emitter.waiting.take()) else {
			return;
		};

		match waiting {
			Waiting::Refused => return,
			Waiting::Pending(pending) => self.collector.emit_record(pending),
			Waiting::Numbered(event) => self.collector.state().sink.0.emit(event),
		}

		self.pushes.push(index);
	}

	/// The drainer reads the trace once, as a scenario reads it.
	fn drain(&mut self) {
		if self.drained.is_some() {
			return;
		}

		let sequenced = self.collector.sequenced();
		let mut trace = ConsumedTrace::new();
		trace.populate_from_collector(&self.collector);

		let drained = trace.instrument_events();
		let seqs = drained.iter().map(|event| event.seq).collect();
		let warning = |event: &&TbEvent| event.urn == events::WARN;
		let warnings = drained.iter().filter(warning).map(|event| event.seq).collect();
		let complete = trace.is_complete();

		self.drained = Some(Drained { seqs, warnings, sequenced, complete });
	}
}

impl Model for TraceModel {
	type Step = Step;
	type Reached = Snapshot;
	type Facts = Snapshot;

	fn steps() -> Vec<Step> {
		let builds = (0..EMITTERS).map(Step::Build);
		let pushes = (0..EMITTERS).map(Step::Push);
		builds.chain(pushes).chain([Step::Drain]).collect()
	}

	fn take(&mut self, step: Step) {
		if self.drained.is_some() {
			return;
		}

		match step {
			Step::Build(index) => self.build(index),
			Step::Push(index) => self.push(index),
			Step::Drain => self.drain(),
		}
	}

	fn facts(&self) -> Snapshot {
		let fact = |waiting: &Option<Waiting>| {
			waiting.as_ref().map(|waiting| match waiting {
				Waiting::Refused => WaitingFact::Refused,
				Waiting::Pending(_) => WaitingFact::Pending,
				Waiting::Numbered(event) => WaitingFact::Numbered(event.seq),
			})
		};

		Snapshot {
			built: self.emitters.iter().map(|emitter| emitter.built).collect(),
			waiting: self.emitters.iter().map(|emitter| fact(&emitter.waiting)).collect(),
			builds: self.builds.clone(),
			pushes: self.pushes.clone(),
			drained: self.drained.clone(),
		}
	}

	fn reached(&self) -> Snapshot {
		self.facts()
	}
}

/// The drains of the graph of a trace on a sink of `kind` whose events take
/// their numbers by `numbering`.
fn drains(numbering: Numbering, kind: SinkKind) -> Vec<Drained> {
	let graph = Graph::search(|| TraceModel::fresh(numbering, kind), MAX_STATES);
	graph.states().iter().filter_map(|state| state.drained.clone()).collect()
}

/// The search reaches a drain after an emitter that built first pushed
/// second, which is the hazard of the order property.
#[test]
fn the_trace_model_reaches_a_push_out_of_build_order() {
	let graph = Graph::search(|| TraceModel::fresh(Numbering::AtPush, SinkKind::Bounded), MAX_STATES);
	let crossed = graph.states().iter().any(|state| state.drained.is_some() && state.crossed());
	assert!(crossed);
}

/// Each drain of the trace comes in sequence order.
#[test]
fn the_trace_model_drains_in_sequence_order() {
	let unordered: Vec<Drained> = drains(Numbering::AtPush, SinkKind::Bounded)
		.into_iter()
		.filter(|drain| !drain.in_order())
		.collect();
	assert!(unordered.is_empty(), "{unordered:?}");
}

/// The sink keeps the oldest events, ahead of its overflow warning.
#[test]
fn the_trace_model_keeps_the_oldest_events() {
	let drains = drains(Numbering::AtPush, SinkKind::Bounded);
	let younger: Vec<&Drained> = drains.iter().filter(|drain| !drain.keeps_the_oldest()).collect();
	let warned = drains.iter().any(|drain| !drain.warnings.is_empty());
	assert!(warned);
	assert!(younger.is_empty(), "{younger:?}");
}

/// Each drain holds at most one warning.
#[test]
fn the_trace_model_keeps_one_warning() {
	let warned: Vec<Drained> = drains(Numbering::AtPush, SinkKind::Bounded)
		.into_iter()
		.filter(|drain| drain.warnings.len() > 1)
		.collect();
	assert!(warned.is_empty(), "{warned:?}");
}

/// Each drain holds at most one event past the bound of the sink.
#[test]
fn the_trace_model_keeps_the_bound() {
	let bound = usize::try_from(MAX_EVENTS).expect("the bound fits a usize") + 1;
	let over: Vec<Drained> = drains(Numbering::AtPush, SinkKind::Bounded)
		.into_iter()
		.filter(|drain| drain.seqs.len() > bound)
		.collect();
	assert!(over.is_empty(), "{over:?}");
}

// A trace that reads as complete holds every sequence number once, on a sink
// that keeps the events and on one that forwards them.
tb_cases! {
	fn the_trace_model_reads_as_complete_only_when_whole(kind: SinkKind) {
		let drains = drains(Numbering::AtPush, kind);
		let unsound: Vec<&Drained> = drains.iter().filter(|drain| drain.complete && !drain.whole()).collect();
		let complete = drains.iter().any(|drain| drain.complete);
		let partial = drains.iter().any(|drain| !drain.whole());
		assert_eq!((complete, partial), (true, true));
		assert!(unsound.is_empty(), "{unsound:?}");
	}
	cases {
		on_a_bounded_sink => SinkKind::Bounded,
		on_a_forwarding_sink => SinkKind::Forwarding,
	}
}

/// A trace whose events take their numbers apart from their pushes drains out
/// of sequence order, and its sink keeps a younger event than its warning.
#[test]
fn a_trace_numbered_apart_from_its_pushes_drains_out_of_order() {
	let drains = drains(Numbering::AtBuild, SinkKind::Bounded);
	let unordered = drains.iter().any(|drain| !drain.in_order());
	let younger = drains.iter().any(|drain| !drain.keeps_the_oldest());
	assert_eq!((unordered, younger), (true, true));
}
