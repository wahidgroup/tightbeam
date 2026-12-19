//! The run of a loom model, which the loom models of the crate share.

use std::collections::HashSet;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use loom::thread::JoinHandle;

/// Waits for `handle` and returns the output of its thread.
pub(crate) fn joined<T>(handle: JoinHandle<T>) -> T {
	handle.join().expect("the model thread finishes")
}

/// Runs `model` under each interleaving that loom explores, and returns the
/// outcomes that the runs reach.
///
/// A model asserts its rule inside each run. Its caller compares the
/// outcomes with the set that each order of the threads gives, so the model
/// shows that it reaches each order.
pub(crate) fn outcomes_of<T>(model: impl Fn() -> T + Sync + Send + 'static) -> HashSet<T>
where
	T: Eq + Hash + Send + 'static,
{
	let outcomes = Arc::new(Mutex::new(HashSet::new()));
	let seen = Arc::clone(&outcomes);
	loom::model(move || {
		let outcome = model();
		seen.lock().expect("no model thread panics").insert(outcome);
	});

	let mut reached = outcomes.lock().expect("no model thread panics");
	core::mem::take(&mut *reached)
}
