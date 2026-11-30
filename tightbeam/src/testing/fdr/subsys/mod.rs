//! The subsystems of FDR exploration, one per module.
//!
//! - [`cache`]: the memoization cache of the set computations of the refinement checker.
//! - [`engine`]: [`FdrExplorer`], which runs the checks through the other subsystems.
//! - [`exploration`]: the walk of each seed through the state space.
//! - [`export`]: the CSPM export of a process for FDR4.
//! - [`extensions`]: the FDR analysis of a consumed trace.
//! - `recorder` (feature `instrument`): the exploration events of a trace.
//! - [`refinement`]: trace, failures, and divergence refinement.
//! - `schedule` (feature `testing-fault`): the process that a scheduler constraint lets a process run.
//! - `timing` (feature `testing-timing`): the timing checks of exploration.

pub mod cache;
pub mod engine;
pub mod exploration;
pub mod export;
pub mod extensions;
pub mod refinement;

#[cfg(feature = "instrument")]
mod recorder;
#[cfg(feature = "testing-fault")]
mod schedule;

#[cfg(feature = "testing-timing")]
pub mod timing;

pub use cache::DefaultCache;
pub use engine::{DefaultFdrExplorer, FdrExplorer};
pub use exploration::DefaultExplorationEngine;
pub(crate) use exploration::ReachedFreedom;
pub use export::*;
pub use extensions::*;
pub use refinement::DefaultRefinementChecker;
