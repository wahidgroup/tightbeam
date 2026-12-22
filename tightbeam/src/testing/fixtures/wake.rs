//! The wakers of the tests that park a poll and read whether it was woken.

use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Waker};
use std::sync::Arc;
use std::task::Wake;

/// Waker that records delivery, for wake assertions on parked pollers.
#[derive(Default)]
pub struct FlagWake {
	woken: AtomicBool,
}

impl FlagWake {
	/// Create a flag and a waker that sets it when woken.
	pub fn pair() -> (Arc<Self>, Waker) {
		let flag = Arc::new(Self::default());
		let waker = Waker::from(Arc::clone(&flag));
		(flag, waker)
	}

	/// Whether the paired waker has been woken.
	pub fn woken(&self) -> bool {
		self.woken.load(Ordering::SeqCst)
	}

	/// Clears the flag, and answers whether the paired waker has been woken
	/// since the last take.
	pub fn take_wake(&self) -> bool {
		self.woken.swap(false, Ordering::SeqCst)
	}

	/// Create a flag and its waker as one poller that parks on a poll and
	/// reads the flag after a wake.
	pub fn parked() -> Parked {
		let (flag, waker) = Self::pair();
		Parked { flag, waker }
	}
}

impl Wake for FlagWake {
	fn wake(self: Arc<Self>) {
		self.wake_by_ref();
	}

	fn wake_by_ref(self: &Arc<Self>) {
		self.woken.store(true, Ordering::SeqCst);
	}
}

/// A poller that holds a [`FlagWake`] flag and its waker, so one value polls
/// and reports the wake.
pub struct Parked {
	flag: Arc<FlagWake>,
	waker: Waker,
}

impl Parked {
	/// A poll context over the waker of this poller.
	pub fn cx(&self) -> Context<'_> {
		Context::from_waker(&self.waker)
	}

	/// Whether the waker of this poller has been woken.
	pub fn woken(&self) -> bool {
		self.flag.woken()
	}

	/// Clears the flag, and answers whether the waker of this poller has been
	/// woken since the last take, as an executor takes the wake of a task
	/// before it polls the task.
	pub fn take_wake(&self) -> bool {
		self.flag.take_wake()
	}

	/// The waker that this poller holds.
	pub fn waker(&self) -> &Waker {
		&self.waker
	}
}
