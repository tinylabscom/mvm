//! Cooperative cancellation for work that must tear itself down in order.
//!
//! A signal handler that cleans up beside the thread still creating things
//! cannot know what that thread has made or will make next. So the thread takes
//! an [`Owner`] for the span of such work, a signal only [`request`]s
//! cancellation, and the thread observes it at its own stage boundaries with
//! [`check`] and performs the one teardown itself. Past the point where the work
//! is committed it stops asking and finishes its records.
//!
//! Nothing here ends the process. Whoever requests decides how long to wait for
//! the owners with [`wait_released`]. Code that runs with no request, library
//! callers included, behaves as if this module were absent.

use std::cell::RefCell;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// Every owner alive in the process, and the last signal delivered to it.
struct Registry {
    owners: Vec<Weak<Flag>>,
    delivered: i32,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    owners: Vec::new(),
    delivered: 0,
});

/// The signal asked of one owned piece of work, shared with its helpers.
type Flag = Arc<AtomicI32>;

thread_local! {
    static CURRENT: RefCell<Option<Flag>> = const { RefCell::new(None) };
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

/// The current thread is doing work it will tear down itself if asked.
#[must_use = "the work stops being cancellable as soon as this is dropped"]
pub struct Owner {
    _live: Arc<Flag>,
    previous: Option<Flag>,
    /// Tied to its thread: the thread-local it restores is that thread's.
    _same_thread: std::marker::PhantomData<*const ()>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        // Out of order, the thread keeps whatever a later guard installed.
        let ours = CURRENT.with_borrow(|now| {
            now.as_ref()
                .is_some_and(|now| Arc::ptr_eq(now, &*self._live))
        });
        if ours {
            CURRENT.set(self.previous.take());
        }
    }
}

/// The work was cancelled by `signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("interrupted by signal {signal}")]
pub struct Cancelled {
    pub signal: i32,
}

/// Own the current thread's work until the guard drops. Nested guards share one
/// request. A signal already delivered to the process applies at once.
pub fn own() -> Owner {
    let mut registry = registry();
    let previous = CURRENT.with_borrow(Clone::clone);
    let flag = previous
        .clone()
        .unwrap_or_else(|| Arc::new(AtomicI32::new(registry.delivered)));
    let live = Arc::new(Arc::clone(&flag));
    registry.owners.retain(|owner| owner.strong_count() > 0);
    registry.owners.push(Arc::downgrade(&live));
    CURRENT.set(Some(flag));
    Owner {
        _live: live,
        previous,
        _same_thread: std::marker::PhantomData,
    }
}

/// What a helper thread of owned work runs first, so that it sees the same
/// request. The helper owns nothing: nobody waits for it.
pub fn inherit() -> impl FnOnce() + Send + 'static {
    let flag = CURRENT.with_borrow(Clone::clone);
    move || CURRENT.set(flag)
}

/// Deliver `signal`: ask every owner to cancel, and have any later one start
/// cancelled. `false` if there is none, so the caller has nobody to wait for.
pub fn request(signal: i32) -> bool {
    let mut registry = registry();
    registry.delivered = signal;
    let owners: Vec<_> = registry.owners.iter().filter_map(Weak::upgrade).collect();
    for owner in &owners {
        owner.store(signal, Ordering::SeqCst);
    }
    !owners.is_empty()
}

/// A way to cancel only the current thread's owned work, usable from any
/// thread, for a test injecting a signal at a stage boundary. Does nothing
/// without an owner.
#[cfg(any(test, feature = "test-support"))]
pub fn requester() -> impl Fn(i32) + Send + 'static {
    let flag = CURRENT.with_borrow(Clone::clone);
    move |signal| {
        if let Some(flag) = &flag {
            flag.store(signal, Ordering::SeqCst);
        }
    }
}

/// The signal the current thread's work was asked to cancel for.
#[must_use]
pub fn requested() -> Option<i32> {
    CURRENT
        .with_borrow(|flag| flag.as_ref().map(|flag| flag.load(Ordering::SeqCst)))
        .filter(|signal| *signal != 0)
}

/// A stage boundary: refuse to go on once cancellation was requested.
pub fn check() -> Result<(), Cancelled> {
    requested().map_or(Ok(()), |signal| Err(Cancelled { signal }))
}

/// The signal delivered to this process, if any, so it can report it when it
/// exits.
#[must_use]
pub fn delivered() -> Option<i32> {
    Some(registry().delivered).filter(|signal| *signal != 0)
}

/// Wait up to `bound` for every owner to finish. `false` if one has not.
#[must_use]
pub fn wait_released(bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if !registry()
            .owners
            .iter()
            .any(|owner| owner.strong_count() > 0)
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is process-wide; each test holds this and starts from a
    /// clean one, so they hold under plain `cargo test` as under nextest.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn isolated() -> MutexGuard<'static, ()> {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut registry = registry();
        registry.owners.clear();
        registry.delivered = 0;
        guard
    }

    /// Guards dropped out of order leave the thread owning nothing stale.
    #[test]
    fn guards_dropped_out_of_order_restore_a_sane_state() {
        let _serial = isolated();
        let outer = own();
        let inner = own();
        drop(outer);
        drop(inner);
        assert_eq!(requested(), None);
        assert!(check().is_ok());
        let _fresh = own();
        assert!(!wait_released(Duration::ZERO));
    }

    /// [`request`] reaches every owner in the process, and no thread without one.
    #[test]
    fn a_request_reaches_owners_and_nothing_else() {
        let _serial = isolated();
        assert!(!request(2), "nobody to wait for");
        assert_eq!(delivered(), Some(2), "but the signal was still delivered");
        requester()(2);
        assert_eq!(check(), Ok(()), "an unowned thread is never cancelled");

        let owner = own();
        let nested = own();
        assert!(!wait_released(Duration::ZERO));
        let asked = std::thread::spawn(|| (request(15), requested()))
            .join()
            .unwrap();
        assert_eq!(asked, (true, None), "the asking thread owns nothing");
        assert_eq!(check(), Err(Cancelled { signal: 15 }));
        drop(nested);
        assert_eq!(requested(), Some(15), "the outer guard still holds it");
        drop(owner);
        assert_eq!(requested(), None);
        assert!(wait_released(Duration::ZERO));
        assert_eq!(delivered(), Some(15));
        let _late = own();
        assert_eq!(
            requested(),
            Some(15),
            "a signal already taken still applies"
        );
    }
}
