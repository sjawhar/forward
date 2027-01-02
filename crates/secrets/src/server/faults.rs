//! Test-only faults injected at the system calls of admission and lease setup.
//!
//! A test shares one [`Plan`] with the thread that runs the admission code.
//! That thread calls [`install`], and the test arms faults through the shared
//! plan, so it can inject them into a running reactor. Each injected failure
//! increments `fired`.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use nix::errno::Errno;

#[derive(Default)]
pub(super) struct Plan {
    /// Every accept fails with this errno while it is nonzero.
    pub(super) accept: AtomicI32,
    /// The next connection pin fails.
    pub(super) pin: AtomicBool,
    /// The next lease watch insertion at this position fails with `ENOSPC`:
    /// 1 is the stream and 2 the owner. Zero injects nothing.
    pub(super) watch: AtomicUsize,
    /// The next reconciliation before a lease acknowledgement fails.
    pub(super) reconcile: AtomicBool,
    /// Every listener watch insertion fails with `ENOSPC` while set.
    pub(super) listener: AtomicBool,
    pub(super) fired: AtomicUsize,
}

impl Plan {
    fn fire<T>(&self, value: T) -> T {
        self.fired.fetch_add(1, Ordering::SeqCst);
        value
    }
}

thread_local! {
    static PLAN: RefCell<Option<Arc<Plan>>> = const { RefCell::new(None) };
}

pub(super) fn install(plan: &Arc<Plan>) {
    PLAN.with(|slot| slot.replace(Some(Arc::clone(plan))));
}

fn with<T>(inject: impl FnOnce(&Plan) -> Option<T>) -> Option<T> {
    PLAN.with(|slot| slot.borrow().as_deref().and_then(inject))
}

pub(super) fn accept() -> Option<Errno> {
    with(|plan| match plan.accept.load(Ordering::SeqCst) {
        0 => None,
        raw => Some(plan.fire(Errno::from_raw(raw))),
    })
}

pub(super) fn pin() -> bool {
    with(|plan| {
        plan.pin
            .swap(false, Ordering::SeqCst)
            .then(|| plan.fire(()))
    })
    .is_some()
}

pub(super) fn lease_watch() -> Option<Errno> {
    with(|plan| {
        let position = plan
            .watch
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |position| {
                position.checked_sub(1)
            })
            .ok()?;
        (position == 1).then(|| plan.fire(Errno::ENOSPC))
    })
}

pub(super) fn reconciliation() -> bool {
    with(|plan| {
        plan.reconcile
            .swap(false, Ordering::SeqCst)
            .then(|| plan.fire(()))
    })
    .is_some()
}

pub(super) fn listener_watch() -> Option<Errno> {
    with(|plan| {
        plan.listener
            .load(Ordering::SeqCst)
            .then(|| plan.fire(Errno::ENOSPC))
    })
}
