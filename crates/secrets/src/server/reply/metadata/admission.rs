use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

const WAITING: u8 = 1;
const ACTIVE: u8 = 2;
const CLOSED: u8 = 4;

#[derive(Default)]
pub(super) struct Admission {
    flags: AtomicU8,
    wait: Mutex<()>,
    changed: Condvar,
}

pub(super) enum Refusal {
    Full,
    Closed,
}

impl Admission {
    pub(super) fn reserve(self: &Arc<Self>) -> Result<Permit, Refusal> {
        self.flags
            .fetch_update(Relaxed, Relaxed, |flags| {
                (flags & (WAITING | CLOSED) == 0).then_some(flags | WAITING)
            })
            .map_err(|flags| {
                if flags & CLOSED == 0 {
                    Refusal::Full
                } else {
                    Refusal::Closed
                }
            })?;
        Ok(Permit {
            admission: Arc::clone(self),
            flag: WAITING,
        })
    }

    pub(super) fn close(&self) {
        self.flags.fetch_or(CLOSED, Relaxed);
    }

    pub(super) fn wait_idle(&self) {
        drop(
            self.changed
                .wait_while(self.wait_guard(), |()| {
                    self.flags.load(Relaxed) & (WAITING | ACTIVE) != 0
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    fn wait_guard(&self) -> MutexGuard<'_, ()> {
        self.wait
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(super) struct Permit {
    admission: Arc<Admission>,
    flag: u8,
}

impl Permit {
    // Keep the waiting slot until the worker takes the job. Closing wins
    // against all jobs that have yet to make this transition.
    pub(super) fn activate(&mut self) -> bool {
        if self
            .admission
            .flags
            .fetch_update(Relaxed, Relaxed, |flags| {
                (flags & CLOSED == 0).then_some((flags & !WAITING) | ACTIVE)
            })
            .is_err()
        {
            return false;
        }
        self.flag = ACTIVE;
        true
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        // Coordinate the transition to idle with a waiter going to sleep.
        let _guard = self.admission.wait_guard();
        self.admission.flags.fetch_and(!self.flag, Relaxed);
        self.admission.changed.notify_all();
    }
}
