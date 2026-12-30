use std::path::{Component, Path, PathBuf};
#[cfg(test)]
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::pool::{self, Admission, Reservations, Submitter};
use super::{Shared, lock_state};
use crate::grants::Scope;

mod sample;
mod sweep;
#[cfg(test)]
pub(in crate::server) mod testing;

pub(super) use sweep::prune_tokenless;
#[cfg(test)]
pub(super) use sweep::prune_tokenless_with;

const LOOKUP_WORKERS: usize = 4;
pub(super) const CHECK_TIMEOUT: Duration = Duration::from_secs(1);

type Lookup = Box<dyn FnOnce() + Send>;

#[derive(Debug)]
struct Observation {
    scope: Scope,
    deadline: Instant,
    result: Mutex<Option<Result<(), CheckFailure>>>,
    ready: Condvar,
}

impl Observation {
    fn complete(&self, result: Result<(), CheckFailure>, release: impl FnOnce()) {
        let mut slot = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(result);
        // Keep the reservation while publication waits for an existing reader.
        release();
        drop(slot);
        self.ready.notify_all();
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum CheckFailure {
    Missing,
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct TerminalEvidence {
    valid_until: Instant,
}

impl TerminalEvidence {
    pub(super) fn valid_at(self, now: Instant) -> bool {
        now < self.valid_until
    }

    #[cfg(test)]
    pub(super) const fn deadline(self) -> Instant {
        self.valid_until
    }
}

/// A terminal scope is live while its pinned instance is: an `fstat` of the
/// descriptor the scope holds. The submitted path is never looked up again, so
/// a later terminal at the same path cannot keep a closed terminal's grants.
fn sample_terminal(scope: &Scope) -> Result<(), CheckFailure> {
    match scope {
        Scope::Tty { instance, .. } if instance.is_live() => Ok(()),
        _ => Err(CheckFailure::Missing),
    }
}

#[derive(Clone, Debug)]
pub(super) struct LookupPool {
    workers: Submitter<Lookup>,
    pending: Reservations<ScopeKey, Observation>,
    timeout: Duration,
    #[cfg(test)]
    calls: Option<mpsc::Sender<testing::LookupCall>>,
    #[cfg(test)]
    samples: Option<testing::SampleGate>,
}

impl LookupPool {
    pub(super) fn start() -> Self {
        Self {
            workers: pool::spawn(LOOKUP_WORKERS, LOOKUP_WORKERS, |work: Lookup| work()),
            pending: Reservations::new(LOOKUP_WORKERS),
            timeout: CHECK_TIMEOUT,
            #[cfg(test)]
            calls: None,
            #[cfg(test)]
            samples: None,
        }
    }

    fn observe(
        &self,
        shared: &Shared,
        scope: &Scope,
        deadline: Instant,
    ) -> Option<Arc<Observation>> {
        let Scope::Tty { tty, .. } = scope else {
            return None;
        };
        let key = ScopeKey::Terminal(terminal_key(tty));
        let reservation = match self.pending.reserve(key, || Observation {
            scope: scope.clone(),
            deadline,
            result: Mutex::new(None),
            ready: Condvar::new(),
        }) {
            Admission::New(reservation) => reservation,
            // Aliases share capacity. Only the exact submitted scope can
            // use the pending result.
            Admission::Pending(active) => return (active.scope == *scope).then_some(active),
            Admission::Full => return None,
        };
        let observation = Arc::clone(&reservation.value);
        let worker_observation = Arc::clone(&observation);
        let shared = Arc::clone(shared);
        #[cfg(test)]
        let calls = self.calls.clone();
        #[cfg(test)]
        let samples = self.samples.clone();
        let work: Lookup = Box::new(move || {
            let result = sample::observe(
                &shared,
                &worker_observation.scope,
                deadline,
                || {
                    #[cfg(test)]
                    testing::before_sample(calls.as_ref(), &worker_observation.scope);
                    #[cfg(test)]
                    if let Some(failure) = samples.as_ref().and_then(|gate| gate.failure) {
                        return Err(failure);
                    }
                    sample_terminal(&worker_observation.scope)
                },
                |result, timely| {
                    #[cfg(test)]
                    testing::after_sample(samples.as_ref(), result, timely);
                    #[cfg(not(test))]
                    let _ = (result, timely);
                },
            );
            worker_observation.complete(result, || drop(reservation));
        });
        if let Err(rejected) = self.workers.try_submit(work) {
            drop(rejected);
            observation.complete(Err(CheckFailure::Unavailable), || {});
            return None;
        }
        Some(observation)
    }

    pub(super) fn check(
        &self,
        shared: &Shared,
        scope: &Scope,
        not_after: Instant,
        live: impl Fn() -> bool,
    ) -> Result<TerminalEvidence, CheckFailure> {
        let deadline = not_after.min(self.deadline().ok_or(CheckFailure::Unavailable)?);
        let observation = self.observe(shared, scope, deadline);
        #[cfg(test)]
        testing::reserved(observation.is_some());
        let observation = observation.ok_or(CheckFailure::Unavailable)?;
        let deadline = deadline.min(observation.deadline);
        let mut result = observation
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || !live() {
                return Err(CheckFailure::Unavailable);
            }
            if let Some(result) = *result {
                return result.map(|()| TerminalEvidence {
                    valid_until: deadline,
                });
            }
            // A selected hardware job can be cancelled while the syscall is parked.
            result = observation
                .ready
                .wait_timeout(result, remaining.min(Duration::from_millis(25)))
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    fn deadline(&self) -> Option<Instant> {
        Instant::now().checked_add(self.timeout)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum ScopeKey {
    Terminal(PathBuf),
    Omp { pid: u32, start: u64 },
}

impl ScopeKey {
    pub(super) fn of(scope: &Scope) -> Option<Self> {
        match scope {
            Scope::Session(_) => None,
            Scope::Tty { tty, .. } => Some(Self::Terminal(terminal_key(tty))),
            Scope::Omp { pid, start } => Some(Self::Omp {
                pid: *pid,
                start: *start,
            }),
        }
    }
}

fn terminal_key(tty: &str) -> PathBuf {
    // A preceding symlink can change the directory that `..` resolves from.
    Path::new(tty)
        .components()
        .filter(|part| *part != Component::CurDir)
        .collect()
}

pub(super) fn check_reply(
    shared: &Shared,
    scope: &Scope,
) -> Result<TerminalEvidence, CheckFailure> {
    let lookups = lock_state(&shared.0)
        .reply_lookups
        .clone()
        .ok_or(CheckFailure::Unavailable)?;
    let deadline = lookups.deadline().ok_or(CheckFailure::Unavailable)?;
    lookups.check(shared, scope, deadline, || true)
}
