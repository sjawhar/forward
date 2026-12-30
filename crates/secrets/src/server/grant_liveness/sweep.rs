use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::{CHECK_TIMEOUT, Lookup, ScopeKey};
use crate::grants::{GrantId, Scope};
use crate::server::pool::{self, Admission, Reservations};
use crate::server::{Shared, lock_state};

const SWEEP_INTERVAL: Duration = Duration::from_millis(100);
const SWEEP_WORKERS: usize = 4;

type CapturedGrants = (Scope, Vec<GrantId>);

fn reconcile(
    queue: &mut VecDeque<ScopeKey>,
    candidates: Vec<CapturedGrants>,
) -> HashMap<ScopeKey, Vec<CapturedGrants>> {
    let queued: HashSet<_> = queue.iter().cloned().collect();
    let mut groups = HashMap::<ScopeKey, Vec<CapturedGrants>>::new();
    for (scope, ids) in candidates {
        let Some(key) = ScopeKey::of(&scope) else {
            continue;
        };
        groups
            .entry(key.clone())
            .or_insert_with(|| {
                if !queued.contains(&key) {
                    queue.push_back(key);
                }
                Vec::new()
            })
            .push((scope, ids));
    }
    queue.retain(|key| groups.contains_key(key));
    groups
}

/// A terminal is confirmed gone when its pinned instance is unlinked; an Oh My
/// Pi scope when its process is gone. Neither looks up the submitted path.
fn confirmed_missing(scope: &Scope) -> bool {
    !scope.tokenless_active()
}

pub(in crate::server) fn prune_tokenless(shared: &Shared) {
    prune_tokenless_with(shared, confirmed_missing, |_| {});
}

fn sample_and_publish(
    shared: &Shared,
    scope: &Scope,
    ids: &[GrantId],
    sample: impl FnOnce(&Scope) -> bool,
) {
    let sampled_from = Instant::now();
    // The budget measures the lookup. Publication can wait for State.
    if sample(scope) && sampled_from.elapsed() < CHECK_TIMEOUT {
        lock_state(&shared.0).grants.revoke_ids(ids);
    }
}

pub(in crate::server) fn prune_tokenless_with(
    shared: &Shared,
    sample: impl Fn(&Scope) -> bool + Clone + Send + 'static,
    mut after_tick: impl FnMut(&Reservations<ScopeKey, ()>),
) {
    let lookups = pool::spawn(SWEEP_WORKERS, SWEEP_WORKERS, |work: Lookup| work());
    let pending = Reservations::new(SWEEP_WORKERS);
    let mut queue = VecDeque::new();
    loop {
        let started = Instant::now();
        let candidates = {
            let state = lock_state(&shared.0);
            if state.stopping {
                return;
            }
            state.grants.tokenless_scopes()
        };
        let mut groups = reconcile(&mut queue, candidates);
        for _ in 0..queue.len() {
            let Some(key) = queue.pop_front() else { break };
            let Some(scopes) = groups.remove(&key) else {
                continue;
            };
            if lock_state(&shared.0).stopping {
                return;
            }
            let reservation = match pending.reserve(key.clone(), || ()) {
                Admission::New(reservation) => reservation,
                Admission::Pending(_) => {
                    queue.push_back(key);
                    continue;
                }
                Admission::Full => {
                    queue.push_front(key);
                    break;
                }
            };
            let shared = Arc::clone(shared);
            let sample = sample.clone();
            let work: Lookup = Box::new(move || {
                for (scope, ids) in scopes {
                    sample_and_publish(&shared, &scope, &ids, &sample);
                }
                drop(reservation);
            });
            match lookups.try_submit(work) {
                Ok(()) => queue.push_back(key),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    queue.push_front(key);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
            }
        }
        after_tick(&pending);
        thread::sleep(sweep_wait(started.elapsed()));
    }
}

const fn sweep_wait(elapsed: Duration) -> Duration {
    SWEEP_INTERVAL.saturating_sub(elapsed)
}

#[cfg(test)]
#[path = "sweep_tests.rs"]
mod sweep_tests;
