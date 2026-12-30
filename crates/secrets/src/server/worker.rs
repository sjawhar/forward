use std::sync::Arc;
#[cfg(test)]
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::grant_liveness::LookupPool;
use super::{Shared, State, lock_state, wait_state};
use crate::decrypt::{Decryptor, HardwareGroup, Launch};
use crate::grants::Scope;
use crate::requests::RequestId;
use crate::secret::SecretName;
use crate::store::HumanStore;

mod attempt;
mod permit;
mod validation;

use attempt::finish_attempt;
use validation::{
    CompletedAttempt, Ticket, Validators, discard_reservation, finish_or_defer, start_validators,
};
pub(super) use validation::{ValidationSlot, expire_validations};

const VALIDATION_LIMIT: usize = super::CONNECTION_WORKERS;
const VALIDATION_WORKERS: usize = 2 * VALIDATION_LIMIT;

#[derive(Debug)]
struct Job {
    id: RequestId,
    scope: Scope,
    key: SecretName,
    generation: u64,
    attempt: u32,
    lock_epoch: u64,
    deadline: Instant,
    store: HumanStore,
    decryptor: Decryptor,
    /// Caller-requested grant lifetime, carried from the enqueued request.
    requested_ttl: Option<u64>,
}

/// The lifetime a freshly created grant receives: `requested` clamped to
/// `max_requested_grant`, or `max_grant` -- today's unconditional default --
/// when the caller asked for nothing. Pure and reused nowhere else, so it is
/// unit-tested directly instead of only through a running daemon.
fn effective_grant_ttl(
    requested: Option<u64>,
    max_grant: Duration,
    max_requested_grant: Duration,
) -> Duration {
    requested.map_or(max_grant, |secs| {
        Duration::from_secs(secs).min(max_requested_grant)
    })
}

impl Job {
    const fn ticket(&self) -> Ticket {
        Ticket {
            id: self.id,
            generation: self.generation,
        }
    }

    fn live_in(&self, state: &State) -> bool {
        !state.stopping
            && state.lock_epoch == self.lock_epoch
            && state.queue.is_decrypting(self.id, self.generation)
            && Instant::now() < self.deadline
            && state.origin_live(self.scope.registration())
    }

    fn track_group(&self, shared: &Shared, group: HardwareGroup) -> bool {
        let mut state = lock_state(&shared.0);
        if !self.live_in(&state) {
            return false;
        }
        let previous = state.hardware_group.replace(group);
        drop(state);
        drop(previous);
        true
    }
}

fn acquire_job(shared: &Shared) -> Option<Job> {
    let (mutex, condvar) = &**shared;
    let mut state = lock_state(mutex);
    loop {
        if state.stopping {
            return None;
        }
        let now = Instant::now();
        state.grants.revoke_expired(now);
        state.queue.prune(now);
        state.receipts.sweep(now);
        state.capability_grants.sweep(now);
        if let Some(id) = state.queue.next_ready_for(now, |scope| {
            ValidationSlot::eligible(&state.validation_slots, scope)
        }) && let Some((scope, key, requested_ttl)) = state.queue.describe(id)
            && let Some(deadline) = state.queue.deadline_for(id)
            && let Some(generation) = state.queue.mark_decrypting(id, now)
        {
            if let Some(slot) = ValidationSlot::reserve(Ticket { id, generation }, &scope) {
                state.validation_slots.push(slot);
            }
            return Some(Job {
                id,
                scope,
                key,
                generation,
                deadline,
                attempt: state.queue.attempt_number(id).unwrap_or(1),
                lock_epoch: state.lock_epoch,
                store: state.store.clone(),
                decryptor: state.decryptor.clone(),
                requested_ttl,
            });
        }
        state = wait_state(condvar, state, Duration::from_millis(100));
    }
}

pub(super) fn start(shared: &Shared) {
    let validators = start_validators(shared);
    let hardware = Arc::clone(shared);
    thread::spawn(move || worker(&hardware, &validators, &LookupPool::start()));
}

fn worker(shared: &Shared, validators: &Validators, terminal_lookups: &LookupPool) {
    while let Some(job) = acquire_job(shared) {
        let start = Instant::now();
        let preflight = job.preflight(shared, terminal_lookups);
        let mut launch = Launch {
            deadline: job.deadline,
            permitted: &|kind| job.permit(shared, terminal_lookups, preflight?, kind),
            cancelled: &|| !job.live(shared),
            track_group: Some(&|group| job.track_group(shared, group)),
            on_started: &mut |_, _| {},
            last_cleanup: None,
        };
        let decrypted = preflight.and_then(|_| {
            job.decryptor
                .decrypt_attempt(&job.store, &job.key, &mut launch)
        });
        let cleanup = launch.last_cleanup;
        let finished = Instant::now();
        let result = decrypted
            .as_ref()
            .map_or_else(|error| error.label, |_| "ok");
        let request_id = job.id;
        let attempt = job.attempt;
        tracing::info!(
            request_id = ?request_id,
            attempt,
            result = %result,
            duration_ms = u64::try_from(finished.duration_since(start).as_millis()).unwrap_or(u64::MAX),
            "decrypt attempt"
        );
        finish_hardware(
            shared,
            validators,
            CompletedAttempt {
                job,
                decrypted,
                finished,
            },
            cleanup,
        );
        #[cfg(test)]
        crate::decrypt::observation::note(crate::decrypt::observation::Point::AttemptFinished);
    }
}

fn finish_hardware(
    shared: &Shared,
    validators: &Validators,
    attempt: CompletedAttempt,
    cleanup: Option<Instant>,
) {
    let (mutex, wake) = &**shared;
    let ticket = attempt.job.ticket();
    let group = {
        let mut state = lock_state(mutex);
        if !state.queue.owns_hardware(ticket.id, ticket.generation) {
            discard_reservation(&mut state, ticket);
            return;
        }
        state.hardware_group.take()
    };
    #[cfg(test)]
    if group.is_some() {
        use hardware_tests::post_attempt::{self, Checkpoint};
        post_attempt::observe(shared, Checkpoint::TrackingClose);
    }
    // Shutdown cannot observe idle while this attempt still owns the tracker.
    drop(group);
    let mut state = lock_state(mutex);
    if state
        .queue
        .release_hardware(ticket.id, ticket.generation, cleanup)
        && state.queue.is_decrypting(ticket.id, ticket.generation)
    {
        finish_or_defer(&mut state, validators, attempt);
    } else {
        discard_reservation(&mut state, ticket);
    }
    drop(state);
    wake.notify_all();
}

#[cfg(test)]
mod hardware_tests;
#[cfg(test)]
mod tests;
