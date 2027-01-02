use std::sync::Arc;
use std::time::Instant;

use super::{Phase, Ticket, expire_validations, finish_attempt};
use crate::server::pool::{self, Submitter};
use crate::server::{Shared, lock_state};

pub(super) const RETRY_WORKERS: usize = 4;

pub(in crate::server::worker) struct Validators {
    pub(super) completions: Submitter<Ticket>,
    pub(super) retries: Submitter<Ticket>,
}

pub(in crate::server::worker) fn start_validators(shared: &Shared) -> Validators {
    Validators {
        completions: start_pool(shared, super::VALIDATION_WORKERS),
        retries: start_pool(shared, RETRY_WORKERS),
    }
}

fn start_pool(shared: &Shared, size: usize) -> Submitter<Ticket> {
    let shared = Arc::clone(shared);
    pool::spawn(size, size, move |ticket| run(&shared, ticket))
}

fn run(shared: &Shared, ticket: Ticket) {
    let (mutex, wake) = &**shared;
    let scope = {
        let mut state = lock_state(mutex);
        expire_validations(&mut state, Instant::now());
        state
            .validation_slots
            .iter()
            .find(|slot| slot.ticket == ticket)
            .and_then(|slot| match &slot.phase {
                Phase::Checking(attempt, _) if !state.stopping => Some(attempt.job.scope.clone()),
                _ => None,
            })
    };
    let active = scope.is_some_and(|scope| {
        #[cfg(test)]
        if matches!(scope, crate::grants::Scope::Omp { .. }) {
            use crate::server::worker::hardware_tests::post_attempt::{self, Checkpoint};
            post_attempt::observe(shared, Checkpoint::OmpRead);
        }
        scope.tokenless_active()
    });
    let mut state = lock_state(mutex);
    expire_validations(&mut state, Instant::now());
    if let Some(index) = state
        .validation_slots
        .iter()
        .position(|slot| slot.ticket == ticket)
    {
        let slot = state.validation_slots.swap_remove(index);
        if let Phase::Checking(attempt, _) = slot.phase {
            finish_attempt(
                &mut state,
                attempt.job,
                attempt.decrypted,
                attempt.finished,
                active,
            );
        }
    }
    drop(state);
    wake.notify_all();
}
