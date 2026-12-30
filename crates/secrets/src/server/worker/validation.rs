use std::time::Instant;

use super::{Job, VALIDATION_LIMIT, VALIDATION_WORKERS, finish_attempt};
use crate::decrypt::{AttemptError, DecryptedHumanFile};
use crate::grants::Scope;
use crate::proto::ErrCode;
use crate::requests::RequestId;
use crate::server::State;
use crate::server::grant_liveness::{CHECK_TIMEOUT, ScopeKey};
use crate::server::pool::Submitter;

mod runner;

pub(super) use runner::{Validators, start_validators};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ticket {
    pub(super) id: RequestId,
    pub(super) generation: u64,
}

#[derive(Debug)]
pub(super) struct CompletedAttempt {
    pub(super) job: Job,
    pub(super) decrypted: Result<DecryptedHumanFile, AttemptError>,
    pub(super) finished: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pool {
    Completion,
    Retry,
}

#[derive(Debug)]
enum Phase {
    Reserved,
    Checking(Box<CompletedAttempt>, Pool),
    Expired(Pool),
}

impl Phase {
    const fn pool(&self) -> Pool {
        match self {
            Self::Reserved => Pool::Completion,
            Self::Checking(_, pool) | Self::Expired(pool) => *pool,
        }
    }
}

#[derive(Debug)]
pub(in crate::server) struct ValidationSlot {
    pub(super) ticket: Ticket,
    key: ScopeKey,
    phase: Phase,
}

impl ValidationSlot {
    pub(super) fn eligible(slots: &[Self], scope: &Scope) -> bool {
        ScopeKey::of(scope).is_none_or(|key| {
            let completions = slots
                .iter()
                .filter(|slot| slot.phase.pool() == Pool::Completion);
            completions.clone().count() < VALIDATION_WORKERS
                && completions
                    .filter(|slot| !matches!(slot.phase, Phase::Expired(_)))
                    .count()
                    < VALIDATION_LIMIT
                && slots.iter().all(|slot| slot.key != key)
        })
    }

    pub(super) fn reserve(ticket: Ticket, scope: &Scope) -> Option<Self> {
        Some(Self {
            ticket,
            key: ScopeKey::of(scope)?,
            phase: Phase::Reserved,
        })
    }
}

pub(super) fn discard_reservation(state: &mut State, ticket: Ticket) {
    state.validation_slots.retain(|slot| {
        slot.ticket != ticket || matches!(slot.phase, Phase::Checking(..) | Phase::Expired(_))
    });
}

pub(super) fn finish_or_defer(
    state: &mut State,
    validators: &Validators,
    mut attempt: CompletedAttempt,
) {
    let ticket = attempt.job.ticket();
    let retry = attempt
        .decrypted
        .as_ref()
        .is_err_and(|error| super::attempt::retry_allowed(error.retry, &attempt.job.scope));
    if attempt.job.scope.registration().is_none()
        && (attempt.decrypted.is_ok() || retry)
        && attempt.job.live_in(state)
    {
        if let Some(deadline) = attempt.finished.checked_add(CHECK_TIMEOUT) {
            attempt.job.deadline = attempt.job.deadline.min(deadline);
        }
        let (pool, sender, capacity, error) = if retry {
            let error = attempt
                .decrypted
                .as_ref()
                .err()
                .map_or(ErrCode::Internal, |error| error.code);
            (
                Pool::Retry,
                &validators.retries,
                runner::RETRY_WORKERS,
                error,
            )
        } else {
            (
                Pool::Completion,
                &validators.completions,
                VALIDATION_WORKERS,
                ErrCode::Internal,
            )
        };
        if schedule(state, sender, ticket, attempt, pool, capacity) {
            return;
        }
        state
            .queue
            .fail_attempt(ticket.id, ticket.generation, error);
    } else {
        finish_attempt(
            state,
            attempt.job,
            attempt.decrypted,
            attempt.finished,
            true,
        );
    }
    state.validation_slots.retain(|slot| slot.ticket != ticket);
}

fn schedule(
    state: &mut State,
    sender: &Submitter<Ticket>,
    ticket: Ticket,
    attempt: CompletedAttempt,
    pool: Pool,
    capacity: usize,
) -> bool {
    if state
        .validation_slots
        .iter()
        .filter(|slot| slot.ticket != ticket && slot.phase.pool() == pool)
        .count()
        >= capacity
    {
        return false;
    }
    let Some(slot) = state
        .validation_slots
        .iter_mut()
        .find(|slot| slot.ticket == ticket)
    else {
        return false;
    };
    if sender.try_submit(ticket).is_err() {
        return false;
    }
    slot.phase = Phase::Checking(Box::new(attempt), pool);
    true
}

pub(in crate::server) fn expire_validations(state: &mut State, now: Instant) -> bool {
    let mut changed = false;
    for slot in &mut state.validation_slots {
        let Phase::Checking(attempt, pool) = &slot.phase else {
            continue;
        };
        let Ticket { id, generation } = slot.ticket;
        if state.queue.is_decrypting(id, generation) {
            if now < attempt.job.deadline {
                continue;
            }
            state.queue.timeout(id, now);
        }
        // Drop any plaintext now. Keep the physical reservation and key until
        // the worker returns, since the stat syscall cannot be interrupted here.
        slot.phase = Phase::Expired(*pool);
        changed = true;
    }
    changed
}
