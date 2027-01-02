use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{QueueLimits, RequestId, RequestState};
use crate::grants::{GrantId, RegistrationId, Scope};
use crate::proto::ErrCode;
use crate::secret::SecretName;

mod enqueue;

pub(crate) type Completion = Arc<Mutex<Option<Result<GrantId, ErrCode>>>>;

#[derive(Debug)]
pub(super) struct PendingRequest {
    pub(super) completion: Completion,
    pub(super) last_failure: Option<ErrCode>,
    pub(super) id: RequestId,
    pub(super) scope: Scope,
    pub(super) key: SecretName,
    pub(super) state: RequestState,
    pub(super) generation: u64,
    /// Attempts that completed before the request's current queue position.
    pub(super) attempts: u32,
    /// When a failed attempt last sent this request back to the queue. It is
    /// not ready again until the retry delay has passed since then.
    pub(super) retried_at: Option<Instant>,
    pub(super) created: Instant,
    /// Caller-requested lifetime for the grant this request may install.
    /// `None` defers to the daemon's own default backstop.
    pub(super) requested_ttl: Option<u64>,
}

/// The approval queue. Exactly one decrypt may be in flight.
#[derive(Debug)]
pub struct Queue {
    pub(super) requests: Vec<PendingRequest>,
    pub(super) limits: QueueLimits,
    next_id: u64,
    generation: u64,
    inflight: Option<(RequestId, u64)>,
    last_finished: Option<Instant>,
}

impl Queue {
    /// Build an empty queue.
    pub const fn new(limits: QueueLimits) -> Self {
        Self {
            requests: Vec::new(),
            limits,
            next_id: 1,
            generation: 0,
            inflight: None,
            last_finished: None,
        }
    }

    /// The next request eligible to touch the hardware, if any.
    pub fn next_ready(&self, now: Instant) -> Option<RequestId> {
        self.next_ready_for(now, |_| true)
    }

    pub(crate) fn next_ready_for(
        &self,
        now: Instant,
        eligible: impl Fn(&Scope) -> bool,
    ) -> Option<RequestId> {
        if !self.hardware_ready(now) {
            return None;
        }
        let retry_delay = self.retry_delay();
        self.requests
            .iter()
            .find(|request| request.is_ready(retry_delay, now) && eligible(&request.scope))
            .map(|request| request.id)
    }

    /// Mark a request as decrypting, returning its generation.
    pub fn mark_decrypting(&mut self, id: RequestId, now: Instant) -> Option<u64> {
        if !self.hardware_ready(now) {
            return None;
        }
        let retry_delay = self.retry_delay();
        let request = self.requests.iter_mut().find(|request| request.id == id)?;
        if !request.is_ready(retry_delay, now) {
            return None;
        }
        self.generation = self.generation.checked_add(1)?;
        let generation = self.generation;
        request.state = RequestState::Decrypting;
        request.generation = generation;
        self.inflight = Some((id, generation));
        Some(generation)
    }

    pub(crate) fn hardware_ready(&self, now: Instant) -> bool {
        self.inflight.is_none()
            && !self.last_finished.is_some_and(|last| {
                now.checked_duration_since(last)
                    .is_some_and(|elapsed| elapsed < self.limits.cooldown)
            })
    }

    /// The one-based number of a request's decrypt currently in flight.
    pub fn attempt_number(&self, id: RequestId) -> Option<u32> {
        self.requests
            .iter()
            .find(|request| request.id == id && request.state == RequestState::Decrypting)
            .map(|request| request.attempts.saturating_add(1))
    }

    /// Whether this specific decrypt generation remains active.
    pub fn is_decrypting(&self, id: RequestId, generation: u64) -> bool {
        self.requests.iter().any(|request| {
            request.id == id
                && request.generation == generation
                && request.state == RequestState::Decrypting
        })
    }

    pub(crate) fn completion(&self, id: RequestId) -> Option<Completion> {
        self.requests
            .iter()
            .find(|request| request.id == id)
            .map(|request| Arc::clone(&request.completion))
    }

    #[cfg(test)]
    pub(crate) const fn hardware_state(&self) -> (Option<(RequestId, u64)>, Option<Instant>) {
        (self.inflight, self.last_finished)
    }

    pub(crate) const fn hardware_idle(&self) -> bool {
        self.inflight.is_none()
    }

    pub(crate) fn owns_hardware(&self, id: RequestId, generation: u64) -> bool {
        self.inflight == Some((id, generation))
    }

    pub(crate) fn release_hardware(
        &mut self,
        id: RequestId,
        generation: u64,
        finished: Option<Instant>,
    ) -> bool {
        if !self.owns_hardware(id, generation) {
            return false;
        }
        self.inflight = None;
        if let Some(finished) = finished {
            self.last_finished = Some(finished);
        }
        true
    }

    pub(crate) fn grant(&mut self, id: RequestId, generation: u64, grant: GrantId) {
        if let Some(request) = self.requests.iter_mut().find(|request| {
            request.id == id
                && request.generation == generation
                && request.state == RequestState::Decrypting
        }) {
            request.complete(RequestState::Granted, Ok(grant));
        }
    }

    pub(crate) fn fail_attempt(&mut self, id: RequestId, generation: u64, error: ErrCode) {
        if let Some(request) = self.requests.iter_mut().find(|request| {
            request.id == id
                && request.generation == generation
                && request.state == RequestState::Decrypting
        }) {
            request.complete(RequestState::Failed, Err(error));
        }
    }

    pub(crate) fn retire(&mut self, ids: &[RegistrationId]) {
        self.requests.retain_mut(|request| {
            if !request
                .scope
                .registration()
                .is_some_and(|id| ids.contains(&id))
            {
                return true;
            }
            if request.is_pending() || request.state == RequestState::Granted {
                request.complete(RequestState::Denied, Err(ErrCode::Denied));
            }
            false
        });
    }

    #[cfg(test)]
    pub(crate) fn finish(&mut self, id: RequestId, now: Instant) {
        if let Some((_, generation)) = self.inflight {
            self.release_hardware(id, generation, Some(now));
        }
    }

    #[cfg(test)]
    pub(crate) fn complete(&mut self, id: RequestId, generation: u64, now: Instant) -> bool {
        self.release_hardware(id, generation, Some(now));
        let still_current = self.is_decrypting(id, generation);
        if let Some(request) = self.requests.iter_mut().find(|request| request.id == id)
            && still_current
        {
            request.state = RequestState::Granted;
        }
        still_current
    }

    #[cfg(test)]
    pub(crate) fn fail(&mut self, id: RequestId, now: Instant) {
        if let Some((_, generation)) = self.inflight {
            self.release_hardware(id, generation, Some(now));
            self.fail_attempt(id, generation, ErrCode::Internal);
        }
    }
}

impl PendingRequest {
    pub(super) const fn is_pending(&self) -> bool {
        matches!(self.state, RequestState::Pending | RequestState::Decrypting)
    }

    pub(super) fn complete(&mut self, state: RequestState, completion: Result<GrantId, ErrCode>) {
        self.state = state;
        self.last_failure = None;
        *self
            .completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(completion);
    }
}
