use super::{
    Completion, ErrCode, Instant, PendingRequest, Queue, RequestId, RequestState, Scope, SecretName,
};
use crate::capability::CAPABILITY_KEY_PREFIX;

impl Queue {
    /// Add a request, coalescing an identical pending one.
    pub fn enqueue(
        &mut self,
        scope: Scope,
        key: SecretName,
        now: Instant,
        requested_ttl: Option<u64>,
    ) -> Result<RequestId, ErrCode> {
        now.checked_add(self.limits.ttl).ok_or(ErrCode::Internal)?;
        let capability = key.as_str().starts_with(CAPABILITY_KEY_PREFIX);
        if !capability
            && let Some(existing) = self.requests.iter().find(|request| {
                request.scope == scope
                    && request.key == key
                    && matches!(
                        request.state,
                        RequestState::Pending | RequestState::Decrypting
                    )
            })
        {
            return Ok(existing.id);
        }
        let active = self
            .requests
            .iter()
            .filter(|request| {
                request.scope == scope
                    && (!capability || request.key.as_str().starts_with(CAPABILITY_KEY_PREFIX))
                    && matches!(
                        request.state,
                        RequestState::Pending | RequestState::Decrypting
                    )
            })
            .count();
        let limit = if capability {
            1
        } else {
            self.limits.max_pending_per_scope
        };
        if active >= limit {
            return Err(ErrCode::TooManyPending);
        }
        let id = RequestId(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(ErrCode::Internal)?;
        self.requests.push(PendingRequest {
            id,
            completion: Completion::default(),
            last_failure: None,
            scope,
            key,
            state: RequestState::Pending,
            generation: 0,
            attempts: 0,
            retried_at: None,
            created: now,
            requested_ttl,
        });
        Ok(id)
    }
}
