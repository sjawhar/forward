use std::time::Instant;

use super::{Job, effective_grant_ttl};
use crate::audit::sanitize_audit_value;
use crate::decrypt::{AttemptError, DecryptedHumanFile, RetryKind};
use crate::grants::{GrantOrigin, Scope};
use crate::server::State;

pub(super) const fn retry_allowed(kind: RetryKind, scope: &Scope) -> bool {
    match kind {
        RetryKind::Never => false,
        RetryKind::Reachability | RetryKind::MissedTouch => true,
        RetryKind::SopsTransport => !matches!(scope, Scope::Tty { .. }),
    }
}

pub(super) fn finish_attempt(
    state: &mut State,
    job: Job,
    decrypted: Result<DecryptedHumanFile, AttemptError>,
    finished: Instant,
    scope_alive: bool,
) {
    if !state.queue.is_decrypting(job.id, job.generation) {
        return;
    }
    let now = Instant::now().max(finished);
    if now >= job.deadline {
        state.queue.timeout(job.id, now);
        return;
    }
    if state.stopping
        || state.lock_epoch != job.lock_epoch
        || !scope_alive
        || !state.origin_live(job.scope.registration())
    {
        state.queue.deny(job.id);
        return;
    }
    match decrypted {
        Ok(decrypted) => {
            let ttl = effective_grant_ttl(
                job.requested_ttl,
                state.config.max_grant,
                state.config.max_requested_grant,
            );
            tracing::info!(source = %sanitize_audit_value(&decrypted.source), request_id = ?job.id, ttl_secs = ttl.as_secs(), "grant inserted");
            let grant = state.grants.insert(
                job.scope,
                job.key,
                decrypted.value,
                now,
                GrantOrigin {
                    source: decrypted.source,
                    identity: decrypted.identity,
                },
                ttl,
            );
            state.queue.grant(job.id, job.generation, grant);
        }
        Err(error) => {
            if retry_allowed(error.retry, &job.scope) {
                state
                    .queue
                    .retry_after_cleanup(job.id, finished, error.code);
            } else {
                state.queue.fail_attempt(job.id, job.generation, error.code);
            }
        }
    }
}

#[cfg(test)]
mod tests;
