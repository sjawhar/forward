use std::time::Instant;

use super::{Job, LookupPool, Scope, Shared, lock_state};
#[cfg(test)]
use crate::decrypt::observation::{self, Point};
use crate::decrypt::{AttemptError, ChildKind};
use crate::proto::ErrCode;
use crate::server::grant_liveness::{CheckFailure, TerminalEvidence};

#[derive(Clone, Copy)]
pub(super) enum LaunchEvidence {
    NotRequired,
    TerminalRetry(TerminalEvidence),
}

impl Job {
    pub(super) fn live(&self, shared: &Shared) -> bool {
        self.live_in(&lock_state(&shared.0))
    }

    const fn needs_terminal_evidence(&self) -> bool {
        self.attempt > 1 && matches!(self.scope, Scope::Tty { .. })
    }

    pub(super) fn preflight(
        &self,
        shared: &Shared,
        pool: &LookupPool,
    ) -> Result<LaunchEvidence, AttemptError> {
        if !self.needs_terminal_evidence() {
            return Ok(LaunchEvidence::NotRequired);
        }
        // The selected job keeps its turn only for this bounded preflight.
        // A known absent bridge goes straight to the separate retry validation pool.
        if !self.decryptor.probe_socket_available() {
            return Err(AttemptError::unreachable_probe());
        }
        #[cfg(test)]
        observation::note(Point::RetryPreflight);
        self.terminal_check(shared, pool)
            .map(LaunchEvidence::TerminalRetry)
    }

    pub(super) fn permit(
        &self,
        shared: &Shared,
        pool: &LookupPool,
        preflight: LaunchEvidence,
        kind: ChildKind,
    ) -> Result<bool, AttemptError> {
        let evidence = match (preflight, kind) {
            (LaunchEvidence::TerminalRetry(_), ChildKind::Decrypt) => {
                LaunchEvidence::TerminalRetry(self.terminal_check(shared, pool)?)
            }
            _ => preflight,
        };
        #[cfg(test)]
        observation::note(Point::BeforePermit);
        let state = lock_state(&shared.0);
        let verified = match evidence {
            LaunchEvidence::NotRequired => !self.needs_terminal_evidence(),
            LaunchEvidence::TerminalRetry(evidence) => evidence.valid_at(Instant::now()),
        };
        Ok(self.live_in(&state) && verified)
    }

    fn terminal_check(
        &self,
        shared: &Shared,
        pool: &LookupPool,
    ) -> Result<TerminalEvidence, AttemptError> {
        pool.check(shared, &self.scope, self.deadline, || self.live(shared))
            .map_err(|failure| match failure {
                CheckFailure::Missing => {
                    AttemptError::non_retryable(ErrCode::Denied, "terminal-gone")
                }
                CheckFailure::Unavailable => AttemptError::non_retryable(
                    ErrCode::YubikeyUnreachable,
                    "terminal-check-unavailable",
                ),
            })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::grants::test_scope;
    use crate::secret::SecretName;
    use crate::server::registration_tests::fixture;
    use crate::server::worker::acquire_job;

    #[test]
    fn committed_stop_fences_probe_and_sops_launch_permits() {
        let (directory, shared) = fixture();
        let (scope, _terminal) = test_scope(directory.path().join("tty").to_str().unwrap());
        lock_state(&shared.0)
            .queue
            .enqueue(
                scope,
                SecretName::parse("KEY").unwrap(),
                Instant::now(),
                None,
            )
            .unwrap();
        let job = acquire_job(&shared).unwrap();
        let pool = LookupPool::start();
        let evidence = job.preflight(&shared, &pool).unwrap();
        for kind in [ChildKind::Probe, ChildKind::Decrypt] {
            assert!(job.permit(&shared, &pool, evidence, kind).unwrap());
        }
        lock_state(&shared.0).stopping = true;
        for kind in [ChildKind::Probe, ChildKind::Decrypt] {
            assert!(
                !job.permit(&shared, &pool, evidence, kind).unwrap(),
                "launch permit allowed after committed stop"
            );
        }
    }

    #[test]
    fn a_terminal_retry_cannot_use_the_unchecked_launch_permit() {
        let (directory, shared) = fixture();
        let (scope, _terminal) = test_scope(directory.path().join("tty").to_str().unwrap());
        let past = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        let mut state = lock_state(&shared.0);
        let id = state
            .queue
            .enqueue(scope, SecretName::parse("KEY").unwrap(), past, None)
            .unwrap();
        let generation = state.queue.mark_decrypting(id, past).unwrap();
        assert!(state.queue.release_hardware(id, generation, None));
        assert!(
            state
                .queue
                .retry_after_cleanup(id, past, ErrCode::YubikeyUnreachable)
        );
        drop(state);
        let job = acquire_job(&shared).unwrap();
        assert_eq!(job.attempt, 2);
        let lookups = LookupPool::start();
        let evidence = job.preflight(&shared, &lookups).unwrap();
        for kind in [ChildKind::Probe, ChildKind::Decrypt] {
            assert!(
                !job.permit(&shared, &lookups, LaunchEvidence::NotRequired, kind)
                    .unwrap(),
                "unchecked terminal retry passed its launch permit"
            );
        }
        for kind in [ChildKind::Probe, ChildKind::Decrypt] {
            assert!(job.permit(&shared, &lookups, evidence, kind).unwrap());
        }
    }
}
