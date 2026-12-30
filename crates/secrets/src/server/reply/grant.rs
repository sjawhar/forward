use std::io::IoSlice;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use super::{Delivery, State, header, refused, require_full, send_counted, success};
use crate::grants::{GrantId, Scope};
use crate::proto::{ErrCode, Response, format_response};
use crate::secret::SecretName;
use crate::server::Shared;
use crate::server::grant_liveness::{CheckFailure, TerminalEvidence, check_reply};

pub(in crate::server) struct GrantReply {
    pub(in crate::server) scope: Scope,
    pub(in crate::server) key: SecretName,
    pub(in crate::server) id: GrantId,
    pub(in crate::server) lock_epoch: u64,
    pub(in crate::server) return_value: bool,
    pub(in crate::server) include_ttl: bool,
}

#[derive(Clone, Copy)]
pub(super) enum TerminalCheck {
    NotRequired,
    Checked(Result<TerminalEvidence, CheckFailure>),
}

impl GrantReply {
    pub(super) fn check_terminal(&self, shared: &Shared) -> TerminalCheck {
        if matches!(self.scope, Scope::Tty { .. }) {
            TerminalCheck::Checked(check_reply(shared, &self.scope))
        } else {
            TerminalCheck::NotRequired
        }
    }

    pub(super) fn send(
        self,
        stream: &UnixStream,
        state: &State,
        terminal_check: TerminalCheck,
    ) -> Delivery {
        let now = Instant::now();
        let verified = match terminal_check {
            TerminalCheck::NotRequired => !matches!(self.scope, Scope::Tty { .. }),
            TerminalCheck::Checked(Ok(evidence)) => evidence.valid_at(now),
            TerminalCheck::Checked(Err(failure)) => {
                tracing::debug!(?failure, "grant terminal check failed");
                false
            }
        };
        if !verified {
            return refused(
                stream,
                ErrCode::Denied,
                "grant terminal could not be verified",
            );
        }
        if state.lock_epoch != self.lock_epoch {
            return refused(stream, ErrCode::Denied, "grant revoked before delivery");
        }
        let Some(grant) = state
            .grants
            .get(&self.scope, &self.key, now)
            .filter(|grant| self.id.matches(&grant.id))
        else {
            return refused(
                stream,
                ErrCode::Denied,
                "grant expired or changed before delivery",
            );
        };
        if self.return_value {
            let value = grant.value.as_slice();
            let header = format_response(&Response::OkBytes(value.len()));
            let slices = [IoSlice::new(header.as_bytes()), IoSlice::new(value)];
            if !state.origin_live(self.scope.registration()) {
                return refused(stream, ErrCode::Denied, "grant revoked before delivery");
            }
            return match send_counted(stream, &slices) {
                Ok(sent) => {
                    let delivered = require_full(sent, header.len().saturating_add(value.len()));
                    let bytes = sent.saturating_sub(header.len());
                    let decision = if delivered.is_ok() {
                        "ok"
                    } else {
                        "write_failed"
                    };
                    (decision, Some(bytes), delivered)
                }
                Err(error) => ("write_failed", None, Err(error)),
            };
        }
        let fields = if self.include_ttl {
            format!("status=granted ttl={}", grant.remaining_secs(now))
        } else {
            "status=granted".to_owned()
        };
        if !state.origin_live(self.scope.registration()) {
            return refused(stream, ErrCode::Denied, "grant revoked before delivery");
        }
        success(header(stream, &Response::OkFields(&fields)), None)
    }
}
