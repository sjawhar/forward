use super::{Decision, Outcome};
use crate::audit::sanitize_audit_value;
use crate::grants::{Refusal, Registration, RegistrationId, ScopeKind, SessionToken};
use crate::proto::ErrCode;
use crate::requests::RequestId;
use crate::server::{Shared, lock_state};

/// Debug-quote the untrusted name so it cannot forge an audit field.
fn refused(
    operation: &'static str,
    session: &str,
    caller: Option<i32>,
    refusal: Refusal,
) -> Decision {
    match refusal {
        Refusal::TokenBoundElsewhere => tracing::warn!(
            operation,
            untrusted_registered_session = ?sanitize_audit_value(session),
            caller_pid = ?caller,
            "refused a registration whose token is already bound to another session"
        ),
        Refusal::NewerRegistration
        | Refusal::Capacity
        | Refusal::LegacyCapacity
        | Refusal::LeasedRegistration
        | Refusal::Occupied => {}
        Refusal::ForeignClaim { holder_pid } => tracing::warn!(
            operation,
            untrusted_registered_session = ?sanitize_audit_value(session),
            caller_pid = ?caller,
            holder_pid = ?holder_pid,
            "refused a claim on a session the caller was not shown to belong to"
        ),
    }
    Decision::new(Outcome::Failed(refusal.code(), refusal.message()))
}

pub(super) fn register(
    shared: &Shared,
    token_hex: &str,
    session: &str,
    root: &crate::peer::PeerIdentity,
    stamp: RegistrationId,
) -> Decision {
    match SessionToken::parse_hex(token_hex) {
        Ok(token) => {
            let caller_pid = root.pid();
            let (mutex, condvar) = &**shared;
            let registration = Registration {
                token,
                session: session.to_owned(),
                root: root.clone(),
            };
            let target = lock_state(mutex)
                .registry
                .snapshot_register(&registration, stamp);
            let checked = match target {
                Ok(target) => target.map(|target| target.check(&registration.root)),
                Err(error) => return refused("REGISTER", session, caller_pid, error),
            };
            let mut state = lock_state(mutex);
            let registered = state
                .registry
                .prepare_register(registration, stamp, checked);
            match registered {
                Ok(prepared) => {
                    let retired_peers = prepared.map_or_else(Vec::new, |(row, displaced)| {
                        let peers = state.retire_registrations(displaced);
                        state.registry.insert(row);
                        peers
                    });
                    drop(state);
                    condvar.notify_all();
                    drop(retired_peers);
                    Decision {
                        outcome: Outcome::Ok,
                        scope_kind: Some(ScopeKind::VerifiedSession),
                        scope_omp_pid: None,
                        source: None,
                        request_id: None,
                    }
                }
                Err(refusal) => {
                    drop(state);
                    refused("REGISTER", session, caller_pid, refusal)
                }
            }
        }
        Err(error) => Decision::new(Outcome::Failed(error, "invalid session token")),
    }
}

pub(super) fn unregister(
    shared: &Shared,
    session: &str,
    caller: &crate::peer::PeerIdentity,
    stamp: RegistrationId,
) -> Decision {
    let (mutex, condvar) = &**shared;
    let target = lock_state(mutex)
        .registry
        .snapshot_unregister(session, stamp);
    let checked = match target {
        Ok(target) => target.map(|target| target.check(caller)),
        Err(error) => return refused("UNREGISTER", session, caller.pid(), error),
    };
    let mut state = lock_state(mutex);
    match state.registry.removable(session, caller, stamp, checked) {
        Ok(id) => {
            let retired_peers = state.retire_registrations(id);
            drop(state);
            condvar.notify_all();
            drop(retired_peers);
            Decision::new(Outcome::Ok)
        }
        Err(refusal) => {
            drop(state);
            refused("UNREGISTER", session, caller.pid(), refusal)
        }
    }
}

pub(super) fn deny(shared: &Shared, id: u64) -> Decision {
    let (mutex, condvar) = &**shared;
    let mut state = lock_state(mutex);
    let outcome = if state.queue.deny(RequestId(id)) {
        Outcome::Ok
    } else {
        Outcome::Failed(ErrCode::BadRequest, "request is not pending")
    };
    drop(state);
    condvar.notify_all();
    Decision::new(outcome)
}

pub(super) fn lock(shared: &Shared) -> Decision {
    let (mutex, condvar) = &**shared;
    let mut state = lock_state(mutex);
    let Some(next) = state.lock_epoch.checked_add(1) else {
        std::process::abort();
    };
    state.grants.revoke_all();
    state.receipts.clear();
    state.lock_epoch = next;
    state.advance_authority();
    state.queue.deny_attempted();
    drop(state);
    condvar.notify_all();
    Decision::new(Outcome::Ok)
}
