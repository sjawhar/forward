use std::time::Instant;

use super::dispatch::{Decision, Outcome};
use super::reply::GrantReply;
use super::{Shared, lock_state, wait_state};
use crate::audit::sanitize_audit_value;
use crate::grants::{GrantId, RegistrationId, Scope, ScopeUse};
use crate::proto::ErrCode;
use crate::requests::RequestId;
use crate::secret::SecretName;
use crate::store::OpenedHumanFile;

mod access;
#[cfg(test)]
mod close_tests;
#[cfg(test)]
mod invariants;

pub(super) use access::Access;
use access::resolve_access;

struct Approved {
    grant: GrantId,
    source: String,
    request_id: Option<RequestId>,
    lock_epoch: u64,
}

#[derive(Clone, Copy)]
pub(super) enum GrantAction {
    Read,
    Request,
    Authorize,
}

fn await_approval(
    shared: &Shared,
    scope: &Scope,
    key: &SecretName,
    force_fresh: bool,
    requested_ttl: Option<u64>,
) -> Result<Approved, (ErrCode, Option<RequestId>)> {
    let (mutex, condvar) = &**shared;
    let mut state = lock_state(mutex);
    let source = loop {
        if !state.origin_live(scope.registration()) {
            return Err((ErrCode::UnknownToken, None));
        }
        let snapshot = state
            .grants
            .get(scope, key, Instant::now())
            .map(|grant| grant.id.clone());
        let store = state.store.clone();
        drop(state);
        let (located, identity) = if snapshot.is_some() {
            match store.open(key) {
                Ok(OpenedHumanFile {
                    label,
                    identity,
                    file,
                }) => {
                    // A filesystem close can wait as well as open or fstat.
                    #[cfg(test)]
                    crate::decrypt::observation::note(
                        crate::decrypt::observation::Point::BeforeCachedCiphertextClose,
                    );
                    drop(file);
                    (Ok(label), Some(identity))
                }
                Err(error) => (Err(error), None),
            }
        } else {
            (store.locate(key), None)
        };
        #[cfg(test)]
        crate::decrypt::observation::note(crate::decrypt::observation::Point::StoreLocated);
        state = lock_state(mutex);
        if !state.origin_live(scope.registration()) {
            return Err((ErrCode::Denied, None));
        }
        let grant = state.grants.get(scope, key, Instant::now());
        match (snapshot, grant) {
            (Some(snapshot), Some(grant)) if snapshot.matches(&grant.id) => {
                if !force_fresh && identity.as_ref() == Some(&grant.origin.identity) {
                    return Ok(Approved {
                        grant: grant.id.clone(),
                        source: grant.origin.source.clone(),
                        request_id: None,
                        lock_epoch: state.lock_epoch,
                    });
                }
                if !force_fresh {
                    tracing::info!(key = %sanitize_audit_value(key.as_str()), source = %sanitize_audit_value(&grant.origin.source), "grant invalidated after backing file changed");
                }
                state.grants.revoke(scope, key);
            }
            (_, None) => {}
            _ => continue,
        }
        break located.map_err(|error| (error, None))?;
    };
    let id = state
        .queue
        .enqueue(scope.clone(), key.clone(), Instant::now(), requested_ttl)
        .map_err(|error| (error, None))?;
    let completion = state
        .queue
        .completion(id)
        .ok_or((ErrCode::Internal, Some(id)))?;
    let deadline = state
        .queue
        .deadline_for(id)
        .ok_or((ErrCode::Internal, Some(id)))?;
    condvar.notify_all();
    loop {
        let result = completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(result) = result {
            return result
                .map(|grant| Approved {
                    grant,
                    source,
                    request_id: Some(id),
                    lock_epoch: state.lock_epoch,
                })
                .map_err(|error| (error, Some(id)));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Every terminal transition fills the completion cell under this lock.
            // A request that cannot time out here broke that invariant.
            if !state.queue.timeout(id, Instant::now()) {
                return Err((ErrCode::Internal, Some(id)));
            }
            condvar.notify_all();
        } else {
            state = wait_state(condvar, state, remaining);
        }
    }
}

pub(super) fn dispatch_access(
    shared: &Shared,
    access: &Access,
    action: GrantAction,
    caller: &crate::peer::PeerIdentity,
    stamp: RegistrationId,
) -> Decision {
    let force_fresh = matches!(action, GrantAction::Authorize);
    let use_ = if force_fresh {
        ScopeUse::Capability
    } else {
        ScopeUse::Secret
    };
    let (scope, key) = match resolve_access(shared, access, caller, use_, stamp) {
        Ok(resolved) => resolved,
        Err(error) => return Decision::new(Outcome::Failed(error, "request has no usable scope")),
    };
    let scope_kind = Some(scope.kind());
    let scope_omp_pid = match &scope {
        Scope::Omp { pid, .. } => Some(*pid),
        Scope::Session(_) | Scope::Tty { .. } => None,
    };
    let (outcome, source, request_id) =
        match await_approval(shared, &scope, &key, force_fresh, access.requested_ttl) {
            Err((error, id)) => {
                let reason = if id.is_some() {
                    "approval did not complete"
                } else {
                    "request refused"
                };
                (Outcome::Failed(error, reason), None, id)
            }
            Ok(approved) => (
                Outcome::Grant(GrantReply {
                    scope,
                    key,
                    id: approved.grant,
                    lock_epoch: approved.lock_epoch,
                    return_value: matches!(action, GrantAction::Read),
                    include_ttl: access.requested_ttl.is_some(),
                }),
                Some(approved.source),
                approved.request_id,
            ),
        };
    Decision {
        outcome,
        scope_kind,
        scope_omp_pid,
        source,
        request_id,
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::server::registration_tests::{command, fixture};

    #[test]
    fn retirement_after_resolution_refuses_enqueue_even_if_the_token_reappears() {
        let (_dir, shared) = fixture();
        lock_state(&shared.0).queue = crate::requests::Queue::new(crate::requests::QueueLimits {
            ttl: std::time::Duration::from_millis(5),
            cooldown: std::time::Duration::ZERO,
            max_pending_per_scope: 1,
        });
        let token = "aa".repeat(32);
        let registration = format!("REGISTER\tsession=fixture\ttoken={token}\tpid=1");
        assert!(matches!(command(&shared, &registration), Outcome::Ok));
        let access = Access {
            key: "KEY".to_owned(),
            token_hex: Some(Zeroizing::new(token)),
            tty: None,
            requested_ttl: None,
        };
        let (scope, key) = resolve_access(
            &shared,
            &access,
            &crate::peer::current_for_test(),
            ScopeUse::Secret,
            RegistrationId(1),
        )
        .unwrap();
        assert_eq!(scope, Scope::Session(RegistrationId(1)));
        assert!(matches!(
            command(&shared, "UNREGISTER\tsession=fixture"),
            Outcome::Ok
        ));
        assert!(matches!(command(&shared, &registration), Outcome::Ok));
        assert!(matches!(
            await_approval(&shared, &scope, &key, false, None),
            Err((ErrCode::UnknownToken, None))
        ));
        assert!(lock_state(&shared.0).queue.is_idle());
    }
}
