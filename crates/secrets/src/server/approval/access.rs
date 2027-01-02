use std::fmt;

use zeroize::Zeroizing;

use super::super::{Shared, lock_state};
use crate::grants::{RegistrationId, Scope, ScopeUse, SessionToken};
use crate::proto::ErrCode;
use crate::secret::SecretName;

pub(in crate::server) struct Access {
    pub(in crate::server) key: String,
    pub(in crate::server) token_hex: Option<Zeroizing<String>>,
    pub(in crate::server) tty: Option<String>,
    /// Caller-requested lifetime for a freshly created grant. `None` means no
    /// preference: the daemon's own default backstop governs.
    pub(in crate::server) requested_ttl: Option<u64>,
}

impl fmt::Debug for Access {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Access")
            .field("key", &self.key)
            .field("token_present", &self.token_hex.is_some())
            .field("tty", &self.tty)
            .field("requested_ttl", &self.requested_ttl)
            .finish()
    }
}

pub(super) fn resolve_access(
    shared: &Shared,
    access: &Access,
    caller: &crate::peer::PeerIdentity,
    use_: ScopeUse,
    stamp: RegistrationId,
) -> Result<(Scope, SecretName), ErrCode> {
    let key = SecretName::parse(&access.key)?;
    let token = access
        .token_hex
        .as_deref()
        .map(|token_hex| SessionToken::parse_hex(token_hex.as_str()))
        .transpose()?;
    let (mutex, _) = &**shared;
    let Some(token) = token else {
        // Opening a terminal path or walking the caller's ancestry can block,
        // so the scope is resolved outside `State`. A session can claim the
        // terminal meanwhile, so the agent terminal check runs again after it.
        let scope = lock_state(mutex)
            .registry
            .tokenless_scope(access.tty.as_deref(), use_)?;
        let scope = scope.resolve(caller)?;
        if let Some(tty) = access.tty.as_deref() {
            lock_state(mutex).registry.tokenless_terminal(tty)?;
        }
        return Ok((scope, key));
    };
    let (id, root) = lock_state(mutex)
        .registry
        .registration(&token)
        .filter(|row| row.id <= stamp)
        .map(|row| (row.id, row.registration.root.clone()))
        .ok_or(ErrCode::UnknownToken)?;
    if !caller.descends_from(&root) {
        return Err(ErrCode::ForeignCaller);
    }
    let mut state = lock_state(mutex);
    if state.registry.by_id(id).is_none() {
        return Err(ErrCode::UnknownToken);
    }
    if !state.registry.active(id) || !caller.is_running() {
        return Err(ErrCode::ForeignCaller);
    }
    state.registry.learn_agent_tty(access.tty.as_deref());
    drop(state);
    Ok((Scope::Session(id), key))
}

#[cfg(test)]
mod tests;
