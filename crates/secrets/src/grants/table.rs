use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{GrantOrigin, RegistrationId, Scope};
use crate::secret::{SecretBytes, SecretName};
use crate::store::FileIdentity;

/// Retained by waiters and prepared replies across grant replacement.
#[derive(Debug, Clone)]
pub(crate) struct GrantId(Arc<()>);

impl GrantId {
    pub(crate) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

#[derive(Debug)]
pub(crate) struct Grant {
    pub(crate) id: GrantId,
    scope: Scope,
    key: SecretName,
    pub(crate) value: SecretBytes,
    pub(crate) origin: GrantOrigin,
    created: Instant,
    /// This grant's own backstop lifetime, already capped by the caller
    /// (`worker::effective_grant_ttl`) before it reaches `insert`.
    ttl: Duration,
}

impl Grant {
    pub(crate) fn remaining_secs(&self, now: Instant) -> u64 {
        self.ttl
            .saturating_sub(now.duration_since(self.created))
            .as_secs()
    }

    /// Whether this grant has not outlived its own recorded `ttl` at `now`.
    fn is_live(&self, now: Instant) -> bool {
        now.duration_since(self.created) < self.ttl
    }
}

/// Live grants. Dropping a grant zeroizes its value.
#[derive(Debug, Default)]
pub struct GrantTable {
    pub(super) grants: Vec<Grant>,
}

impl GrantTable {
    /// Find a live grant that has not outlived its own recorded `ttl`.
    ///
    /// Expiry is checked here, not only by the worker's periodic
    /// `revoke_expired` sweep: that sweep can lag behind a grant's deadline
    /// while the worker is busy elsewhere (a single-flight decrypt can run for
    /// up to `request_ttl`), so without this check a short caller-requested
    /// TTL would be advisory rather than a hard bound on how long the cached
    /// plaintext stays readable.
    pub fn lookup(
        &self,
        scope: &Scope,
        key: &SecretName,
        now: Instant,
    ) -> Option<(&SecretBytes, &str, &FileIdentity)> {
        self.grants
            .iter()
            .find(|grant| grant.scope == *scope && grant.key == *key && grant.is_live(now))
            .map(|grant| {
                (
                    &grant.value,
                    grant.origin.source.as_str(),
                    &grant.origin.identity,
                )
            })
    }

    pub(crate) fn get(&self, scope: &Scope, key: &SecretName, now: Instant) -> Option<&Grant> {
        self.grants
            .iter()
            .find(|grant| grant.scope == *scope && grant.key == *key && grant.is_live(now))
    }

    /// A live grant's remaining lifetime in whole seconds, or `None` if it is
    /// missing or has already outlived its own recorded `ttl`.
    pub fn remaining_secs(&self, scope: &Scope, key: &SecretName, now: Instant) -> Option<u64> {
        self.grants
            .iter()
            .find(|grant| grant.scope == *scope && grant.key == *key)
            .and_then(|grant| grant.ttl.checked_sub(now.duration_since(grant.created)))
            .map(|remaining| remaining.as_secs())
    }

    /// Install a grant, replacing any existing one for the same scope and key.
    #[allow(
        clippy::too_many_arguments,
        reason = "each field is a distinct grant fact; bundling them would only rename the same seven values"
    )]
    pub(crate) fn insert(
        &mut self,
        scope: Scope,
        key: SecretName,
        value: SecretBytes,
        created: Instant,
        origin: GrantOrigin,
        ttl: Duration,
    ) -> GrantId {
        let id = GrantId(Arc::new(()));
        self.grants
            .retain(|grant| !(grant.scope == scope && grant.key == key));
        self.grants.push(Grant {
            id: id.clone(),
            scope,
            key,
            value,
            origin,
            created,
            ttl,
        });
        id
    }

    /// Revoke one scope/key grant, zeroizing its cached plaintext.
    pub fn revoke(&mut self, scope: &Scope, key: &SecretName) {
        self.grants
            .retain(|grant| !(grant.scope == *scope && grant.key == *key));
    }

    /// Revoke every grant belonging to a scope.
    pub fn revoke_scope(&mut self, scope: &Scope) {
        self.grants.retain(|grant| grant.scope != *scope);
    }

    pub(crate) fn revoke_registrations(&mut self, ids: &[RegistrationId]) {
        self.grants.retain(|grant| match &grant.scope {
            Scope::Session(id) => !ids.contains(id),
            Scope::Tty { .. } | Scope::Omp { .. } => true,
        });
    }

    /// Revoke grants that have outlived their own recorded `ttl`, returning
    /// how many were removed.
    pub fn revoke_expired(&mut self, now: Instant) -> usize {
        let before = self.grants.len();
        self.grants.retain(|grant| grant.is_live(now));
        before.saturating_sub(self.grants.len())
    }

    /// Revoke everything.
    pub fn revoke_all(&mut self) {
        self.grants.clear();
    }

    pub(crate) fn tokenless_scopes(&self) -> Vec<(Scope, Vec<GrantId>)> {
        let mut scopes = Vec::<(Scope, Vec<GrantId>)>::new();
        for grant in self
            .grants
            .iter()
            .filter(|grant| grant.scope.registration().is_none())
        {
            if let Some((_, ids)) = scopes.iter_mut().find(|(scope, _)| *scope == grant.scope) {
                ids.push(grant.id.clone());
            } else {
                scopes.push((grant.scope.clone(), vec![grant.id.clone()]));
            }
        }
        scopes
    }

    pub(crate) fn ids_for_scope(&self, scope: &Scope) -> Vec<GrantId> {
        self.grants
            .iter()
            .filter(|grant| &grant.scope == scope)
            .map(|grant| grant.id.clone())
            .collect()
    }

    pub(crate) fn revoke_ids(&mut self, ids: &[GrantId]) {
        self.grants
            .retain(|grant| !ids.iter().any(|id| id.matches(&grant.id)));
    }

    #[cfg(test)]
    pub(crate) fn revoke_vanished_scopes(&mut self) {
        self.grants.retain(|grant| grant.scope.tokenless_active());
    }

    /// Whether any grant is live.
    pub const fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Each grant that has not outlived its own `ttl` (the rule of `lookup`),
    /// in table order: its key, its scope and its whole seconds left. Never
    /// its value.
    pub(crate) fn live(&self, now: Instant) -> impl Iterator<Item = (&SecretName, &Scope, u64)> {
        self.grants
            .iter()
            .filter(move |grant| grant.is_live(now))
            .map(move |grant| {
                (
                    &grant.key,
                    &grant.scope,
                    grant
                        .ttl
                        .saturating_sub(now.duration_since(grant.created))
                        .as_secs(),
                )
            })
    }
}
