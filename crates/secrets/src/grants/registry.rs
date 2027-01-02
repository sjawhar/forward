use std::collections::{BTreeMap, HashMap};
use std::ops::Bound::{Excluded, Included};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use containment::omp::OmpProcess;

use super::terminal::Terminals;
use super::{Refusal, Scope, SessionToken};
use crate::peer::PeerIdentity;
use crate::proto::ErrCode;

mod claim;
#[cfg(test)]
pub(crate) use claim::tests::on_checked;

/// Daemon-local identity of one registration. Zero is the empty watermark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegistrationId(pub(crate) u64);

#[derive(Debug)]
enum RegistrationKind {
    Legacy,
    Lease(Arc<UnixStream>),
}

/// A proposed harness session registration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Registration {
    /// Token issued for this session.
    pub token: SessionToken,
    /// Harness-supplied name.
    pub session: String,
    /// Kernel-pinned registrant.
    pub root: PeerIdentity,
}

#[derive(Debug)]
pub(crate) struct RegistrationRow {
    pub(crate) id: RegistrationId,
    pub(crate) registration: Registration,
    kind: RegistrationKind,
    pub(crate) exported_epoch: Option<u64>,
}

/// Whether a request seeks a secret value or a capability authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeUse {
    /// Secret reads and grants require an established token or terminal scope.
    Secret,
    /// Capability authorization may use the caller's enclosing omp process.
    Capability,
}

/// A tokenless scope decided under `State` and resolved outside it.
pub(crate) enum TokenlessScope {
    Terminal {
        terminals: Arc<Terminals>,
        tty: String,
    },
    LocateOmp(fn(&PeerIdentity) -> Option<OmpProcess>),
}

impl TokenlessScope {
    /// Opens the terminal path or walks the caller's ancestry, so the caller
    /// must not hold `State`.
    pub(crate) fn resolve(self, caller: &PeerIdentity) -> Result<Scope, ErrCode> {
        match self {
            Self::Terminal { terminals, tty } => terminals.resolve(&tty),
            Self::LocateOmp(locate) => locate(caller)
                .map(|omp| Scope::Omp {
                    pid: omp.pid,
                    start: omp.start,
                })
                .ok_or(ErrCode::NoScope),
        }
    }
}

/// Known sessions and learned agent terminals.
#[derive(Debug)]
pub struct Registry {
    pub(super) sessions: BTreeMap<RegistrationId, RegistrationRow>,
    names: HashMap<String, RegistrationId>,
    // Preserve constant-time token comparisons, including rejected lookups.
    tokens: Vec<(SessionToken, RegistrationId)>,
    watermark: RegistrationId,
    legacy_limit: usize,
    agent_ttys: Vec<String>,
    terminals: Arc<Terminals>,
    omp_locator: fn(&PeerIdentity) -> Option<OmpProcess>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new("test-boot".to_owned())
    }
}

impl Registry {
    /// Build a registry bound to one kernel boot.
    pub fn new(boot_id: String) -> Self {
        Self {
            sessions: BTreeMap::new(),
            names: HashMap::new(),
            tokens: Vec::new(),
            watermark: RegistrationId::default(),
            legacy_limit: 512,
            agent_ttys: Vec::new(),
            terminals: Arc::new(Terminals::new(boot_id)),
            omp_locator: PeerIdentity::nearest_omp,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_omp_locator(
        boot_id: String,
        omp_locator: fn(&PeerIdentity) -> Option<OmpProcess>,
    ) -> Self {
        Self {
            omp_locator,
            ..Self::new(boot_id)
        }
    }

    /// The resolver for a tokenless terminal, unless an agent session used it.
    /// Resolving opens the path, so `resolve_access` does it outside `State`.
    pub(crate) fn tokenless_terminal(&self, tty: &str) -> Result<Arc<Terminals>, ErrCode> {
        (!self.is_agent_tty(tty))
            .then(|| Arc::clone(&self.terminals))
            .ok_or(ErrCode::AgentTty)
    }

    pub(crate) const fn watermark(&self) -> RegistrationId {
        self.watermark
    }

    fn next_row(
        &self,
        registration: Registration,
        kind: RegistrationKind,
    ) -> Result<RegistrationRow, Refusal> {
        let id = self.watermark.0.checked_add(1).ok_or(Refusal::Capacity)?;
        Ok(RegistrationRow {
            id: RegistrationId(id),
            registration,
            kind,
            exported_epoch: None,
        })
    }

    pub(crate) fn insert(&mut self, row: RegistrationRow) {
        self.watermark = row.id;
        self.names.insert(row.registration.session.clone(), row.id);
        self.tokens.push((row.registration.token, row.id));
        self.sessions.insert(row.id, row);
    }

    pub(crate) fn remove(&mut self, id: RegistrationId) -> Option<RegistrationRow> {
        let row = self.sessions.remove(&id)?;
        self.names.retain(|_, named| *named != id);
        self.tokens.retain(|&(_, indexed)| indexed != id);
        Some(row)
    }

    fn named(&self, session: &str) -> Option<&RegistrationRow> {
        self.by_id(*self.names.get(session)?)
    }

    pub(crate) fn by_id(&self, id: RegistrationId) -> Option<&RegistrationRow> {
        self.sessions.get(&id)
    }

    pub(crate) fn mark_exported(&mut self, id: RegistrationId, epoch: u64) {
        if let Some(row) = self.sessions.get_mut(&id) {
            row.exported_epoch = Some(epoch);
        }
    }

    pub(crate) fn sweep_batch(
        &self,
        after: RegistrationId,
        through: RegistrationId,
    ) -> Vec<(RegistrationId, PeerIdentity)> {
        self.sessions
            .range((Excluded(after), Included(through)))
            .filter(|(_, row)| matches!(row.kind, RegistrationKind::Legacy))
            .take(32)
            .map(|(&id, row)| (id, row.registration.root.clone()))
            .collect()
    }

    pub(crate) fn registration(&self, token: &SessionToken) -> Option<&RegistrationRow> {
        let (_, id) = self.tokens.iter().find(|(stored, _)| stored == token)?;
        self.by_id(*id)
    }

    /// Whether a terminal has been seen carrying agent traffic.
    pub fn is_agent_tty(&self, tty: &str) -> bool {
        self.agent_ttys.iter().any(|known| known == tty)
    }

    pub(crate) fn learn_agent_tty(&mut self, tty: Option<&str>) {
        if let Some(tty) = tty
            && !self.is_agent_tty(tty)
        {
            self.agent_ttys.push(tty.to_owned());
        }
    }

    pub(crate) fn tokenless_scope(
        &self,
        tty: Option<&str>,
        use_: ScopeUse,
    ) -> Result<TokenlessScope, ErrCode> {
        match tty {
            Some(tty) => Ok(TokenlessScope::Terminal {
                terminals: self.tokenless_terminal(tty)?,
                tty: tty.to_owned(),
            }),
            None if use_ == ScopeUse::Capability => Ok(TokenlessScope::LocateOmp(self.omp_locator)),
            None => Err(ErrCode::NoScope),
        }
    }
}

mod lease;
#[cfg(test)]
mod test_helpers;
