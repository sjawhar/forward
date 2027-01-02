use std::fmt;

use super::{RegistrationId, Terminal};
use crate::audit::sanitize_audit_value;

/// What a grant belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scope {
    /// A harness session proven by its token.
    Session(RegistrationId),
    /// A human at an interactive terminal.
    Tty {
        /// Submitted terminal path, retained for scope labels.
        tty: String,
        /// Kernel boot identity captured when the daemon started.
        boot_id: String,
        /// The pseudo-terminal at that path when the request was resolved.
        instance: Terminal,
    },
    /// An omp process identified by its kernel pid and start time.
    Omp {
        /// The omp process id.
        pid: u32,
        /// The kernel start time that distinguishes a reused pid.
        start: u64,
    },
}

/// Coarse classification for a grant scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopeKind {
    /// Token was presented and verified.
    VerifiedSession,
    /// No token; scoped to a terminal.
    TokenlessTty,
    /// No token or terminal; scoped to an enclosing omp process.
    OmpProcess,
}

impl Scope {
    pub(crate) fn tokenless_active(&self) -> bool {
        match self {
            Self::Session(_) => true,
            Self::Tty { instance, .. } => instance.is_live(),
            Self::Omp { pid, start } => {
                containment::omp::OmpProcess::new(*pid, *start).is_running()
            }
        }
    }

    pub(crate) const fn registration(&self) -> Option<RegistrationId> {
        match self {
            Self::Session(id) => Some(*id),
            Self::Tty { .. } | Self::Omp { .. } => None,
        }
    }

    /// Classify this scope.
    pub const fn kind(&self) -> ScopeKind {
        match self {
            Self::Session(_) => ScopeKind::VerifiedSession,
            Self::Tty { .. } => ScopeKind::TokenlessTty,
            Self::Omp { .. } => ScopeKind::OmpProcess,
        }
    }

    /// The scope as `secrets grants` writes it: `session`, `tty <tty>` or
    /// `omp <pid>`. A session's token never appears. The tty comes from the
    /// request, so it is written through `sanitize_audit_value`: each control
    /// character escaped, and at most 256 bytes.
    pub(crate) const fn label(&self) -> impl fmt::Display + '_ {
        Label(self)
    }
}

/// A scope written as `Scope::label` describes.
struct Label<'scope>(&'scope Scope);

impl fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Scope::Session(_) => f.write_str("session"),
            Scope::Tty { tty, .. } => write!(f, "tty {}", sanitize_audit_value(tty)),
            Scope::Omp { pid, .. } => write!(f, "omp {pid}"),
        }
    }
}
