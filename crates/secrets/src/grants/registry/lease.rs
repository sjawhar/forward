use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::{Refusal, Registration, RegistrationId, RegistrationKind, RegistrationRow, Registry};
use crate::peer::lease_poll_fds;

impl RegistrationRow {
    pub(crate) const fn leased(&self) -> bool {
        matches!(self.kind, RegistrationKind::Lease(_))
    }
}

impl Registry {
    pub(crate) const fn set_legacy_limit(&mut self, limit: usize) {
        self.legacy_limit = limit;
    }

    pub(crate) fn prepare_lease(
        &self,
        registration: Registration,
        stream: Arc<UnixStream>,
    ) -> Result<RegistrationRow, Refusal> {
        if self.registration(&registration.token).is_some()
            || self.named(&registration.session).is_some()
        {
            return Err(Refusal::Occupied);
        }
        self.next_row(registration, RegistrationKind::Lease(stream))
    }

    pub(crate) fn active(&self, id: RegistrationId) -> bool {
        self.by_id(id).is_some_and(|row| match &row.kind {
            RegistrationKind::Legacy => row.registration.root.is_running(),
            RegistrationKind::Lease(stream) => {
                let mut fds = lease_poll_fds(stream, &row.registration.root);
                nix::poll::poll(&mut fds, nix::poll::PollTimeout::ZERO) == Ok(0)
            }
        })
    }
}
