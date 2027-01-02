use std::collections::BTreeMap;
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use nix::poll::{PollFlags, PollTimeout, poll};
use nix::sys::epoll::Epoll;
#[cfg(test)]
use nix::sys::epoll::{EpollEvent, EpollFlags};

use super::{Shared, lock_state, reply};
use crate::grants::{Registration, RegistrationId};
use crate::peer::{PeerIdentity, lease_poll_fds};
use crate::proto::{ErrCode, Response};

mod opener;
#[cfg(test)]
mod tests;
mod watch;

pub(super) use opener::{Failure, LEASE_VERSION, MAX_OPENER_BYTES, Opener, VERB};

pub(super) struct Opening {
    key: u64,
    stream: Arc<UnixStream>,
    owner: PeerIdentity,
    opener: Opener,
}

impl Opening {
    pub(super) fn new(key: u64, stream: UnixStream, owner: PeerIdentity, opener: Opener) -> Self {
        Self {
            key,
            stream: Arc::new(stream),
            owner,
            opener,
        }
    }
}

struct Lease {
    stream: Arc<UnixStream>,
    owner: PeerIdentity,
    id: RegistrationId,
}

pub(super) struct Leases {
    by_connection: BTreeMap<u64, Lease>,
    limit: usize,
}

impl Leases {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            by_connection: BTreeMap::new(),
            limit,
        }
    }

    fn terminal_connections(&self, keys: impl IntoIterator<Item = u64>) -> io::Result<Vec<u64>> {
        // Eight leases (16 descriptors) per zero-time poll keep the kernel's
        // poll list in its on-stack array while a caller holds State.
        const BATCH: usize = 8;
        let leases: Vec<_> = keys
            .into_iter()
            .filter_map(|key| self.by_connection.get(&key).map(|lease| (key, lease)))
            .collect();
        let mut closed = Vec::new();
        for batch in leases.chunks(BATCH) {
            let mut fds: Vec<_> = batch
                .iter()
                .flat_map(|(_, lease)| lease_poll_fds(&lease.stream, &lease.owner))
                .collect();
            if poll(&mut fds, PollTimeout::ZERO)? == 0 {
                continue;
            }
            if fds.iter().any(|fd| {
                fd.revents()
                    .is_none_or(|flags| flags.contains(PollFlags::POLLNVAL))
            }) {
                return Err(io::Error::other("lease readiness descriptor is invalid"));
            }
            closed.extend(
                batch
                    .iter()
                    .zip(fds.chunks_exact(2))
                    .filter(|(_, pair)| pair.iter().any(|fd| fd.any() == Some(true)))
                    .map(|((key, _), _)| *key),
            );
        }
        Ok(closed)
    }

    pub(super) fn retire_ready(
        &mut self,
        epoll: &Epoll,
        shared: &Shared,
        keys: impl IntoIterator<Item = u64>,
    ) -> io::Result<()> {
        // An old epoll batch can contain readability from the opener itself.
        let closed = self.terminal_connections(keys)?;
        self.retire(epoll, shared, &closed);
        Ok(())
    }

    pub(super) fn close_all(&mut self, epoll: &Epoll, shared: &Shared) {
        let keys: Vec<_> = self.by_connection.keys().copied().collect();
        self.retire(epoll, shared, &keys);
    }

    fn retire(&mut self, epoll: &Epoll, shared: &Shared, keys: &[u64]) {
        if !keys.is_empty() {
            let retired_peers = lock_state(&shared.0).retire_registrations(self.ids(keys));
            drop(retired_peers);
            self.reconcile_retired(epoll, shared);
        }
    }

    fn ids<'a>(&'a self, keys: &'a [u64]) -> impl Iterator<Item = RegistrationId> + 'a {
        keys.iter()
            .filter_map(|key| self.by_connection.get(key).map(|lease| lease.id))
    }

    pub(super) fn reconcile_retired(&mut self, epoll: &Epoll, shared: &Shared) {
        let state = lock_state(&shared.0);
        let retired: Vec<_> = self
            .by_connection
            .iter()
            .filter_map(|(&key, lease)| state.registry.by_id(lease.id).is_none().then_some(key))
            .collect();
        drop(state);
        if !retired.is_empty() {
            shared.1.notify_all();
        }
        for key in retired {
            if let Some(lease) = self.by_connection.remove(&key) {
                let _ = epoll.delete(&*lease.stream);
                let _ = epoll.delete(&lease.owner);
            }
        }
    }

    pub(super) fn open(&mut self, epoll: &Epoll, shared: &Shared, opening: Opening) {
        let result = opening
            .install_watches(epoll)
            .and_then(|()| self.publish(shared, &opening));
        self.reconcile_retired(epoll, shared);
        match result {
            Ok(Some(id)) => {
                self.by_connection.insert(
                    opening.key,
                    Lease {
                        stream: opening.stream,
                        owner: opening.owner,
                        id,
                    },
                );
                return;
            }
            Ok(None) => {}
            Err(Failure(code, reason)) => {
                let _ = reply::failed(&opening.stream, code, reason);
            }
        }
        // Drop both watches after releasing State, including partial installation.
        let _ = epoll.delete(&*opening.stream);
        let _ = epoll.delete(&opening.owner);
    }

    fn publish(
        &self,
        shared: &Shared,
        opening: &Opening,
    ) -> Result<Option<RegistrationId>, Failure> {
        #[cfg(test)]
        tests::ordering::before_commit();
        let mut state = lock_state(&shared.0);
        if state.stopping || state.instance != opening.opener.instance {
            return Err(Failure(
                ErrCode::Denied,
                "lease instance is no longer current",
            ));
        }
        // Reconcile under the same guard as B's acknowledgement. A can close
        // while B waits for this lock, even if A's event was not in the batch.
        let scanned = self.terminal_connections(self.by_connection.keys().copied());
        #[cfg(test)]
        let scanned = scanned.and_then(|closed| {
            if super::faults::reconciliation() {
                Err(io::Error::from(nix::errno::Errno::EINTR))
            } else {
                Ok(closed)
            }
        });
        let closed =
            scanned.map_err(|_| Failure(ErrCode::Internal, "lease reconciliation failed"))?;
        // These leases still hold their pins, which close in `reconcile_retired`
        // after `open` releases State.
        drop(state.retire_registrations(self.ids(&closed)));
        let row = state
            .registry
            .prepare_lease(
                Registration {
                    token: opening.opener.token,
                    session: opening.opener.session.clone(),
                    root: opening.owner.clone(),
                },
                Arc::clone(&opening.stream),
            )
            .map_err(|refusal| Failure(refusal.code(), refusal.message()))?;
        if self
            .by_connection
            .values()
            .filter(|lease| state.registry.by_id(lease.id).is_some())
            .count()
            >= self.limit
        {
            return Err(Failure(ErrCode::Internal, "lease capacity reached"));
        }
        let fields = format!(
            "status=registered version={LEASE_VERSION} instance={}",
            state.instance
        );
        opening.check_ready()?;
        if reply::header(&opening.stream, &Response::OkFields(&fields)).is_err() {
            return Ok(None);
        }
        let id = row.id;
        state.registry.insert(row);
        drop(state);
        Ok(Some(id))
    }
}
