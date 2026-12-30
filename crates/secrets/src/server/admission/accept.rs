use std::io;
use std::os::unix::net::UnixListener;
use std::time::Instant;

use containment::uid::same_user;
use nix::errno::Errno;
use nix::sys::epoll::EpollEvent;
use nix::sys::resource::{Resource, getrlimit};
use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use nix::unistd::geteuid;

use super::{
    ACCEPTS_PER_TURN, Admission, CONNECTION_READ_TIMEOUT, DESCRIPTOR_BACKOFF, Identified, Pending,
    STREAM_EVENTS, Shared, accept_stamped, reply,
};
use crate::proto::ErrCode;

const SHORT_DESCRIPTORS: u64 = 160 + 86 + 16;
const FIXED_HEADROOM: u64 = 128;
const REGISTRATION_DESCRIPTORS: u64 = 512;

pub(in crate::server) fn registration_limits() -> io::Result<(usize, usize)> {
    let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE)?;
    limits_for(soft)
}

/// Returns the legacy-row and lease maxima for a soft descriptor limit.
pub(super) fn limits_for(soft: u64) -> io::Result<(usize, usize)> {
    let available = soft.saturating_sub(SHORT_DESCRIPTORS + FIXED_HEADROOM);
    // Split the available descriptor budget evenly. One legacy row uses one
    // pin and one lease uses two descriptors: its stream and its pin.
    let each = (available / 2).min(REGISTRATION_DESCRIPTORS);
    let legacy = usize::try_from(each).map_err(io::Error::other)?;
    Ok((legacy, legacy / 2))
}

impl Admission {
    pub(super) fn accept(&mut self, listener: &UnixListener, shared: &Shared) -> io::Result<()> {
        for _ in 0..ACCEPTS_PER_TURN {
            if !self.has_slot() {
                break;
            }
            let connection = match accept_stamped(listener, shared) {
                Ok(connection) => connection,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err)
                    if matches!(
                        err.raw_os_error().map(Errno::from_raw),
                        Some(Errno::EMFILE | Errno::ENFILE)
                    ) =>
                {
                    if err.raw_os_error().map(Errno::from_raw) == Some(Errno::EMFILE)
                        && self.spare.take().is_some()
                    {
                        // Give one queued client an EOF and keep servicing the
                        // established watches until the spare can be restored.
                        let _ = accept_stamped(listener, shared);
                    }
                    self.accept_after = Instant::now().checked_add(DESCRIPTOR_BACKOFF);
                    tracing::warn!(%err, "backing off socket admission");
                    break;
                }
                Err(err) => return Err(err),
            };
            #[cfg(test)]
            crate::server::tests::metadata::after_accept(&connection.stream);
            let deadline = connection
                .accepted_at
                .checked_add(CONNECTION_READ_TIMEOUT)
                .unwrap_or(connection.accepted_at);
            let Ok(credentials) = getsockopt(&connection.stream, PeerCredentials) else {
                continue;
            };
            if !same_user(credentials.uid(), geteuid().as_raw()) {
                tracing::warn!(
                    peer_uid = credentials.uid(),
                    "connection rejected for foreign uid"
                );
                continue;
            }
            let pinned = crate::peer::identify(&connection.stream);
            #[cfg(test)]
            let pinned = pinned.and_then(|caller| {
                if crate::server::faults::pin() {
                    Err(ErrCode::Internal)
                } else {
                    Ok(caller)
                }
            });
            let Ok(caller) = pinned else {
                let _ = reply::failed(
                    &connection.stream,
                    ErrCode::Internal,
                    "could not pin connection owner",
                );
                self.accept_after = Instant::now().checked_add(DESCRIPTOR_BACKOFF);
                break;
            };
            let key = self
                .next_key
                .checked_add(1)
                .filter(|&key| key != super::wake::RETIRED)
                .ok_or_else(|| io::Error::other("connection identity space exhausted"))?;
            self.next_key = key;
            if let Err(error) = self
                .epoll
                .add(&connection.stream, EpollEvent::new(STREAM_EVENTS, key))
            {
                let _ = reply::failed(
                    &connection.stream,
                    ErrCode::Internal,
                    "could not watch first frame",
                );
                tracing::warn!(%error, "could not watch first frame");
                self.accept_after = Instant::now().checked_add(DESCRIPTOR_BACKOFF);
                break;
            }
            self.pending.insert(
                key,
                Pending::new(
                    connection,
                    Identified {
                        credentials,
                        caller,
                    },
                    deadline,
                ),
            );
        }
        Ok(())
    }
}
