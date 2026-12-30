use std::fs::File;
use std::io;
use std::os::unix::net::UnixListener;
use std::time::Instant;

use nix::errno::Errno;
use nix::sys::epoll::{Epoll, EpollEvent, EpollFlags};

use super::{Admission, DESCRIPTOR_BACKOFF, LISTENER};

#[cfg(test)]
mod tests;

impl Admission {
    pub(super) fn watch_listener(
        &mut self,
        listener: &UnixListener,
        now: Instant,
    ) -> io::Result<()> {
        if self.accept_after.is_some_and(|deadline| now >= deadline) {
            if self.spare.is_none() {
                self.spare = File::open("/dev/null").ok();
            }
            self.accept_after = self
                .spare
                .is_none()
                .then(|| now.checked_add(DESCRIPTOR_BACKOFF))
                .flatten();
        }
        let enabled = self.has_slot() && self.accept_after.is_none();
        if enabled && !self.listener_enabled {
            match add_listener(&self.epoll, listener) {
                Ok(()) => {}
                Err(error @ (Errno::ENOSPC | Errno::ENOMEM | Errno::EMFILE | Errno::ENFILE)) => {
                    self.accept_after = now.checked_add(DESCRIPTOR_BACKOFF);
                    tracing::warn!(%error, "backing off listener watch installation");
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            }
        } else if !enabled && self.listener_enabled {
            self.epoll.delete(listener)?;
        }
        self.listener_enabled = enabled;
        Ok(())
    }
}

fn add_listener(epoll: &Epoll, listener: &UnixListener) -> nix::Result<()> {
    #[cfg(test)]
    if let Some(errno) = crate::server::faults::listener_watch() {
        return Err(errno);
    }
    epoll.add(listener, EpollEvent::new(EpollFlags::EPOLLIN, LISTENER))
}
