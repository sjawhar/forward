use std::io;
use std::sync::Arc;

use nix::sys::epoll::{Epoll, EpollEvent, EpollFlags};
use nix::sys::eventfd::{EfdFlags, EventFd};

use super::{Shared, lock_state};

pub(super) const RETIRED: u64 = u64::MAX;

pub(super) fn register(epoll: &Epoll, shared: &Shared) -> io::Result<Arc<EventFd>> {
    let wake = Arc::new(EventFd::from_flags(
        EfdFlags::EFD_CLOEXEC | EfdFlags::EFD_NONBLOCK,
    )?);
    epoll.add(&*wake, EpollEvent::new(EpollFlags::EPOLLIN, RETIRED))?;
    lock_state(&shared.0).lease_retired = Some(Arc::clone(&wake));
    Ok(wake)
}
