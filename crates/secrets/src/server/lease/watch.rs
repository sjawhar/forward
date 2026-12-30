use std::os::fd::{AsFd, AsRawFd};

use nix::poll::{PollTimeout, poll};
use nix::sys::epoll::{Epoll, EpollEvent, EpollFlags};
use nix::sys::socket::{MsgFlags, recv};
use zeroize::Zeroizing;

use super::{Failure, Opening};
use crate::peer::lease_poll_fds;
use crate::proto::ErrCode;

impl Opening {
    pub(super) fn install_watches(&self, epoll: &Epoll) -> Result<(), Failure> {
        #[cfg(test)]
        super::tests::ordering::before_watch_add();
        let stream = EpollEvent::new(EpollFlags::EPOLLIN | EpollFlags::EPOLLRDHUP, self.key);
        let owner = EpollEvent::new(EpollFlags::EPOLLIN, self.key);
        add(epoll, &*self.stream, stream)
            .and_then(|()| add(epoll, &self.owner, owner))
            .map_err(|_| Failure(ErrCode::Internal, "could not watch lease descriptors"))
    }

    pub(super) fn check_ready(&self) -> Result<(), Failure> {
        let mut fds = lease_poll_fds(&self.stream, &self.owner);
        match poll(&mut fds, PollTimeout::ZERO) {
            Ok(0) => Ok(()),
            Ok(_) => {
                let mut byte = Zeroizing::new([0]);
                if fds.first().is_some_and(|socket| socket.any() == Some(true))
                    && recv(
                        self.stream.as_raw_fd(),
                        &mut byte[..],
                        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
                    ) == Ok(1)
                {
                    return Err(Failure(
                        ErrCode::BadRequest,
                        "unexpected input after lease opener",
                    ));
                }
                Err(Failure(
                    ErrCode::Denied,
                    "lease socket or owner already closed",
                ))
            }
            Err(_) => Err(Failure(ErrCode::Internal, "lease readiness check failed")),
        }
    }
}

fn add(epoll: &Epoll, descriptor: impl AsFd, event: EpollEvent) -> nix::Result<()> {
    #[cfg(test)]
    if let Some(errno) = crate::server::faults::lease_watch() {
        return Err(errno);
    }
    epoll.add(descriptor, event)
}
