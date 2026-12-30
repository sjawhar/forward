use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Instant;

use crate::grants::RegistrationId;
use crate::proto::Request;
use crate::server::{Shared, lock_state};

pub(in crate::server) struct Admitted {
    pub(in crate::server) stream: UnixStream,
    pub(in crate::server) stamp: RegistrationId,
    pub(in crate::server) accepted_at: Instant,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::server) enum ConnectionLane {
    Main,
    Fast,
    Control,
    Subscription,
}

pub(in crate::server) const fn request_lane(request: &Request) -> ConnectionLane {
    match request {
        Request::Get { .. } | Request::RequestGrant { .. } | Request::Authorize { .. } => {
            ConnectionLane::Main
        }
        Request::Hello { .. }
        | Request::Register { .. }
        | Request::Unregister { .. }
        | Request::Grants
        | Request::Redeem { .. } => ConnectionLane::Fast,
        Request::Deny { .. } | Request::Lock => ConnectionLane::Control,
        // Attaching can wait for a bounded write to a saturated subscriber. It
        // hands its held socket to SubscriberHub and returns, but remains on a
        // dedicated lane so this cannot delay the Control lane's LOCK worker.
        Request::Subscribe => ConnectionLane::Subscription,
    }
}

pub(in crate::server) fn accept_stamped(
    listener: &UnixListener,
    shared: &Shared,
) -> std::io::Result<Admitted> {
    accept_with_stamp(shared, || {
        #[cfg(test)]
        if let Some(errno) = crate::server::faults::accept() {
            return Err(errno.into());
        }
        listener.accept().map(|(stream, _)| stream)
    })
}

fn accept_with_stamp(
    shared: &Shared,
    accept: impl FnOnce() -> std::io::Result<UnixStream>,
) -> std::io::Result<Admitted> {
    let state = lock_state(&shared.0);
    let stream = accept()?;
    Ok(Admitted {
        stream,
        stamp: state.registry.watermark(),
        accepted_at: Instant::now(),
    })
}

#[cfg(test)]
mod tests;
