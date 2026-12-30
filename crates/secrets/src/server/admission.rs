use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};

use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv, send};
use zeroize::Zeroizing;

use super::{CONNECTION_CAPACITY_RESPONSE, Shared, lock_state};
use crate::grants::RegistrationId;
use crate::proto::{MAX_FRAME_BYTES, Request, parse_request};

pub(super) struct Admitted {
    pub(super) stream: UnixStream,
    pub(super) stamp: RegistrationId,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ConnectionLane {
    Main,
    Fast,
    Control,
    Subscription,
}

pub(super) const fn request_lane(request: &Request) -> ConnectionLane {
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

pub(super) fn ready_request_lane(stream: &UnixStream) -> std::io::Result<Option<ConnectionLane>> {
    let mut buffer = Zeroizing::new([0_u8; MAX_FRAME_BYTES + 1]);
    let bytes = match recv(
        stream.as_raw_fd(),
        &mut buffer[..],
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK,
    ) {
        Ok(length) => buffer
            .get(..length)
            .ok_or_else(|| std::io::Error::other("socket peek exceeded buffer"))?,
        Err(Errno::EAGAIN) => return Ok(None),
        Err(error) => return Err(std::io::Error::other(error)),
    };
    let Some(line) = bytes
        .split_inclusive(|byte| *byte == b'\n')
        .next()
        .and_then(|frame| frame.strip_suffix(b"\n"))
    else {
        return Ok(None);
    };
    if line.len() > MAX_FRAME_BYTES {
        return Ok(None);
    }
    let Ok(request) = parse_request(line) else {
        return Ok(None);
    };
    Ok(Some(request_lane(&request)))
}

pub(super) fn reject_complete_connection(stream: &UnixStream) -> std::io::Result<()> {
    let mut frame = Zeroizing::new([0_u8; MAX_FRAME_BYTES + 1]);
    match recv(stream.as_raw_fd(), &mut frame[..], MsgFlags::MSG_DONTWAIT) {
        Ok(_) | Err(Errno::EAGAIN) => {}
        Err(error) => return Err(std::io::Error::other(error)),
    }
    let bytes_sent = send(
        stream.as_raw_fd(),
        CONNECTION_CAPACITY_RESPONSE,
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
    )
    .map_err(std::io::Error::other)?;
    if bytes_sent != CONNECTION_CAPACITY_RESPONSE.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "capacity response was only partially sent",
        ));
    }
    Ok(())
}

pub(super) fn accept_stamped(
    listener: &UnixListener,
    shared: &Shared,
) -> std::io::Result<Admitted> {
    let state = lock_state(&shared.0);
    let (stream, _) = listener.accept()?;
    Ok(Admitted {
        stream,
        stamp: state.registry.watermark(),
    })
}
