use std::io;
use std::os::fd::AsRawFd;
use std::time::Instant;

use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv};
use zeroize::Zeroizing;

use super::{Admitted, Identified};
use crate::proto::{ErrCode, MAX_FRAME_BYTES, Request, parse_request};
use crate::server::lease::{self, Opener};

pub(super) struct Pending {
    pub(super) connection: Admitted,
    pub(super) peer: Identified,
    pub(super) deadline: Instant,
    buffer: Zeroizing<Vec<u8>>,
    length: usize,
}

pub(super) enum FirstFrame {
    Waiting,
    Closed,
    Short(Request),
    Lease(Opener),
    Invalid(ErrCode, &'static str),
}

impl Pending {
    pub(super) fn new(connection: Admitted, peer: Identified, deadline: Instant) -> Self {
        Self {
            connection,
            peer,
            deadline,
            buffer: Zeroizing::new(vec![0; MAX_FRAME_BYTES + 1]),
            length: 0,
        }
    }

    pub(super) fn read(&mut self) -> io::Result<FirstFrame> {
        let writable = self
            .buffer
            .get_mut(self.length..)
            .ok_or_else(|| io::Error::other("invalid first frame length"))?;
        let read = match recv(
            self.connection.stream.as_raw_fd(),
            writable,
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(0) if self.length == 0 => return Ok(FirstFrame::Closed),
            Ok(0) => {
                return Ok(FirstFrame::Invalid(
                    ErrCode::BadRequest,
                    "invalid request frame",
                ));
            }
            Ok(read) => read,
            Err(Errno::EAGAIN | Errno::EINTR) => return Ok(FirstFrame::Waiting),
            Err(error) => return Err(error.into()),
        };
        let end = self.length.saturating_add(read);
        let new_bytes = self
            .buffer
            .get(self.length..end)
            .ok_or_else(|| io::Error::other("invalid first frame read"))?;
        let newline = new_bytes
            .iter()
            .position(|&byte| byte == b'\n')
            .map(|index| self.length.saturating_add(index));
        self.length = end;
        let Some(newline) = newline else {
            let overlong_lease = end >= lease::MAX_OPENER_BYTES
                && self.buffer.get(..end).is_some_and(|bytes| {
                    bytes
                        .strip_prefix(lease::VERB)
                        .is_some_and(|suffix| suffix.starts_with(b"\t"))
                });
            if overlong_lease {
                return Ok(FirstFrame::Invalid(
                    ErrCode::BadRequest,
                    "invalid lease opener",
                ));
            }
            return Ok(if end == self.buffer.len() {
                FirstFrame::Invalid(ErrCode::BadRequest, "invalid request frame")
            } else {
                FirstFrame::Waiting
            });
        };
        let line = self
            .buffer
            .get(..newline)
            .ok_or_else(|| io::Error::other("invalid first frame newline"))?;
        let verb = line.split(|&byte| byte == b'\t').next();
        Ok(if verb == Some(lease::VERB) {
            match Opener::parse(line, end > newline.saturating_add(1)) {
                Ok(opener) => FirstFrame::Lease(opener),
                Err(lease::Failure(code, reason)) => FirstFrame::Invalid(code, reason),
            }
        } else {
            parse_request(line).map_or_else(
                |_| FirstFrame::Invalid(ErrCode::BadRequest, "invalid request frame"),
                FirstFrame::Short,
            )
        })
    }
}
