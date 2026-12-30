use std::io::{self, Read};
use std::os::fd::AsFd;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{Signal, killpg};
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::Pid;
use zeroize::Zeroizing;

use super::AttemptError;
use crate::proto::ErrCode;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const POST_EXIT_DRAIN: Duration = Duration::from_millis(100);
const MAX_STDOUT: usize = 64 * 1024;
const MAX_STDERR: usize = 300;

pub(super) struct Output {
    pub(super) status: ExitStatus,
    pub(super) stdout: Zeroizing<Vec<u8>>,
    pub(super) stderr: Zeroizing<Vec<u8>>,
}

struct Drain<Pipe> {
    pipe: Option<Pipe>,
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
    reject_overflow: bool,
}

impl<Pipe: Read + AsFd> Drain<Pipe> {
    fn new(pipe: Option<Pipe>, limit: usize, reject_overflow: bool) -> Result<Self, AttemptError> {
        if let Some(pipe) = &pipe {
            let flags = fcntl(pipe, FcntlArg::F_GETFL).map_err(|_| pipe_error())?;
            fcntl(
                pipe,
                FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
            )
            .map_err(|_| pipe_error())?;
        }
        Ok(Self {
            pipe,
            bytes: Zeroizing::new(Vec::with_capacity(limit)),
            limit,
            reject_overflow,
        })
    }

    fn read_chunk(&mut self, buffer: &mut [u8]) -> Result<bool, AttemptError> {
        let Some(pipe) = &mut self.pipe else {
            return Ok(false);
        };
        match pipe.read(buffer) {
            Ok(0) => {
                self.pipe = None;
                Ok(true)
            }
            Ok(read) => {
                let room = self.limit.saturating_sub(self.bytes.len());
                if self.reject_overflow && read > room {
                    return Err(AttemptError::non_retryable(
                        ErrCode::Internal,
                        "sops-stdout-overflow",
                    ));
                }
                let written = buffer.get(..read.min(room)).ok_or_else(pipe_error)?;
                self.bytes.extend_from_slice(written);
                Ok(true)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(false)
            }
            Err(_) => Err(pipe_error()),
        }
    }
}

const fn pipe_error() -> AttemptError {
    AttemptError::non_retryable(ErrCode::Internal, "child-output-unreadable")
}

pub(super) fn wait_group(
    mut child: Child,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> Result<Output, AttemptError> {
    // Linux limits process IDs to values representable by pid_t.
    let group = Pid::from_raw(child.id().cast_signed());
    let drained = drain_group(&mut child, group, deadline, cancelled);
    // Also kill descendants that closed their pipes before the leader exited.
    // WNOWAIT keeps the group ID from being reassigned before this signal.
    let _ = killpg(group, Signal::SIGKILL);
    let status = child
        .wait()
        .map_err(|_| AttemptError::non_retryable(ErrCode::Internal, "child-wait-failed"));
    let (stdout, stderr) = drained?;
    Ok(Output {
        status: status?,
        stdout,
        stderr,
    })
}

type Buffers = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn drain_group(
    child: &mut Child,
    pid: Pid,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> Result<Buffers, AttemptError> {
    let mut stdout = Drain::new(child.stdout.take(), MAX_STDOUT, true)?;
    let mut stderr = Drain::new(child.stderr.take(), MAX_STDERR, false)?;
    let mut buffer = Zeroizing::new([0_u8; 8192]);
    let mut exited_until = None;
    loop {
        let now = Instant::now();
        if cancelled() {
            return Err(AttemptError::non_retryable(
                ErrCode::Denied,
                "attempt-cancelled",
            ));
        }
        if now >= deadline {
            return Err(AttemptError::non_retryable(
                ErrCode::Timeout,
                "decrypt-timeout",
            ));
        }
        let progress = stdout.read_chunk(&mut buffer[..])? | stderr.read_chunk(&mut buffer[..])?;
        if exited_until.is_none() {
            match waitid(
                Id::Pid(pid),
                WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
            ) {
                Ok(WaitStatus::StillAlive) | Err(Errno::EINTR) => {}
                Ok(_) => {
                    exited_until = now
                        .checked_add(POST_EXIT_DRAIN)
                        .map(|end| end.min(deadline));
                }
                Err(_) => {
                    return Err(AttemptError::non_retryable(
                        ErrCode::Internal,
                        "child-wait-failed",
                    ));
                }
            }
        }
        if let Some(until) = exited_until {
            if stdout.pipe.is_none() && (stderr.pipe.is_none() || now >= until) {
                return Ok((stdout.bytes, stderr.bytes));
            }
            if now >= until {
                return Err(AttemptError::non_retryable(
                    ErrCode::Internal,
                    "sops-stdout-incomplete",
                ));
            }
        }
        if !progress {
            std::thread::sleep(
                POLL_INTERVAL.min(
                    exited_until
                        .unwrap_or(deadline)
                        .saturating_duration_since(Instant::now()),
                ),
            );
        }
    }
}
