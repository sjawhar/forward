use std::io::{self, IoSlice};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::mpsc::TrySendError;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, ppoll};
use nix::sys::time::TimeSpec;

use super::{failed, send_counted};
use crate::listing;
use crate::proto::{ErrCode, Response, format_response};
use crate::server::pool::{self, Submitter};
use crate::server::{Shared, lock_state};

mod admission;

use admission::{Admission, Permit, Refusal};

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const WORKERS: usize = 1;
// Keep at most one request waiting behind the active write.
const QUEUE_DEPTH: usize = 1;

struct Job {
    stream: UnixStream,
    payload: String,
    report: Box<dyn FnOnce(&'static str) + Send>,
    permit: Permit,
}

#[derive(Clone)]
pub(in crate::server) struct Writer {
    jobs: Submitter<Job>,
    admission: Arc<Admission>,
}

impl Writer {
    pub(in crate::server) fn start() -> Self {
        let jobs = pool::spawn(WORKERS, QUEUE_DEPTH, |mut job: Job| {
            if !job.permit.activate() {
                return;
            }
            let result = write(&job.stream, job.payload.as_bytes());
            (job.report)(if result.is_ok() { "ok" } else { "write_failed" });
            if let Err(error) = result {
                tracing::warn!(%error, "GRANTS reply failed");
            }
        });
        Self {
            jobs,
            admission: Arc::default(),
        }
    }

    pub(in crate::server) fn close(&self) {
        self.admission.close();
    }

    pub(in crate::server) fn wait_idle(&self) {
        self.admission.wait_idle();
    }

    pub(in crate::server) fn submit(
        &self,
        stream: UnixStream,
        shared: &Shared,
        report: impl FnOnce(&'static str) + Send + 'static,
    ) -> io::Result<()> {
        let permit = match self.admission.reserve() {
            Ok(permit) => permit,
            Err(Refusal::Closed) => return Ok(()),
            Err(Refusal::Full) => {
                return reject(&stream, report, "metadata writer capacity reached");
            }
        };
        let Some(payload) = snapshot(shared) else {
            return Ok(());
        };
        let job = Job {
            stream,
            payload,
            report: Box::new(report),
            permit,
        };
        let (job, reason) = match self.jobs.try_submit(job) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Full(job)) => (job, "metadata writer capacity reached"),
            Err(TrySendError::Disconnected(job)) => (job, "metadata writer unavailable"),
        };
        reject(&job.stream, job.report, reason)
    }
}

fn reject(
    stream: &UnixStream,
    report: impl FnOnce(&'static str),
    reason: &'static str,
) -> io::Result<()> {
    let result = failed(stream, ErrCode::Internal, reason);
    report(ErrCode::Internal.wire());
    result
}

pub(super) fn snapshot(shared: &Shared) -> Option<String> {
    #[cfg(test)]
    crate::server::tests::metadata::lifecycle::before_snapshot(shared);
    let state = lock_state(&shared.0);
    if state.stopping {
        return None;
    }
    Some(listing::render(
        &state.grants,
        &state.queue,
        &state.receipts,
        &state.capability_grants,
        Instant::now(),
    ))
}

pub(super) fn write(stream: &UnixStream, payload: &[u8]) -> io::Result<()> {
    let started = Instant::now();
    let header = format_response(&Response::OkBytes(payload.len()));
    let mut frame = [IoSlice::new(header.as_bytes()), IoSlice::new(payload)];
    let mut remaining = frame.as_mut_slice();
    while !remaining.is_empty() {
        time_left(started)?;
        match send_counted(stream, remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => IoSlice::advance_slices(&mut remaining, sent),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLOUT)];
                let timeout = TimeSpec::from_duration(time_left(started)?);
                match ppoll(&mut fds, Some(timeout), None) {
                    Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn time_left(started: Instant) -> io::Result<Duration> {
    let left = WRITE_TIMEOUT.saturating_sub(started.elapsed());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}
