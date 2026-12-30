use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::PollTimeout;
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags};

use super::connection::{Identified, ShortConnection};
use super::lease::{Leases, Opening};
use super::{CONNECTION_READ_TIMEOUT, Shared, lock_state, reply};
use crate::proto::ErrCode;

mod accept;
mod connection;
#[cfg(test)]
mod fault_tests;
mod frame;
mod lanes;
#[cfg(test)]
mod limit_tests;
mod listener_watch;
#[cfg(test)]
mod reactor_fixture;
#[cfg(test)]
mod resource_tests;
#[cfg(test)]
mod stamp_tests;
#[cfg(test)]
mod tests;
mod wake;
#[cfg(test)]
mod wake_tests;

pub(super) use accept::registration_limits;
pub(super) use connection::{Admitted, ConnectionLane, accept_stamped, request_lane};
use frame::{FirstFrame, Pending};
pub(super) use lanes::Lanes;

const LISTENER: u64 = 0;
const ORDINARY_SLOTS: usize = 64;
const OVERFLOW_SLOTS: usize = 16;
const FIRST_FRAME_SLOTS: usize = ORDINARY_SLOTS + OVERFLOW_SLOTS;
const ACCEPTS_PER_TURN: usize = 32;
const LEASES_PER_TURN: usize = 8;
const DESCRIPTOR_BACKOFF: Duration = Duration::from_millis(25);
const STREAM_EVENTS: EpollFlags = EpollFlags::EPOLLIN.union(EpollFlags::EPOLLRDHUP);

struct Admission {
    epoll: Epoll,
    leases: Leases,
    pending: BTreeMap<u64, Pending>,
    deferred: VecDeque<Opening>,
    next_key: u64,
    listener_enabled: bool,
    accept_after: Option<Instant>,
    spare: Option<File>,
}

impl Admission {
    fn new(lease_limit: usize) -> io::Result<Self> {
        Ok(Self {
            epoll: Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?,
            leases: Leases::new(lease_limit),
            pending: BTreeMap::new(),
            deferred: VecDeque::new(),
            next_key: LISTENER,
            listener_enabled: false,
            accept_after: None,
            spare: Some(File::open("/dev/null")?),
        })
    }

    fn has_slot(&self) -> bool {
        self.pending.len().saturating_add(self.deferred.len()) < FIRST_FRAME_SLOTS
    }

    fn wait_time(&self, now: Instant, stop: Option<&AtomicBool>) -> PollTimeout {
        if !self.deferred.is_empty() {
            return PollTimeout::ZERO;
        }
        let first_frame = self
            .pending
            .first_key_value()
            .map(|(_, pending)| pending.deadline);
        let timeout = first_frame
            .into_iter()
            .chain(self.accept_after)
            .map(|deadline| deadline.saturating_duration_since(now))
            .chain(stop.map(|_| Duration::from_millis(100)))
            .min();
        // Round up to epoll's millisecond resolution to avoid spinning on the
        // final fraction of a deadline.
        timeout.map_or(PollTimeout::NONE, |duration| {
            let millis = duration.as_micros().div_ceil(1000);
            u16::try_from(millis).map_or(PollTimeout::MAX, PollTimeout::from)
        })
    }

    fn expire_frames(&mut self, now: Instant) {
        // Connection keys increase in accept order, as do the deadlines.
        while let Some((_, pending)) = self.pending.first_key_value() {
            if pending.deadline > now {
                break;
            }
            self.pending.pop_first();
        }
    }

    fn read_ready(&mut self, key: u64, lanes: &Lanes) -> io::Result<()> {
        let Some(pending) = self.pending.get_mut(&key) else {
            return Ok(());
        };
        if pending.deadline <= Instant::now() {
            self.pending.remove(&key);
            return Ok(());
        }
        let frame = match pending.read() {
            Ok(FirstFrame::Waiting) => return Ok(()),
            Ok(frame) => frame,
            Err(error) => {
                tracing::warn!(%error, "first frame read failed");
                FirstFrame::Closed
            }
        };
        let Some(Pending {
            connection: Admitted { stream, stamp, .. },
            peer,
            ..
        }) = self.pending.remove(&key)
        else {
            return Ok(());
        };
        if let Err(error) = self.epoll.delete(&stream) {
            let _ = reply::failed(
                &stream,
                ErrCode::Internal,
                "could not remove first-frame watch",
            );
            tracing::warn!(%error, "first-frame watch removal failed");
            return Ok(());
        }
        match frame {
            FirstFrame::Short(request) => lanes.submit(ShortConnection {
                stream,
                stamp,
                peer,
                request,
            })?,
            FirstFrame::Lease(opener) => {
                self.deferred
                    .push_back(Opening::new(key, stream, peer.caller, opener));
            }
            FirstFrame::Invalid(code, reason) => {
                let _ = reply::failed(&stream, code, reason);
            }
            FirstFrame::Waiting | FirstFrame::Closed => {}
        }
        Ok(())
    }

    fn commit_leases(&mut self, shared: &Shared) {
        for _ in 0..LEASES_PER_TURN {
            let Some(opening) = self.deferred.pop_front() else {
                break;
            };
            self.leases.open(&self.epoll, shared, opening);
        }
    }

    fn run(
        &mut self,
        listener: &UnixListener,
        lanes: &Lanes,
        shared: &Shared,
        stop: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let wake = wake::register(&self.epoll, shared)?;
        let mut events = [EpollEvent::empty(); 128];
        let stop_requested = || stop.is_some_and(|flag| flag.load(Ordering::Relaxed));
        while !stop_requested() {
            let now = Instant::now();
            self.watch_listener(listener, now)?;
            let count = match self.epoll.wait(&mut events, self.wait_time(now, stop)) {
                Ok(count) => count,
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            };
            if stop_requested() {
                break;
            }
            let batch = events
                .get(..count)
                .ok_or_else(|| io::Error::other("invalid epoll event count"))?;
            let keys = || batch.iter().map(EpollEvent::data);
            if keys().any(|key| key == wake::RETIRED) {
                let _ = wake.read();
                self.leases.reconcile_retired(&self.epoll, shared);
            }
            if let Err(error) = self.leases.retire_ready(&self.epoll, shared, keys()) {
                tracing::warn!(%error, "lease readiness check failed");
            }
            self.expire_frames(Instant::now());
            // epoll rotates through ready descriptors when a batch fills.
            // Each pending descriptor gets at most one bounded receive per turn.
            for key in keys().filter(|&key| key != LISTENER) {
                self.read_ready(key, lanes)?;
            }
            self.commit_leases(shared);
            if self.listener_enabled && keys().any(|key| key == LISTENER) {
                self.accept(listener, shared)?;
            }
        }
        Ok(())
    }
}

pub(super) fn run(
    listener: UnixListener,
    lanes: &Lanes,
    shared: &Shared,
    stop: Option<&AtomicBool>,
    lease_limit: usize,
    metadata_writer: &reply::metadata::Writer,
) -> io::Result<()> {
    let mut admission = Admission::new(lease_limit)?;
    let result = admission.run(&listener, lanes, shared, stop);
    // Stop acceptance even if a worker still holds the state lock during a send.
    drop(listener);
    lock_state(&shared.0).commit_stop(metadata_writer);
    admission.leases.close_all(&admission.epoll, shared);
    result
}
