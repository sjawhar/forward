//! Test-analyzer H7: faults injected at the system calls of a running reactor.
//! Each arm observes its fault, refuses only the new work, acquires no
//! registration ID, retires a lease that closes during the fault, keeps an
//! unrelated lease, and admits new work after recovery.

use std::io::{BufRead, Read};
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::sync::atomic::Ordering;
use std::time::Instant;

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use super::reactor_fixture::{Reactor, WAIT};
use crate::grants::RegistrationId;
use crate::server::faults::Plan;
use crate::server::lock_state;
use crate::server::registration_tests::{A, B};

const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn wait_until(condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < WAIT, "condition not reached");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Closes `old` during the fault and checks the reactor kept serving.
fn retire_during_fault(
    reactor: &Reactor,
    old: &mut std::io::BufReader<std::os::unix::net::UnixStream>,
) {
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(old.read(&mut [0]).unwrap(), 0);
    let state = lock_state(&reactor.shared.0);
    assert!(state.registry.by_id(RegistrationId(1)).is_none());
    assert!(state.registry.active(RegistrationId(2)));
    assert_eq!(state.registry.watermark(), RegistrationId(2));
    assert!(!state.stopping);
    drop(state);
    assert!(reactor.is_running());
}

fn recover(reactor: Reactor) {
    let mut client = reactor.connect();
    let hello = reactor.short(&mut client, "HELLO\tversion=4");
    assert!(hello.starts_with("OK\tversion=4 instance="), "{hello:?}");
    let _fresh = reactor.lease(C, "fresh");
    assert_eq!(
        lock_state(&reactor.shared.0).registry.watermark(),
        RegistrationId(3)
    );
    reactor.stop();
}

#[test]
fn enfile_at_accept_pauses_admission_and_keeps_serving_leases() {
    let reactor = Reactor::start(4);
    let mut old = reactor.lease(A, "old");
    let _healthy = reactor.lease(B, "healthy");
    reactor
        .plan
        .accept
        .store(Errno::ENFILE as i32, Ordering::SeqCst);
    let mut queued = reactor.connect();
    // Two failures prove the accept backoff retries while the fault lasts.
    wait_until(|| reactor.fired() >= 2);
    retire_during_fault(&reactor, &mut old);
    let mut ready = [PollFd::new(queued.get_ref().as_fd(), PollFlags::POLLIN)];
    assert_eq!(poll(&mut ready, PollTimeout::ZERO).unwrap(), 0);
    reactor.plan.accept.store(0, Ordering::SeqCst);
    let hello = reactor.short(&mut queued, "HELLO\tversion=4");
    assert!(hello.starts_with("OK\tversion=4 "), "{hello:?}");
    recover(reactor);
}

#[test]
fn a_pin_failure_refuses_one_peer_and_admission_resumes() {
    let reactor = Reactor::start(4);
    let mut old = reactor.lease(A, "old");
    let _healthy = reactor.lease(B, "healthy");
    reactor.plan.pin.store(true, Ordering::SeqCst);
    let mut refused = reactor.connect();
    let mut reply = String::new();
    refused.read_line(&mut reply).unwrap();
    assert_eq!(reply, "ERR\tINTERNAL\tcould not pin connection owner\n");
    assert_eq!(reactor.fired(), 1);
    retire_during_fault(&reactor, &mut old);
    recover(reactor);
}

fn refused_opener(arm: impl FnOnce(&Plan), expected: &str) {
    let reactor = Reactor::start(4);
    let mut old = reactor.lease(A, "old");
    let _healthy = reactor.lease(B, "healthy");
    arm(&reactor.plan);
    let (mut refused, reply) = reactor.open(C, "fresh");
    assert_eq!(reply, expected);
    assert_eq!(refused.read(&mut [0]).unwrap(), 0);
    assert_eq!(reactor.fired(), 1);
    retire_during_fault(&reactor, &mut old);
    recover(reactor);
}

#[test]
fn a_failed_stream_watch_publishes_no_lease() {
    refused_opener(
        |plan| plan.watch.store(1, Ordering::SeqCst),
        "ERR\tINTERNAL\tcould not watch lease descriptors\n",
    );
}

#[test]
fn a_failed_owner_watch_after_the_stream_watch_publishes_no_lease() {
    refused_opener(
        |plan| plan.watch.store(2, Ordering::SeqCst),
        "ERR\tINTERNAL\tcould not watch lease descriptors\n",
    );
}

#[test]
fn a_failed_reconciliation_leaves_the_opener_unacknowledged() {
    refused_opener(
        |plan| plan.reconcile.store(true, Ordering::SeqCst),
        "ERR\tINTERNAL\tlease reconciliation failed\n",
    );
}
