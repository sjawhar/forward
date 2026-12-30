use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;
use crate::grants::RegistrationId;
use crate::server::admission::{Lanes, run};
use crate::server::connection::handle_short_for_test;
use crate::server::faults::{Plan, install};
use crate::server::lock_state;
use crate::server::pool::test_channel;
use crate::server::registration_tests::{A, B, fixture};
use crate::server::reply::metadata::Writer;

const WAIT: Duration = Duration::from_secs(3);

#[test]
fn exhausted_listener_watch_retries_after_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("listener")).unwrap();
    let mut admission = Admission::new(2).unwrap();
    let now = Instant::now();
    admission.watch_listener(&listener, now).unwrap();
    assert!(admission.listener_enabled);
    admission.epoll.delete(&listener).unwrap();
    admission.listener_enabled = false;
    let plan = Arc::new(Plan::default());
    install(&plan);
    plan.listener.store(true, Ordering::SeqCst);
    admission.watch_listener(&listener, now).unwrap();
    assert_eq!(plan.fired.load(Ordering::SeqCst), 1);
    assert!(!admission.listener_enabled);
    assert_eq!(
        admission.accept_after,
        now.checked_add(Duration::from_millis(25))
    );
    admission.watch_listener(&listener, now).unwrap();
    assert_eq!(plan.fired.load(Ordering::SeqCst), 1);
    plan.listener.store(false, Ordering::SeqCst);
    admission
        .watch_listener(&listener, admission.accept_after.unwrap())
        .unwrap();
    assert!(admission.listener_enabled);
}

/// Code-reviewer C1: a listener rearm that fails with ENOSPC must leave the
/// reactor serving its established leases and resume admission later.
#[test]
fn a_failed_listener_rearm_keeps_leases_live_and_admission_resumes() {
    let (dir, shared) = fixture();
    let path = dir.path().join("rearm");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (submitter, short) = test_channel(8);
    let lanes = Lanes {
        main: submitter.clone(),
        fast: submitter.clone(),
        control: submitter.clone(),
        subscription: submitter,
    };
    let plan = Arc::new(Plan::default());
    let stop = Arc::new(AtomicBool::new(false));
    let reactor = {
        let (plan, stop, shared) = (Arc::clone(&plan), Arc::clone(&stop), Arc::clone(&shared));
        std::thread::spawn(move || {
            install(&plan);
            let writer = Writer::start();
            run(listener, &lanes, &shared, Some(&stop), 2, &writer)
        })
    };
    let connect = || {
        let stream = UnixStream::connect(&path).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream
    };
    let instance = lock_state(&shared.0).instance.clone();
    let open = |token: &str, name: &str| {
        let mut client = BufReader::new(connect());
        writeln!(
            client.get_mut(),
            "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}"
        )
        .unwrap();
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert_eq!(
            ack,
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        client
    };
    let mut old = open(A, "old");
    let healthy = open(B, "healthy");
    plan.listener.store(true, Ordering::SeqCst);
    // Eighty empty peers pause the listener. Expiry then frees their slots,
    // and every rearm fails while the fault stays armed.
    let idle: Vec<_> = (0..80).map(|_| connect()).collect();
    let start = Instant::now();
    while plan.fired.load(Ordering::SeqCst) == 0 {
        assert!(start.elapsed() < WAIT, "the listener was never rearmed");
        std::thread::sleep(Duration::from_millis(5));
    }
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(old.get_mut().read(&mut [0]).unwrap(), 0);
    assert!(plan.listener.load(Ordering::SeqCst) && !reactor.is_finished());
    let state = lock_state(&shared.0);
    assert!(state.registry.by_id(RegistrationId(1)).is_none());
    assert!(state.registry.active(RegistrationId(2)));
    assert!(!state.stopping);
    drop(state);
    plan.listener.store(false, Ordering::SeqCst);
    let mut resumed = BufReader::new(connect());
    resumed.get_mut().write_all(b"HELLO\tversion=4\n").unwrap();
    handle_short_for_test(short.recv_timeout(WAIT).unwrap(), &shared).unwrap();
    let mut header = String::new();
    resumed.read_line(&mut header).unwrap();
    assert!(header.starts_with("OK\tversion=4 instance="), "{header:?}");
    assert!(lock_state(&shared.0).registry.active(RegistrationId(2)));
    stop.store(true, Ordering::Relaxed);
    reactor.join().unwrap().unwrap();
    drop((idle, healthy));
}
