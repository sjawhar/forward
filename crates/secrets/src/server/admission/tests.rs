use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use super::*;
use crate::server::lock_state;
use crate::server::registration_tests::fixture;

#[test]
fn first_frame_slots_park_the_listener_and_serve_fragmented_overflow() {
    let (dir, shared) = fixture();
    let path = dir.path().join("slot-test");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut admission = Admission::new(256).unwrap();
    let ordinary: Vec<_> = (0..64)
        .map(|_| UnixStream::connect(&path).unwrap())
        .collect();
    admission.accept(&listener, &shared).unwrap();
    assert_eq!(admission.pending.len(), 32);
    admission.accept(&listener, &shared).unwrap();
    assert_eq!(admission.pending.len(), 64);
    assert!(
        admission
            .pending
            .values()
            .all(|pending| pending.connection.stamp == crate::grants::RegistrationId::default())
    );
    let mut overflow = UnixStream::connect(&path).unwrap();
    let other: Vec<_> = (0..15)
        .map(|_| UnixStream::connect(&path).unwrap())
        .collect();
    admission.watch_listener(&listener, Instant::now()).unwrap();
    admission.accept(&listener, &shared).unwrap();
    assert_eq!(admission.pending.len(), 80);
    assert!(!admission.has_slot());

    let mut backlog = UnixStream::connect(&path).unwrap();
    backlog.write_all(b"LOCK\n").unwrap();
    admission.watch_listener(&listener, Instant::now()).unwrap();
    let mut events = [EpollEvent::empty(); 4];
    assert_eq!(
        admission
            .epoll
            .wait(&mut events, PollTimeout::ZERO)
            .unwrap(),
        0
    );
    assert!(!admission.listener_enabled);

    let (main, _main_rx) = crate::server::pool::test_channel(1);
    let (fast, fast_rx) = crate::server::pool::test_channel(1);
    let (control, control_rx) = crate::server::pool::test_channel(1);
    let (subscription, _subscription_rx) = crate::server::pool::test_channel(1);
    let lanes = Lanes {
        main,
        fast,
        control,
        subscription,
    };
    let overflow_key = 65;
    overflow.write_all(b"HELLO\tver").unwrap();
    admission.read_ready(overflow_key, &lanes).unwrap();
    assert_eq!(admission.pending.len(), 80);
    assert!(fast_rx.try_recv().is_err());
    overflow.write_all(b"sion=4\n").unwrap();
    overflow.shutdown(Shutdown::Write).unwrap();
    admission.read_ready(overflow_key, &lanes).unwrap();
    let short = fast_rx.try_recv().unwrap();
    crate::server::connection::handle_short_for_test(short, &shared).unwrap();
    overflow
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut header = String::new();
    BufReader::new(overflow).read_line(&mut header).unwrap();
    assert!(header.starts_with("OK\tversion=4 "), "{header:?}");

    admission.watch_listener(&listener, Instant::now()).unwrap();
    assert_eq!(admission.epoll.wait(&mut events, 1000_u16).unwrap(), 1);
    assert_eq!(events.first().unwrap().data(), LISTENER);
    admission.accept(&listener, &shared).unwrap();
    assert_eq!(admission.pending.len(), 80);
    admission.read_ready(81, &lanes).unwrap();
    crate::server::connection::handle_short_for_test(control_rx.try_recv().unwrap(), &shared)
        .unwrap();
    backlog
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    header.clear();
    BufReader::new(backlog).read_line(&mut header).unwrap();
    assert_eq!(header, "OK\n");

    let accepted = admission.pending.get(&1).unwrap().connection.accepted_at;
    let first_deadline = accepted.checked_add(Duration::from_millis(250)).unwrap();
    admission.expire_frames(first_deadline.checked_sub(Duration::from_nanos(1)).unwrap());
    assert_eq!(admission.pending.len(), 79);
    admission.expire_frames(first_deadline);
    assert!(!admission.pending.contains_key(&1));
    drop((ordinary, other));
}

/// Test-analyzer H5: a partial line gets the same window as an empty stream,
/// a literal 250 ms from accept. A final fragment that is already readable
/// when the window ends does not extend it.
#[test]
fn a_partial_first_line_expires_at_its_accept_window() {
    let (dir, shared) = fixture();
    let path = dir.path().join("partial-test");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut admission = Admission::new(256).unwrap();
    let mut partial = UnixStream::connect(&path).unwrap();
    admission.accept(&listener, &shared).unwrap();
    let (submitter, short) = crate::server::pool::test_channel(1);
    let lanes = Lanes {
        main: submitter.clone(),
        fast: submitter.clone(),
        control: submitter.clone(),
        subscription: submitter,
    };
    partial.write_all(b"HELLO\tver").unwrap();
    admission.read_ready(1, &lanes).unwrap();
    assert!(admission.pending.contains_key(&1));
    partial.write_all(b"sion=4\n").unwrap();
    let accepted = admission.pending.get(&1).unwrap().connection.accepted_at;
    let deadline = accepted.checked_add(Duration::from_millis(250)).unwrap();
    admission.expire_frames(deadline.checked_sub(Duration::from_nanos(1)).unwrap());
    assert!(admission.pending.contains_key(&1));
    admission.expire_frames(deadline);
    assert!(admission.pending.is_empty());
    assert!(short.try_recv().is_err());
}

#[test]
fn completed_openers_use_eight_commit_budget_and_resume_without_ready_bytes() {
    let (dir, shared) = fixture();
    let path = dir.path().join("deferred-test");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut admission = Admission::new(256).unwrap();
    let instance = lock_state(&shared.0).instance.clone();
    let mut clients: Vec<_> = (1..=9).map(|index| {
        let mut stream = UnixStream::connect(&path).unwrap();
        writeln!(stream, "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={index:064x}\tsession=s{index}").unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        BufReader::new(stream)
    }).collect();
    admission.accept(&listener, &shared).unwrap();
    let (main, _main_rx) = crate::server::pool::test_channel(1);
    let (fast, _fast_rx) = crate::server::pool::test_channel(1);
    let (control, _control_rx) = crate::server::pool::test_channel(1);
    let (subscription, _subscription_rx) = crate::server::pool::test_channel(1);
    let lanes = Lanes {
        main,
        fast,
        control,
        subscription,
    };
    for key in 1..=9 {
        admission.read_ready(key, &lanes).unwrap();
    }
    assert!(admission.pending.is_empty());
    assert_eq!(admission.deferred.len(), 9);
    admission.commit_leases(&shared);
    assert_eq!(lock_state(&shared.0).registry.watermark().0, 8);
    assert_eq!(admission.deferred.len(), 1);
    let mut events = [EpollEvent::empty(); 10];
    assert_eq!(
        admission
            .epoll
            .wait(&mut events, PollTimeout::ZERO)
            .unwrap(),
        0
    );
    assert_eq!(admission.wait_time(Instant::now(), None), PollTimeout::ZERO);
    admission.commit_leases(&shared);
    assert_eq!(lock_state(&shared.0).registry.watermark().0, 9);
    for client in &mut clients {
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert!(ack.starts_with("OK\tstatus=registered "), "{ack:?}");
    }
}
