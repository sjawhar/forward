use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::*;
use crate::grants::RegistrationId;
use crate::server::pool::test_channel;
use crate::server::registration_tests::{A, B, fixture, install};
use crate::server::reply::metadata::Writer;

#[test]
fn external_retirement_wakes_the_idle_reactor_and_only_closes_retired_sockets() {
    let (dir, shared) = fixture();
    let path = dir.path().join("wake");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (tx, _rx) = test_channel(1);
    let lanes = Lanes {
        main: tx.clone(),
        fast: tx.clone(),
        control: tx.clone(),
        subscription: tx,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let reactor_stop = Arc::clone(&stop);
    let reactor_state = Arc::clone(&shared);
    let reactor = std::thread::spawn(move || {
        let writer = Writer::start();
        run(
            listener,
            &lanes,
            &reactor_state,
            Some(&reactor_stop),
            2,
            &writer,
        )
    });
    let instance = lock_state(&shared.0).instance.clone();
    let open = |name: &str, token: &str| {
        let mut client = BufReader::new(UnixStream::connect(&path).unwrap());
        client
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let frame = format!(
            "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}\n"
        );
        client.get_mut().write_all(frame.as_bytes()).unwrap();
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert_eq!(
            ack,
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        client
    };
    let mut old = open("old", A);
    let mut healthy = open("healthy", B);
    install(&shared, B, Instant::now(), Duration::from_secs(10));
    let retired = RegistrationId(1);
    lock_state(&shared.0).retire_registrations([retired, retired]);
    let closed = old.read(&mut [0]);
    let healthy_before_stop = lock_state(&shared.0).registry.active(RegistrationId(2));
    stop.store(true, Ordering::Relaxed);
    reactor.join().unwrap().unwrap();
    assert_eq!(closed.unwrap(), 0);
    assert!(healthy_before_stop);
    assert_eq!(healthy.read(&mut [0]).unwrap(), 0);
    let state = lock_state(&shared.0);
    assert!(
        state.stopping
            && state.grants.is_empty()
            && state.registry.by_id(RegistrationId(2)).is_none()
    );
    drop(state);
}
