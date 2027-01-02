use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use super::*;
use crate::grants::RegistrationId;
use crate::server::connection::handle_short_for_test;
use crate::server::dispatch::Outcome;
use crate::server::pool::test_channel;
use crate::server::registration_tests::{A, B, OLD, command, fixture, install, register};

fn lane() -> (Lanes, std::sync::mpsc::Receiver<ShortConnection>) {
    let (submitter, ready) = test_channel(8);
    let lanes = Lanes {
        main: submitter.clone(),
        fast: submitter.clone(),
        control: submitter.clone(),
        subscription: submitter,
    };
    (lanes, ready)
}

fn reply(queued: ShortConnection, mut client: UnixStream, shared: &Shared) -> String {
    handle_short_for_test(queued, shared).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn accepted_session_frames_and_mutations_cannot_use_a_newer_registration() {
    for completed_before_replacement in [false, true] {
        for (frame, expected) in [
            (format!("GET\tkey=KEY\ttoken={A}"), "ERR\tUNKNOWN_TOKEN\t"),
            (
                format!("REQUEST\tkey=KEY\ttoken={A}"),
                "ERR\tUNKNOWN_TOKEN\t",
            ),
            (
                format!("AUTHORIZE\tcap=browser\ttoken={A}"),
                "ERR\tUNKNOWN_TOKEN\t",
            ),
            (
                format!("REGISTER\tsession={OLD}\ttoken={A}\tpid=1"),
                "ERR\tDENIED\t",
            ),
            (
                format!("REGISTER\tsession=other\ttoken={A}\tpid=1"),
                "ERR\tDENIED\t",
            ),
            (
                format!("REGISTER\tsession={OLD}\ttoken={B}\tpid=1"),
                "ERR\tDENIED\t",
            ),
            (format!("UNREGISTER\tsession={OLD}"), "ERR\tDENIED\t"),
            ("UNREGISTER\tsession=absent".to_owned(), "OK\n"),
        ] {
            let (dir, shared) = fixture();
            let path = dir.path().join("listener");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            register(&shared, A, OLD);
            let mut client = UnixStream::connect(&path).unwrap();
            client.write_all(frame.as_bytes()).unwrap();
            if completed_before_replacement {
                client.write_all(b"\n").unwrap();
            }
            let (lanes, ready) = lane();
            let mut admission = Admission::new(256).unwrap();
            admission.accept(&listener, &shared).unwrap();
            assert_eq!(
                admission.pending.get(&1).unwrap().connection.stamp,
                RegistrationId(1)
            );
            admission.read_ready(1, &lanes).unwrap();
            let queued = ready.try_recv().ok();
            assert_eq!(queued.is_some(), completed_before_replacement);
            assert!(matches!(
                command(&shared, &format!("UNREGISTER\tsession={OLD}")),
                Outcome::Ok
            ));
            register(&shared, A, OLD);
            install(&shared, A, Instant::now(), Duration::from_secs(30));
            if !completed_before_replacement {
                client.write_all(b"\n").unwrap();
            }
            let queued = queued.unwrap_or_else(|| {
                admission.read_ready(1, &lanes).unwrap();
                ready.try_recv().unwrap()
            });
            let stale = reply(queued, client, &shared);
            assert!(
                stale.starts_with(expected),
                "{} yielded {stale:?}",
                frame.split('\t').next().unwrap()
            );
            assert!(!stale.contains("fixture-value"));
            let mut current = UnixStream::connect(&path).unwrap();
            current
                .write_all(format!("GET\tkey=KEY\ttoken={A}\n").as_bytes())
                .unwrap();
            admission.accept(&listener, &shared).unwrap();
            admission.read_ready(2, &lanes).unwrap();
            assert_eq!(
                reply(ready.try_recv().unwrap(), current, &shared),
                "OK\tlen=13\nfixture-value"
            );
        }
    }
}

#[test]
fn a_complete_frame_in_the_kernel_backlog_gets_the_eventual_accept_stamp() {
    let (dir, shared) = fixture();
    let path = dir.path().join("listener");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    register(&shared, A, OLD);
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .write_all(format!("GET\tkey=KEY\ttoken={B}\n").as_bytes())
        .unwrap();
    register(&shared, B, OLD);
    install(&shared, B, Instant::now(), Duration::from_secs(30));
    let (lanes, ready) = lane();
    let mut admission = Admission::new(256).unwrap();
    admission.accept(&listener, &shared).unwrap();
    assert_eq!(
        admission.pending.get(&1).unwrap().connection.stamp,
        RegistrationId(2)
    );
    admission.read_ready(1, &lanes).unwrap();
    assert_eq!(
        reply(ready.try_recv().unwrap(), client, &shared),
        "OK\tlen=13\nfixture-value"
    );
}
