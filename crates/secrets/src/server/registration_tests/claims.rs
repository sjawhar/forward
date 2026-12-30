use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::registration_tests::{fixture, install, register};
use super::*;
use crate::grants::on_checked;
use crate::secret::SecretName;

const OLD: &str = "fixture";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const WAIT: Duration = Duration::from_secs(5);

#[test]
fn checked_legacy_claim_cannot_apply_to_a_same_name_replacement() {
    for verb in ["REGISTER", "UNREGISTER"] {
        for widened_stamp in [false, true] {
            stale_claim(verb, widened_stamp);
        }
    }
}

fn stale_claim(verb: &str, widened_stamp: bool) {
    let (dir, shared) = fixture();
    register(&shared, A, OLD);
    let path = dir.path().join("claim.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    let mut admitted = accept_stamped(&listener, &shared).unwrap();
    let listener_stamp = admitted.stamp;
    assert_eq!(listener_stamp, RegistrationId(1));
    // Widen only the control arm to exercise the exact-ID recheck independently.
    if widened_stamp {
        admitted.stamp = RegistrationId(u64::MAX);
    }
    let request = if verb == "REGISTER" {
        format!("REGISTER\tsession={OLD}\ttoken={C}\tpid=1\n")
    } else {
        format!("UNREGISTER\tsession={OLD}\n")
    };
    client.write_all(request.as_bytes()).unwrap();
    let (checked, reached) = mpsc::channel();
    let (resume, held) = mpsc::channel();
    thread::scope(|threads| {
        let shared = &shared;
        let handler = threads.spawn(move || {
            on_checked(move || {
                checked.send(()).unwrap();
                held.recv_timeout(WAIT).unwrap();
            });
            handle_admitted(admitted, shared).unwrap();
        });
        reached.recv_timeout(WAIT).unwrap();
        register(shared, B, OLD);
        let replacement = install(shared, B, Instant::now(), Duration::from_secs(90));
        let new_id = replacement.registration().unwrap();
        assert!(new_id > listener_stamp);
        resume.send(()).unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        handler.join().unwrap();
        let state = lock_state(&shared.0);
        assert!(
            state.registry.by_id(new_id).is_some(),
            "stale {verb} retired the replacement: {reply:?}"
        );
        assert!(
            state
                .grants
                .get(
                    &replacement,
                    &SecretName::parse("KEY").unwrap(),
                    Instant::now()
                )
                .is_some()
        );
        drop(state);
        assert!(
            reply.starts_with("ERR\tDENIED\t"),
            "stale {verb}: {reply:?}"
        );
    });
}
