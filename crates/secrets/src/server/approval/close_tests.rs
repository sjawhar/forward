use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::super::handle;
use super::super::registration_tests::{command, fixture, install, register};
use super::Outcome;
use crate::decrypt::observation::{self, Point};

const WAIT: Duration = Duration::from_secs(5);
const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn request(frame: &str) -> (UnixStream, UnixStream) {
    let (server, mut client) = UnixStream::pair().unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.write_all(frame.as_bytes()).unwrap();
    (server, client)
}

fn read(mut client: UnixStream) -> String {
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    reply
}

#[test]
fn cached_ciphertext_close_does_not_hold_state_across_lock() {
    let (_directory, shared) = fixture();
    register(&shared, TOKEN, "fixture");
    install(&shared, TOKEN, Instant::now(), WAIT);
    let get = format!("GET\tkey=KEY\ttoken={TOKEN}\n");
    let (server, client) = request(&get);
    handle(server, &shared).unwrap();
    assert_eq!(read(client), "OK\tlen=13\nfixture-value");

    let (closing, observed) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let (get_server, get_client) = request(&get);
    let (lock_server, lock_client) = request("LOCK\n");
    thread::scope(|threads| {
        let shared = &shared;
        threads.spawn(move || {
            observation::install(move |point| {
                if point == Point::BeforeCachedCiphertextClose {
                    closing.send(()).unwrap();
                    resume.recv_timeout(WAIT).unwrap();
                }
            });
            handle(get_server, shared).unwrap();
        });
        observed
            .recv_timeout(WAIT)
            .expect("cached ciphertext did not reach close");
        eprintln!("cached ciphertext close reached its barrier");
        threads.spawn(move || {
            handle(lock_server, shared).unwrap();
            let reply = read(lock_client);
            // Retire the origin before releasing the GET so it cannot enqueue a new approval.
            assert!(matches!(
                command(shared, "UNREGISTER\tsession=fixture"),
                Outcome::Ok
            ));
            let _ = finished.send(reply);
        });
        let early = result.recv_timeout(Duration::from_secs(1));
        release.send(()).unwrap();
        assert_eq!(
            early.as_deref(),
            Ok("OK\n"),
            "LOCK stalled while cached ciphertext close was parked"
        );
        eprintln!("LOCK replied while cached ciphertext close was parked");
        assert!(read(get_client).starts_with("ERR\tDENIED\t"));
    });
}
