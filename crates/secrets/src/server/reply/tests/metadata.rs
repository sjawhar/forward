use std::thread;

use nix::sys::socket::sockopt::SndBuf;
use nix::sys::socket::{getsockopt, setsockopt};

use super::*;
use crate::grants::{GrantOrigin, Scope};
use crate::secret::{SecretBytes, SecretName};
use crate::server::reply::metadata::{snapshot, write};

const WAIT: Duration = Duration::from_secs(5);

fn populate(shared: &Shared) -> Vec<String> {
    register(shared, "fixture", A);
    let keys: Vec<_> = (0..70)
        .map(|i| format!("KEY_{i:03}{}", "A".repeat(121)))
        .collect();
    let store = lock_state(&shared.0).store.clone();
    let identity = store.identity(&SecretName::parse("KEY").unwrap()).unwrap();
    let mut state = lock_state(&shared.0);
    for key in &keys {
        state.grants.insert(
            Scope::Session(RegistrationId(1)),
            SecretName::parse(key).unwrap(),
            SecretBytes::from_vec(b"fixture".to_vec()),
            Instant::now(),
            GrantOrigin {
                source: "test".to_owned(),
                identity: identity.clone(),
            },
            Duration::from_secs(90),
        );
    }
    drop(state);
    keys
}

fn listing_connection() -> (UnixStream, UnixStream) {
    let (server, reader) = UnixStream::pair().unwrap();
    setsockopt(&server, SndBuf, &1024).unwrap();
    assert!(getsockopt(&server, SndBuf).unwrap() <= 4_608);
    reader.set_read_timeout(Some(WAIT)).unwrap();
    (server, reader)
}

#[test]
fn grants_resumes_a_short_kernel_write_and_sends_every_row() {
    let (_dir, shared) = fixture();
    let keys = populate(&shared);
    let payload = snapshot(&shared).unwrap();
    let (server, mut reader) = listing_connection();
    let (partial, observed) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    thread::scope(|threads| {
        let serving = threads.spawn(move || {
            SEND_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |socket, slices| {
                    let offered: usize = slices.iter().map(|slice| slice.len()).sum();
                    let accepted = send_once(socket, slices)?;
                    partial.send((accepted, offered)).unwrap();
                    resume.recv_timeout(WAIT).unwrap();
                    Ok(accepted)
                }));
            });
            write(&server, payload.as_bytes())
        });
        let (accepted, offered) = observed.recv_timeout(WAIT).unwrap();
        assert!(
            offered > 8_000 && (1..offered).contains(&accepted),
            "kernel did not write a partial listing: {accepted}/{offered}"
        );
        release.send(()).unwrap();
        let mut frame = String::new();
        reader.read_to_string(&mut frame).unwrap();
        assert_listing(&frame, &keys);
        serving.join().unwrap().unwrap();
    });
}

fn assert_listing(frame: &str, keys: &[String]) {
    let (header, payload) = frame.split_once('\n').unwrap();
    let announced = header
        .strip_prefix("OK\tlen=")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert_eq!(
        payload.len(),
        announced,
        "GRANTS closed before delivering its announced payload"
    );
    let mut rows = payload.lines();
    assert_eq!(rows.next(), Some("SECRET GRANT\tSCOPE\tEXPIRES"));
    for key in keys {
        let mut fields = rows.next().unwrap().split('\t');
        assert_eq!(fields.next(), Some(key.as_str()));
        assert_eq!(fields.next(), Some("session"));
        assert!(
            fields
                .next()
                .unwrap()
                .strip_suffix('s')
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert!(fields.next().is_none());
    }
    assert!(rows.next().is_none());
}

#[test]
fn a_grants_reader_that_never_drains_hits_a_write_deadline() {
    let (_dir, shared) = fixture();
    populate(&shared);
    let (server, mut client) = listing_connection();
    let payload = snapshot(&shared).unwrap();
    let result = write(&server, payload.as_bytes());
    drop(server);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    let mut frame = String::new();
    client.read_to_string(&mut frame).unwrap();
    let (header, prefix) = frame.split_once('\n').unwrap();
    let announced = header
        .strip_prefix("OK\tlen=")
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(prefix.len() < announced);
}
