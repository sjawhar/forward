use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::ScopeKey;
use super::*;
use crate::server::pool::Reservations;
use crate::server::serving::serve_with_sweep;

#[path = "capacity/rotation.rs"]
mod rotation;

const GUARD: Duration = Duration::from_secs(5);

type Sample = (Scope, mpsc::Sender<()>);

fn gated_sample(entered: &mpsc::Sender<Sample>, scope: &Scope) -> bool {
    let (release, resume) = mpsc::channel();
    if entered.send((scope.clone(), release)).is_ok() {
        let _ = resume.recv_timeout(Duration::from_secs(40));
    }
    confirmed_missing(scope)
}

type Populated = (Vec<Scope>, [GrantId; 2], Vec<nix::pty::OpenptyResult>);

fn populate(state: &mut State, root: &Path, missing_last: bool) -> Populated {
    let (scopes, mut open): (Vec<_>, Vec<_>) = (0..9)
        .map(|n| terminal(&root.join(format!("terminal-{n}"))))
        .unzip();
    if missing_last {
        drop(open.pop());
    }
    let (last, earlier) = scopes.split_last().unwrap();
    for scope in earlier {
        install(state, scope, "KEY");
    }
    let ids = [install(state, last, "KEY"), install(state, last, "EXTRA")];
    (scopes, ids, open)
}

fn response(path: &Path, frame: &str) -> String {
    let mut peer = UnixStream::connect(path).unwrap();
    peer.set_read_timeout(Some(GUARD)).unwrap();
    writeln!(peer, "{frame}").unwrap();
    let mut wire = String::new();
    peer.read_to_string(&mut wire).unwrap();
    wire
}

#[test]
fn sweep_ticks_and_stops_while_four_syscalls_are_held_and_five_keys_wait() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("human")).unwrap();
    std::fs::write(root.path().join("human/KEY.env"), b"ciphertext").unwrap();
    let config = crate::server::tests::test_config(root.path());
    let socket_path = config.socket_path.clone();
    let listener = crate::server::listener(&config).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_server = Arc::clone(&stop);
    let fixtures = root.path().to_owned();
    let (entered, calls) = mpsc::channel();
    let (tick, observed) = mpsc::channel();
    let (returned, finished) = mpsc::channel();
    let (seeded, keys) = mpsc::channel();
    let server = thread::spawn(move || {
        serve_with_sweep(listener, config, Some(&stop_server), |shared| {
            let (scopes, _, open) = populate(&mut lock_state(&shared.0), &fixtures, false);
            seeded.send((scopes, open)).unwrap();
            let shared = Arc::clone(shared);
            thread::spawn(move || {
                prune_tokenless_with(
                    &shared,
                    move |scope| gated_sample(&entered, scope),
                    |pending| {
                        let _ = tick.send(pending.len());
                    },
                );
                let _ = returned.send(());
            });
        })
    });
    let (keys, _open) = keys.recv_timeout(GUARD).unwrap();
    let held: Vec<_> = (0..4).map(|_| calls.recv_timeout(GUARD).unwrap()).collect();
    assert_eq!(keys.len(), 9);
    assert!(
        keys.iter()
            .take(4)
            .all(|key| held.iter().any(|(actual, _)| actual == key))
    );
    let ticks = [observed.recv_timeout(GUARD), observed.recv_timeout(GUARD)];
    let lock = response(&socket_path, "LOCK");
    let hello = response(&socket_path, "HELLO\tversion=4");
    stop.store(true, Ordering::Release);
    let stopped_while_held = finished.recv_timeout(GUARD).is_ok();
    assert!(
        calls.try_recv().is_err(),
        "a fifth physical sweep lookup ran while all workers were held"
    );
    drop(held);
    drop(calls);
    server.join().unwrap().unwrap();
    assert_eq!(lock, "OK\n");
    assert!(
        hello.starts_with("OK\tversion=4 instance=") && hello.ends_with("epoch=1\n"),
        "{hello:?}"
    );
    assert!(
        ticks == [Ok(4), Ok(4)] && stopped_while_held,
        "sweep dispatcher stalled at capacity: ticks={ticks:?}, returned before release={stopped_while_held}"
    );
}

type Tick = (Reservations<ScopeKey, ()>, mpsc::Sender<()>);

fn finish_tick(samples: Vec<Sample>, tick: Tick) -> Vec<Scope> {
    let (pending, resume) = tick;
    let scopes = samples
        .into_iter()
        .map(|(scope, release)| {
            release.send(()).unwrap();
            scope
        })
        .collect();
    let expiry = Instant::now().checked_add(GUARD).unwrap();
    while pending.len() != 0 {
        assert!(
            Instant::now() < expiry,
            "completed sweep samples kept their reservations"
        );
        thread::sleep(Duration::from_millis(2));
    }
    resume.send(()).unwrap();
    scopes
}

#[test]
fn sweep_rotates_past_earlier_live_keys_to_retire_both_later_ids() {
    let (root, shared) = fixture();
    let mut state = lock_state(&shared.0);
    let (keys, missing, _open) = populate(&mut state, root.path(), true);
    let last = keys.last().unwrap();
    let grant_keys = ["KEY", "EXTRA"].map(|key| SecretName::parse(key).unwrap());
    for (key, expected) in grant_keys.iter().zip(&missing) {
        let row = state.grants.get(last, key, Instant::now()).unwrap();
        assert!(row.id.matches(expected));
    }
    let [first_id, second_id] = &missing;
    assert!(!first_id.matches(second_id));
    drop(state);
    let (entered, calls) = mpsc::channel();
    let (tick, observed) = mpsc::channel();
    let sweep = Arc::clone(&shared);
    let worker = thread::spawn(move || {
        prune_tokenless_with(
            &sweep,
            move |scope| gated_sample(&entered, scope),
            |pending| {
                let (resume, parked) = mpsc::channel();
                if tick.send((pending.clone(), resume)).is_ok() {
                    let _ = parked.recv_timeout(GUARD);
                } else {
                    lock_state(&sweep.0).stopping = true;
                }
            },
        );
    });
    let mut sampled = Vec::new();
    for _ in 0..3 {
        let tick = observed.recv_timeout(GUARD).unwrap();
        assert_eq!(tick.0.len(), 4);
        let batch = (0..4).map(|_| calls.recv_timeout(GUARD).unwrap()).collect();
        sampled.push(finish_tick(batch, tick));
    }
    lock_state(&shared.0).stopping = true;
    drop(observed);
    drop(calls);
    worker.join().unwrap();
    let [first, second, third]: [Vec<Scope>; 3] = sampled.try_into().expect("three ticks observed");
    assert!(keys.iter().take(4).all(|key| first.contains(key)));
    assert!(
        keys.iter().skip(4).take(4).all(|key| second.contains(key)),
        "rotation repeated the earlier keys: {second:?}"
    );
    assert!(
        third.contains(last),
        "last key was skipped in the first rotation"
    );
    let state = lock_state(&shared.0);
    for key in grant_keys {
        assert!(
            state.grants.get(last, &key, Instant::now()).is_none(),
            "the later missing terminal retained its {} grant",
            key.as_str()
        );
    }
    drop(state);
}
