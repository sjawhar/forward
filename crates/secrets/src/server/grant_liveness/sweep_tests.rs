use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::{CHECK_TIMEOUT, confirmed_missing, prune_tokenless_with, sample_and_publish};
use crate::grants::{GrantId, GrantOrigin, Scope, test_scope};
use crate::secret::{SecretBytes, SecretName};
use crate::server::grant_liveness::testing::resolve;
use crate::server::registration_tests::fixture;
use crate::server::{Shared, State, lock_state};

const WAIT: Duration = Duration::from_secs(2);

#[path = "sweep_tests/capacity.rs"]
mod capacity;
#[path = "sweep_tests/evidence.rs"]
mod evidence;

/// A terminal scope submitted as `path`, and its pseudo-terminal. Dropping the
/// terminal closes it, which unlinks the node the scope pins.
fn terminal(path: &Path) -> (Scope, nix::pty::OpenptyResult) {
    test_scope(path.to_str().unwrap())
}

fn install(state: &mut State, scope: &Scope, key: &str) -> GrantId {
    let identity = state
        .store
        .identity(&SecretName::parse("KEY").unwrap())
        .unwrap();
    state.grants.insert(
        scope.clone(),
        SecretName::parse(key).unwrap(),
        SecretBytes::from_vec(b"fixture".to_vec()),
        Instant::now(),
        GrantOrigin {
            source: "test".to_owned(),
            identity,
        },
        Duration::from_secs(30),
    )
}

fn live_id(state: &State, scope: &Scope, key: &str) -> Option<GrantId> {
    state
        .grants
        .get(scope, &SecretName::parse(key).unwrap(), Instant::now())
        .map(|grant| grant.id.clone())
}

#[test]
#[cfg_attr(miri, ignore)]
fn timely_missing_sample_survives_delayed_publication() {
    let (dir, shared) = fixture();
    let path = dir.path().join("terminal");
    let (scope, closing) = terminal(&path);
    let (sampled, observed) = mpsc::channel();
    thread::scope(|threads| {
        let mut state = lock_state(&shared.0);
        let first = install(&mut state, &scope, "FIRST");
        let second = install(&mut state, &scope, "SECOND");
        let [(captured_scope, ids)]: [(Scope, Vec<GrantId>); 1] = state
            .grants
            .tokenless_scopes()
            .try_into()
            .expect("one captured scope");
        assert_eq!(captured_scope, scope);
        drop(closing);
        let started = Instant::now();
        let state_ref = &shared;
        let worker = threads.spawn(move || {
            sample_and_publish(state_ref, &captured_scope, &ids, |scope| {
                let missing = confirmed_missing(scope);
                sampled.send((missing, started.elapsed())).unwrap();
                missing
            });
        });
        let (missing, sample_age) = observed.recv_timeout(WAIT).unwrap();
        assert!(
            missing && sample_age < CHECK_TIMEOUT,
            "sample age was {sample_age:?}"
        );
        thread::sleep(CHECK_TIMEOUT + Duration::from_millis(50));
        assert!(live_id(&state, &scope, "FIRST").is_some_and(|id| id.matches(&first)));
        assert!(live_id(&state, &scope, "SECOND").is_some_and(|id| id.matches(&second)));
        // A later terminal at the same path is a different scope.
        let (reused, _reused_terminal) = terminal(&path);
        let later = install(&mut state, &scope, "THIRD");
        let replacement = install(&mut state, &reused, "THIRD");
        drop(state);
        worker.join().unwrap();
        let state = lock_state(&shared.0);
        assert!(
            live_id(&state, &scope, "THIRD").is_some_and(|id| id.matches(&later))
                && live_id(&state, &reused, "THIRD").is_some_and(|id| id.matches(&replacement)),
            "publication removed a later grant"
        );
        for key in ["FIRST", "SECOND"] {
            assert!(
                live_id(&state, &scope, key).is_none(),
                "timely disappearance lost while publication waited for State: {key} survived"
            );
        }
        drop(state);
        evidence::assert_delivers(&shared, &reused, "THIRD", replacement);
    });
}

#[test]
#[cfg_attr(miri, ignore)]
fn live_and_late_samples_keep_the_grant() {
    let (dir, shared) = fixture();
    let (scope, pty) = terminal(&dir.path().join("terminal"));
    let id = install(&mut lock_state(&shared.0), &scope, "KEY");
    sample_and_publish(
        &shared,
        &scope,
        std::slice::from_ref(&id),
        confirmed_missing,
    );
    assert!(live_id(&lock_state(&shared.0), &scope, "KEY").is_some_and(|row| row.matches(&id)));
    drop(pty);
    sample_and_publish(&shared, &scope, std::slice::from_ref(&id), |scope| {
        thread::sleep(CHECK_TIMEOUT + Duration::from_millis(50));
        assert!(confirmed_missing(scope));
        true
    });
    assert!(live_id(&lock_state(&shared.0), &scope, "KEY").is_some_and(|row| row.matches(&id)));
}

#[test]
#[cfg_attr(miri, ignore)]
fn one_stalled_lexical_key_does_not_starve_unrelated_sweep() {
    let (dir, shared) = fixture();
    let root = dir.path().display();
    let aliases = ["/terminal", "//terminal", "/./terminal", "///terminal"]
        .map(|suffix| format!("{root}{suffix}"));
    let pty = nix::pty::openpty(None, None).unwrap();
    std::os::unix::fs::symlink(nix::unistd::ttyname(&pty.slave).unwrap(), &aliases[0]).unwrap();
    let spellings = aliases.clone().map(|alias| resolve(&shared, &alias));
    let (other, other_terminal) = terminal(&dir.path().join("other"));
    {
        let mut state = lock_state(&shared.0);
        for scope in &spellings {
            install(&mut state, scope, "KEY");
        }
        install(&mut state, &other, "KEY");
        drop(state);
    }
    let (entered, observations) = mpsc::channel();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let held = Arc::clone(&gate);
    let sweep = Arc::clone(&shared);
    let parked_against = other.clone();
    let worker = thread::spawn(move || {
        prune_tokenless_with(
            &sweep,
            move |scope| {
                if scope != &parked_against {
                    let Scope::Tty { tty, .. } = scope else {
                        panic!("expected a terminal scope")
                    };
                    drop(entered.send(tty.clone()));
                    let (release, wake) = &*held;
                    drop(
                        wake.wait_timeout_while(release.lock().unwrap(), WAIT * 3, |release| {
                            !*release
                        })
                        .unwrap(),
                    );
                }
                confirmed_missing(scope)
            },
            |_| {},
        );
    });
    let first = observations.recv_timeout(WAIT).unwrap();
    drop(other_terminal);
    let started = Instant::now();
    let retired = wait_for_retirement(&shared, &other, started);
    let extra_while_held = observations.try_recv().ok();
    lock_state(&shared.0).stopping = true;
    let (release, wake) = &*gate;
    *release.lock().unwrap() = true;
    wake.notify_all();
    worker.join().unwrap();
    assert!(
        retired,
        "the unrelated grant survived while equivalent terminal spellings were parked"
    );
    assert!(
        extra_while_held.is_none(),
        "another spelling occupied a worker: {extra_while_held:?}"
    );
    let mut seen = vec![first];
    for _ in 1..aliases.len() {
        seen.push(observations.recv_timeout(WAIT).unwrap());
    }
    assert_eq!(
        seen, aliases,
        "each submitted spelling needs its own sample"
    );
}

fn wait_for_retirement(shared: &Shared, scope: &Scope, started: Instant) -> bool {
    while started.elapsed() < WAIT {
        if live_id(&lock_state(&shared.0), scope, "KEY").is_none() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    false
}
