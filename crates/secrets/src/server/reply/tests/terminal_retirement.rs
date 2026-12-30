use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use super::*;
use crate::grants::{GrantOrigin, Scope, ScopeUse};
use crate::secret::{SecretBytes, SecretName};
use crate::server::grant_liveness::{CheckFailure, LookupPool, prune_tokenless_with, testing};

mod inconclusive;

const WAIT: Duration = Duration::from_secs(5);
const OLD: [&str; 2] = ["KEY", "OTHER"];

fn fixture_store() -> (tempfile::TempDir, Shared) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("human")).unwrap();
    let mut config = crate::server::tests::test_config(root);
    config.request_ttl = Duration::from_secs(30);
    std::fs::write(root.join("human/KEY.env"), b"fixture").unwrap();
    config.sops_bin = root.join("sops-fixture");
    std::fs::write(&config.sops_bin, "#!/bin/sh\nprintf 'KEY=fresh\\n'\n").unwrap();
    std::fs::set_permissions(&config.sops_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = State::new(config).unwrap();
    (dir, Arc::new((Mutex::new(state), Condvar::new())))
}

fn scope(shared: &Shared, path: &Path) -> Scope {
    lock_state(&shared.0)
        .registry
        .tokenless_scope(path.to_str(), ScopeUse::Secret)
        .unwrap()
        .resolve(&crate::peer::current_for_test())
        .unwrap()
}

/// A new terminal, with `path` a symlink to it.
fn terminal_at(path: &Path) -> nix::pty::OpenptyResult {
    let terminal = nix::pty::openpty(None, None).unwrap();
    symlink(nix::unistd::ttyname(&terminal.slave).unwrap(), path).unwrap();
    terminal
}

fn install(state: &mut State, scope: &Scope, name: &str) -> GrantReply {
    let key = SecretName::parse(name).unwrap();
    let identity = state
        .store
        .identity(&SecretName::parse("KEY").unwrap())
        .unwrap();
    let id = state.grants.insert(
        scope.clone(),
        key.clone(),
        SecretBytes::from_vec(b"old".to_vec()),
        Instant::now(),
        GrantOrigin {
            source: "test".to_owned(),
            identity,
        },
        Duration::from_secs(60),
    );
    GrantReply {
        scope: scope.clone(),
        key,
        id,
        lock_epoch: state.lock_epoch,
        return_value: true,
        include_ttl: false,
    }
}

fn assert_denied(reply: (String, io::Result<()>), reason: &str) {
    let (wire, sent) = reply;
    assert!(
        sent.is_ok() && wire.starts_with("ERR\tDENIED\t") && wire.lines().count() == 1,
        "{reason}: {wire:?}"
    );
}

#[test]
fn confirmed_disappearance_at_delivery_retires_both_old_grants_before_path_reuse() {
    let (dir, shared) = fixture_store();
    let path = dir.path().join("terminal");
    let original = nix::pty::openpty(None, None).unwrap();
    symlink(nix::unistd::ttyname(&original.slave).unwrap(), &path).unwrap();
    let scope = scope(&shared, &path);
    let mut state = lock_state(&shared.0);
    state.reply_lookups = Some(LookupPool::start());
    let staged = OLD.map(|key| install(&mut state, &scope, key));
    drop(state);
    let get = |key| format!("GET\tkey={key}\ttty={}", path.display());
    assert_eq!(
        deliver_to_client(&shared, command(&shared, &get("KEY"))).0,
        "OK\tlen=3\nold"
    );
    let (entered, swept) = mpsc::channel();
    let (release, parked) = mpsc::channel();
    let parked = Arc::new(Mutex::new(parked));
    let sweep = Arc::clone(&shared);
    let worker = thread::spawn(move || {
        prune_tokenless_with(
            &sweep,
            move |_: &Scope| {
                let _ = entered.send(());
                let _ = parked.lock().unwrap().recv_timeout(WAIT);
                false
            },
            |_| {},
        );
    });
    swept.recv_timeout(WAIT).unwrap();
    let mut pool = LookupPool::start();
    let samples = testing::instrument_samples(&mut pool, None);
    lock_state(&shared.0).reply_lookups = Some(pool);
    let missing = command(&shared, &get("KEY"));
    assert!(
        matches!(missing, Outcome::Grant(_)),
        "GET did not reach final delivery"
    );
    drop(original);
    assert!(!scope.tokenless_active(), "the closed terminal stayed live");
    thread::scope(|threads| {
        let shared = &shared;
        let reply = threads.spawn(move || deliver_to_client(shared, missing));
        let sample = samples.recv_timeout(WAIT).unwrap();
        assert!(sample.timely && matches!(sample.result, Err(CheckFailure::Missing)));
        sample.release.send(()).unwrap();
        assert_denied(
            reply.join().unwrap(),
            "missing terminal delivered authority",
        );
    });
    lock_state(&shared.0).reply_lookups = Some(LookupPool::start());
    let replacement = nix::pty::openpty(None, None).unwrap();
    std::fs::remove_file(&path).unwrap();
    symlink(nix::unistd::ttyname(&replacement.slave).unwrap(), &path).unwrap();
    assert!(std::fs::metadata(&path).is_ok());
    for grant in staged {
        assert_denied(
            deliver_to_client(&shared, Outcome::Grant(grant)),
            "old grant remained usable after confirmed disappearance",
        );
    }
    for name in OLD {
        assert!(
            lock_state(&shared.0)
                .grants
                .get(&scope, &SecretName::parse(name).unwrap(), Instant::now())
                .is_none()
        );
    }
    crate::server::worker::start(&shared);
    assert_eq!(
        deliver_to_client(&shared, command(&shared, &get("KEY"))).0,
        "OK\tlen=5\nfresh"
    );
    lock_state(&shared.0).stopping = true;
    shared.1.notify_all();
    release.send(()).unwrap();
    worker.join().unwrap();
}

#[test]
fn a_timely_negative_retires_only_captured_ids_even_after_its_waiter_expires() {
    let (dir, shared) = fixture_store();
    let path = dir.path().join("terminal");
    let _terminal = terminal_at(&path);
    let scope = scope(&shared, &path);
    let mut pool = LookupPool::start();
    // The terminal stays open, so the replacement can be delivered after the
    // injected negative is published.
    let samples = testing::instrument_samples(&mut pool, Some(CheckFailure::Missing));
    let mut state = lock_state(&shared.0);
    state.reply_lookups = Some(pool.clone());
    let [grant, _] = OLD.map(|name| install(&mut state, &scope, name));
    drop(state);
    thread::scope(|threads| {
        let shared = &shared;
        let waiter = threads.spawn(move || deliver_to_client(shared, Outcome::Grant(grant)));
        let sample = samples.recv_timeout(WAIT).unwrap();
        assert!(sample.timely && matches!(sample.result, Err(CheckFailure::Missing)));
        let replacement = install(&mut lock_state(&shared.0), &scope, "REPLACEMENT");
        assert_denied(waiter.join().unwrap(), "expired waiter received authority");
        sample.release.send(()).unwrap();
        testing::wait_until_idle(&pool);
        let mut state = lock_state(&shared.0);
        for name in OLD {
            assert!(
                state
                    .grants
                    .get(&scope, &SecretName::parse(name).unwrap(), Instant::now())
                    .is_none(),
                "timely lookup lost its retirement after the waiter expired: {name}"
            );
        }
        let row = state.grants.get(&scope, &replacement.key, Instant::now());
        assert!(
            row.is_some_and(|row| row.id.matches(&replacement.id)),
            "late publication removed the replacement grant"
        );
        assert_eq!(state.lock_epoch, replacement.lock_epoch);
        assert_eq!(state.authority_epoch, 0);
        state.reply_lookups = Some(LookupPool::start());
        drop(state);
        assert_eq!(
            deliver_to_client(shared, Outcome::Grant(replacement)).0,
            "OK\tlen=3\nold"
        );
    });
}
