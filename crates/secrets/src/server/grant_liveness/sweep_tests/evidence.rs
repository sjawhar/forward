use std::io::Read as _;
use std::os::unix::net::UnixStream;

use super::super::sweep_wait;
use super::*;
use crate::server::dispatch::Outcome;
use crate::server::grant_liveness::LookupPool;
use crate::server::reply::{GrantReply, deliver};

pub(super) fn assert_delivers(shared: &Shared, scope: &Scope, key: &str, id: GrantId) {
    let key = SecretName::parse(key).unwrap();
    let mut state = lock_state(&shared.0);
    let row = state.grants.get(scope, &key, Instant::now()).unwrap();
    assert!(row.id.matches(&id));
    let grant = GrantReply {
        scope: scope.clone(),
        key,
        id,
        lock_epoch: state.lock_epoch,
        return_value: true,
        include_ttl: false,
    };
    state.reply_lookups = Some(LookupPool::start());
    drop(state);
    let (server, mut client) = UnixStream::pair().unwrap();
    deliver(&server, shared, Outcome::Grant(grant), |_, _| {})
        .2
        .unwrap();
    drop(server);
    let mut wire = String::new();
    client.read_to_string(&mut wire).unwrap();
    assert_eq!(wire, "OK\tlen=7\nfixture");
}

#[test]
fn a_live_terminal_sample_keeps_the_exact_grant_deliverable() {
    let (dir, shared) = fixture();
    let (scope, _pty) = terminal(&dir.path().join("terminal"));
    let id = install(&mut lock_state(&shared.0), &scope, "KEY");
    let mut sampled = false;
    sample_and_publish(&shared, &scope, std::slice::from_ref(&id), |sample| {
        assert_eq!(sample, &scope);
        sampled = true;
        confirmed_missing(sample)
    });
    assert!(sampled);
    assert!(
        live_id(&lock_state(&shared.0), &scope, "KEY").is_some_and(|row| row.matches(&id)),
        "a live terminal's sample retired its grant"
    );
    assert_delivers(&shared, &scope, "KEY", id);
}

#[test]
fn sweep_wait_subtracts_elapsed_time_from_100_milliseconds() {
    for (elapsed, wait) in [(0, 100), (19, 81), (99, 1), (100, 0), (150, 0)] {
        assert_eq!(
            sweep_wait(Duration::from_millis(elapsed)),
            Duration::from_millis(wait),
            "sweep wait after {elapsed} ms"
        );
    }
}
