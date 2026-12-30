use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::grants::{GrantOrigin, Registration, Scope};
use crate::peer::{ChildPeer, current_for_test};
use crate::requests::{RequestId, RequestState};
use crate::secret::{SecretBytes, SecretName};

pub(super) const OLD: &str = "fixture";
pub(super) const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) fn fixture() -> (tempfile::TempDir, Shared) {
    let directory = tempfile::tempdir().unwrap();
    let mut config = super::tests::test_config(directory.path());
    config.max_grant = Duration::from_secs(300);
    config.request_ttl = Duration::from_secs(30);
    std::fs::create_dir(directory.path().join("human")).unwrap();
    std::fs::write(directory.path().join("human/KEY.env"), b"ciphertext").unwrap();
    let shared = Arc::new((Mutex::new(State::new(config).unwrap()), Condvar::new()));
    (directory, shared)
}

pub(super) fn command(shared: &Shared, line: &str) -> Outcome {
    let stamp = lock_state(&shared.0).registry.watermark();
    dispatch(
        parse_request(line.as_bytes()).unwrap(),
        shared,
        &current_for_test(),
        stamp,
    )
    .outcome
}

pub(super) fn register(shared: &Shared, token: &str, session: &str) {
    assert!(matches!(
        command(
            shared,
            &format!("REGISTER\tsession={session}\ttoken={token}\tpid=1")
        ),
        Outcome::Ok
    ));
}

pub(super) fn install(shared: &Shared, token: &str, now: Instant, ttl: Duration) -> Scope {
    let key = SecretName::parse("KEY").unwrap();
    let store = lock_state(&shared.0).store.clone();
    let identity = store.identity(&key).unwrap();
    let mut state = lock_state(&shared.0);
    let id = state
        .registry
        .registration(&SessionToken::parse_hex(token).unwrap())
        .unwrap()
        .id;
    let scope = Scope::Session(id);
    state.grants.insert(
        scope.clone(),
        key,
        SecretBytes::from_vec(b"fixture-value".to_vec()),
        now,
        GrantOrigin {
            source: "test".to_owned(),
            identity,
        },
        ttl,
    );
    scope
}

#[test]
fn every_retirement_trigger_denies_the_waiter_and_releases_pending_work() {
    for trigger in ["unregister", "displacement", "reap"] {
        for (replacement_token, replacement_name) in [(A, OLD), (A, "other"), (B, OLD)] {
            let (_directory, shared) = fixture();
            let mut holder = ChildPeer::spawn();
            let root = if trigger == "reap" {
                holder.identity().clone()
            } else {
                current_for_test()
            };
            let now = Instant::now();
            let (id, completion) = {
                let mut state = lock_state(&shared.0);
                state
                    .registry
                    .register(Registration {
                        token: SessionToken::parse_hex(A).unwrap(),
                        session: OLD.to_owned(),
                        root,
                    })
                    .unwrap();
                let id = state
                    .queue
                    .enqueue(
                        Scope::Session(RegistrationId(1)),
                        SecretName::parse("SECOND").unwrap(),
                        now,
                        None,
                    )
                    .unwrap();
                state.registry.learn_agent_tty(Some("learned"));
                (id, state.queue.completion(id).unwrap())
            };
            assert_eq!(id, RequestId(1));
            assert_eq!(
                lock_state(&shared.0).queue.state_of(id),
                Some(RequestState::Pending)
            );
            assert!(completion.lock().unwrap().is_none());
            match trigger {
                "unregister" => assert!(matches!(
                    command(&shared, &format!("UNREGISTER\tsession={OLD}")),
                    Outcome::Ok
                )),
                "displacement" => register(&shared, B, OLD),
                _ => {
                    holder.exit();
                    super::maintenance::reap(&shared);
                }
            }
            register(&shared, replacement_token, replacement_name);
            let mut state = lock_state(&shared.0);
            state.queue.prune(now + Duration::from_secs(90));
            assert!(
                matches!(*completion.lock().unwrap(), Some(Err(ErrCode::Denied))),
                "{trigger}"
            );
            assert_eq!(state.queue.state_of(id), None);
            assert!(state.queue.is_idle() && state.grants.is_empty());
            assert!(state.registry.is_agent_tty("learned"));
            assert!(
                state
                    .registry
                    .registration(&SessionToken::parse_hex(replacement_token).unwrap())
                    .unwrap()
                    .id
                    > RegistrationId(1)
            );
            drop(state);
        }
    }
}
