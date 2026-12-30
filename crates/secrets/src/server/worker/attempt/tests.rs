use std::path::Path;
use std::time::{Duration, Instant};

use nix::pty::openpty;
use nix::unistd::ttyname;

use super::{Job, State, finish_attempt};
use crate::decrypt::{AttemptError, DecryptedHumanFile};
use crate::grants::{Scope, test_scope};
use crate::proto::ErrCode;
use crate::requests::retry::MIN_RETRY_DELAY;
use crate::requests::{RequestId, RequestState};
use crate::secret::{SecretBytes, SecretName};
use crate::store::{FileIdentity, FileTimestamp};

fn state(directory: &Path) -> State {
    State::new(crate::Config {
        socket_path: directory.join("secretsd.sock"),
        human_sources: Vec::new(),
        sops_bin: directory.join("sops"),
        pcsc_socket: None,
        yubikey_probe_argv: Vec::new(),
        yubikey_probe_timeout: Duration::from_secs(2),
        touch_policy: crate::TouchPolicy::Always,
        max_grant: Duration::from_secs(60),
        max_requested_grant: Duration::from_secs(60),
        cooldown: Duration::ZERO,
        request_ttl: Duration::from_secs(90),
        max_pending_per_scope: 2,
    })
    .unwrap()
}

fn key() -> SecretName {
    SecretName::parse("DEEL_API_KEY").unwrap()
}

/// A request from a terminal that then closes, with a new terminal holding
/// its path: the state, the request, its job, and the new terminal. A symlink
/// in `directory` stands for the reused `/dev/pts/N`.
fn request_from_a_replaced_terminal(
    directory: &Path,
) -> (State, RequestId, Job, nix::pty::OpenptyResult) {
    let mut state = state(directory);
    let (a, b) = (openpty(None, None).unwrap(), openpty(None, None).unwrap());
    let path = directory.join("tty");
    std::os::unix::fs::symlink(ttyname(&a.slave).unwrap(), &path).unwrap();
    let tty = path.to_str().unwrap();
    let terminals = state.registry.tokenless_terminal(tty).unwrap();
    let scope = terminals.resolve(tty).unwrap();
    let now = Instant::now();
    let id = state
        .queue
        .enqueue(scope.clone(), key(), now, None)
        .unwrap();
    let generation = state.queue.mark_decrypting(id, now).unwrap();
    let job = job(&state, id, generation, 1, &scope);
    let staged = directory.join("staged");
    std::os::unix::fs::symlink(ttyname(&b.slave).unwrap(), &staged).unwrap();
    std::fs::rename(&staged, &path).unwrap();
    drop(a);
    (state, id, job, b)
}

fn job(state: &State, id: RequestId, generation: u64, attempt: u32, scope: &Scope) -> Job {
    Job {
        id,
        scope: scope.clone(),
        key: key(),
        generation,
        attempt,
        lock_epoch: state.lock_epoch,
        store: state.store.clone(),
        decryptor: state.decryptor.clone(),
        requested_ttl: None,
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn retry_a_killed_attempt_keeps_the_last_real_failure() {
    // Given a request whose first attempt found the key unreachable.
    let directory = tempfile::tempdir().unwrap();
    let mut state = state(directory.path());
    let (scope, _terminal) = test_scope("/dev/pts/attempt");
    let start = Instant::now();
    let id = state
        .queue
        .enqueue(
            scope.clone(),
            SecretName::parse("DEEL_API_KEY").unwrap(),
            start,
            None,
        )
        .unwrap();
    let first = state.queue.mark_decrypting(id, start).unwrap();
    let first_job = job(&state, id, first, 1, &scope);
    let real_failure = AttemptError::unreachable_probe();
    assert_ne!(
        real_failure.code,
        ErrCode::Internal,
        "the kill must be distinguishable"
    );
    finish_attempt(&mut state, first_job, Err(real_failure));
    assert_eq!(state.queue.state_of(id), Some(RequestState::Pending));
    assert_eq!(state.failures, vec![(id, real_failure.code)]);

    // When a waiter's deadline ends the second attempt and its killed sops fails.
    // The first failure began the MIN_RETRY_DELAY wait, so `later` is past it.
    let later = Instant::now() + MIN_RETRY_DELAY;
    let second = state.queue.mark_decrypting(id, later).unwrap();
    assert!(state.queue.timeout(id, later));
    let second_job = job(&state, id, second, 2, &scope);
    finish_attempt(
        &mut state,
        second_job,
        Err(AttemptError::from(ErrCode::Internal)),
    );

    // Then a coalesced waiter still reads the unreachable key, not the kill.
    assert_eq!(state.queue.state_of(id), Some(RequestState::TimedOut));
    assert_eq!(state.failures, vec![(id, real_failure.code)]);
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_decrypt_for_a_closed_terminal_installs_no_grant_when_a_new_terminal_holds_its_path() {
    let directory = tempfile::tempdir().unwrap();
    let (mut state, id, job, _b) = request_from_a_replaced_terminal(directory.path());
    let decrypted = DecryptedHumanFile {
        source: "test".to_owned(),
        identity: FileIdentity::new(1, 2, 3, FileTimestamp::new(4, 5), FileTimestamp::new(6, 7)),
        value: SecretBytes::from_vec(b"value".to_vec()),
    };

    finish_attempt(&mut state, job, Ok(decrypted));

    assert_eq!(state.queue.state_of(id), Some(RequestState::Denied));
    assert!(state.grants.is_empty());
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_retryable_failure_for_a_closed_terminal_denies_when_a_new_terminal_holds_its_path() {
    let directory = tempfile::tempdir().unwrap();
    let (mut state, id, job, _b) = request_from_a_replaced_terminal(directory.path());

    finish_attempt(&mut state, job, Err(AttemptError::unreachable_probe()));

    assert_eq!(state.queue.state_of(id), Some(RequestState::Denied));
}
