use std::cell::RefCell;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::thread;

use super::*;
use crate::grants::{GrantOrigin, Scope, test_scope};
use crate::secret::{SecretBytes, SecretName};
use crate::server::grant_liveness::{LookupPool, testing};

const WAIT: Duration = Duration::from_secs(5);
const GET: &str = "OK\tlen=13\nfixture-value";

type SampleObserver = Box<dyn FnOnce(Instant)>;
thread_local! {
    static SAMPLED: RefCell<Option<SampleObserver>> = const { RefCell::new(None) };
}

pub(in crate::server::reply) fn sampled(deadline: Instant) {
    if let Some(observe) = SAMPLED.with(|slot| slot.borrow_mut().take()) {
        observe(deadline);
    }
}

/// The scope the daemon resolves for `path` while it names a terminal.
fn scope(shared: &Shared, path: &Path) -> Scope {
    testing::resolve(shared, path.to_str().unwrap())
}

fn install_terminal(shared: &Shared, scope: &Scope) {
    let key = SecretName::parse("KEY").unwrap();
    let mut state = lock_state(&shared.0);
    let identity = state.store.identity(&key).unwrap();
    state.grants.insert(
        scope.clone(),
        key,
        SecretBytes::from_vec(b"fixture-value".to_vec()),
        Instant::now(),
        GrantOrigin {
            source: "test".to_owned(),
            identity,
        },
        Duration::from_secs(60),
    );
}

fn staged_get(shared: &Shared, scope: &Scope) -> GrantReply {
    let key = SecretName::parse("KEY").unwrap();
    let state = lock_state(&shared.0);
    let id = state
        .grants
        .get(scope, &key, Instant::now())
        .unwrap()
        .id
        .clone();
    GrantReply {
        scope: scope.clone(),
        key,
        id,
        lock_epoch: state.lock_epoch,
        return_value: true,
        include_ttl: false,
    }
}

#[test]
fn positive_terminal_sample_must_still_be_live_when_the_cached_reply_sends() {
    let (_dir, shared) = fixture();
    let terminal = nix::pty::openpty(None, None).unwrap();
    let location = scope(&shared, &nix::unistd::ttyname(&terminal.slave).unwrap());
    install_terminal(&shared, &location);
    lock_state(&shared.0).reply_lookups = Some(LookupPool::start());
    let stage = || Outcome::Grant(staged_get(&shared, &location));
    assert_eq!(deliver_to_client(&shared, stage()).0, GET);

    let staged = staged_get(&shared, &location);
    let same_id = staged.id.clone();
    let epoch = staged.lock_epoch;
    let (observed, evidence) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    thread::scope(|threads| {
        let reference = &shared;
        let reply = threads.spawn(move || {
            SAMPLED.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |deadline| {
                    observed.send(deadline).unwrap();
                    resume.recv_timeout(WAIT).unwrap();
                }));
            });
            deliver_to_client(reference, Outcome::Grant(staged))
        });
        let deadline = evidence.recv_timeout(WAIT).unwrap();
        thread::sleep(deadline.saturating_duration_since(Instant::now()));
        assert!(Instant::now() >= deadline);
        let current = staged_get(&shared, &location);
        assert!(same_id.matches(&current.id));
        assert_eq!(current.lock_epoch, epoch);
        release.send(()).unwrap();
        let (wire, sent) = reply.join().unwrap();
        assert!(
            sent.is_ok() && wire.starts_with("ERR\tDENIED\t") && wire.lines().count() == 1,
            "expired terminal sample sent {wire:?}"
        );
    });
    assert_eq!(deliver_to_client(&shared, stage()).0, GET);
}

fn instrument_pool(shared: &Shared) -> mpsc::Receiver<testing::LookupCall> {
    let mut pool = LookupPool::start();
    let calls = testing::instrument(&mut pool);
    lock_state(&shared.0).reply_lookups = Some(pool);
    calls
}

fn send_get(shared: &Shared, staged: GrantReply, reserved: mpsc::Sender<bool>) -> String {
    testing::on_reserved(move |event| reserved.send(event).unwrap());
    let (bytes, sent) = deliver_to_client(shared, Outcome::Grant(staged));
    sent.unwrap();
    bytes
}

#[test]
fn two_exact_terminal_replies_share_one_timely_physical_lookup() {
    let (_dir, shared) = fixture();
    let terminal = nix::pty::openpty(None, None).unwrap();
    let location = scope(&shared, &nix::unistd::ttyname(&terminal.slave).unwrap());
    install_terminal(&shared, &location);
    let calls = instrument_pool(&shared);
    let (ready, reserved) = mpsc::channel();
    thread::scope(|threads| {
        let reference = &shared;
        let follower = staged_get(&shared, &location);
        let first = staged_get(&shared, &location);
        let joined = ready.clone();
        let first = threads.spawn(move || send_get(reference, first, joined));
        let call = calls.recv_timeout(WAIT).unwrap();
        assert_eq!(call.scope, location);
        assert!(reserved.recv_timeout(WAIT).unwrap());
        let second = threads.spawn(move || send_get(reference, follower, ready));
        let joined = reserved.recv_timeout(WAIT).unwrap();
        call.release.send(()).unwrap();
        assert!(joined, "exact follower was refused the pending lookup");
        assert_eq!(first.join().unwrap(), GET);
        assert_eq!(second.join().unwrap(), GET);
        assert!(
            calls.try_recv().is_err(),
            "a second physical delivery lookup ran"
        );
    });
}

#[test]
fn equivalent_terminal_spelling_cannot_borrow_a_positive_sample() {
    let (dir, shared) = fixture();
    let closed = nix::pty::openpty(None, None).unwrap();
    let terminal = nix::pty::openpty(None, None).unwrap();
    let link = dir.path().join("terminal");
    symlink(nix::unistd::ttyname(&closed.slave).unwrap(), &link).unwrap();
    // Another spelling of the link, resolved while it named the older terminal.
    let alternate = dir.path().join("./terminal");
    let alias = scope(&shared, &alternate);
    let staged = dir.path().join("staged");
    symlink(nix::unistd::ttyname(&terminal.slave).unwrap(), &staged).unwrap();
    std::fs::rename(&staged, &link).unwrap();
    let exact = scope(&shared, &link);
    drop(closed);
    assert!(exact.tokenless_active() && !alias.tokenless_active());
    install_terminal(&shared, &exact);
    install_terminal(&shared, &alias);
    let calls = instrument_pool(&shared);
    let (ready, reserved) = mpsc::channel();
    thread::scope(|threads| {
        let reference = &shared;
        let first = staged_get(&shared, &exact);
        let second = staged_get(&shared, &alias);
        let fresh = staged_get(&shared, &alias);
        let joined = ready.clone();
        let first = threads.spawn(move || send_get(reference, first, joined));
        let call = calls.recv_timeout(WAIT).unwrap();
        assert_eq!(call.scope, exact);
        assert!(reserved.recv_timeout(WAIT).unwrap());
        let joined = ready.clone();
        let second = threads.spawn(move || send_get(reference, second, joined));
        let alias_joined = reserved.recv_timeout(WAIT).unwrap();
        call.release.send(()).unwrap();
        assert_eq!(first.join().unwrap(), GET);
        let bytes = second.join().unwrap();
        assert!(
            !alias_joined && bytes.starts_with("ERR\tDENIED\t"),
            "different terminal spelling borrowed the positive observation: {bytes:?}"
        );
        let third = threads.spawn(move || send_get(reference, fresh, ready));
        let call = calls.recv_timeout(WAIT).unwrap();
        assert_eq!(call.scope, alias);
        assert!(reserved.recv_timeout(WAIT).unwrap());
        call.release.send(()).unwrap();
        assert!(third.join().unwrap().starts_with("ERR\tDENIED\t"));
    });
}

#[test]
fn a_terminal_grant_cannot_send_without_lookup_evidence() {
    use super::super::grant::TerminalCheck;

    let (directory, shared) = fixture();
    let (location, _terminal) = test_scope(directory.path().join("tty").to_str().unwrap());
    install_terminal(&shared, &location);
    lock_state(&shared.0).reply_lookups = Some(LookupPool::start());
    let (server, mut client) = UnixStream::pair().unwrap();
    let cached = staged_get(&shared, &location);
    let state = lock_state(&shared.0);
    cached
        .send(&server, &state, TerminalCheck::NotRequired)
        .2
        .unwrap();
    drop(state);
    drop(server);
    let mut wire = String::new();
    client.read_to_string(&mut wire).unwrap();
    assert!(
        wire.starts_with("ERR\tDENIED\t") && wire.lines().count() == 1,
        "unchecked terminal grant sent {wire:?}"
    );
    assert_eq!(
        deliver_to_client(&shared, Outcome::Grant(staged_get(&shared, &location))).0,
        GET
    );
}
