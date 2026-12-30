use super::*;
use crate::grants::RegistrationId;
use crate::server::grant_liveness::testing;

mod retry;

/// A terminal scope submitted as `path`, and the terminal it pins. Dropping
/// the terminal closes it.
fn tty(path: &std::path::Path) -> (Scope, nix::pty::OpenptyResult) {
    crate::grants::test_scope(path.to_str().unwrap())
}

fn seed(fixture: &Fixture, retries: &[Scope], new_work: bool) {
    let mut state = lock_state(&fixture.shared.0);
    let past = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
    let key = SecretName::parse("KEY").unwrap();
    for scope in retries {
        let id = state
            .queue
            .enqueue(scope.clone(), key.clone(), past, None)
            .unwrap();
        let generation = state.queue.mark_decrypting(id, past).unwrap();
        assert!(state.queue.release_hardware(id, generation, None));
        assert!(
            state
                .queue
                .retry_after_cleanup(id, past, ErrCode::YubikeyUnreachable)
        );
    }
    if new_work {
        state
            .queue
            .enqueue(Scope::Session(RegistrationId(1)), key, past, None)
            .unwrap();
    }
    drop(state);
    fixture.shared.1.notify_all();
}

#[test]
#[cfg_attr(miri, ignore)]
fn eligible_retries_take_hardware_in_queue_order_while_the_older_lookup_is_held() {
    let mut pool = LookupPool::start();
    let calls = testing::instrument(&mut pool);
    let fixture = Fixture::start_configured(
        Some(SUCCESS),
        true,
        Duration::from_secs(30),
        &crate::peer::current_for_test(),
        pool,
        |_, _| {},
    );
    let (older, _older_terminal) = tty(&fixture.file("older"));
    let (younger, _younger_terminal) = tty(&fixture.file("younger"));
    seed(&fixture, &[older.clone(), younger.clone()], true);
    fixture.pass(Point::RetryPreflight);
    let held = calls.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(held.scope, older, "younger lookup overtook the older retry");
    assert_eq!(
        fixture.sample().0.unwrap().0,
        RequestId(1),
        "later terminal evidence reordered the hardware turn"
    );
    {
        let state = lock_state(&fixture.shared.0);
        for id in [RequestId(2), RequestId(3)] {
            assert_eq!(state.queue.state_of(id), Some(RequestState::Pending));
        }
        drop(state);
    }
    assert!(!fixture.file("probe-running").exists());
    assert!(
        calls.try_recv().is_err(),
        "the younger retry started preflight out of order"
    );
    std::fs::write(fixture.file("release-probe"), b"").unwrap();
    held.release.send(()).unwrap();
    finish(&fixture, &calls, &older);
    fixture.pass(Point::RetryPreflight);
    let held = calls.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(held.scope, younger);
    assert_eq!(fixture.sample().0.unwrap().0, RequestId(2));
    held.release.send(()).unwrap();
    finish(&fixture, &calls, &younger);
    fixture.enter(Point::BeforePermit);
    assert_eq!(fixture.sample().0.unwrap().0, RequestId(3));
    fixture.release();
}

fn finish(fixture: &Fixture, calls: &mpsc::Receiver<testing::LookupCall>, scope: &Scope) {
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.pass(Point::ChildStarted);
    fixture.pass(Point::ChildReaped);
    fixture.pass(Point::CiphertextOpened);
    let check = calls.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(&check.scope, scope);
    check.release.send(()).unwrap();
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.pass(Point::ChildStarted);
    fixture.pass(Point::ChildReaped);
    fixture.pass(Point::AttemptFinished);
}

#[test]
#[cfg_attr(miri, ignore)]
fn terminal_evidence_that_expires_at_the_actual_permit_cannot_launch() {
    let fixture = Fixture::start(Some(SUCCESS), false, TTL);
    let (scope, terminal) = tty(&fixture.file("held-terminal"));
    seed(&fixture, &[scope], false);
    fixture.pass(Point::RetryPreflight);
    fixture.pass(Point::CiphertextOpened);
    fixture.enter(Point::BeforePermit);
    assert_eq!(fixture.sample().0.unwrap().0, REQUEST);
    drop(terminal);
    thread::sleep(Duration::from_millis(1100));
    fixture.release();
    fixture.pass(Point::Refused);
    fixture.enter(Point::AttemptFinished);
    assert_eq!(fixture.sample(), (None, None));
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn expired_terminal_evidence_refuses_a_retry_at_the_probe_permit() {
    for expired in [false, true] {
        let fixture = Fixture::start(Some(SUCCESS), true, TTL);
        let (scope, _terminal) = tty(&fixture.file("probe-terminal"));
        seed(&fixture, &[scope], false);
        fixture.pass(Point::RetryPreflight);
        fixture.enter(Point::BeforePermit);
        {
            let state = lock_state(&fixture.shared.0);
            assert!(state.queue.is_decrypting(REQUEST, 2));
            assert_eq!(state.lock_epoch, 0);
            drop(state);
        }
        if expired {
            thread::sleep(crate::server::grant_liveness::CHECK_TIMEOUT);
        }
        assert!(
            lock_state(&fixture.shared.0)
                .queue
                .deadline_not_passed(REQUEST, Instant::now())
        );
        std::fs::write(fixture.file("release-probe"), b"").unwrap();
        fixture.release();
        if expired {
            fixture.pass(Point::Refused);
            fixture.enter(Point::AttemptFinished);
            assert_eq!(fixture.sample(), (None, None));
            assert!(!fixture.file("probe-running").exists());
        } else {
            fixture.pass(Point::Permitted);
            fixture.enter(Point::ChildStarted);
            wait_for_file(&fixture.file("probe-running"));
        }
        fixture.release();
    }
}
