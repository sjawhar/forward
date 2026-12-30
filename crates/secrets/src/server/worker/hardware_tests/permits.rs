use super::*;

#[test]
#[cfg_attr(miri, ignore)]
fn deny_at_the_sops_permit_after_probe_and_file_open_keeps_probe_cleanup_time() {
    let fixture = Fixture::start(Some(SUCCESS), true, TTL);
    let pending = fixture.request();
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.enter(Point::ChildStarted);
    wait_for_file(&fixture.file("probe-running"));
    assert_eq!(fixture.sample(), (FIRST_OWNER, None), "probe reservation");
    let started = Instant::now();
    std::fs::write(fixture.file("release-probe"), b"").unwrap();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    fixture.enter(Point::CiphertextOpened);
    assert_eq!(
        fixture.sample(),
        (FIRST_OWNER, None),
        "reservation after ciphertext open"
    );
    fixture.release();
    fixture.enter(Point::BeforePermit);
    assert_eq!(
        fixture.sample(),
        (FIRST_OWNER, None),
        "reservation at sops permit"
    );
    assert!(matches!(
        command(&fixture.shared, "DENY\tid=1"),
        Outcome::Ok
    ));
    assert_eq!(
        fixture.sample(),
        (FIRST_OWNER, None),
        "logical cancellation released the real slot"
    );
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    fixture.release();
    fixture.pass(Point::Refused);
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_stale_worker_permit_cannot_authorize_or_release_the_next_generation() {
    let fixture = Fixture::start(Some(SUCCESS), false, TTL);
    let pending = fixture.request();
    fixture.pass(Point::CiphertextOpened);
    fixture.enter(Point::BeforePermit);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));

    // Stage the state that a superseded worker would see. The request and
    // registration stay live, so only the attempt generation has changed.
    let successor = {
        let mut state = lock_state(&fixture.shared.0);
        let now = Instant::now();
        assert!(state.queue.release_hardware(REQUEST, 1, None));
        assert!(
            state
                .queue
                .retry_after_cleanup(REQUEST, now, ErrCode::Timeout)
        );
        let retry = now.checked_add(Duration::from_secs(1)).unwrap();
        state.queue.mark_decrypting(REQUEST, retry).unwrap()
    };
    assert_eq!(successor, 2);
    fixture.release();
    fixture.pass(Point::Refused);
    fixture.enter(Point::AttemptFinished);
    assert_eq!(
        fixture.sample(),
        (Some((REQUEST, successor)), None),
        "stale generation released the next attempt"
    );
    assert!(matches!(
        command(&fixture.shared, "DENY\tid=1"),
        Outcome::Ok
    ));
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    fixture.release();
}
