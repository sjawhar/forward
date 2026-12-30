use super::*;
use crate::server::worker::hardware_tests::fixture::write_executable;

fn recovering_probe(cooldown: Duration) -> Fixture {
    Fixture::start_configured(
        Some(SUCCESS),
        false,
        Duration::from_secs(30),
        &crate::peer::current_for_test(),
        LookupPool::start(),
        move |config, root| {
            let bridge = root.join("bridge");
            std::fs::write(&bridge, b"").unwrap();
            let probe = root.join("retry-probe");
            write_executable(
                &probe,
                r#"#!/bin/sh
root=$(dirname "$0")
printf 'probe\n' >> "$root/probe-count"
test -e "$root/bridge-recovered"
"#,
            );
            config.pcsc_socket = Some(bridge);
            config.yubikey_probe_argv = vec![probe.to_str().unwrap().to_owned()];
            config.yubikey_probe_timeout = Duration::from_secs(15);
            config.cooldown = cooldown;
        },
    )
}

fn first_probe_reaped(fixture: &Fixture) -> nix::pty::OpenptyResult {
    let (scope, terminal) = tty(&fixture.file("terminal"));
    let id = lock_state(&fixture.shared.0)
        .queue
        .enqueue(
            scope,
            SecretName::parse("KEY").unwrap(),
            Instant::now(),
            None,
        )
        .unwrap();
    assert_eq!(id, REQUEST);
    fixture.shared.1.notify_all();
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.enter(Point::ChildStarted);
    wait_for_file(&fixture.file("probe-count"));
    fixture.release();
    fixture.enter(Point::ChildReaped);
    assert_eq!(probe_count(fixture), "probe\n");
    terminal
}

fn probe_count(fixture: &Fixture) -> String {
    std::fs::read_to_string(fixture.file("probe-count")).unwrap()
}

fn decided(fixture: &Fixture) -> RequestState {
    let deadline = Instant::now().checked_add(Duration::from_secs(4)).unwrap();
    let mut state = lock_state(&fixture.shared.0);
    loop {
        let phase = state.queue.state_of(REQUEST).unwrap();
        if phase != RequestState::Decrypting {
            return phase;
        }
        let now = Instant::now();
        assert!(
            now < deadline,
            "validation did not decide whether to requeue"
        );
        state = wait_state(
            &fixture.shared.1,
            state,
            deadline.saturating_duration_since(now),
        );
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn terminal_closed_before_probe_cleanup_is_denied_without_requeueing() {
    let fixture = recovering_probe(Duration::from_secs(3));
    let terminal = first_probe_reaped(&fixture);
    assert_eq!(
        lock_state(&fixture.shared.0).queue.state_of(REQUEST),
        Some(RequestState::Decrypting)
    );
    drop(terminal);
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_eq!(
        decided(&fixture),
        RequestState::Denied,
        "closed terminal became pending again after the failed probe"
    );
    assert_eq!(probe_count(&fixture), "probe\n");
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn absent_bridge_retry_preserves_the_first_probe_cleanup_timestamp() {
    let fixture = recovering_probe(Duration::from_millis(100));
    let _terminal = first_probe_reaped(&fixture);
    let bridge = fixture.file("bridge");
    std::fs::remove_file(&bridge).unwrap();
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    let prior = fixture
        .sample()
        .1
        .expect("the failed probe ran and was reaped");
    assert_eq!(decided(&fixture), RequestState::Pending);
    fixture.release();

    fixture.enter(Point::AttemptFinished);
    assert_eq!(
        fixture.sample(),
        (None, Some(prior)),
        "no-spawn retry refreshed the hardware cooldown"
    );
    assert_eq!(probe_count(&fixture), "probe\n");
    assert_eq!(decided(&fixture), RequestState::Pending);
    std::fs::write(bridge, b"").unwrap();
    std::fs::write(fixture.file("bridge-recovered"), b"").unwrap();
    fixture.release();

    fixture.pass(Point::RetryPreflight);
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.pass(Point::ChildStarted);
    fixture.pass(Point::ChildReaped);
    enter_decrypt(&fixture);
    fixture.release();
    fixture.pass(Point::ChildReaped);
    fixture.enter(Point::AttemptFinished);
    assert_eq!(decided(&fixture), RequestState::Granted);
    assert_eq!(probe_count(&fixture), "probe\nprobe\n");
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn terminal_preflight_distinguishes_an_unavailable_check_from_a_closed_terminal() {
    for expected in [ErrCode::YubikeyUnreachable, ErrCode::Denied] {
        let mut lookups = LookupPool::start();
        if expected == ErrCode::YubikeyUnreachable {
            // A check that cannot finish within its budget proves nothing.
            testing::set_timeout(&mut lookups, Duration::ZERO);
        }
        let caller = crate::peer::current_for_test();
        let fixture =
            Fixture::start_configured(Some(SUCCESS), true, TTL, &caller, lookups, |_, _| {});
        let (scope, terminal) = tty(&fixture.file("terminal"));
        let _open = if expected == ErrCode::Denied {
            drop(terminal);
            assert!(!scope.tokenless_active(), "a closed terminal stayed live");
            None
        } else {
            Some(terminal)
        };
        seed(&fixture, &[scope], false);
        fixture.pass(Point::RetryPreflight);
        fixture.enter(Point::AttemptFinished);
        let completion = lock_state(&fixture.shared.0)
            .queue
            .completion(REQUEST)
            .unwrap();
        let outcome = completion.lock().unwrap().clone().unwrap();
        assert!(
            matches!(outcome, Err(actual) if actual == expected),
            "terminal preflight reported {outcome:?}, expected {expected:?}"
        );
        assert_eq!(fixture.sample(), (None, None));
        assert!(!fixture.file("probe-running").exists());
        fixture.release();
    }
}
