use super::*;
use crate::decrypt::observation::{self, Point};
use crate::proto::ErrCode;
use crate::requests::RequestState;
use crate::server::dispatch::Outcome;
use crate::server::registration_tests::command;

mod fixture;
mod lease;
mod permits;
pub(super) mod post_attempt;
mod retirement;
mod sweep;
mod terminal;

use fixture::{Fixture, HardwareState, wait_for_file};

const REQUEST: RequestId = RequestId(1);
const FIRST_OWNER: Option<(RequestId, u64)> = Some((REQUEST, 1));
const TTL: Duration = Duration::from_secs(10);
const SUCCESS: &str = "#!/bin/sh\nprintf 'KEY=fixture\\n'\n";
const RUNNING: &str = r#"#!/bin/sh
root=$(dirname "$0")
touch "$root/child-running"
while [ ! -e "$root/release-child" ]; do sleep 0.01; done
printf 'KEY=fixture\n'
"#;

fn enter_decrypt(fixture: &Fixture) {
    fixture.pass(Point::CiphertextOpened);
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.enter(Point::ChildStarted);
}

fn assert_cleanup(sample: HardwareState, started: Instant, observed: Instant) {
    let (owner, cleanup) = sample;
    assert_eq!(owner, None, "cleanup still owns the hardware slot");
    let cleanup = cleanup.expect("finished child did not start a cooldown");
    assert!(
        (started..=observed).contains(&cleanup),
        "cooldown timestamp {cleanup:?} is outside the observed cleanup interval {started:?}..={observed:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn cancelled_running_child_keeps_its_slot_and_sets_cooldown_at_cleanup() {
    for cancellation in ["DENY\tid=1", "LOCK", "UNREGISTER\tsession=hardware"] {
        let fixture = Fixture::start(Some(RUNNING), false, TTL);
        let pending = fixture.request();
        enter_decrypt(&fixture);
        wait_for_file(&fixture.file("child-running"));
        assert_eq!(
            fixture.sample(),
            (FIRST_OWNER, None),
            "before {cancellation}"
        );
        assert!(matches!(
            command(&fixture.shared, cancellation),
            Outcome::Ok
        ));
        assert!(matches!(
            pending.join().unwrap(),
            Outcome::Failed(ErrCode::Denied, _)
        ));
        assert_eq!(
            fixture.sample(),
            (FIRST_OWNER, None),
            "logical cancellation released the real slot: {cancellation}"
        );
        let started = Instant::now();
        fixture.release();
        let reaped = fixture.enter(Point::ChildReaped);
        assert_eq!(
            fixture.sample(),
            (FIRST_OWNER, None),
            "worker released the slot before applying its cleanup"
        );
        fixture.release();
        fixture.enter(Point::AttemptFinished);
        assert_cleanup(fixture.sample(), started, reaped);
        fixture.release();
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn waiter_timeout_completes_while_the_running_child_still_owns_hardware() {
    let fixture = Fixture::start(Some(RUNNING), false, Duration::from_secs(2));
    let pending = fixture.request();
    enter_decrypt(&fixture);
    wait_for_file(&fixture.file("child-running"));
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Timeout, _)
    ));
    assert_eq!(
        fixture.sample(),
        (FIRST_OWNER, None),
        "waiter expiry changed slot ownership"
    );
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_late_success_cannot_replace_denial_after_the_child_reaps() {
    let fixture = Fixture::start(Some(SUCCESS), false, TTL);
    let pending = fixture.request();
    enter_decrypt(&fixture);
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    assert!(matches!(command(&fixture.shared, "LOCK"), Outcome::Ok));
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    assert!(lock_state(&fixture.shared.0).grants.is_empty());
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn failed_spawn_releases_the_slot_without_starting_a_touch_cooldown() {
    let fixture = Fixture::start(None, false, TTL);
    let pending = fixture.request();
    fixture.pass(Point::CiphertextOpened);
    fixture.pass(Point::BeforePermit);
    fixture.enter(Point::Permitted);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_eq!(fixture.sample(), (None, None));
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Internal, _)
    ));
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn retryable_child_failure_records_cleanup_before_the_next_generation() {
    let fixture = Fixture::start(
        Some(
            r#"#!/bin/sh
root=$(dirname "$0")
if [ ! -e "$root/first-attempt" ]; then
    touch "$root/first-attempt"
    printf '%s\n' 'age: yubikey plugin: Failed to decrypt YubiKey stanza. Did you touch it?' >&2
    exit 1
fi
printf 'KEY=fixture\n'
"#,
        ),
        false,
        TTL,
    );
    let pending = fixture.request();
    enter_decrypt(&fixture);
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    let first = fixture.sample();
    assert_cleanup(first, started, reaped);
    assert_eq!(
        lock_state(&fixture.shared.0).queue.state_of(REQUEST),
        Some(RequestState::Pending)
    );
    fixture.release();
    fixture.enter(Point::CiphertextOpened);
    assert_eq!(fixture.sample(), (Some((REQUEST, 2)), first.1));
    fixture.release();
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    fixture.enter(Point::ChildStarted);
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    assert!(matches!(pending.join().unwrap(), Outcome::Grant(_)));
    assert!(fixture.file("first-attempt").exists());
    fixture.release();
}
