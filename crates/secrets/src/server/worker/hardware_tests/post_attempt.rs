use super::*;

const GUARD: Duration = Duration::from_secs(3);
const COOLDOWN: Duration = Duration::from_millis(150);
const RETRY: &str = r#"#!/bin/sh
root=$(dirname "$0")
if [ ! -e "$root/first-attempt" ]; then
    touch "$root/first-attempt"
    printf '%s\n' 'age: yubikey plugin: Failed to decrypt YubiKey stanza. Did you touch it?' >&2
    exit 1
fi
printf 'KEY=fixture\n'
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::server::worker) enum Checkpoint {
    OmpRead,
    TrackingClose,
}

struct Gate {
    shared: Shared,
    point: Checkpoint,
    reached: mpsc::Sender<()>,
    resume: mpsc::Receiver<()>,
}

static GATE: std::sync::Mutex<Option<Gate>> = std::sync::Mutex::new(None);

pub(in crate::server::worker) fn observe(shared: &Shared, point: Checkpoint) {
    let gate = {
        let mut slot = GATE.lock().unwrap();
        if !slot
            .as_ref()
            .is_some_and(|gate| gate.point == point && Arc::ptr_eq(shared, &gate.shared))
        {
            return;
        }
        slot.take().unwrap()
    };
    let _ = gate.reached.send(());
    let _ = gate.resume.recv_timeout(GUARD);
}

fn park(shared: &Shared, point: Checkpoint) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached, observed) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    *GATE.lock().unwrap() = Some(Gate {
        shared: Arc::clone(shared),
        point,
        reached,
        resume,
    });
    (observed, release)
}

fn enqueue_omp(shared: &Shared) -> RequestId {
    let pid = std::process::id();
    let proc_record = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let start = proc_record
        .rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap();
    assert!(containment::omp::OmpProcess::new(pid, start).is_running());
    let request = lock_state(&shared.0)
        .queue
        .enqueue(
            Scope::Omp { pid, start },
            SecretName::parse("KEY").unwrap(),
            Instant::now(),
            None,
        )
        .unwrap();
    shared.1.notify_all();
    request
}

#[test]
fn parked_omp_retry_does_not_own_hardware_after_reap() {
    let fixture = Fixture::start_configured(
        Some(RETRY),
        false,
        TTL,
        &crate::peer::current_for_test(),
        LookupPool::start(),
        |config, _| config.cooldown = COOLDOWN,
    );
    let (observed, resume) = park(&fixture.shared, Checkpoint::OmpRead);
    assert_eq!(enqueue_omp(&fixture.shared), REQUEST);
    enter_decrypt(&fixture);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    observed
        .recv_timeout(GUARD)
        .expect("Oh My Pi procfs barrier not reached");
    let sample = fixture.sample();
    assert_eq!(
        sample.0, None,
        "parked Oh My Pi retry still owns the reaped hardware slot"
    );
    assert_cleanup(sample, started, reaped);
    let cleanup = sample.1.unwrap();
    assert!(!lock_state(&fixture.shared.0).queue.hardware_ready(cleanup));
    fixture.pass(Point::AttemptFinished);
    let pending = fixture.request();
    fixture.pass(Point::CiphertextOpened);
    fixture.pass(Point::BeforePermit);
    fixture.pass(Point::Permitted);
    let second_started = fixture.enter(Point::ChildStarted);
    assert!(second_started.duration_since(cleanup) >= COOLDOWN);
    assert_eq!(fixture.sample(), (Some((RequestId(2), 2)), Some(cleanup)));
    eprintln!(
        "the registered approval child started after the recorded cooldown while the Oh My Pi lookup was parked"
    );
    assert!(matches!(
        command(&fixture.shared, "DENY\tid=1"),
        Outcome::Ok
    ));
    resume.send(()).unwrap();
    fixture.release();
    fixture.pass(Point::ChildReaped);
    fixture.enter(Point::AttemptFinished);
    assert!(matches!(pending.join().unwrap(), Outcome::Grant(_)));
    let validation_released = Instant::now();
    while lock_state(&fixture.shared.0)
        .validation_slots
        .iter()
        .any(|slot| slot.ticket.id == REQUEST)
    {
        assert!(
            validation_released.elapsed() < GUARD,
            "cancelled validation kept its slot"
        );
        thread::yield_now();
    }
    assert_eq!(
        lock_state(&fixture.shared.0).queue.state_of(REQUEST),
        Some(RequestState::Denied)
    );
    fixture.release();
}

#[test]
fn nonretryable_omp_failure_skips_post_attempt_process_lookup() {
    let fixture = Fixture::start(Some("#!/bin/sh\nprintf 'OTHER=fixture\\n'\n"), false, TTL);
    let (observed, resume) = park(&fixture.shared, Checkpoint::OmpRead);
    assert_eq!(enqueue_omp(&fixture.shared), REQUEST);
    enter_decrypt(&fixture);
    fixture.release();
    fixture.pass(Point::ChildReaped);
    // A baseline hit would park the worker before AttemptFinished.
    let checked = observed.recv_timeout(Duration::from_millis(150)).is_ok();
    drop(resume);
    GATE.lock().unwrap().take();
    fixture.pass(Point::AttemptFinished);
    assert!(
        !checked,
        "nonretryable Oh My Pi failure entered procfs lookup"
    );
    eprintln!("nonretryable Oh My Pi failure completed without a post-attempt process lookup");
}

#[test]
fn hardware_is_not_idle_until_the_tracking_socket_is_closed() {
    let fixture = Fixture::start(Some(SUCCESS), false, TTL);
    let (observed, release) = park(&fixture.shared, Checkpoint::TrackingClose);
    let pending = fixture.request();
    enter_decrypt(&fixture);
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    fixture.release();
    observed
        .recv_timeout(GUARD)
        .expect("tracking socket close barrier not reached");
    let before_close = fixture.sample();
    assert_eq!(
        before_close,
        (FIRST_OWNER, None),
        "shutdown saw hardware idle before the tracking socket closed"
    );
    release.send(()).unwrap();
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    assert!(matches!(pending.join().unwrap(), Outcome::Grant(_)));
    fixture.release();
    eprintln!(
        "hardware stayed owned until the tracking socket closed and kept the child's cleanup timestamp"
    );
}

#[test]
fn live_omp_anchor_can_retry_and_grant() {
    let fixture = Fixture::start(Some(RETRY), false, TTL);
    let request = enqueue_omp(&fixture.shared);
    for generation in 1..=2 {
        enter_decrypt(&fixture);
        assert_eq!(fixture.sample().0, Some((request, generation)));
        fixture.release();
        fixture.pass(Point::ChildReaped);
        fixture.pass(Point::AttemptFinished);
    }
    let started = Instant::now();
    loop {
        if lock_state(&fixture.shared.0).queue.state_of(request) == Some(RequestState::Granted) {
            break;
        }
        assert!(
            started.elapsed() < GUARD,
            "live Oh My Pi retry did not grant"
        );
        thread::yield_now();
    }
    eprintln!("live Oh My Pi anchor retried and received the grant");
}
