use std::thread;
use std::time::{Duration, Instant};


const STANZA_FAILURE: &str =
    "age: yubikey plugin: Failed to decrypt YubiKey stanza. Did you touch it?";
const PLUGIN_FAILURE: &str = "age: yubikey plugin: Error while communicating with YubiKey";
const PCSC_FAILURE: &str = "Error: Error while communicating with YubiKey: PC/SC error";

fn prepare_retry_log() {
    install_request_log_capture();
    request_log().lock().unwrap().clear();
}

fn retry_settings(stderr: &'static str) -> HarnessSettings {
    let mut settings = HarnessSettings::fast();
    settings.fail_stderr = Some(stderr);
    settings
}

fn register(harness: &Harness, prefix: &str, session: &str) {
    let (reply, _) = harness.send(&format!(
        "REGISTER\ttoken={}\tsession={session}\tpid=1",
        token(prefix)
    ));
    assert!(reply.starts_with("OK"), "{reply}");
}

fn send_later(harness: &Harness, frame: String) -> thread::JoinHandle<(String, Vec<u8>)> {
    let socket = harness.socket().clone();
    thread::spawn(move || send_to(&socket, &frame))
}

fn attempt_lines() -> Vec<String> {
    String::from_utf8(request_log().lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains("decrypt attempt"))
        .map(ToOwned::to_owned)
        .collect()
}

/// Wait until the daemon has logged `count` decrypt attempts while `request`
/// is in flight. The worker logs each attempt while it holds the state lock,
/// before any waiter can answer (`src/server/worker.rs`), so a request that has
/// answered has had all its attempts logged, and a short count then fails at
/// once. Nothing here is bounded by time; see `.config/nextest.toml`.
fn wait_for_attempts<T>(count: usize, request: &thread::JoinHandle<T>) {
    loop {
        let answered = request.is_finished();
        let logged = attempt_lines().len();
        if logged >= count {
            return;
        }
        assert!(
            !answered,
            "the request answered after {logged} of {count} decrypt attempts"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// Wait until `GRANTS` lists a pending request for `key`, so the daemon holds
/// it before the test acts. `request` is the request that should be queued: if
/// it had answered before a listing that does not show it, it can never be
/// pending, and the wait fails at once. Nothing here is bounded by time;
/// `.config/nextest.toml` ends a wedged daemon's run. On failure the wait
/// marker is created first, so no fake sops is left waiting for it.
fn wait_for_pending_request<T>(harness: &Harness, key: &str, request: &thread::JoinHandle<T>) {
    let row = format!("request\t{key}\t");
    loop {
        let answered = request.is_finished();
        let (_, payload) = harness.send("GRANTS");
        let listing = String::from_utf8(payload).unwrap();
        if listing
            .lines()
            .any(|line| line.starts_with(&row) && line.contains("\tpending, id "))
        {
            return;
        }
        if answered {
            std::fs::write(harness.wait_marker(), b"release").unwrap();
            panic!("the request for {key} answered before it was ever pending:\n{listing}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_two_attempts(label: &str) {
    // Callers hold the reply, and the worker logs each attempt before any
    // waiter can answer, so both lines are already written.
    let attempts = attempt_lines();
    assert_eq!(attempts.len(), 2, "{attempts:#?}");
    let [first, second] = attempts.as_slice() else {
        panic!("expected two attempt lines: {attempts:#?}");
    };
    let request_id = first
        .split_whitespace()
        .find(|field| field.starts_with("request_id="))
        .unwrap();
    assert!(
        attempts.iter().all(|line| line.contains(request_id)),
        "{attempts:#?}"
    );
    assert!(first.contains("attempt=1"), "{attempts:#?}");
    assert!(second.contains("attempt=2"), "{attempts:#?}");
    assert!(first.contains(&format!("result={label}")), "{attempts:#?}");
    assert!(second.contains("result=ok"), "{attempts:#?}");
    assert!(attempts.iter().all(|line| line.contains("duration_ms=")), "{attempts:#?}");
}

fn retry_authorize_after_sops_failure(stderr: &'static str, label: &str) {
    prepare_retry_log();
    let harness = Harness::start_with_settings(
        &["CAP_BROWSER"],
        "fake-sops-fail-once",
        retry_settings(stderr),
    );
    register(&harness, TOKEN_A, "retry");

    let (reply, _) = harness.send(&format!("AUTHORIZE\tcap=browser\ttoken={}", token(TOKEN_A)));

    assert!(
        reply.starts_with("OK\tstatus=authorized receipt="),
        "{reply}\n{:#?}",
        attempt_lines()
    );
    assert_two_attempts(label);
    assert_eq!(harness.sops_invocations(), 2);
}

include!("retry/attempts.rs");
include!("retry/control.rs");
include!("retry/expiry.rs");
