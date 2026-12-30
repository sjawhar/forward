use std::time::Instant;

use super::*;
use crate::audit::MAX_AUDIT_VALUE_BYTES;
use crate::grants::{Registration, SessionToken};

#[derive(Clone)]
struct TestLogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TestLogWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for TestLogWriter {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn audit_value_escapes_controls_and_caps_untrusted_metadata() {
    // Given untrusted metadata containing every frame-corrupting control class.
    let input = "safe\rline\nwith\ttab\0and\u{001b}escape";

    // When it is rendered for the audit log.
    let rendered = sanitize_audit_value(input);

    // Then controls are visible escapes, not bytes emitted to journald.
    assert_eq!(rendered, "safe\\rline\\nwith\\ttab\\0and\\u{001B}escape");
    assert_eq!(sanitize_audit_value(&"x".repeat(256)), "x".repeat(256));
    assert_eq!(
        sanitize_audit_value(&"x".repeat(257)),
        format!("{}…", "x".repeat(253)),
        "audit metadata must clip at 256 bytes"
    );
}

#[test]
fn audit_log_records_registered_untrusted_metadata_and_queue_request_id() {
    // Given a registered session and a human-tier key that needs a grant.
    let directory = tempfile::tempdir().unwrap();
    let human_dir = directory.path().join("human");
    std::fs::create_dir(&human_dir).unwrap();
    std::fs::write(human_dir.join("DEEL_API_KEY.env"), b"ciphertext").unwrap();
    let mut config = test_config(directory.path());
    config.human_sources = vec![HumanSource {
        label: "test".to_owned(),
        dir: human_dir,
    }];
    let shared = Arc::new((Mutex::new(State::new(config).unwrap()), Condvar::new()));
    let token_hex = "ab".repeat(32);
    let token = SessionToken::parse_hex(&token_hex).unwrap();
    lock_state(&shared.0)
        .registry
        .register(Registration {
            token,
            session: "opencode-session".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();
    worker::start(&shared);
    let (mut client, server) = UnixStream::pair().unwrap();
    client
        .write_all(format!("REQUEST\tkey=DEEL_API_KEY\ttoken={token_hex}\n").as_bytes())
        .unwrap();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_writer(TestLogWriter(Arc::clone(&logs)))
        .finish();

    // When the daemon handles the request.
    tracing::subscriber::with_default(subscriber, || handle(server, &shared).unwrap());

    // Then the audit event identifies the request without disclosing its token.
    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains("key=DEEL_API_KEY"));
    assert!(output.contains("scope_kind=Some(VerifiedSession)"));
    assert!(output.contains("peer_pid="));
    assert!(output.contains("untrusted_registered_session=Some(\"opencode-session\")"));
    // The registered pid now comes from the kernel, so it is this test
    // process rather than a value supplied over the wire.
    assert!(output.contains(&format!("caller_pid=Some({})", std::process::id())));
    assert!(
        !output.contains("caller_pid=Some(12345)"),
        "the audit trusted a pid supplied over the wire"
    );
    assert!(output.contains("request_id=Some(RequestId(1))"));
    assert!(output.contains("decision="));
    assert!(!output.contains(&token_hex));
}

#[test]
fn audit_context_never_enqueues_a_valid_key() {
    // Given a source containing the requested key and a registered session.
    let directory = tempfile::tempdir().unwrap();
    let human_dir = directory.path().join("human");
    std::fs::create_dir(&human_dir).unwrap();
    std::fs::write(human_dir.join("DEEL_API_KEY.env"), b"ciphertext").unwrap();
    let mut config = test_config(directory.path());
    config.human_sources = vec![HumanSource {
        label: "test".to_owned(),
        dir: human_dir,
    }];
    let shared = Arc::new((Mutex::new(State::new(config).unwrap()), Condvar::new()));
    let token_hex = "ef".repeat(32);
    let token = SessionToken::parse_hex(&token_hex).unwrap();
    lock_state(&shared.0)
        .registry
        .register(Registration {
            token,
            session: "opencode-session".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();
    let request = Request::Get {
        key: "DEEL_API_KEY".to_owned(),
        token_hex: Some(Zeroizing::new(token_hex)),
        tty: None,
        ttl_secs: None,
    };

    // When audit metadata is collected for the request.
    let stamp = lock_state(&shared.0).registry.watermark();
    let _audit = audit_context(&request, &shared, stamp);

    // Then audit metadata collection leaves the approval queue untouched.
    assert!(
        lock_state(&shared.0)
            .queue
            .next_ready(Instant::now())
            .is_none()
    );
}

#[test]
fn audit_log_escapes_control_bytes_from_a_frame_key() {
    // Given a frame with a control-byte key and a verified session token.
    let directory = tempfile::tempdir().unwrap();
    let shared = Arc::new((
        Mutex::new(State::new(test_config(directory.path())).unwrap()),
        Condvar::new(),
    ));
    let token_hex = "cd".repeat(32);
    let token = SessionToken::parse_hex(&token_hex).unwrap();
    lock_state(&shared.0)
        .registry
        .register(Registration {
            token,
            session: "opencode-session".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();
    let (mut client, server) = UnixStream::pair().unwrap();
    let key = format!("KEY\rINJECT\0{}", "X".repeat(MAX_AUDIT_VALUE_BYTES + 1));
    client
        .write_all(format!("GET\tkey={key}\ttoken={token_hex}\n").as_bytes())
        .unwrap();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_writer(TestLogWriter(Arc::clone(&logs)))
        .finish();

    // When the daemon logs the rejected request.
    tracing::subscriber::with_default(subscriber, || handle(server, &shared).unwrap());

    // Then the audit value exposes escapes instead of emitting control bytes.
    let output = logs.lock().unwrap().clone();
    assert!(String::from_utf8_lossy(&output).contains(r"key=KEY\rINJECT\0"));
    assert!(String::from_utf8_lossy(&output).contains('…'));
    assert!(!output.contains(&b'\r'));
    assert!(!output.contains(&b'\0'));
}
