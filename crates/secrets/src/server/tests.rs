use std::path::Path;

use super::*;
use crate::store::HumanSource;

mod audit;
pub(super) mod metadata;

type HandlerGate = Arc<(Mutex<bool>, Condvar)>;
type GateSlot = Mutex<Option<HandlerGate>>;
static REGISTER_HANDLER_GATE: GateSlot = Mutex::new(None);

struct HandlerHold(&'static GateSlot, HandlerGate);

impl Drop for HandlerHold {
    fn drop(&mut self) {
        *self.0.lock().unwrap() = None;
        let (released, wake) = &*self.1;
        *released.lock().unwrap() = true;
        wake.notify_all();
    }
}

fn hold(slot: &'static GateSlot) -> HandlerHold {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    *slot.lock().unwrap() = Some(Arc::clone(&gate));
    HandlerHold(slot, gate)
}

fn wait_for_release(slot: &GateSlot) {
    let gate = slot.lock().unwrap().clone();
    if let Some(gate) = gate {
        let (released, wake) = &*gate;
        drop(
            wake.wait_while(released.lock().unwrap(), |released| !*released)
                .unwrap(),
        );
    }
}

fn hold_register_handlers() -> HandlerHold {
    hold(&REGISTER_HANDLER_GATE)
}

pub(super) fn delay_register_handler(request: &Request) {
    if matches!(request, Request::Register { .. }) {
        wait_for_release(&REGISTER_HANDLER_GATE);
    }
}

pub(super) fn test_config(directory: &Path) -> Config {
    Config {
        socket_path: directory.join("secretsd.sock"),
        human_sources: vec![HumanSource {
            label: "test".to_owned(),
            dir: directory.join("human"),
        }],
        sops_bin: "/bin/false".into(),
        pcsc_socket: None,
        yubikey_probe_argv: Vec::new(),
        yubikey_probe_timeout: Duration::from_secs(2),
        touch_policy: crate::TouchPolicy::Cached,
        max_grant: Duration::from_secs(1),
        max_requested_grant: Duration::from_secs(1),
        cooldown: Duration::from_secs(16),
        request_ttl: Duration::from_secs(1),
        max_pending_per_scope: 1,
    }
}

#[test]
fn authorize_waits_on_main_workers_while_redeem_uses_fast_workers() {
    let authorize = Request::Authorize {
        cap: "browser".to_owned(),
        token_hex: None,
        tty: None,
    };
    let redeem = Request::Redeem {
        receipt_hex: Zeroizing::new("00".repeat(crate::receipts::RECEIPT_LEN)),
        cap: "browser".to_owned(),
    };

    assert!(matches!(request_lane(&authorize), ConnectionLane::Main));
    assert!(matches!(request_lane(&redeem), ConnectionLane::Fast));
    assert!(matches!(
        request_lane(&Request::Subscribe),
        ConnectionLane::Subscription
    ));
}

#[test]
fn instance_id_is_lowercase_hex_so_it_cannot_forge_a_handshake_field() {
    // The handshake reports this in a space-separated field. It is the only
    // non-literal value the daemon puts there, so its alphabet is what keeps
    // a client from reading an extra field.
    let id = random_instance_id().unwrap();

    assert_eq!(id.len(), 32, "instance id changed length: {id}");
    assert!(
        id.chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)),
        "instance id is not lowercase hex: {id}"
    );
    assert_ne!(
        random_instance_id().unwrap(),
        id,
        "instance id is not random"
    );
}

#[test]
fn serves_lock_when_slow_connections_exceed_admission_capacity() {
    // Given a listening socket and more newline-less clients than admission permits.
    let directory = tempfile::tempdir().unwrap();
    let config = test_config(directory.path());
    let socket_path = config.socket_path.clone();
    let server_listener = listener(&config).unwrap();
    let _server = thread::spawn(move || serve_listener(server_listener, config, None).unwrap());
    let mut slow_connections = (0..=CONNECTION_CAPACITY)
        .map(|_| UnixStream::connect(&socket_path))
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap();
    // Once a first-frame window expires the queued connection can reach its lane.
    let expired = slow_connections.first_mut().unwrap();
    expired
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(expired.read(&mut [0]).unwrap(), 0);
    let mut control = UnixStream::connect(socket_path).unwrap();
    // The timeout is a hang guard, not the assertion: what this test proves
    // is that LOCK is *served* while capacity is saturated, and that is the
    // `response == "OK\n"` check below. Genuine starvation never answers, so
    // it still fails here regardless of how generous this is. It needs to be
    // generous because the workspace suite runs this concurrently with ~650
    // other tests, and 100ms was tight enough to lose to the scheduler.
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    control.write_all(b"LOCK\n").unwrap();
    let mut response = String::new();
    control.read_to_string(&mut response).unwrap();
    assert_eq!(response, "OK\n");
}

#[test]
fn serves_lock_when_complete_immediate_connections_flood_the_backlog() {
    // Given a listening socket with complete, expensive immediate requests ahead of LOCK.
    let directory = tempfile::tempdir().unwrap();
    let config = test_config(directory.path());
    let socket_path = config.socket_path.clone();
    let server_listener = listener(&config).unwrap();
    let session_prefix = "f".repeat(3_996);
    let _register_handler_gate = hold_register_handlers();
    let mut flood_connections = Vec::new();
    for index in 0..96 {
        let mut connection = UnixStream::connect(&socket_path).unwrap();
        let frame =
            format!("REGISTER\ttoken={index:064x}\tsession={session_prefix}{index:04x}\tpid=1\n");
        connection.write_all(frame.as_bytes()).unwrap();
        flood_connections.push(connection);
    }
    let mut control = UnixStream::connect(&socket_path).unwrap();
    control.write_all(b"LOCK\n").unwrap();
    let _server = thread::spawn(move || serve_listener(server_listener, config, None).unwrap());

    // When the daemon starts draining its backlog.
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut response = String::new();
    let result = control.read_to_string(&mut response);

    // Then LOCK is served before complete immediate requests can monopolize acceptance.
    assert!(result.is_ok(), "LOCK was not served promptly: {result:?}");
    assert_eq!(response, "OK\n");
    let mut rejected = flood_connections.pop().unwrap();
    rejected
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut rejection = String::new();
    rejected.read_to_string(&mut rejection).unwrap();
    assert_eq!(rejection, "ERR\tINTERNAL\tconnection capacity reached\n");
}
