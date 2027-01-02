use super::*;

#[path = "transport/retry_capacity.rs"]
mod retry_capacity;

#[test]
fn failed_bridge_checks_keep_other_terminals_available() {
    let fixture = FaultFixture::start_with(|command, root| {
        // Only this lifetime ends the requests queued behind the parked
        // check. It is long enough for the healthy request on a loaded host.
        command
            .env("PCSCLITE_CSOCK_NAME", root.join("bridge"))
            .env("SECRETSD_REQUEST_TTL_SECS", "10");
    });
    let _held = fixture.terminal("blocked-tty-fixture");
    fixture.mark("stat-enable");
    let mut failed = Vec::new();
    for index in 0..4 {
        let tty = format!(
            "{}/{}blocked-tty-fixture",
            fixture.root.path().display(),
            "./".repeat(index)
        );
        failed.push(connect(
            &fixture.socket,
            &format!("REQUEST\tkey=FIRST\ttty={tty}"),
        ));
    }
    fixture.wait_for("stat-entered");
    assert!(!fixture.root.path().join("decrypt-count").exists());
    // The healthy check must not race the one-second check deadline.
    fixture.hold_deadlines();
    fixture.mark("bridge");
    let _healthy = fixture.terminal("healthy");
    assert_eq!(
        fixture.response(&format!(
            "REQUEST\tkey=SECOND\ttty={}/healthy",
            fixture.root.path().display()
        )),
        "OK\tstatus=granted\n"
    );
    fixture.resume_deadlines();
    assert!(!fixture.root.path().join("stat-release").exists());
    let responses: Vec<_> = failed.iter_mut().map(line).collect();
    assert!(
        responses
            .iter()
            .all(|reply| reply.starts_with("ERR\tTIMEOUT\t")
                || reply.starts_with("ERR\tYUBIKEY_UNREACHABLE\t")),
        "{responses:?}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.root.path().join("decrypt-count")).unwrap(),
        "SECOND\n"
    );
    fixture.mark("stat-release");
}

fn sops_transport_failure_fixture() -> FaultFixture {
    let fixture = FaultFixture::start_with(|command, root| {
        let bridge = root.join("bridge");
        let probe = root.join("fake-probe");
        std::fs::write(&bridge, b"").unwrap();
        std::fs::write(
            &probe,
            "#!/bin/sh\nprintf 'probe\\n' >> \"$HOME/probe-count\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            root.join("fake-sops"),
            r#"#!/bin/sh
for fd do :; done
key=$(basename "$(readlink "$fd")" .env)
printf '%s\n' "$key" >> "$FAKE_SOPS_LOG"
if [ ! -e "$HOME/bridge-recovered" ]; then
    printf '%s\n' 'Error: Error while communicating with YubiKey: PC/SC error: An internal communications error has been detected' >&2
    exit 1
fi
printf '%s=value\n' "$key"
"#,
        )
        .unwrap();
        // The fixture's long request lifetime: sixteen serial decrypts must
        // not outlive their requests on a loaded machine.
        command
            .env("PCSCLITE_CSOCK_NAME", bridge)
            .env("SECRETSD_YUBIKEY_PROBE_CMD", probe);
    });
    fixture.mark("stat-enable");
    fixture
}

#[test]
fn sops_transport_failure_finishes_without_terminal_validation() {
    let fixture = sops_transport_failure_fixture();
    let _held = fixture.terminal("blocked-tty-fixture");
    let root = fixture.root.path();
    let reply = fixture.response(&format!(
        "GET\tkey=FIRST\ttty={}/blocked-tty-fixture",
        root.display()
    ));
    assert_eq!(
        std::fs::read_to_string(root.join("probe-count")).unwrap(),
        "probe\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("decrypt-count")).unwrap(),
        "FIRST\n"
    );
    assert!(
        !root.join("stat-entered").exists(),
        "sops transport failure inspected the terminal path: {reply}"
    );
    assert!(reply.starts_with("ERR\tYUBIKEY_UNREACHABLE\t"), "{reply}");
}

#[test]
fn sops_transport_failures_cannot_exhaust_terminal_validation_workers() {
    let fixture = sops_transport_failure_fixture();
    let root = fixture.root.path();
    let mut terminals = Vec::new();
    let mut replies = Vec::new();
    for first in [0, 8] {
        let mut batch = Vec::new();
        for index in first..first + 8 {
            let name = format!("blocked-tty-fixture-{index}");
            terminals.push(fixture.terminal(&name));
            batch.push(connect(
                &fixture.socket,
                &format!("GET\tkey=FIRST\ttty={}/{name}", root.display()),
            ));
        }
        replies.extend(batch.iter_mut().map(line));
    }
    assert!(
        replies
            .iter()
            .all(|reply| reply.starts_with("ERR\tYUBIKEY_UNREACHABLE\t")),
        "failed transport replies: {replies:?}"
    );
    let log = root.join("decrypt-count");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n".repeat(16));
    assert_eq!(
        std::fs::read_to_string(root.join("probe-count")).unwrap(),
        "probe\n".repeat(16)
    );

    fixture.mark("bridge-recovered");
    let _healthy = fixture.terminal("healthy");
    let mut healthy = connect(
        &fixture.socket,
        &format!("GET\tkey=SECOND\ttty={}/healthy", root.display()),
    );
    assert_eq!(line(&mut healthy), "OK\tlen=5\n");
    let mut value = [0; 5];
    healthy.read_exact(&mut value).unwrap();
    assert_eq!(&value, b"value");
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "FIRST\n".repeat(16) + "SECOND\n"
    );
    assert!(!root.join("stat-release").exists());
    assert!(!root.join("stat-entered").exists());
    drop(terminals);
}
