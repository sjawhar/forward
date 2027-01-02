use super::*;

#[test]
fn timed_out_validation_releases_logical_capacity_and_caps_parked_workers() {
    let fixture = FaultFixture::start();
    fixture.mark("stat-enable");
    let root = fixture.root.path();
    let park_batch = |first: usize| {
        let mut attempts = Vec::new();
        let mut terminals = Vec::new();
        for index in first..first + 8 {
            let name = format!("blocked-tty-fixture-{index}");
            terminals.push(fixture.terminal(&name));
            attempts.push(connect(
                &fixture.socket,
                &format!("REQUEST\tkey=FIRST\ttty={}/{name}", root.display()),
            ));
            fixture.wait_for(&format!("stat-entered-{index}"));
        }
        for attempt in &mut attempts {
            assert!(line(attempt).starts_with("ERR\tTIMEOUT\t"));
        }
        terminals
    };
    let log = root.join("decrypt-count");
    let count = || std::fs::read_to_string(&log).unwrap().lines().count();
    let _first = park_batch(0);
    assert_eq!(count(), 8);
    let _healthy = fixture.terminal("healthy");
    let request = |key| format!("REQUEST\tkey={key}\ttty={}/healthy", root.display());
    // Each parked batch must time out; a healthy check must not.
    fixture.hold_deadlines();
    assert_eq!(fixture.response(&request("SECOND")), "OK\tstatus=granted\n");
    assert_eq!(count(), 9);
    fixture.resume_deadlines();

    let _second = park_batch(8);
    assert_eq!(count(), 17);
    fixture.hold_deadlines();
    let waiting_request = request("FIRST");
    let mut waiting = connect(&fixture.socket, &waiting_request);
    loop {
        let ended = answered(&waiting);
        let text = fixture.listing();
        if text.contains("\tpending, id 18\t") {
            break;
        }
        assert!(!ended, "request 18 was answered before it waited: {text}");
        thread::sleep(Duration::from_millis(5));
    }
    let token = "d3".repeat(32);
    assert_eq!(
        fixture.response(&format!("REGISTER\tsession=control\ttoken={token}\tpid=1")),
        "OK\n"
    );
    assert_eq!(
        fixture.response(&format!("REQUEST\tkey=SECOND\ttoken={token}")),
        "OK\tstatus=granted\n"
    );
    assert_eq!(count(), 18, "decrypted without a physical validation slot");

    fixture.mark("stat-release-0");
    assert_eq!(line(&mut waiting), "OK\tstatus=granted\n");
    assert_eq!(count(), 19);
    let text = fixture.listing();
    assert!(
        !text
            .lines()
            .any(|row| row.starts_with("FIRST\ttty ") && row.contains("blocked-tty-fixture")),
        "{text}"
    );
}

#[test]
fn a_parked_terminal_lookup_cannot_delay_the_authority_event() {
    let fixture = FaultFixture::start();
    let _held = fixture.terminal("blocked-tty-fixture");
    let tty = fixture.root.path().join("blocked-tty-fixture");
    assert_eq!(
        fixture.response(&format!("REQUEST\tkey=FIRST\ttty={}", tty.display())),
        "OK\tstatus=granted\n"
    );
    let mut events = connect(&fixture.socket, "SUBSCRIBE");
    assert!(line(&mut events).starts_with("EPOCH 0 instance="));
    fixture.mark("stat-enable");
    fixture.wait_for("stat-entered");
    assert_eq!(fixture.response("LOCK"), "OK\n");
    assert!(fixture.response("HELLO\tversion=4").ends_with("epoch=1\n"));
    assert!(line(&mut events).starts_with("EPOCH 1 instance="));
    fixture.mark("stat-release");
}

#[test]
fn terminal_validation_after_decrypt_does_not_hold_the_hardware_slot() {
    let fixture = FaultFixture::start();
    let _held = fixture.terminal("blocked-tty-fixture");
    let tty = fixture.root.path().join("blocked-tty-fixture");
    let token = "d2".repeat(32);
    assert_eq!(
        fixture.response(&format!(
            "REGISTER\ttoken={token}\tsession=independent\tpid=1"
        )),
        "OK\n"
    );
    // LOCK, not the one-second check deadline, must end the parked request.
    fixture.hold_deadlines();
    fixture.mark("stat-enable");
    let mut old = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=FIRST\ttty={}", tty.display()),
    );
    fixture.wait_for("stat-entered");
    let log = fixture.root.path().join("decrypt-count");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n");
    assert_eq!(fixture.response("LOCK"), "OK\n");
    let reply = line(&mut old);
    assert!(reply.starts_with("ERR\tDENIED\t"), "{reply}");
    assert_eq!(
        fixture.response(&format!("REQUEST\tkey=SECOND\ttoken={token}")),
        "OK\tstatus=granted\n"
    );
    assert_eq!(std::fs::read_to_string(log).unwrap(), "FIRST\nSECOND\n");
    fixture.resume_deadlines();
    fixture.mark("stat-release");
}

#[test]
fn a_parked_terminal_result_does_not_delay_another_tokenless_result() {
    let fixture = FaultFixture::start();
    let _held = fixture.terminal("blocked-tty-fixture");
    let _other = fixture.terminal("other-tty");
    // DENY and LOCK, not the one-second check deadline, must end each request.
    // Both come before the independent decrypt: its completion check expires
    // every overdue check, however long that decrypt takes.
    fixture.hold_deadlines();
    fixture.mark("stat-enable");
    let held = fixture.root.path().join("blocked-tty-fixture");
    let other = fixture.root.path().join("other-tty");
    let mut waiting = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=FIRST\ttty={}", held.display()),
    );
    fixture.wait_for("stat-entered");
    let log = fixture.root.path().join("decrypt-count");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n");
    let mut same_scope = connect(
        &fixture.socket,
        &format!(
            "REQUEST\tkey=FAIL\ttty={}/./blocked-tty-fixture",
            fixture.root.path().display()
        ),
    );
    loop {
        let ended = answered(&same_scope);
        let text = fixture.listing();
        if text.contains("request\tFAIL\t") && text.contains("\tpending, id 2\t") {
            break;
        }
        assert!(
            !ended,
            "request in the held scope did not stay pending: {text}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n");
    assert_eq!(fixture.response("DENY\tid=2"), "OK\n");
    let reply = line(&mut same_scope);
    assert!(reply.starts_with("ERR\tDENIED\t"), "{reply}");
    assert_eq!(fixture.response("LOCK"), "OK\n");
    let reply = line(&mut waiting);
    assert!(reply.starts_with("ERR\tDENIED\t"), "{reply}");
    // The first check is still parked in its terminal lookup.
    assert!(!fixture.root.path().join("stat-release").exists());
    let mut independent = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=SECOND\ttty={}", other.display()),
    );
    loop {
        let ended = answered(&independent);
        if std::fs::read_to_string(&log).unwrap() == "FIRST\nSECOND\n" {
            break;
        }
        assert!(!ended, "second request was answered without a decrypt");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(line(&mut independent), "OK\tstatus=granted\n");
    fixture.resume_deadlines();
    fixture.mark("stat-release");
}
