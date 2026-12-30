use std::io::BufRead as _;

use super::*;

fn recovering_bridge(held_tty: Option<&Path>) -> FaultFixture {
    FaultFixture::start_with(|command, root| {
        let probe = root.join("fake-probe");
        std::fs::write(
            &probe,
            r#"#!/bin/sh
if [ ! -e "$HOME/bridge-recovered" ]; then
    touch "$HOME/probe-failed"
    if [ -e "$HOME/hold-failed-probe" ]; then
        while [ ! -e "$HOME/probe-release" ]; do sleep 0.01; done
    fi
    exit 1
fi
printf 'probe\n' >> "$HOME/recovered-probes"
if [ -e "$HOME/hold-recovered-probe" ]; then
    touch "$HOME/probe-entered"
    while [ ! -e "$HOME/probe-release" ]; do sleep 0.01; done
fi
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bridge = root.join("bridge");
        std::fs::write(&bridge, b"").unwrap();
        command
            .env("PCSCLITE_CSOCK_NAME", bridge)
            .env("SECRETSD_YUBIKEY_PROBE_CMD", probe)
            .env("SECRETSD_COOLDOWN_SECS", "3");
        if let Some(tty) = held_tty {
            command.env("SECRETSD_TEST_STAT_PATH", tty);
        }
    })
}

#[test]
fn closed_terminal_receives_denial_and_healthy_request_can_proceed() {
    let fixture = recovering_bridge(None);
    let (terminal, path) = retiring_terminal(&fixture);
    fixture.mark("hold-failed-probe");
    let mut request = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=FIRST\ttty={}", path.display()),
    );
    fixture.wait_for("probe-failed");
    drop(terminal);
    std::fs::remove_file(&path).unwrap();
    // The retry's terminal check, not its one-second deadline, must end it.
    fixture.hold_deadlines();
    fixture.mark("probe-release");
    let mut denied = String::new();
    request
        .read_line(&mut denied)
        .expect("closed terminal must receive a reply");
    assert!(denied.starts_with("ERR\tDENIED\t"), "{denied}");
    assert!(!fixture.root.path().join("decrypt-count").exists());
    fixture.mark("bridge-recovered");
    let live = nix::pty::openpty(None, None).unwrap();
    let live_path = nix::unistd::ttyname(&live.slave).unwrap();
    let mut healthy = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=SECOND\ttty={}", live_path.display()),
    );
    assert_eq!(line(&mut healthy), "OK\tstatus=granted\n");
}

// Holds the check deadlines, so the failed attempt's terminal check cannot
// expire the request before it waits for its retry. A caller that expects a
// deadline to end a request resumes them first.
fn queue_failed_bridge_request(fixture: &FaultFixture, tty: &Path) -> BufReader<UnixStream> {
    fixture.hold_deadlines();
    let request = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=FIRST\ttty={}", tty.display()),
    );
    fixture.wait_for("probe-failed");
    wait_until_pending(fixture, &request, "FIRST", 1);
    assert!(!fixture.root.path().join("decrypt-count").exists());
    request
}

fn wait_until_pending(fixture: &FaultFixture, request: &BufReader<UnixStream>, key: &str, id: u64) {
    let prefix = format!("request\t{key}\t");
    let state = format!("\tpending, id {id}\t");
    loop {
        let ended = answered(request);
        let listing = fixture.listing();
        if listing
            .lines()
            .any(|row| row.starts_with(&prefix) && row.contains(&state))
        {
            return;
        }
        assert!(
            !ended,
            "request {id} was answered before it waited: {listing}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn retiring_terminal(fixture: &FaultFixture) -> (nix::pty::OpenptyResult, PathBuf) {
    let terminal = nix::pty::openpty(None, None).unwrap();
    let device = nix::unistd::ttyname(&terminal.slave).unwrap();
    let path = fixture.root.path().join("retired-terminal");
    // Another fixture can immediately get the same /dev/pts number.
    std::os::unix::fs::symlink(device, &path).unwrap();
    (terminal, path)
}

#[test]
fn bridge_recovery_does_not_decrypt_for_a_terminal_closed_during_retry() {
    let fixture = recovering_bridge(None);
    let (retired, retired_tty) = retiring_terminal(&fixture);
    let live = nix::pty::openpty(None, None).unwrap();
    let live_tty = nix::unistd::ttyname(&live.slave).unwrap();
    let mut request = queue_failed_bridge_request(&fixture, &retired_tty);
    drop(retired);
    std::fs::remove_file(&retired_tty).unwrap();
    assert!(
        !retired_tty.exists(),
        "retired terminal still exists: {retired_tty:?}"
    );
    fixture.mark("bridge-recovered");
    let mut healthy = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=SECOND\ttty={}", live_tty.display()),
    );
    assert_eq!(line(&mut healthy), "OK\tstatus=granted\n");
    let denied = line(&mut request);
    assert!(denied.starts_with("ERR\tDENIED\t"), "{denied}");
    let decrypts = std::fs::read_to_string(fixture.root.path().join("decrypt-count")).unwrap();
    assert_eq!(
        decrypts, "SECOND\n",
        "decrypts after {retired_tty:?} closed"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.root.path().join("recovered-probes")).unwrap(),
        "probe\n"
    );
}

#[test]
fn terminal_closed_during_a_recovered_probe_does_not_start_sops() {
    let fixture = recovering_bridge(None);
    let (retired, retired_tty) = retiring_terminal(&fixture);
    let live = nix::pty::openpty(None, None).unwrap();
    let live_tty = nix::unistd::ttyname(&live.slave).unwrap();
    let mut request = queue_failed_bridge_request(&fixture, &retired_tty);
    fixture.mark("hold-recovered-probe");
    fixture.mark("bridge-recovered");
    fixture.wait_for("probe-entered");
    assert!(!fixture.root.path().join("decrypt-count").exists());
    drop(retired);
    std::fs::remove_file(&retired_tty).unwrap();
    assert!(!retired_tty.exists(), "{retired_tty:?}");
    fixture.mark("probe-release");

    let denied = line(&mut request);
    assert!(denied.starts_with("ERR\tDENIED\t"), "{denied}");
    let mut healthy = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=SECOND\ttty={}", live_tty.display()),
    );
    assert_eq!(line(&mut healthy), "OK\tstatus=granted\n");
    let decrypts = std::fs::read_to_string(fixture.root.path().join("decrypt-count")).unwrap();
    assert_eq!(decrypts, "SECOND\n", "decrypts after the probe barrier");
}

#[test]
fn parked_terminal_retry_validation_leaves_the_hardware_available() {
    let stalled = nix::pty::openpty(None, None).unwrap();
    let live = nix::pty::openpty(None, None).unwrap();
    let stalled_tty = nix::unistd::ttyname(&stalled.slave).unwrap();
    let live_tty = nix::unistd::ttyname(&live.slave).unwrap();
    let fixture = recovering_bridge(Some(&stalled_tty));
    let mut stalled_request = queue_failed_bridge_request(&fixture, &stalled_tty);
    fixture.mark("stat-enable");
    fixture.mark("bridge-recovered");
    fixture.wait_for("stat-entered");

    let mut healthy = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=SECOND\ttty={}", live_tty.display()),
    );
    assert_eq!(line(&mut healthy), "OK\tstatus=granted\n");
    fixture.resume_deadlines();
    let expired = line(&mut stalled_request);
    assert!(
        expired.starts_with("ERR\tYUBIKEY_UNREACHABLE\t"),
        "{expired}"
    );
    let log = fixture.root.path().join("decrypt-count");
    assert_eq!(std::fs::read_to_string(log).unwrap(), "SECOND\n");
    fixture.mark("stat-release");
}
