use std::io::Write as _;

use super::*;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn watch_stat(command: &mut Command, root: &Path, pid: u32) {
    command
        .env("SECRETSD_TEST_PROC_STAT_PATH", format!("/proc/{pid}/stat"))
        .env("SECRETSD_TEST_PROC_ENTERED", root.join("entered"))
        .env("SECRETSD_TEST_PROC_RELEASE", root.join("release"));
}

fn watch_fdinfo(command: &mut Command, root: &Path, read: &str) {
    command
        .env("SECRETSD_TEST_FDINFO_PID", root.join("owner-pid"))
        .env("SECRETSD_TEST_FDINFO_ENTERED", root.join("entered"))
        .env("SECRETSD_TEST_FDINFO_RELEASE", root.join("release"))
        .env("SECRETSD_TEST_CLAIM_FDINFO_READ", read);
}

fn watched_frame(fixture: &FaultFixture, frame: &[u8]) -> BufReader<UnixStream> {
    let mut stream = UnixStream::connect(&fixture.socket).unwrap();
    stream.write_all(frame).unwrap();
    BufReader::new(stream)
}

fn subscribe(fixture: &FaultFixture) -> (BufReader<UnixStream>, String) {
    let mut subscriber = connect(&fixture.socket, "SUBSCRIBE");
    let first = line(&mut subscriber);
    let instance = first.strip_prefix("EPOCH 0 instance=").unwrap().to_owned();
    (subscriber, instance)
}

fn check_control(
    fixture: &FaultFixture,
    subscriber: &mut BufReader<UnixStream>,
    instance: &str,
    hello: bool,
) {
    fixture.wait_for("entered");
    // A LOCK held behind the parked lookup never answers, and the runner ends
    // the test.
    assert_eq!(
        line(&mut connect(&fixture.socket, "LOCK")),
        "OK\n",
        "LOCK while the procfs lookup was held"
    );
    assert_eq!(line(subscriber), format!("EPOCH 1 instance={instance}"));
    if hello {
        let greeting = line(&mut connect(&fixture.socket, "HELLO\tversion=4"));
        assert!(
            greeting.starts_with("OK\tversion=4 instance=") && greeting.ends_with("epoch=1\n"),
            "{greeting:?}"
        );
    }
    assert!(!fixture.root.path().join("release").exists());
    fixture.mark("release");
}

#[test]
fn live_registration_displacement_walk_does_not_hold_state() {
    let mut claimant = None;
    let fixture = FaultFixture::start_with(|command, root| {
        let child = Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-c",
                r"
from pathlib import Path
import socket, sys, time
root = Path(sys.argv[1])
while not (root / 'launch').exists():
    time.sleep(.005)
with socket.socket(socket.AF_UNIX) as peer:
    peer.connect(str(root / 'broker.sock'))
    peer.sendall(('REGISTER\tsession=legacy\ttoken=' + sys.argv[2] + '\tpid=1\n').encode())
    assert peer.makefile('rb').read() == b'OK\n'
",
            ])
            .arg(root)
            .arg(B)
            .spawn()
            .unwrap();
        watch_stat(command, root, child.id());
        claimant = Some(Process(child));
    });
    assert_eq!(
        fixture.response(&format!("REGISTER\tsession=legacy\ttoken={A}\tpid=1")),
        "OK\n"
    );
    let (mut events, instance) = subscribe(&fixture);
    fixture.mark("launch");
    check_control(&fixture, &mut events, &instance, false);
    assert!(claimant.unwrap().0.wait().unwrap().success());
    assert!(
        fixture
            .response(&format!("GET\tkey=FIRST\ttoken={A}"))
            .starts_with("ERR\tUNKNOWN_TOKEN\t")
    );
}

#[test]
fn unregister_owner_lookup_does_not_hold_state() {
    let fixture = FaultFixture::start_with(|command, root| watch_fdinfo(command, root, "1"));
    let (mut events, instance) = subscribe(&fixture);
    assert_eq!(
        fixture.response(&format!("REGISTER\tsession=legacy\ttoken={A}\tpid=1")),
        "OK\n"
    );
    std::fs::write(
        fixture.root.path().join("owner-pid"),
        std::process::id().to_string(),
    )
    .unwrap();
    let mut claim = watched_frame(&fixture, b"UNREGISTER\tsession=legacy\n");
    check_control(&fixture, &mut events, &instance, false);
    assert_eq!(line(&mut claim), "OK\n");
}

#[test]
fn refusal_holder_lookup_does_not_hold_state() {
    let fixture = FaultFixture::start_with(|command, root| watch_fdinfo(command, root, "3"));
    let holder = holder(&fixture.socket, "legacy", A);
    let (mut events, instance) = subscribe(&fixture);
    std::fs::write(
        fixture.root.path().join("owner-pid"),
        holder.0.id().to_string(),
    )
    .unwrap();
    let mut claim = watched_frame(&fixture, b"UNREGISTER\tsession=legacy\n");
    check_control(&fixture, &mut events, &instance, false);
    assert!(line(&mut claim).starts_with("ERR\tFOREIGN_CALLER\t"));
    assert!(
        fixture
            .response(&format!("GET\tkey=FIRST\ttoken={A}"))
            .starts_with("ERR\tFOREIGN_CALLER\t")
    );
}

#[test]
fn unscoped_authorize_locator_does_not_hold_state() {
    let fixture =
        FaultFixture::start_with(|command, root| watch_stat(command, root, std::process::id()));
    let (mut events, instance) = subscribe(&fixture);
    let mut authorize = watched_frame(&fixture, b"AUTHORIZE\tcap=browser\n");
    check_control(&fixture, &mut events, &instance, true);
    assert!(line(&mut authorize).starts_with("ERR\t"));
}

#[test]
fn lock_publishes_epoch_during_a_parked_pinned_pid_audit_read() {
    let fixture = FaultFixture::start_with(|command, root| {
        watch_fdinfo(command, root, "1");
        command.env_remove("SECRETSD_TEST_CLAIM_FDINFO_READ");
    });
    let (mut events, instance) = subscribe(&fixture);
    std::fs::write(
        fixture.root.path().join("owner-pid"),
        std::process::id().to_string(),
    )
    .unwrap();
    let mut hello = watched_frame(&fixture, b"HELLO\tversion=4\n");
    check_control(&fixture, &mut events, &instance, false);
    assert!(line(&mut hello).starts_with("OK\tversion=4 "));
    eprintln!("LOCK and EPOCH 1 completed while the real fdinfo read was held");
}
