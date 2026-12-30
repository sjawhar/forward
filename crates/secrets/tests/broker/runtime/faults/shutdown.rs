use nix::poll::PollTimeout;

use super::*;

#[test]
fn stopping_kills_hardware_group_before_spawn_returns() {
    use nix::unistd::getpgid;

    for probe in [false, true] {
        let mut fixture = FaultFixture::start_with(|command, root| {
            let script = root.join(if probe { "fake-probe" } else { "fake-sops" });
            std::fs::write(
                &script,
                "#!/bin/sh\n/bin/sleep 100000 </dev/null >/dev/null 2>&1 &\nprintf '%s %s\\n' \"$$\" \"$!\" > \"$HOME/child-pid.new\"\n/bin/mv \"$HOME/child-pid.new\" \"$HOME/child-pid\"\nwait\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
            command.env("SECRETSD_TEST_SPAWN_COMMAND", &script);
            if probe {
                let bridge = root.join("bridge");
                std::fs::write(&bridge, b"").unwrap();
                command
                    .env("PCSCLITE_CSOCK_NAME", bridge)
                    .env("SECRETSD_YUBIKEY_PROBE_CMD", script);
            }
        });
        let _tty = fixture.terminal("tty");
        fixture.mark("spawn-enable");
        let _pending = connect(
            &fixture.socket,
            &format!(
                "REQUEST\tkey=FIRST\ttty={}/tty",
                fixture.root.path().display()
            ),
        );
        fixture.wait_for("spawn-entered");
        fixture.wait_for("child-pid");
        let pids = std::fs::read_to_string(fixture.root.path().join("child-pid")).unwrap();
        let (leader, descendant) = pids.trim().split_once(' ').unwrap();
        let (leader, descendant) = (
            leader.parse::<i32>().unwrap(),
            descendant.parse::<i32>().unwrap(),
        );
        let spawned = std::fs::read_to_string(fixture.root.path().join("spawn-entered")).unwrap();
        let children = [ChildHandle::open(leader), ChildHandle::open(descendant)];
        assert_eq!(spawned.trim().parse::<i32>().unwrap(), leader);
        assert_eq!(
            getpgid(Some(Pid::from_raw(descendant))).unwrap(),
            Pid::from_raw(leader)
        );
        assert!(
            children
                .iter()
                .all(|child| !child.exited(PollTimeout::ZERO))
        );
        fixture.stop(Signal::SIGTERM);
        let status = fixture.exit();
        // A survivor sleeps far longer than the runner lets the test run.
        assert!(
            children[0].exited(PollTimeout::NONE),
            "hardware leader survived daemon exit {status}"
        );
        assert!(
            children[1].exited(PollTimeout::NONE),
            "hardware descendant survived daemon exit {status}"
        );
        assert_eq!(status.code(), Some(1));
        drop(fixture.filler);
        let mut stderr = String::new();
        fixture.stderr.read_to_string(&mut stderr).unwrap();
        assert!(stderr.contains("hardware cleanup timed out"), "{stderr}");
    }
}

struct ChildHandle(std::os::fd::OwnedFd);

impl ChildHandle {
    fn open(pid: i32) -> Self {
        use std::os::fd::FromRawFd as _;

        // SAFETY: pidfd_open takes a PID and flags, with no pointer arguments.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0, "{}", io::Error::last_os_error());
        // SAFETY: The successful syscall returned a fresh descriptor.
        Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(i32::try_from(raw).unwrap()) })
    }

    fn exited(&self, timeout: PollTimeout) -> bool {
        use std::os::fd::AsFd as _;

        use nix::poll::{PollFd, PollFlags, poll};

        let mut child = [PollFd::new(self.0.as_fd(), PollFlags::POLLIN)];
        poll(&mut child, timeout).unwrap() == 1
    }
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        // SAFETY: The process descriptor pins the exact fixture process.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        }
    }
}

#[test]
fn stopping_by_signal_preserves_a_delivered_grants_audit() {
    for (signal, gate) in [(Signal::SIGTERM, "audit"), (Signal::SIGINT, "reply")] {
        let mut fixture = FaultFixture::start();
        let tty = fixture.root.path().join("tty");
        let _terminal = fixture.terminal("tty");
        fixture.mark(&format!("{gate}-enable"));
        let _peer = fixture.release_record(&format!("tty={}", tty.display()));
        fixture.wait_for(&format!("{gate}-entered"));
        fixture.stop(signal);
        fixture.wait_for_admission_closed();
        assert!(
            fixture.daemon.0.try_wait().unwrap().is_none(),
            "daemon exited before its audit record could be queued or written"
        );
        fixture.mark(&format!("{gate}-release"));
        assert!(fixture.exit().success());
        drop(fixture.filler);
        let mut audit = String::new();
        fixture.stderr.read_to_string(&mut audit).unwrap();
        assert!(audit.contains("grant inserted"), "{audit}");
        assert!(
            audit
                .lines()
                .any(|record| record.contains("request handled")
                    && record.contains("released_bytes=Some(5)")),
            "{audit}"
        );
    }
}

#[test]
fn stopping_by_signal_exits_with_a_permanently_full_stderr() {
    let mut fixture = FaultFixture::start();
    assert!(
        fixture
            .response("HELLO\tversion=4")
            .starts_with("OK\tversion=4")
    );
    fill_stderr(&mut fixture.stderr, &mut fixture.filler).unwrap();
    assert_eq!(fixture.response("LOCK"), "OK\n");
    fixture.stop(Signal::SIGTERM);
    assert!(fixture.exit().success());
    assert_eq!(
        fixture.filler.write(b"x").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn fatal_accept_exits_with_writable_or_full_stderr() {
    for full in [false, true] {
        let mut fixture = FaultFixture::start();
        assert!(
            fixture
                .response("HELLO\tversion=4")
                .starts_with("OK\tversion=4")
        );
        if full {
            fill_stderr(&mut fixture.stderr, &mut fixture.filler).unwrap();
        }
        fixture.mark("fail-accept");
        let _connection = UnixStream::connect(&fixture.socket).unwrap();
        fixture.wait_for("accept-entered");
        assert_eq!(fixture.exit().code(), Some(1));
        if full {
            assert_eq!(
                fixture.filler.write(b"x").unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        } else {
            drop(fixture.filler);
            let mut stderr = String::new();
            fixture.stderr.read_to_string(&mut stderr).unwrap();
            assert!(
                stderr.contains("secretsd exited") && stderr.contains("Too many open files"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn stopping_waits_for_the_active_metadata_reply_audit() {
    let mut fixture = FaultFixture::start();
    fixture.mark("reply-enable");
    let mut reader = connect(&fixture.socket, "GRANTS");
    assert_eq!(line(&mut reader), "OK\tlen=17\n");
    assert_eq!(line(&mut reader), "no active grants\n");
    fixture.wait_for("reply-entered");
    fixture.stop(Signal::SIGTERM);
    fixture.wait_for_admission_closed();
    // Give an early exit time to surface after the listener closes.
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(300) {
        assert!(
            fixture.daemon.0.try_wait().unwrap().is_none(),
            "daemon exited before the active GRANTS reply could be audited"
        );
        thread::sleep(Duration::from_millis(5));
    }
    fixture.mark("reply-release");
    assert!(fixture.exit().success());
    drop(fixture.filler);
    let mut audit = String::new();
    fixture.stderr.read_to_string(&mut audit).unwrap();
    assert!(
        audit
            .lines()
            .any(|line| line.contains("operation=\"GRANTS\"") && line.contains("decision=\"ok\"")),
        "{audit}"
    );
    eprintln!("active GRANTS reply was audited before the daemon exited");
}
