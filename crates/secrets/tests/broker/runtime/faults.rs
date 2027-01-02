use std::io::{Read as _, Write as _};
use std::process::ExitStatus;
use std::thread;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::*;

#[path = "faults/admission.rs"]
mod admission;
#[path = "faults/proc_lookups.rs"]
mod proc_lookups;
#[path = "faults/publication.rs"]
mod publication;
#[path = "faults/reap.rs"]
mod reap;
#[path = "faults/retirement.rs"]
mod retirement;
#[path = "faults/shutdown.rs"]
mod shutdown;
#[path = "faults/terminal_liveness.rs"]
mod terminal_liveness;
#[path = "faults/transport.rs"]
mod transport;
#[path = "faults/validation_progress.rs"]
mod validation_progress;

struct FaultFixture {
    daemon: Process,
    root: tempfile::TempDir,
    socket: PathBuf,
    stderr: File,
    filler: File,
}

impl FaultFixture {
    fn start() -> Self {
        Self::start_with(|_, _| {})
    }

    fn start_with(configure: impl FnOnce(&mut Command, &Path)) -> Self {
        let root = tempfile::tempdir().unwrap();
        let (config, decryptor) = prepare_store(root.path());
        let gate = root.path().join("runtime-gates.so");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-gates.c");
        let compiled = Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&gate)
            .arg(source)
            .arg("-ldl")
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let (read_pipe, write_pipe) = pipe2(OFlag::O_CLOEXEC).unwrap();
        assert_eq!(
            fcntl(&write_pipe, FcntlArg::F_SETPIPE_SZ(4096)).unwrap(),
            4096
        );
        let stderr = File::from(read_pipe);
        fcntl(&stderr, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        let filler = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}", write_pipe.as_raw_fd()))
            .unwrap();
        let socket = root.path().join("broker.sock");
        let path = |name| root.path().join(name);
        let mut command = Command::new(env!("CARGO_BIN_EXE_secrets"));
        command
            .arg("serve")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root.path())
            .env("SECRETSD_CONFIG", config)
            .env("SECRETSD_SOCKET", &socket)
            .env("SECRETSD_MEMLOCK", "optional")
            .env("SECRETSD_TOUCH_POLICY", "always")
            .env("SECRETSD_COOLDOWN_SECS", "0")
            // Longer than the runner allows a test, so no request or probe
            // expires during a run unless its test sets a shorter limit.
            .env("SECRETSD_REQUEST_TTL_SECS", "600")
            .env("SECRETSD_YUBIKEY_PROBE_TIMEOUT_SECS", "600")
            .env("SECRETSD_SOPS_BIN", decryptor)
            .env("FAKE_SOPS_LOG", path("decrypt-count"))
            .env("LD_PRELOAD", gate)
            .env("SECRETSD_TEST_STAT_ENABLE", path("stat-enable"))
            .env("SECRETSD_TEST_STAT_ENTERED", path("stat-entered"))
            .env("SECRETSD_TEST_STAT_RELEASE", path("stat-release"))
            .env("SECRETSD_TEST_FAIL_ACCEPT", path("fail-accept"))
            .env("SECRETSD_TEST_ACCEPT_ENTERED", path("accept-entered"))
            .env("SECRETSD_TEST_AUDIT_ENABLE", path("audit-enable"))
            .env("SECRETSD_TEST_AUDIT_ENTERED", path("audit-entered"))
            .env("SECRETSD_TEST_AUDIT_RELEASE", path("audit-release"))
            .env("SECRETSD_TEST_REPLY_ENABLE", path("reply-enable"))
            .env("SECRETSD_TEST_REPLY_ENTERED", path("reply-entered"))
            .env("SECRETSD_TEST_REPLY_RELEASE", path("reply-release"))
            .env("SECRETSD_TEST_SPAWN_ENABLE", path("spawn-enable"))
            .env("SECRETSD_TEST_SPAWN_ENTERED", path("spawn-entered"))
            .env("SECRETSD_TEST_SPAWN_RELEASE", path("spawn-release"))
            .env("SECRETSD_TEST_MAINTENANCE_HOLD", path("maintenance-hold"))
            .env("SECRETSD_TEST_MAINTENANCE_HELD", path("maintenance-held"))
            .stderr(Stdio::from(write_pipe));
        configure(&mut command, root.path());
        let daemon = Process(command.spawn().unwrap());
        let mut readiness = loop {
            let ended = exited(&daemon.0);
            match UnixStream::connect(&socket) {
                Ok(stream) => break stream,
                Err(error) => assert!(
                    !ended,
                    "fixture daemon exited before it listened on {}: {error}",
                    socket.display()
                ),
            }
            thread::sleep(Duration::from_millis(5));
        };
        readiness.write_all(b"HELLO\tversion=4\n").unwrap();
        let mut reply = String::new();
        readiness.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("OK\tversion=4 "), "{reply}");
        Self {
            daemon,
            root,
            socket,
            stderr,
            filler,
        }
    }

    fn mark(&self, name: &str) {
        std::fs::write(self.root.path().join(name), b"").unwrap();
    }

    /// Opens a terminal and points `name` in the fixture root at it, in place
    /// of any older link: a tokenless request must name a live terminal.
    /// Dropping the returned terminal closes it.
    fn terminal(&self, name: &str) -> nix::pty::OpenptyResult {
        let terminal = nix::pty::openpty(None, None).unwrap();
        let staged = self.root.path().join(format!("{name}.staged"));
        let device = nix::unistd::ttyname(&terminal.slave).unwrap();
        std::os::unix::fs::symlink(device, &staged).unwrap();
        std::fs::rename(staged, self.root.path().join(name)).unwrap();
        terminal
    }

    // Waits for a marker that the daemon or one of its children writes. The
    // wait ends with a failure only once the daemon has exited without it.
    fn wait_for(&self, name: &str) {
        let path = self.root.path().join(name);
        loop {
            let ended = exited(&self.daemon.0);
            if path.exists() {
                return;
            }
            assert!(!ended, "daemon exited without writing {}", path.display());
            thread::sleep(Duration::from_millis(5));
        }
    }

    // Parks the daemon's maintenance thread between two passes, so no
    // request or terminal check reaches its deadline until `resume_deadlines`.
    // A test holds it when a deadline would otherwise race the outcome it
    // asserts.
    fn hold_deadlines(&self) {
        if let Err(error) = std::fs::remove_file(self.root.path().join("maintenance-held")) {
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
        self.mark("maintenance-hold");
        self.wait_for("maintenance-held");
    }

    fn resume_deadlines(&self) {
        std::fs::remove_file(self.root.path().join("maintenance-hold")).unwrap();
    }

    fn response(&self, request: &str) -> String {
        frame(&self.socket, request)
    }

    fn listing(&self) -> String {
        let mut text = String::new();
        connect(&self.socket, "GRANTS")
            .read_to_string(&mut text)
            .unwrap();
        text
    }

    fn stop(&self, signal: Signal) {
        let pid = Pid::from_raw(i32::try_from(self.daemon.0.id()).unwrap());
        kill(pid, signal).unwrap();
    }

    fn wait_for_admission_closed(&self) {
        while UnixStream::connect(&self.socket).is_ok() {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn release_record(&self, scope: &str) -> BufReader<UnixStream> {
        let mut response = connect(&self.socket, &format!("GET\tkey=FIRST\t{scope}"));
        assert_eq!(line(&mut response), "OK\tlen=5\n");
        let mut value = [0; 5];
        response.read_exact(&mut value).unwrap();
        assert_eq!(&value, b"value");
        response
    }

    fn exit(&mut self) -> ExitStatus {
        self.daemon.0.wait().unwrap()
    }
}

/// Whether the daemon has answered or closed this request, without waiting.
fn answered(reader: &BufReader<UnixStream>) -> bool {
    use nix::errno::Errno;
    use nix::sys::socket::{MsgFlags, recv};

    let flags = MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT;
    !reader.buffer().is_empty()
        || !matches!(
            recv(reader.get_ref().as_raw_fd(), &mut [0_u8; 1], flags),
            Err(Errno::EAGAIN)
        )
}

/// Whether `child` has exited, without reaping it.
fn exited(child: &std::process::Child) -> bool {
    use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};

    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap());
    let flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT;
    !matches!(waitid(Id::Pid(pid), flags), Ok(WaitStatus::StillAlive))
}
