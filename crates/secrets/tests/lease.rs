//! Protocol-5 integration checks against a private `secrets serve` process.

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    reason = "regression assertions and observed barrier markers"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::{Duration, Instant};

const GUARD: Duration = Duration::from_secs(8);
const KEY: &str = "LEASE_TEST";
#[path = "lease/budget.rs"]
mod budget;
#[path = "lease/export.rs"]
mod export;
#[path = "lease/late.rs"]
mod late;
#[path = "lease/retirement.rs"]
mod retirement;
#[path = "lease/wire.rs"]
mod wire;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Daemon {
    process: Process,
    _dir: tempfile::TempDir,
    socket: PathBuf,
}

impl Daemon {
    fn start() -> Self {
        Self::start_with_max_grant("43200")
    }

    fn start_with_max_grant(seconds: &str) -> Self {
        Self::spawn(seconds, None)
    }

    fn spawn(seconds: &str, soft_descriptor_limit: Option<u32>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("lease.sock");
        let config = dir.path().join("config.toml");
        let sources = dir.path().join("secrets.human.d");
        std::fs::create_dir(&sources).unwrap();
        std::fs::write(sources.join("CAP_BROWSER.env"), b"synthetic ciphertext").unwrap();
        std::fs::write(sources.join(format!("{KEY}.env")), b"synthetic ciphertext").unwrap();
        let source_path = toml::Value::String(dir.path().to_str().unwrap().to_owned());
        std::fs::write(&config, format!("[source.test]\npath = {source_path}\n")).unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-sops-ok");
        let binary = env!("CARGO_BIN_EXE_secrets");
        let mut command = Command::new(binary);
        if let Some(limit) = soft_descriptor_limit {
            // A direct launch with a lower soft limit, as an operator could start it.
            command = Command::new("/bin/sh");
            command.args([
                "-c",
                &format!("ulimit -Sn {limit} && exec \"$0\" \"$@\""),
                binary,
            ]);
        }
        let process = Process(
            command
                .arg("serve")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", dir.path())
                .env("SECRETSD_SOCKET", &socket)
                .env("SECRETSD_CONFIG", &config)
                .env("SECRETSD_SOPS_BIN", fixture)
                .env("SECRETSD_MEMLOCK", "optional")
                .env("SECRETSD_TOUCH_POLICY", "always")
                .env("SECRETSD_MAX_GRANT_SECS", seconds)
                .env("SECRETSD_COOLDOWN_SECS", "0")
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while !socket.exists() {
            assert!(
                start.elapsed() < GUARD,
                "daemon did not bind {}",
                socket.display()
            );
            thread::sleep(Duration::from_millis(10));
        }
        Self {
            process,
            _dir: dir,
            socket,
        }
    }

    fn pid(&self) -> nix::unistd::Pid {
        nix::unistd::Pid::from_raw(i32::try_from(self.process.0.id()).unwrap())
    }

    fn connect(&self) -> BufReader<UnixStream> {
        let stream = UnixStream::connect(&self.socket).unwrap();
        stream.set_read_timeout(Some(GUARD)).unwrap();
        BufReader::new(stream)
    }

    fn short(&self, frame: &str) -> (String, Vec<u8>) {
        let mut stream = self.connect();
        writeln!(stream.get_mut(), "{frame}").unwrap();
        let response = line(&mut stream);
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).unwrap();
        (response, payload)
    }

    fn instance(&self) -> String {
        let reply = self.short("HELLO\tversion=4").0;
        let instance = reply
            .strip_prefix("OK\tversion=4 instance=")
            .unwrap()
            .split_once(" epoch=")
            .unwrap()
            .0;
        assert_eq!(instance.len(), 32);
        instance.to_owned()
    }

    fn lease(&self, token: &str, name: &str) -> BufReader<UnixStream> {
        let instance = self.instance();
        let mut stream = self.connect();
        writeln!(
            stream.get_mut(),
            "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}"
        )
        .unwrap();
        assert_eq!(
            line(&mut stream),
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        stream
    }
}

fn line(reader: &mut impl BufRead) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    line
}

fn assert_silent_close(stream: &mut BufReader<UnixStream>) {
    let mut byte = [0];
    let result = stream.read(&mut byte);
    assert!(
        matches!(result, Ok(0))
            || result
                .as_ref()
                .is_err_and(|err| err.kind() == std::io::ErrorKind::ConnectionReset),
        "old lease did not close silently: {result:?}"
    );
}

#[test]
fn old_lease_input_is_never_dispatched_and_legacy_cannot_mutate_a_lease() {
    let daemon = Daemon::start();
    let a = "11".repeat(32);
    let b = "22".repeat(32);
    let c = "33".repeat(32);
    let mut old = daemon.lease(&a, "old");
    let _current = daemon.lease(&b, "current");
    let register = format!("REGISTER\ttoken={c}\tsession=legacy\tpid=1");
    assert_eq!(daemon.short(&register).0, "OK\n");
    assert!(
        daemon
            .short(&format!("REGISTER\ttoken={b}\tsession=current\tpid=1"))
            .0
            .starts_with("ERR\tBAD_REQUEST\t")
    );
    assert!(
        daemon
            .short("UNREGISTER\tsession=current")
            .0
            .starts_with("ERR\tBAD_REQUEST\t")
    );
    old.get_mut()
        .write_all(b"UNREGISTER\tsession=legacy\n")
        .unwrap();
    assert_silent_close(&mut old);
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={c}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={b}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
    assert!(
        daemon
            .short(&format!("GET\tkey={KEY}\ttoken={a}"))
            .0
            .starts_with("ERR\tUNKNOWN_TOKEN\t")
    );
}

#[test]
fn fragmented_short_frame_can_begin_empty_and_end_at_shutdown() {
    let daemon = Daemon::start();
    let mut slow = daemon.connect();
    // Serialize with the acceptor using a later connection. The slow connection
    // was already accepted when this complete Fast-lane frame reached its worker.
    assert!(
        daemon
            .short("HELLO\tversion=4")
            .0
            .starts_with("OK\tversion=4 ")
    );
    slow.get_mut().write_all(b"HELLO\tvers").unwrap();
    assert_eq!(daemon.short("LOCK").0, "OK\n");
    slow.get_mut().write_all(b"ion=4\n").unwrap();
    slow.get_ref().shutdown(Shutdown::Write).unwrap();
    assert!(line(&mut slow).starts_with("OK\tversion=4 "));
}
