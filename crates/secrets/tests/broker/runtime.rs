use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::unistd::pipe2;

#[path = "runtime/audit_observation.rs"]
mod audit_observation;
#[path = "runtime/faults.rs"]
mod faults;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Reads end at the reply or when the daemon closes the connection; nothing here
// bounds them by time. The test runner bounds a wedged test.
fn connect(path: &Path, request: &str) -> BufReader<UnixStream> {
    let mut stream = UnixStream::connect(path).unwrap();
    writeln!(stream, "{request}").unwrap();
    BufReader::new(stream)
}

fn line(reader: &mut impl std::io::BufRead) -> String {
    let mut message = String::new();
    reader.read_line(&mut message).unwrap();
    assert!(message.ends_with('\n'), "incomplete response {message:?}");
    message
}

fn frame(path: &Path, request: &str) -> String {
    line(&mut connect(path, request))
}

fn holder(socket: &Path, name: &str, token: &str) -> Process {
    let mut holder = Process(
        Command::new("perl")
            .args([
                "-MIO::Socket::UNIX",
                "-e",
                r#"
            my ($path, $name, $token) = @ARGV;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path) or die "connect: $!";
            print $s "REGISTER\ttoken=$token\tsession=$name\tpid=1\n";
            die "registration refused" unless <$s> eq "OK\n";
            $| = 1;
            print "registered\n";
            <STDIN>;
        "#,
            ])
            .arg(socket)
            .args([name, token])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    assert_eq!(
        line(&mut BufReader::new(holder.0.stdout.take().unwrap())),
        "registered\n"
    );
    holder
}

fn prepare_store(root: &Path) -> (PathBuf, PathBuf) {
    let source = root.join("secrets.human.d");
    std::fs::create_dir(&source).unwrap();
    for key in ["FIRST", "FAIL", "SECOND"] {
        std::fs::write(source.join(format!("{key}.env")), b"fixture-ciphertext").unwrap();
    }
    nix::unistd::mkfifo(&source.join("FIFO.env"), nix::sys::stat::Mode::S_IRUSR).unwrap();
    let config = root.join("config.toml");
    let source_path = toml::Value::String(root.to_str().unwrap().to_owned());
    std::fs::write(&config, format!("[source.test]\npath = {source_path}\n")).unwrap();
    let decryptor = root.join("fake-sops");
    std::fs::write(
        &decryptor,
        r#"#!/bin/sh
for fd do :; done
key=$(basename "$(readlink "$fd")" .env)
printf '%s\n' "$key" >> "$FAKE_SOPS_LOG"
if [ "$key" = FAIL ]; then
    printf 'fixture failure\n' >&2
    exit 1
fi
secret=$FAKE_SOPS_VALUE
[ -n "$secret" ] || secret=value
printf '%s=%s\n' "$key" "$secret"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&decryptor, std::fs::Permissions::from_mode(0o700)).unwrap();
    (config, decryptor)
}

fn fill_stderr(drain: &mut File, filler: &mut File) -> io::Result<()> {
    let mut bytes = [0_u8; 4096];
    // Empty startup diagnostics, then prove the unobserved sink is full.
    while std::io::Read::read(drain, &mut bytes).is_ok_and(|size| size != 0) {}
    while filler.write(&bytes).is_ok() {}
    loop {
        match filler.write(b"x") {
            Ok(1) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
        }
    }
}

#[test]
fn a_full_stderr_pipe_does_not_block_control_decrypt_reap_or_heartbeat() {
    let root = tempfile::tempdir().unwrap();
    let (config, decryptor) = prepare_store(root.path());
    let (read_pipe, write_pipe) = pipe2(OFlag::O_CLOEXEC).unwrap();
    assert_eq!(
        fcntl(&write_pipe, FcntlArg::F_SETPIPE_SZ(4096)).unwrap(),
        4096
    );
    let mut filler = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", write_pipe.as_raw_fd()))
        .unwrap();
    let socket = root.path().join("broker.sock");
    let log = root.path().join("decrypt-count");
    let mut drain = File::from(read_pipe);
    fcntl(&drain, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
    let plaintext = "runtime-audit-fixture-secret";
    let mut daemon = Process(
        Command::new(env!("CARGO_BIN_EXE_secrets"))
            .arg("serve")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root.path())
            .env("SECRETSD_CONFIG", config)
            .env("SECRETSD_SOCKET", &socket)
            .env("SECRETSD_SOCK", &socket)
            .env("SECRETSD_MEMLOCK", "optional")
            .env("SECRETSD_TOUCH_POLICY", "always")
            .env("SECRETSD_COOLDOWN_SECS", "0")
            .env("SECRETSD_SOPS_BIN", decryptor)
            .env("FAKE_SOPS_LOG", &log)
            .env("FAKE_SOPS_VALUE", plaintext)
            .stderr(Stdio::from(write_pipe))
            .spawn()
            .unwrap(),
    );
    while UnixStream::connect(&socket).is_err() {
        if daemon.0.try_wait().unwrap().is_some() {
            let mut errors = String::new();
            let _ = std::io::Read::read_to_string(&mut drain, &mut errors);
            panic!("scratch daemon exited before it listened: {errors}");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(frame(&socket, "HELLO\tversion=4").starts_with("OK\tversion=4"));
    let mut events = connect(&socket, "SUBSCRIBE");
    assert!(line(&mut events).starts_with("EPOCH 0 instance="));
    fill_stderr(&mut drain, &mut filler).unwrap();
    assert!(frame(&socket, "HELLO\tversion=4").starts_with("OK\tversion=4"));
    assert_eq!(frame(&socket, "LOCK"), "OK\n");
    assert!(line(&mut events).starts_with("EPOCH 1 instance="));
    let live = "ab".repeat(32);
    assert_eq!(
        frame(
            &socket,
            &format!("REGISTER\ttoken={live}\tsession=live\u{7}fixture\tpid=1")
        ),
        "OK\n"
    );
    assert!(
        frame(&socket, &format!("REQUEST\tkey=FIFO\ttoken={live}"))
            .starts_with("ERR\tNOT_HUMAN_KEY\t")
    );
    assert!(
        frame(&socket, &format!("REQUEST\tkey=FAIL\ttoken={live}")).starts_with("ERR\tINTERNAL\t")
    );
    for (key, byte) in [("FIRST", "01"), ("SECOND", "02")] {
        let token = byte.repeat(32);
        let mut reaped = holder(&socket, &format!("holder{byte}"), &token);
        reaped.0.kill().unwrap();
        assert!(!reaped.0.wait().unwrap().success());
        assert!(
            frame(&socket, &format!("GET\tkey={key}\ttoken={token}"))
                .starts_with("ERR\tFOREIGN_CALLER\t")
        );
        assert!(line(&mut events).starts_with("EPOCH 1 instance="));
        assert!(
            frame(&socket, &format!("GET\tkey={key}\ttoken={token}"))
                .starts_with("ERR\tUNKNOWN_TOKEN\t")
        );
        assert_eq!(
            frame(&socket, &format!("REQUEST\tkey={key}\ttoken={live}")),
            "OK\tstatus=granted\n"
        );
    }
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        "FAIL\nFIRST\nSECOND\n"
    );
    assert_eq!(
        filler.write(b"x").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        std::io::Read::read(&mut drain, &mut [0; 4096]).unwrap(),
        4096
    );
    drop(filler);
    audit_observation::verify_audit(&socket, &live, plaintext, &mut daemon, &mut drain);
}
