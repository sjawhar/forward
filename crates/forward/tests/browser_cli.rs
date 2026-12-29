use std::io::{BufRead as _, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "browser_cli/endpoint.rs"]
mod endpoint;

fn await_socket(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(Instant::now() < deadline, "request socket never came up");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn browser_grant_loads_its_explicit_config() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    std::fs::write(&config, "unexpected_key = true\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_forward"))
        .args(["browser", "grant", "--config"])
        .arg(&config)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to parse config"));
}

#[test]
fn a_deterministic_refusal_never_contacts_the_broker() {
    // The probe runs before AUTHORIZE, so a refusal forward serve can predict
    // must never cost the human a YubiKey touch. This fails if the ceremony
    // moves back ahead of the probe: the broker listener would see a connection.
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path();
    std::fs::create_dir(runtime.join("forward")).unwrap();
    let grant_socket = runtime.join("forward/browser-grant.sock");
    let listener = std::os::unix::net::UnixListener::bind(&grant_socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "PROBE\n");
        stream.write_all(b"REFUSED UPSTREAM\n").unwrap();
    });
    let broker_socket = runtime.join("broker.sock");
    let broker = std::os::unix::net::UnixListener::bind(&broker_socket).unwrap();
    broker.set_nonblocking(true).unwrap();
    let config = runtime.join("config.toml");
    std::fs::write(&config, "").unwrap();
    // A scope is needed to reach the probe at all: with no token, terminal or
    // omp ancestor the command refuses before the probe. The token is a
    // stand-in, so no real session's token reaches this listener.
    let token_file = runtime.join("session.token");
    std::fs::write(&token_file, "probe-test-session").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_forward"))
        .args(["browser", "grant", "--ttl", "45s", "--config"])
        .arg(&config)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("SECRETSD_SOCK", &broker_socket)
        .env("SECRETSD_SESSION_TOKEN_FILE", &token_file)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no peer configured to relay to"),
        "stderr: {stderr}"
    );
    server.join().unwrap();
    assert!(
        matches!(broker.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "the broker was contacted for a request that was refused deterministically"
    );
}

#[test]
fn a_missing_session_token_file_refuses_before_either_socket() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path();
    std::fs::create_dir(runtime.join("forward")).unwrap();
    let serve = UnixListener::bind(runtime.join("forward/browser-grant.sock")).unwrap();
    serve.set_nonblocking(true).unwrap();
    let broker_socket = runtime.join("broker.sock");
    let broker = UnixListener::bind(&broker_socket).unwrap();
    broker.set_nonblocking(true).unwrap();
    let config = runtime.join("config.toml");
    std::fs::write(&config, "").unwrap();
    let token_file = runtime.join("missing.token");
    // Keep a process named omp above forward to make the tokenless path reachable. A symlink,
    // not a copy: exec takes the name from the path, and no descriptor can hold it open for
    // writing, so a parallel fork cannot make the exec fail with ETXTBSY.
    let omp = runtime.join("omp");
    std::os::unix::fs::symlink("/bin/sh", &omp).unwrap();

    let output = Command::new(&omp)
        .args(["-c", "\"$@\"; exit $?", "omp"])
        .arg(env!("CARGO_BIN_EXE_forward"))
        .args(["browser", "grant", "--config"])
        .arg(&config)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("SECRETSD_SOCK", &broker_socket)
        .env("SECRETSD_SESSION_TOKEN_FILE", &token_file)
        .stdin(Stdio::null())
        .output()
        .unwrap();

    for (service, listener) in [("forward serve", serve), ("secretsd", broker)] {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "browser grant contacted {service}"
        );
    }
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(token_file.to_str().unwrap()), "{stderr}");
    assert!(stderr.contains("does not exist"), "{stderr}");
    assert!(stderr.contains("current session's own shell"), "{stderr}");
}

#[test]
fn a_grant_under_omps_launch_broker_refuses_before_either_socket() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path();
    std::fs::create_dir(runtime.join("forward")).unwrap();
    let serve = UnixListener::bind(runtime.join("forward/browser-grant.sock")).unwrap();
    serve.set_nonblocking(true).unwrap();
    let broker_socket = runtime.join("broker.sock");
    let broker = UnixListener::bind(&broker_socket).unwrap();
    broker.set_nonblocking(true).unwrap();
    let config = runtime.join("config.toml");
    std::fs::write(&config, "").unwrap();
    // omp runs forward through a process named as omp's launch broker names itself. The broker
    // serves every session of its project and its parent is whichever omp started it, so that
    // omp is no session of this command's. Symlinks, for the reason the test above gives.
    let omp = runtime.join("omp");
    let launch_broker = runtime.join("omp daemon brok");
    for path in [&omp, &launch_broker] {
        std::os::unix::fs::symlink("/bin/sh", path).unwrap();
    }

    let output = Command::new(&omp)
        .args([
            "-c",
            r#"h=$1; shift; "$h" -c '"$@"; exit $?' "$h" "$@"; exit $?"#,
            "omp",
        ])
        .arg(&launch_broker)
        .arg(env!("CARGO_BIN_EXE_forward"))
        .args(["browser", "grant", "--config"])
        .arg(&config)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("SECRETSD_SOCK", &broker_socket)
        .env_remove("SECRETSD_SESSION_TOKEN_FILE")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    for (service, listener) in [("forward serve", serve), ("secretsd", broker)] {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "browser grant contacted {service}"
        );
    }
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("launch broker"), "{stderr}");
}
