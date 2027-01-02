use super::*;

fn reply_to_eof(fixture: &FaultFixture, request: &str) -> String {
    let mut reply = String::new();
    connect(&fixture.socket, request)
        .read_to_string(&mut reply)
        .unwrap();
    reply
}

#[test]
fn a_parked_grant_lookup_cannot_keep_closed_terminals_cached() {
    let healthy = nix::pty::openpty(None, None).unwrap();
    let healthy_path = nix::unistd::ttyname(&healthy.slave).unwrap();
    let fixture = FaultFixture::start_with(|command, root| {
        let missing = root.join("stat-missing");
        command
            .env("SECRETSD_TEST_STAT_MISSING_PATH", root.join("closed-tty"))
            .env("SECRETSD_TEST_STAT_MISSING", &missing)
            .env("SECRETSD_TEST_STAT_AFTER", missing);
    });
    // Opened after the daemon starts: a daemon that inherited a terminal's
    // descriptors would keep that terminal open after the test closes it.
    let retired = fixture.terminal("closed-tty");
    let later = fixture.terminal("later-tty");
    let root = fixture.root.path();
    let retired_path = root.join("closed-tty");
    let later_path = root.join("later-tty");
    let held_path = root.join("blocked-tty-fixture");
    let _held = fixture.terminal("blocked-tty-fixture");
    let frame = |verb, key, tty: &Path| format!("{verb}\tkey={key}\ttty={}", tty.display());
    for (key, path) in [
        ("FIRST", &retired_path),
        ("SECOND", &retired_path),
        ("SECOND", &held_path),
        ("FIRST", &later_path),
        ("FIRST", &healthy_path),
    ] {
        let granted = fixture.response(&frame("REQUEST", key, path));
        assert_eq!(granted, "OK\tstatus=granted\n");
    }
    fixture.mark("stat-enable");
    drop(retired);
    std::fs::remove_file(&retired_path).unwrap();
    assert!(!retired_path.exists());
    fixture.wait_for("stat-missing");
    fixture.wait_for("stat-entered");
    drop(later);
    std::fs::remove_file(&later_path).unwrap();
    assert!(!later_path.exists());

    // The closed terminal's path no longer opens a terminal, and the parked
    // lookup cannot answer for the held one.
    for (key, path, refusal) in [
        ("FIRST", &retired_path, "ERR\tNO_SCOPE\t"),
        ("SECOND", &held_path, "ERR\tDENIED\t"),
    ] {
        let request = frame("GET", key, path);
        let mut response = String::new();
        connect(&fixture.socket, &request)
            .read_to_string(&mut response)
            .unwrap();
        assert!(response.starts_with(refusal), "{request}: {response:?}");
    }
    let live_request = frame("GET", "FIRST", &healthy_path);
    let mut live = String::new();
    connect(&fixture.socket, &live_request)
        .read_to_string(&mut live)
        .unwrap();
    assert_eq!(live, "OK\tlen=5\nvalue");

    // A sweeper that never retires the closed terminals keeps this loop
    // running, and the runner ends the test.
    loop {
        let listing = fixture.listing();
        assert!(
            listing.contains(healthy_path.to_str().unwrap()),
            "{listing}"
        );
        if !listing.contains(retired_path.to_str().unwrap())
            && !listing.contains(later_path.to_str().unwrap())
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let replacement = nix::pty::openpty(None, None).unwrap();
    let device = nix::unistd::ttyname(&replacement.slave).unwrap();
    std::os::unix::fs::symlink(device, &retired_path).unwrap();
    let log = root.join("decrypt-count");
    let before = std::fs::read_to_string(&log).unwrap();
    for key in ["FIRST", "SECOND"] {
        assert_eq!(
            reply_to_eof(&fixture, &frame("GET", key, &retired_path)),
            "OK\tlen=5\nvalue"
        );
    }
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        before + "FIRST\nSECOND\n"
    );
    fixture.mark("stat-release");
}

#[test]
fn four_readers_of_a_parked_terminal_leave_a_healthy_cached_get_available() {
    let fixture = FaultFixture::start();
    let root = fixture.root.path();
    let frame = |verb, key, tty| format!("{verb}\tkey={key}\ttty={}/{tty}", root.display());
    let mut terminals = Vec::new();
    for (key, path) in [("FIRST", "blocked-tty-fixture"), ("SECOND", "healthy")] {
        terminals.push(fixture.terminal(path));
        assert_eq!(
            fixture.response(&frame("REQUEST", key, path)),
            "OK\tstatus=granted\n"
        );
    }
    fixture.mark("stat-enable");
    let request = frame("GET", "FIRST", "blocked-tty-fixture");
    let mut readers: Vec<_> = (0..4).map(|_| connect(&fixture.socket, &request)).collect();
    fixture.wait_for("stat-entered");
    for reader in &mut readers {
        assert!(line(reader).starts_with("ERR\tDENIED\t"));
    }
    assert!(!root.join("stat-release").exists());
    assert_eq!(
        reply_to_eof(&fixture, &frame("GET", "SECOND", "healthy")),
        "OK\tlen=5\nvalue"
    );
    fixture.mark("stat-release");
    drop(terminals);
}

#[test]
fn the_running_sweeper_samples_a_live_terminal_again() {
    let fixture = FaultFixture::start_with(|command, root| {
        command
            .env(
                "SECRETSD_TEST_STAT_SAMPLE_PATH",
                root.join("cadence-terminal"),
            )
            .env("SECRETSD_TEST_STAT_SAMPLES", root.join("stat-samples"));
    });
    let root = fixture.root.path();
    let _terminal = fixture.terminal("cadence-terminal");
    assert_eq!(
        fixture.response(&format!(
            "REQUEST\tkey=FIRST\ttty={}/cadence-terminal",
            root.display()
        )),
        "OK\tstatus=granted\n"
    );
    fixture.mark("stat-enable");
    fixture.wait_for("stat-samples");
    let samples = || std::fs::metadata(root.join("stat-samples")).unwrap().len();
    let first = samples();
    // A sweeper that stops sampling keeps this loop running, and the runner
    // ends the test.
    while samples() < first + 3 {
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_missing_terminal_retires_both_grant_ids_before_another_sample() {
    let fixture = FaultFixture::start_with(|command, root| {
        let path = root.join("disappearing");
        command
            .env("SECRETSD_TEST_STAT_MISSING_PATH", &path)
            .env("SECRETSD_TEST_STAT_MISSING", root.join("stat-missing"))
            .env("SECRETSD_TEST_STAT_ONCE_PATH", path)
            .env("SECRETSD_TEST_STAT_RESAMPLE", root.join("stat-resample"));
    });
    // Opened after the daemon starts, which would otherwise inherit it.
    let terminal = fixture.terminal("disappearing");
    let root = fixture.root.path();
    let path = root.join("disappearing");
    let frame = |verb, key, tty| format!("{verb}\tkey={key}\ttty={}/{tty}", root.display());
    let _held = fixture.terminal("blocked-tty-fixture");
    for (key, tty) in [
        ("FIRST", "disappearing"),
        ("SECOND", "disappearing"),
        ("FIRST", "blocked-tty-fixture"),
    ] {
        assert_eq!(
            fixture.response(&frame("REQUEST", key, tty)),
            "OK\tstatus=granted\n"
        );
    }
    let before_removal = reply_to_eof(&fixture, "GRANTS");
    assert_eq!(
        before_removal.matches(path.to_str().unwrap()).count(),
        2,
        "{before_removal}"
    );
    fixture.mark("stat-enable");
    fixture.wait_for("stat-entered");
    drop(terminal);
    std::fs::remove_file(&path).unwrap();
    fixture.wait_for("stat-missing");
    // The gate holds every later sample of this path until `stat-resample`.
    // A grant that survives the one missing sample stays listed, and the
    // runner ends the test.
    while reply_to_eof(&fixture, "GRANTS").contains(path.to_str().unwrap()) {
        thread::sleep(Duration::from_millis(5));
    }
    let replacement = nix::pty::openpty(None, None).unwrap();
    std::os::unix::fs::symlink(nix::unistd::ttyname(&replacement.slave).unwrap(), path).unwrap();
    fixture.mark("stat-resample");
    let log = root.join("decrypt-count");
    let before = std::fs::read_to_string(&log).unwrap();
    for key in ["FIRST", "SECOND"] {
        assert_eq!(
            reply_to_eof(&fixture, &frame("GET", key, "disappearing")),
            "OK\tlen=5\nvalue"
        );
    }
    assert_eq!(
        std::fs::read_to_string(log).unwrap(),
        before + "FIRST\nSECOND\n"
    );
    assert!(!root.join("stat-release").exists());
    fixture.mark("stat-release");
}
