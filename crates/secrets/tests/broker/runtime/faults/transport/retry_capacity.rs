use std::collections::HashSet;

use super::*;

#[test]
fn a_fresh_get_completes_with_all_four_retry_reservations_held() {
    let fixture = FaultFixture::start_with(|command, root| {
        command.env("PCSCLITE_CSOCK_NAME", root.join("bridge"));
        command.env("SECRETSD_TEST_STAT_RECORD_WORKERS", "1");
    });
    let root = fixture.root.path();
    let parked = [0, 1, 2, 3].map(|n| format!("blocked-tty-fixture-{n}"));
    fixture.mark("stat-enable");
    let _terminals: Vec<_> = parked.iter().map(|name| fixture.terminal(name)).collect();
    let failed: Vec<_> = parked
        .iter()
        .map(|name| {
            connect(
                &fixture.socket,
                &format!("REQUEST\tkey=FIRST\ttty={}", root.join(name).display()),
            )
        })
        .collect();
    for n in 0..4 {
        fixture.wait_for(&format!("stat-entered-{n}"));
    }
    let workers = retry_workers(root);
    assert_eq!(
        workers.len(),
        4,
        "distinct parked retry workers: {workers:?}"
    );
    assert!(
        !root.join("decrypt-count").exists(),
        "a missing bridge reached sops"
    );
    for mut waiter in failed {
        let reply = line(&mut waiter);
        assert!(
            reply.starts_with("ERR\tTIMEOUT\t") || reply.starts_with("ERR\tYUBIKEY_UNREACHABLE\t"),
            "parked retry: {reply:?}"
        );
    }

    // From here no check may reach its one-second deadline: the new requests
    // must stay pending and the healthy GET must be granted.
    fixture.hold_deadlines();
    fixture.mark("bridge");
    // Each expired waiter gets a new request for its key. These rows must
    // remain pending while the four old physical checks still own the keys.
    let pending: Vec<_> = parked
        .iter()
        .map(|name| {
            connect(
                &fixture.socket,
                &format!("REQUEST\tkey=FIRST\ttty={}", root.join(name).display()),
            )
        })
        .collect();
    wait_for_pending(&fixture, &parked, &pending);
    let _healthy = fixture.terminal("healthy");
    let mut reply = String::new();
    connect(
        &fixture.socket,
        &format!("GET\tkey=SECOND\ttty={}", root.join("healthy").display()),
    )
    .read_to_string(&mut reply)
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("decrypt-count")).unwrap(),
        "SECOND\n"
    );
    assert_eq!(retry_workers(root), workers, "the held worker set changed");
    assert!(std::fs::read_dir(root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("stat-release")
    }));
    wait_for_pending(&fixture, &parked, &pending);
    assert_eq!(
        reply, "OK\tlen=5\nvalue",
        "healthy terminal GET while all four retry reservations were held"
    );
    drop(pending);
    fixture.resume_deadlines();
    fixture.mark("stat-release");
}

fn retry_workers(root: &Path) -> HashSet<String> {
    let entries: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    (0..4)
        .map(|n| {
            let prefix = format!("stat-entered-{n}-worker-");
            let mut matches = entries.iter().filter_map(|name| name.strip_prefix(&prefix));
            let worker = matches.next().unwrap_or_default();
            assert!(matches.next().is_none(), "multiple workers for key {n}");
            assert!(
                worker.parse::<u32>().is_ok(),
                "lookup entry for key {n} has no valid worker marker"
            );
            worker.to_owned()
        })
        .collect()
}

fn wait_for_pending(
    fixture: &FaultFixture,
    keys: &[String; 4],
    requests: &[BufReader<UnixStream>],
) {
    loop {
        let ended = requests.iter().any(answered);
        let listing = fixture.listing();
        if keys.iter().all(|key| {
            let pending = format!(
                "request\tFIRST\ttty {}\tpending, id ",
                fixture.root.path().join(key).display()
            );
            listing.lines().any(|line| line.starts_with(&pending))
        }) {
            return;
        }
        assert!(
            !ended,
            "the four reserved keys did not remain pending: {listing:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}
