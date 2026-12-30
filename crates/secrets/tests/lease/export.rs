use super::*;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn authorize(daemon: &Daemon, token: &str) -> String {
    daemon
        .short(&format!("AUTHORIZE\tcap=browser\ttoken={token}"))
        .0
        .strip_prefix("OK\tstatus=authorized receipt=")
        .unwrap()
        .trim_end()
        .to_owned()
}

fn redeem(daemon: &Daemon, receipt: &str) -> String {
    daemon
        .short(&format!("REDEEM\tcap=browser\treceipt={receipt}"))
        .0
}

fn exported_retirement(expired: bool) {
    let daemon = Daemon::start_with_max_grant(if expired { "1" } else { "43200" });
    let mut publisher = daemon.connect();
    publisher.get_mut().write_all(b"SUBSCRIBE\n").unwrap();
    let instance = daemon.instance();
    let initial = format!("EPOCH 0 instance={instance}\n");
    assert_eq!(line(&mut publisher), initial);
    let old = daemon.lease(A, "old");
    let _healthy = daemon.lease(B, "healthy");
    let first = authorize(&daemon, A);
    assert!(redeem(&daemon, &first).starts_with(&format!(
        "OK\tstatus=redeemed cap=browser instance={instance} epoch=0 "
    )));
    let unused = authorize(&daemon, A);
    if expired {
        // Maintenance sweeps before this heartbeat. The old export marker
        // must still cause an epoch advance after the capability expires.
        publisher
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        assert_eq!(line(&mut publisher), initial);
        let listing = String::from_utf8(daemon.short("GRANTS").1).unwrap();
        assert!(
            !listing
                .lines()
                .any(|row| row.starts_with("capability\tbrowser\t")),
            "{listing}"
        );
    }
    let survivor = authorize(&daemon, B);
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={B}\tttl=30"))
            .0
            .starts_with("OK\tstatus=granted ttl=")
    );
    publisher
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    drop(old);
    assert_eq!(
        line(&mut publisher),
        format!("EPOCH 1 instance={instance}\n")
    );
    assert!(redeem(&daemon, &unused).starts_with("ERR\tDENIED\t"));
    let (header, bytes) = daemon.short(&format!("GET\tkey={KEY}\ttoken={B}"));
    assert_eq!(header, "OK\tlen=20\n");
    assert_eq!(bytes, b"value-for-LEASE_TEST");
    assert!(redeem(&daemon, &survivor).starts_with(&format!(
        "OK\tstatus=redeemed cap=browser instance={instance} epoch=1 "
    )));
}

#[test]
fn closing_the_exporting_lease_publishes_the_new_epoch_and_keeps_unrelated_grants() {
    exported_retirement(false);
}

#[test]
fn an_expired_capability_still_invalidates_the_epoch_when_its_lease_closes() {
    exported_retirement(true);
}
