use std::io::BufRead as _;

use super::*;

fn publication_fixture() -> FaultFixture {
    FaultFixture::start_with(|command, root| {
        command
            .env("SECRETSD_TEST_FDINFO_PID", root.join("heartbeat-pid"))
            .env(
                "SECRETSD_TEST_FDINFO_ENTERED",
                root.join("heartbeat-entered"),
            )
            .env(
                "SECRETSD_TEST_FDINFO_RELEASE",
                root.join("heartbeat-release"),
            );
        for key in ["CAP_BROWSER", "THIRD"] {
            std::fs::write(
                root.join(format!("secrets.human.d/{key}.env")),
                b"fixture-ciphertext",
            )
            .unwrap();
        }
        std::fs::write(
            root.join("fake-sops"),
            r#"#!/bin/sh
for fd do :; done
key=$(basename "$(readlink "$fd")" .env)
printf '%s\n' "$key" >> "$FAKE_SOPS_LOG"
if [ "$key" = SECOND ]; then
    touch "$HOME/second-started"
    while [ ! -e "$HOME/release-second" ]; do sleep 0.01; done
fi
printf '%s=value\n' "$key"
"#,
        )
        .unwrap();
    })
}

fn grant_listing(fixture: &FaultFixture) -> String {
    let mut contents = String::new();
    connect(&fixture.socket, "GRANTS")
        .read_to_string(&mut contents)
        .unwrap();
    contents
}

#[test]
fn retirement_reaches_the_subscriber_before_a_held_heartbeat_and_spares_other_work() {
    let fixture = publication_fixture();
    let holder = holder(&fixture.socket, "heartbeat-holder", &"ba".repeat(32));
    let root = fixture.root.path();
    let target = root.join("heartbeat-pid-new");
    std::fs::write(&target, holder.0.id().to_string()).unwrap();
    std::fs::rename(target, root.join("heartbeat-pid")).unwrap();

    let exporter = "ab".repeat(32);
    let survivor = "ac".repeat(32);
    for (session, token) in [("exporter", &exporter), ("survivor", &survivor)] {
        assert_eq!(
            fixture.response(&format!(
                "REGISTER\tsession={session}\ttoken={token}\tpid=1"
            )),
            "OK\n"
        );
    }
    let mint = |token| {
        fixture
            .response(&format!("AUTHORIZE\tcap=browser\ttoken={token}"))
            .trim_end()
            .strip_prefix("OK\tstatus=authorized receipt=")
            .unwrap()
            .to_owned()
    };
    let exporter_receipt = mint(&exporter);
    assert!(
        fixture
            .response(&format!("REDEEM\treceipt={exporter_receipt}\tcap=browser"))
            .contains("epoch=0")
    );
    let survivor_receipt = mint(&survivor);
    assert_eq!(
        fixture.response(&format!("REQUEST\tkey=FIRST\ttoken={survivor}")),
        "OK\tstatus=granted\n"
    );
    let mut events = connect(&fixture.socket, "SUBSCRIBE");
    let initial = line(&mut events);
    let instance = initial.strip_prefix("EPOCH 0 instance=").unwrap();
    fixture.wait_for("heartbeat-entered");

    let request = |key| {
        connect(
            &fixture.socket,
            &format!("REQUEST\tkey={key}\ttoken={survivor}"),
        )
    };
    let mut in_progress = request("SECOND");
    fixture.wait_for("second-started");
    let mut pending = request("THIRD");
    let pending_row = |text: &str| {
        text.lines()
            .any(|row| row.starts_with("request\tTHIRD\t") && row.contains("\tpending, id 5\t"))
    };
    loop {
        let ended = answered(&pending);
        let listing = grant_listing(&fixture);
        if pending_row(&listing) {
            break;
        }
        assert!(!ended, "survivor request was not pending: {listing}");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.response("UNREGISTER\tsession=exporter"), "OK\n");
    assert!(fixture.response("HELLO\tversion=4").ends_with("epoch=1\n"));
    let mut event = String::new();
    let received = events.read_line(&mut event);
    assert!(
        received.as_ref().is_ok_and(|&length| length != 0),
        "retirement event did not arrive while the heartbeat was held: {received:?}"
    );
    assert_eq!(event, format!("EPOCH 1 instance={instance}"));
    assert!(!root.join("heartbeat-release").exists());
    let listing = grant_listing(&fixture);
    assert!(
        pending_row(&listing),
        "retirement removed the unrelated pending approval: {listing}"
    );
    fixture.mark("release-second");
    assert_eq!(
        line(&mut in_progress),
        "OK\tstatus=granted\n",
        "retirement cancelled the unrelated running approval"
    );
    assert_eq!(line(&mut pending), "OK\tstatus=granted\n");
    assert!(
        fixture
            .response(&format!("REDEEM\treceipt={survivor_receipt}\tcap=browser"))
            .contains("epoch=1")
    );
    fixture.release_record(&format!("token={survivor}"));
    assert_eq!(
        std::fs::read_to_string(root.join("decrypt-count")).unwrap(),
        "CAP_BROWSER\nCAP_BROWSER\nFIRST\nSECOND\nTHIRD\n"
    );
    fixture.mark("heartbeat-release");
}
