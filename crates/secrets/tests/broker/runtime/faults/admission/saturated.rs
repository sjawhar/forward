use super::*;

#[test]
fn a_connection_waiting_for_a_worker_keeps_its_accept_stamp() {
    let fixture = FaultFixture::start_with(|command, root| {
        configure_admission(command, root);
        std::fs::write(
            root.join("fake-sops"),
            r#"#!/bin/sh
 touch "$HOME/blocker-started"
 while [ ! -e "$HOME/blocker-release" ]; do sleep 0.01; done
 printf 'FIRST=value\n'
"#,
        )
        .unwrap();
    });
    fixture.mark("admission-enable");
    let register = format!("REGISTER\tsession=fixture\ttoken={A}\tpid=1");
    assert_eq!(fixture.response(&register), "OK\n");
    let mut blockers = Vec::new();
    for id in 1..=8 {
        let token = format!("{id:064x}");
        assert_eq!(
            fixture.response(&format!(
                "REGISTER\tsession=blocker{id}\ttoken={token}\tpid=1"
            )),
            "OK\n"
        );
        blockers.push(connect(
            &fixture.socket,
            &format!("REQUEST\tkey=FIRST\ttoken={token}"),
        ));
    }
    fixture.wait_for("blocker-started");
    loop {
        let ended = blockers.iter().any(answered);
        let mut listing = String::new();
        connect(&fixture.socket, "GRANTS")
            .read_to_string(&mut listing)
            .unwrap();
        if (1..=8).all(|id| {
            listing.contains(&format!("\tpending, id {id}\t"))
                || listing.contains(&format!("\tdecrypting, id {id}\t"))
        }) {
            break;
        }
        assert!(
            !ended,
            "a waiter was answered before eight waited: {listing}"
        );
        thread::sleep(Duration::from_millis(15));
    }

    let get = format!("GET\tkey=FIRST\ttoken={A}");
    let mut old = named_connection(&fixture, "watched-client");
    fixture.wait_for("watched-accepted");
    old.write_all(format!("{get}\n").as_bytes()).unwrap();
    fixture.mark("accept-release");
    assert!(
        fixture
            .response("HELLO\tversion=4")
            .starts_with("OK\tversion=4")
    );
    fixture.wait_for("frame-entered");
    assert_eq!(fixture.response("UNREGISTER\tsession=fixture"), "OK\n");
    assert_eq!(fixture.response(&register), "OK\n");
    for id in 1..=8 {
        assert_eq!(fixture.response(&format!("DENY\tid={id}")), "OK\n");
    }
    fixture.mark("blocker-release");
    let mut stale = String::new();
    old.read_to_string(&mut stale).unwrap();
    assert!(
        stale.starts_with("ERR\tUNKNOWN_TOKEN\t"),
        "queued worker handoff: {stale:?}"
    );
    for mut blocker in blockers {
        assert!(line(&mut blocker).starts_with("ERR\tDENIED\t"));
    }
    let mut fresh = String::new();
    connect(&fixture.socket, &get)
        .read_to_string(&mut fresh)
        .unwrap();
    assert_eq!(fresh, "OK\tlen=5\nvalue");
}
