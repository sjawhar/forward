use super::*;

fn complete_control(fixture: &FaultFixture, command: &str) -> String {
    let mut client = named_connection(fixture, "control-client");
    fixture.wait_for("control-accepted");
    writeln!(client, "{command}").unwrap();
    fixture.mark("control-release");
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    for file in ["control-client", "control-accepted", "control-release"] {
        std::fs::remove_file(fixture.root.path().join(file)).unwrap();
    }
    response
}

#[test]
fn a_connection_waiting_for_a_worker_keeps_its_accept_stamp() {
    let fixture = FaultFixture::start_with(|command, root| {
        configure_admission(command, root);
        command
            .env("SECRETSD_TEST_CONTROL_CLIENT", root.join("control-client"))
            .env(
                "SECRETSD_TEST_CONTROL_ACCEPTED",
                root.join("control-accepted"),
            )
            .env(
                "SECRETSD_TEST_CONTROL_RELEASE",
                root.join("control-release"),
            );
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
    assert_eq!(complete_control(&fixture, &register), "OK\n");
    let mut blockers = Vec::new();
    for id in 1..=8 {
        let token = format!("{id:064x}");
        assert_eq!(
            complete_control(
                &fixture,
                &format!("REGISTER\tsession=blocker{id}\ttoken={token}\tpid=1")
            ),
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
        let listing = complete_control(&fixture, "GRANTS");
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
    }

    let get = format!("GET\tkey=FIRST\ttoken={A}");
    let mut old = named_connection(&fixture, "watched-client");
    fixture.wait_for("watched-accepted");
    writeln!(old, "{get}").unwrap();
    fixture.mark("accept-release");
    assert!(complete_control(&fixture, "HELLO\tversion=4").starts_with("OK\tversion=4"));
    assert!(!fixture.root.path().join("admission-entered").exists());
    assert_eq!(
        complete_control(&fixture, "UNREGISTER\tsession=fixture"),
        "OK\n"
    );
    assert_eq!(complete_control(&fixture, &register), "OK\n");
    for id in 1..=8 {
        assert_eq!(
            complete_control(&fixture, &format!("DENY\tid={id}")),
            "OK\n"
        );
    }
    fixture.mark("blocker-release");
    fixture.wait_for("admission-entered");
    fixture.mark("admission-release");
    fixture.wait_for("frame-entered");
    fixture.mark("frame-release");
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
