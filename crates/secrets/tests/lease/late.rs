use super::*;

#[test]
fn a_late_register_after_ack_cannot_claim_vacant_credentials() {
    let daemon = Daemon::start();
    let a = "11".repeat(32);
    let b = "22".repeat(32);
    let c = "33".repeat(32);
    let mut old = daemon.lease(&a, "old");
    let _current = daemon.lease(&b, "current");
    let register = format!("REGISTER\ttoken={c}\tsession=vacant\tpid=1");
    let frame = format!("{register}\n");
    old.get_mut().write_all(frame.as_bytes()).unwrap();
    assert_silent_close(&mut old);
    assert!(
        daemon
            .short(&format!("GET\tkey={KEY}\ttoken={c}"))
            .0
            .starts_with("ERR\tUNKNOWN_TOKEN\t")
    );
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={b}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
    assert_eq!(daemon.short(&register).0, "OK\n");
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={c}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
}

/// Code-reviewer C9: openers accepted before the occupant commits are refused
/// when their newline arrives after it, by token and by name.
#[test]
fn delayed_collision_openers_are_refused_after_the_occupant_commits() {
    let daemon = Daemon::start();
    let instance = daemon.instance();
    let occupant = "12".repeat(32);
    let fresh = "34".repeat(32);
    let mut delayed: Vec<_> = [(&occupant, "other"), (&fresh, "occupant")]
        .into_iter()
        .map(|(token, name)| {
            let mut stream = daemon.connect();
            write!(
                stream.get_mut(),
                "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}"
            )
            .unwrap();
            stream
        })
        .collect();
    // The acceptor serves connections in order, so this later reply proves
    // both delayed openers were accepted before the occupant exists.
    assert!(
        daemon
            .short("HELLO\tversion=4")
            .0
            .starts_with("OK\tversion=4 ")
    );
    let _occupant = daemon.lease(&occupant, "occupant");
    for stream in &mut delayed {
        stream.get_mut().write_all(b"\n").unwrap();
        assert_eq!(
            line(stream),
            "ERR\tBAD_REQUEST\tlease credentials already registered\n"
        );
    }
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={occupant}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
    assert!(
        daemon
            .short(&format!("GET\tkey={KEY}\ttoken={fresh}"))
            .0
            .starts_with("ERR\tUNKNOWN_TOKEN\t")
    );
}
