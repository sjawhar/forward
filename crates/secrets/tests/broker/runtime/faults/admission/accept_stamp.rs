use super::*;

#[test]
fn replacement_cannot_commit_between_accept4_and_the_watermark() {
    let fixture = FaultFixture::start_with(|command, root| {
        configure_admission(command, root);
        command.env(
            "SECRETSD_TEST_REPLACEMENT_FRAME",
            root.join("replacement-frame"),
        );
    });
    assert_eq!(
        fixture.response(&format!("REGISTER\tsession=fixture\ttoken={A}\tpid=1")),
        "OK\n"
    );

    let mut replacement = named_connection(&fixture, "replacement-client");
    write!(replacement, "REGISTER\tsession=fixture\ttoken={B}\tpid=1").unwrap();
    fixture.wait_for("replacement-fragment");
    fixture.mark("admission-enable");
    let mut old = named_connection(&fixture, "watched-client");
    fixture.wait_for("watched-accepted");
    let get = format!("GET\tkey=FIRST\ttoken={B}");
    writeln!(old, "{get}").unwrap();

    replacement.write_all(b"\n").unwrap();
    fixture.wait_for("replacement-frame");
    replacement
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut early = [0_u8; 3];
    let before_watermark = replacement.read(&mut early);
    fixture.mark("accept-release");
    assert!(
        before_watermark.is_err_and(|error| matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )),
        "replacement ran before the accepted socket captured its watermark: {early:?}"
    );

    replacement.set_read_timeout(None).unwrap();
    assert_eq!(line(&mut std::io::BufReader::new(replacement)), "OK\n");
    fixture.wait_for("admission-entered");
    assert_eq!(
        fixture.response(&format!("REQUEST\tkey=FIRST\ttoken={B}")),
        "OK\tstatus=granted\n"
    );
    fixture.mark("admission-release");
    fixture.wait_for("frame-entered");
    fixture.mark("frame-release");
    let mut stale = String::new();
    old.read_to_string(&mut stale).unwrap();
    assert!(
        stale.starts_with("ERR\tUNKNOWN_TOKEN\t"),
        "old frame: {stale:?}"
    );

    let mut fresh = String::new();
    connect(&fixture.socket, &get)
        .read_to_string(&mut fresh)
        .unwrap();
    assert_eq!(fresh, "OK\tlen=5\nvalue");
}
