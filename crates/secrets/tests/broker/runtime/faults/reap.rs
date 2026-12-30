use super::*;

fn retain_when_fdinfo_cannot_number_the_holder(replacement: Option<&str>) {
    let fixture = FaultFixture::start_with(|command, root| {
        command
            .env("SECRETSD_TEST_FDINFO_PID", root.join("fdinfo-pid"))
            .env("SECRETSD_TEST_FDINFO_ENTERED", root.join("fdinfo-entered"));
        if let Some(text) = replacement {
            let path = root.join("fdinfo-replacement");
            std::fs::write(&path, text).unwrap();
            command.env("SECRETSD_TEST_FDINFO_REPLACEMENT", path);
        }
    });
    let retained_token = "ad".repeat(32);
    let reaped_token = "bd".repeat(32);
    let mut events = connect(&fixture.socket, "SUBSCRIBE");
    let initial = line(&mut events);
    assert!(initial.starts_with("EPOCH 0 instance="), "{initial}");
    let mut retained = holder(&fixture.socket, "retained", &retained_token);
    let mut reaped = holder(&fixture.socket, "reaped", &reaped_token);
    reaped.0.kill().unwrap();
    assert!(!reaped.0.wait().unwrap().success());
    let fresh_request = |token| format!("GET\tkey=FIRST\ttoken={token}");
    let before = fixture.response(&fresh_request(&reaped_token));
    assert!(before.starts_with("ERR\tFOREIGN_CALLER\t"), "{before}");
    let root = fixture.root.path();
    let pending = root.join("fdinfo-pid-pending");
    std::fs::write(&pending, retained.0.id().to_string()).unwrap();
    std::fs::rename(pending, root.join("fdinfo-pid")).unwrap();

    assert_eq!(line(&mut events), initial);
    assert!(
        root.join("fdinfo-entered").exists(),
        "reap bypassed the fdinfo fixture"
    );
    assert!(retained.0.try_wait().unwrap().is_none());
    let gone = fixture.response(&fresh_request(&reaped_token));
    assert!(
        gone.starts_with("ERR\tUNKNOWN_TOKEN\t"),
        "reaped holder: {gone}"
    );
    let kept = fixture.response(&fresh_request(&retained_token));
    assert!(
        kept.starts_with("ERR\tFOREIGN_CALLER\t"),
        "retained holder: {kept}"
    );
}

#[test]
fn reap_keeps_a_holder_whose_fdinfo_reports_pid_zero() {
    retain_when_fdinfo_cannot_number_the_holder(Some("flags:\t02000002\nPid:\t0\nNSpid:\t0\n"));
}

#[test]
fn reap_keeps_a_holder_whose_fdinfo_cannot_be_read() {
    retain_when_fdinfo_cannot_number_the_holder(None);
}
