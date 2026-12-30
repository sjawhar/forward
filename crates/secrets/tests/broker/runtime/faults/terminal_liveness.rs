use super::*;

#[path = "terminal_liveness/bridge_retry.rs"]
mod bridge_retry;
#[path = "terminal_liveness/cached_grants.rs"]
mod cached_grants;

#[test]
fn terminal_retry_denies_a_closed_pty_before_another_decrypt() {
    let fixture = FaultFixture::start_with(|_, root| {
        let script = root.join("fake-sops");
        std::fs::write(
            &script,
            r#"#!/bin/sh
printf 'attempt\n' >> "$FAKE_SOPS_LOG"
if [ ! -e "$HOME/decrypt-started" ]; then
    touch "$HOME/decrypt-started"
    while [ ! -e "$HOME/decrypt-release" ]; do sleep 0.01; done
    printf '%s\n' 'age: yubikey plugin: Failed to decrypt YubiKey stanza. Did you touch it?' >&2
    exit 1
fi
printf 'FIRST=value\n'
"#,
        )
        .unwrap();
    });
    let pty = nix::pty::openpty(None, None).unwrap();
    let tty = nix::unistd::ttyname(&pty.slave).unwrap();
    let mut pending = connect(
        &fixture.socket,
        &format!("REQUEST\tkey=FIRST\ttty={}", tty.display()),
    );
    fixture.wait_for("decrypt-started");
    drop(pty);
    assert!(!tty.exists(), "the PTY is still open");
    // The retry's terminal check, not its one-second deadline, must end it.
    fixture.hold_deadlines();
    fixture.mark("decrypt-release");
    let reply = line(&mut pending);
    assert!(reply.starts_with("ERR\tDENIED\t"), "{reply}");
    fixture.resume_deadlines();
    assert_eq!(
        std::fs::read_to_string(fixture.root.path().join("decrypt-count")).unwrap(),
        "attempt\n"
    );
}

#[test]
fn a_symlink_with_parent_components_does_not_reserve_a_distinct_pty() {
    let pty = nix::pty::openpty(None, None).unwrap();
    let tty = nix::unistd::ttyname(&pty.slave).unwrap();
    // The alias spells `tty` lexically but reaches this terminal.
    let shadowed = nix::pty::openpty(None, None).unwrap();
    let other = nix::unistd::ttyname(&shadowed.slave).unwrap();
    let mut alias = String::new();
    let fixture = FaultFixture::start_with(|command, root| {
        let relative = tty.strip_prefix("/").unwrap();
        let depth = root.components().count();
        let shadow = root.join("shadow");
        let deep = shadow.join("level/".repeat(depth));
        let file = shadow.join(relative);
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&other, &file).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(deep, &link).unwrap();
        alias = format!(
            "{}/{}{}",
            link.display(),
            "../".repeat(depth),
            relative.display()
        );
        assert_eq!(std::fs::read_link(&file).unwrap(), other);
        assert_eq!(std::fs::canonicalize(&alias).unwrap(), other);
        assert_ne!(other, tty);
        command.env("SECRETSD_TEST_STAT_PATH", &alias);
    });
    fixture.mark("stat-enable");
    let mut held = connect(&fixture.socket, &format!("REQUEST\tkey=FIRST\ttty={alias}"));
    fixture.wait_for("stat-entered");
    assert!(line(&mut held).starts_with("ERR\tTIMEOUT\t"));
    assert_eq!(
        line(&mut connect(
            &fixture.socket,
            &format!("REQUEST\tkey=SECOND\ttty={}", tty.display())
        )),
        "OK\tstatus=granted\n"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.root.path().join("decrypt-count")).unwrap(),
        "FIRST\nSECOND\n"
    );
    fixture.mark("stat-release");
}
