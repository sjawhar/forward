use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};

use super::*;

#[test]
fn both_versions_echo_the_same_authority_pair() {
    let daemon = Daemon::start();
    let mut instances = Vec::new();
    for (request, prefix) in [
        ("HELLO\tversion=4", "OK\tversion=4 instance="),
        ("HELLO\tversion=5", "OK\tversion=5 instance="),
    ] {
        let (header, payload) = daemon.short(request);
        let fields = header.strip_prefix(prefix).unwrap();
        let instance = fields.strip_suffix(" epoch=0\n").unwrap();
        assert_eq!(instance.len(), 32);
        assert!(
            instance
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert!(payload.is_empty());
        instances.push(instance.to_owned());
    }
    assert_eq!(instances.first(), instances.last());
    assert_eq!(
        daemon.short("HELLO\tversion=6"),
        (
            "ERR\tVERSION_MISMATCH\tunsupported protocol version\n".into(),
            vec![]
        )
    );
}

#[test]
fn an_unterminated_opener_is_rejected_at_the_wire_limit() {
    let daemon = Daemon::start();
    let instance = daemon.instance();
    let token = "ab".repeat(32);
    let prefix = format!("REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession=");
    let mut short = daemon.connect();
    short.get_mut().write_all(prefix.as_bytes()).unwrap();
    short.get_mut().write_all(b"safe\n").unwrap();
    assert_eq!(
        line(&mut short),
        format!("OK\tstatus=registered version=5 instance={instance}\n")
    );
    let mut overlong = daemon.connect();
    let frame = format!("REGISTER_LEASE\t{}", "x".repeat(305));
    assert_eq!(frame.len(), 320);
    overlong.get_mut().write_all(frame.as_bytes()).unwrap();
    assert_eq!(
        line(&mut overlong),
        "ERR\tBAD_REQUEST\tinvalid lease opener\n"
    );
}

#[test]
fn a_legacy_frame_keeps_its_4096_byte_limit() {
    let daemon = Daemon::start();
    let prefix = "HELLO\tversion=";
    let longest = format!("{prefix}{}4", "0".repeat(4096 - prefix.len() - 1));
    assert_eq!(longest.len(), 4096);
    assert!(
        daemon
            .short(&longest)
            .0
            .starts_with("OK\tversion=4 instance=")
    );
    let mut over = daemon.connect();
    over.get_mut()
        .write_all(format!("{longest}0").as_bytes())
        .unwrap();
    assert_eq!(line(&mut over), "ERR\tBAD_REQUEST\tinvalid request frame\n");
}

#[test]
fn raw_lease_openers_have_literal_errors_and_bounds() {
    let daemon = Daemon::start();
    let instance = daemon.instance();
    let token = "9a".repeat(32);
    let valid = format!("REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession=s");
    let bad = "ERR\tBAD_REQUEST\tinvalid lease opener\n";
    let mismatch = "ERR\tVERSION_MISMATCH\tunsupported protocol version\n";
    let extended_version = format!(
        "{}{}",
        "5",
        "0".repeat(
            320usize
                .checked_sub(valid.len())
                .unwrap()
                .checked_sub(1)
                .unwrap()
        )
    );
    let exact = valid.replacen("version=5", &format!("version={extended_version}"), 1);
    assert_eq!(exact.len(), 319);
    for (frame, expected) in [
        (valid.replace("\tsession=s", ""), bad),
        (format!("{valid}\tsession=t"), bad),
        (format!("{valid}\tunknown=x"), bad),
        (valid.replace(&token, &token.to_ascii_uppercase()), bad),
        (valid.replace(&token, "9a"), bad),
        (valid.replace(&instance, "00"), bad),
        (valid.replace("session=s", "session=_"), bad),
        (valid.replace("session=s", "session=s.dot"), bad),
        (
            valid.replace("session=s", &format!("session={}", "s".repeat(129))),
            bad,
        ),
        (valid.replace("version=5", "version=6"), mismatch),
        (exact.clone(), mismatch),
        (format!("{exact}s"), bad),
    ] {
        assert_eq!(daemon.short(&frame).0, expected, "{frame:?}");
    }
    // Preload the newline and the extra byte in one write so they share the first receive.
    let mut trailing = daemon.connect();
    trailing
        .get_mut()
        .write_all(format!("{valid}\nx").as_bytes())
        .unwrap();
    assert_eq!(line(&mut trailing), bad);
    // Keep the complete opener and FIN queued before the private daemon can read either.
    let pid = daemon.pid();
    kill(pid, Signal::SIGSTOP).unwrap();
    assert_eq!(
        waitpid(pid, Some(WaitPidFlag::WUNTRACED)).unwrap(),
        WaitStatus::Stopped(pid, Signal::SIGSTOP)
    );
    let mut half_closed = daemon.connect();
    half_closed
        .get_mut()
        .write_all(format!("{valid}\n").as_bytes())
        .unwrap();
    half_closed.get_ref().shutdown(Shutdown::Write).unwrap();
    kill(pid, Signal::SIGCONT).unwrap();
    assert_eq!(
        line(&mut half_closed),
        "ERR\tDENIED\tlease socket or owner already closed\n"
    );
    let mut legal = daemon.connect();
    let name = "s".repeat(128);
    let reordered =
        format!("REGISTER_LEASE\tsession={name}\ttoken={token}\tinstance={instance}\tversion=5\n");
    legal.get_mut().write_all(reordered.as_bytes()).unwrap();
    assert_eq!(
        line(&mut legal),
        format!("OK\tstatus=registered version=5 instance={instance}\n")
    );
    let other = "ab".repeat(32);
    for (token, name) in [(&token, "other"), (&other, name.as_str())] {
        assert_eq!(
            daemon
                .short(&format!("REGISTER\ttoken={token}\tsession={name}\tpid=1"))
                .0,
            "ERR\tBAD_REQUEST\tregistration is held by a lease\n"
        );
    }
    assert!(
        daemon
            .short(&format!("REQUEST\tkey={KEY}\ttoken={token}"))
            .0
            .starts_with("OK\tstatus=granted")
    );
}
