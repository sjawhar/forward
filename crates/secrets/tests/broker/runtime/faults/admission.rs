use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, UnixAddr, bind, connect as connect_peer, socket,
};

use super::*;

#[path = "admission/saturated.rs"]
mod saturated;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn named_connection(fixture: &FaultFixture, name: &str) -> UnixStream {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap();
    let path = UnixAddr::new(&fixture.root.path().join(name)).unwrap();
    bind(fd.as_raw_fd(), &path).unwrap();
    let daemon = UnixAddr::new(&fixture.socket).unwrap();
    connect_peer(fd.as_raw_fd(), &daemon).unwrap();
    UnixStream::from(fd)
}

fn configure_admission(command: &mut Command, root: &Path) {
    command
        .env(
            "SECRETSD_TEST_ADMISSION_ENABLE",
            root.join("admission-enable"),
        )
        .env(
            "SECRETSD_TEST_ADMISSION_CLIENT",
            root.join("watched-client"),
        )
        .env(
            "SECRETSD_TEST_WATCHED_ACCEPTED",
            root.join("watched-accepted"),
        )
        .env(
            "SECRETSD_TEST_WATCHED_ACCEPT_RELEASE",
            root.join("accept-release"),
        )
        .env(
            "SECRETSD_TEST_FRAGMENT_ENTERED",
            root.join("fragment-entered"),
        )
        .env("SECRETSD_TEST_FRAME_ENTERED", root.join("frame-entered"));
}

fn stage_watched_fragment(fixture: &FaultFixture, command: &str) -> UnixStream {
    fixture.mark("admission-enable");
    let mut old = named_connection(fixture, "watched-client");
    fixture.wait_for("watched-accepted");
    old.write_all(command.as_bytes()).unwrap();
    fixture.mark("accept-release");
    fixture.wait_for("fragment-entered");
    old
}

#[test]
fn a_fragment_accepted_before_replacement_cannot_take_a_new_stamp_after_read() {
    let register = |name, token| format!("REGISTER\tsession={name}\ttoken={token}\tpid=1");
    let reregister = register("fixture", A);
    let get = format!("GET\tkey=FIRST\ttoken={A}");
    let request = format!("REQUEST\tkey=SECOND\ttoken={A}");
    let authorize = format!("AUTHORIZE\tcap=browser\ttoken={A}");
    let token_collision = register("other", A);
    let name_collision = register("fixture", B);
    let unregister = "UNREGISTER\tsession=fixture";
    let absent = "UNREGISTER\tsession=absent";
    for (case, command, denied, permitted, success) in [
        (
            "GET",
            get.as_str(),
            "ERR\tUNKNOWN_TOKEN\t",
            get.as_str(),
            "OK\tlen=5\nvalue",
        ),
        (
            "REQUEST",
            request.as_str(),
            "ERR\tUNKNOWN_TOKEN\t",
            request.as_str(),
            "OK\tstatus=granted\n",
        ),
        (
            "AUTHORIZE",
            authorize.as_str(),
            "ERR\tUNKNOWN_TOKEN\t",
            authorize.as_str(),
            "OK\tstatus=authorized receipt=",
        ),
        (
            "REGISTER idempotent",
            reregister.as_str(),
            "ERR\tDENIED\t",
            reregister.as_str(),
            "OK\n",
        ),
        (
            "REGISTER token collision",
            token_collision.as_str(),
            "ERR\tDENIED\t",
            reregister.as_str(),
            "OK\n",
        ),
        (
            "REGISTER name collision",
            name_collision.as_str(),
            "ERR\tDENIED\t",
            name_collision.as_str(),
            "OK\n",
        ),
        (
            "UNREGISTER target",
            unregister,
            "ERR\tDENIED\t",
            unregister,
            "OK\n",
        ),
        ("UNREGISTER absent", absent, "OK\n", absent, "OK\n"),
    ] {
        let fixture = FaultFixture::start_with(|config, root| {
            std::fs::write(
                root.join("secrets.human.d/CAP_BROWSER.env"),
                b"fixture-ciphertext",
            )
            .unwrap();
            configure_admission(config, root);
        });
        assert_eq!(fixture.response(&reregister), "OK\n");
        let mut old = stage_watched_fragment(&fixture, command);
        assert_eq!(fixture.response(unregister), "OK\n");
        assert_eq!(fixture.response(&reregister), "OK\n");
        old.write_all(b"\n").unwrap();
        fixture.wait_for("frame-entered");
        let mut stale = String::new();
        old.read_to_string(&mut stale).unwrap();
        assert!(stale.starts_with(denied), "{case} stale frame: {stale:?}");
        let warm = format!("REQUEST\tkey=FIRST\ttoken={A}");
        assert_eq!(fixture.response(&warm), "OK\tstatus=granted\n");
        let log = fixture.root.path().join("decrypt-count");
        assert_eq!(std::fs::read_to_string(log).unwrap(), "FIRST\n", "{case}");
        let mut fresh = String::new();
        connect(&fixture.socket, permitted)
            .read_to_string(&mut fresh)
            .unwrap();
        assert!(
            fresh.starts_with(success),
            "{case} permitted frame: {fresh:?}"
        );
        if case == "REGISTER token collision" {
            assert_eq!(fixture.response(&register("other", B)), "OK\n");
        }
    }
}
