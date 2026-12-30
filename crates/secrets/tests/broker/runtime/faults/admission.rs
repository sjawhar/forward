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

fn replacement_command(fixture: &FaultFixture, command: &str) -> String {
    let mut client = named_connection(fixture, "replacement-client");
    client.write_all(command.as_bytes()).unwrap();
    fixture.wait_for("replacement-fragment");
    client.write_all(b"\n").unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    std::fs::remove_file(fixture.root.path().join("replacement-client")).unwrap();
    std::fs::remove_file(fixture.root.path().join("replacement-fragment")).unwrap();
    reply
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
            "SECRETSD_TEST_ADMISSION_ENTERED",
            root.join("admission-entered"),
        )
        .env(
            "SECRETSD_TEST_ADMISSION_RELEASE",
            root.join("admission-release"),
        )
        .env(
            "SECRETSD_TEST_FRAGMENT_ENTERED",
            root.join("fragment-entered"),
        )
        .env(
            "SECRETSD_TEST_FRAGMENT_RELEASE",
            root.join("fragment-release"),
        )
        .env("SECRETSD_TEST_FRAME_ENTERED", root.join("frame-entered"))
        .env("SECRETSD_TEST_FRAME_RELEASE", root.join("frame-release"))
        .env(
            "SECRETSD_TEST_REPLACEMENT_CLIENT",
            root.join("replacement-client"),
        )
        .env(
            "SECRETSD_TEST_REPLACEMENT_FRAGMENT",
            root.join("replacement-fragment"),
        );
}

fn stage_watched_frame(fixture: &FaultFixture, command: &str, complete: bool) -> UnixStream {
    fixture.mark("admission-enable");
    let mut old = named_connection(fixture, "watched-client");
    fixture.wait_for("watched-accepted");
    old.write_all(command.as_bytes()).unwrap();
    if complete {
        old.write_all(b"\n").unwrap();
    }
    fixture.mark("accept-release");
    fixture.wait_for("admission-entered");
    fixture.mark("admission-release");
    fixture.wait_for(if complete {
        "frame-entered"
    } else {
        "fragment-entered"
    });
    old
}

fn assert_frame_matrix(complete: bool) {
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
        let mut old = stage_watched_frame(&fixture, command, complete);

        assert_eq!(replacement_command(&fixture, unregister), "OK\n");
        assert_eq!(replacement_command(&fixture, &reregister), "OK\n");
        let warm = format!("REQUEST\tkey=FIRST\ttoken={A}");
        assert_eq!(fixture.response(&warm), "OK\tstatus=granted\n");
        if !complete {
            old.write_all(b"\n").unwrap();
            fixture.mark("fragment-release");
            fixture.wait_for("frame-entered");
        }
        fixture.mark("frame-release");
        let mut stale = String::new();
        old.read_to_string(&mut stale).unwrap();
        assert!(stale.starts_with(denied), "{case} stale frame: {stale:?}");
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

#[test]
fn a_complete_accepted_frame_cannot_cross_a_registration_replacement() {
    assert_frame_matrix(true);
}

#[test]
fn a_fragment_accepted_before_replacement_cannot_take_a_new_stamp_after_read() {
    assert_frame_matrix(false);
}

#[path = "admission/accept_stamp.rs"]
mod accept_stamp;
