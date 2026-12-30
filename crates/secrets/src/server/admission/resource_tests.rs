use std::fs::File;
use std::io::{BufRead, Read};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use nix::errno::Errno;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};

use super::reactor_fixture::{Reactor, WAIT};
use crate::grants::RegistrationId;
use crate::server::lock_state;
use crate::server::registration_tests::{A, B};

const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// Test-analyzer H7 and Sol and bug-finder Medium: real descriptor exhaustion
/// around the running reactor, in a child process so the lowered limit and
/// the filler descriptors cannot reach sibling tests.
#[test]
fn real_descriptor_exhaustion_keeps_lease_watches_live_and_resumes_accept() {
    const CHILD: &str = "SECRETSD_TEST_REAL_EXHAUSTION_CHILD";
    if std::env::var_os(CHILD).is_some() {
        exercise_real_exhaustion();
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "server::admission::resource_tests::real_descriptor_exhaustion_keeps_lease_watches_live_and_resumes_accept",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A socket created now can connect later without a new descriptor.
fn unconnected() -> OwnedFd {
    socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap()
}

fn connect_now(socket: OwnedFd, path: &Path) -> UnixStream {
    connect(socket.as_raw_fd(), &UnixAddr::new(path).unwrap()).unwrap();
    let stream = UnixStream::from(socket);
    stream.set_read_timeout(Some(WAIT)).unwrap();
    stream
}

fn exhausted() -> bool {
    File::open("/dev/null").is_err_and(|error| error.raw_os_error() == Some(Errno::EMFILE as i32))
}

fn exercise_real_exhaustion() {
    let reactor = Reactor::start(4);
    let mut old = reactor.lease(A, "old");
    let _healthy = reactor.lease(B, "healthy");
    let pin_peer = unconnected();
    // Allocated before the limit drops: connecting needs no new descriptor.
    let pressure: [OwnedFd; 3] = std::array::from_fn(|_| unconnected());
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    setrlimit(Resource::RLIMIT_NOFILE, soft.min(128), hard).unwrap();
    let mut fillers = Vec::new();
    while let Ok(file) = File::open("/dev/null") {
        fillers.push(file);
    }
    assert!(exhausted());

    // One free descriptor lets accept succeed, then the peer pin fails.
    drop(fillers.pop());
    let mut pinned = std::io::BufReader::new(connect_now(pin_peer, &reactor.path));
    let mut reply = String::new();
    pinned.read_line(&mut reply).unwrap();
    assert_eq!(reply, "ERR\tINTERNAL\tcould not pin connection owner\n");
    assert_eq!(pinned.read(&mut [0]).unwrap(), 0);
    fillers.push(File::open("/dev/null").unwrap());
    assert!(exhausted());

    // Accept now fails with EMFILE, and the spare accepts and closes the
    // peer. This thread takes the freed descriptor before the reactor's
    // 25 ms backoff ends, so the spare stays empty. Retry if the reactor won.
    // Every descriptor this thread holds stays open until the check below.
    let mut pressure = pressure.into_iter();
    let mut peers = Vec::new();
    let spare_empty = loop {
        let Some(socket) = pressure.next() else {
            break false;
        };
        peers.push(connect_now(socket, &reactor.path));
        assert_eq!(peers.last_mut().unwrap().read(&mut [0]).unwrap(), 0);
        if let Ok(file) = File::open("/dev/null") {
            fillers.push(file);
            break true;
        }
    };
    assert!(spare_empty && exhausted());

    // Established watches still run while accept backs off.
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(old.read(&mut [0]).unwrap(), 0);
    let state = lock_state(&reactor.shared.0);
    assert!(state.registry.by_id(RegistrationId(1)).is_none());
    assert!(state.registry.active(RegistrationId(2)));
    assert!(!state.stopping);
    drop(state);
    assert!(reactor.is_running());

    drop(fillers);
    setrlimit(Resource::RLIMIT_NOFILE, soft, hard).unwrap();
    let mut resumed = reactor.connect();
    let hello = reactor.short(&mut resumed, "HELLO\tversion=4");
    assert!(hello.starts_with("OK\tversion=4 "), "{hello:?}");
    let _fresh = reactor.lease(C, "fresh");
    assert_eq!(
        lock_state(&reactor.shared.0).registry.watermark(),
        RegistrationId(3)
    );
    reactor.stop();
}
