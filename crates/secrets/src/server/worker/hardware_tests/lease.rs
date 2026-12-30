use std::io::{BufRead, BufReader};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;

use nix::sys::epoll::{Epoll, EpollCreateFlags};

use super::fixture::{TOKEN, request_for};
use super::*;
use crate::grants::RegistrationId;
use crate::peer::{ChildPeer, identify};
use crate::server::lease::{Leases, Opener, Opening};

const ACTIVE: RegistrationId = RegistrationId(2);
const SOPS: &str = r#"#!/bin/sh
touch "$(dirname "$0")/lease-sops-ran"
printf 'KEY=fixture\n'
"#;

struct LeaseFixture {
    _epoll: Epoll,
    _leases: Leases,
    peer: UnixStream,
    hardware: Fixture,
}

impl LeaseFixture {
    fn start(probe: bool) -> Self {
        let hardware = Fixture::start(Some(SOPS), probe, TTL);
        assert!(matches!(
            command(&hardware.shared, "UNREGISTER\tsession=hardware"),
            Outcome::Ok
        ));
        let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
        let mut leases = Leases::new(1);
        let (socket, peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let owner = identify(&socket).unwrap();
        let instance = lock_state(&hardware.shared.0).instance.clone();
        let frame = format!(
            "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={TOKEN}\tsession=hardware"
        );
        let opener = Opener::parse(frame.as_bytes(), false).unwrap();
        leases.open(
            &epoll,
            &hardware.shared,
            Opening::new(1, socket, owner, opener),
        );
        let mut reply = String::new();
        BufReader::new(&peer).read_line(&mut reply).unwrap();
        assert_eq!(
            reply,
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        Self {
            _epoll: epoll,
            _leases: leases,
            peer,
            hardware,
        }
    }

    fn close_without_retirement(&self) {
        self.peer.shutdown(Shutdown::Write).unwrap();
        let state = lock_state(&self.hardware.shared.0);
        assert!(state.registry.by_id(ACTIVE).is_some());
        assert!(!state.registry.active(ACTIVE));
        drop(state);
    }
}

#[test]
fn lease_close_after_resolution_refuses_a_descendants_enqueue() {
    let fixture = LeaseFixture::start(false);
    let descendant = ChildPeer::spawn();
    let caller = descendant.identity().clone();
    let (located, at_store) = mpsc::sync_channel(1);
    let (resume, released) = mpsc::sync_channel(1);
    let shared = Arc::clone(&fixture.hardware.shared);
    let pending = thread::spawn(move || {
        observation::install(move |point| {
            assert_eq!(point, Point::StoreLocated);
            located.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        request_for(&shared, &caller)
    });
    at_store.recv_timeout(Duration::from_secs(3)).unwrap();
    fixture.close_without_retirement();
    resume.send(()).unwrap();
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    assert!(
        lock_state(&fixture.hardware.shared.0)
            .queue
            .state_of(REQUEST)
            .is_none()
    );
    assert!(!fixture.hardware.file("lease-sops-ran").exists());
}

fn held_permit(probe: bool, second: bool) {
    let fixture = LeaseFixture::start(probe);
    let hardware = &fixture.hardware;
    let pending = hardware.request();
    if second {
        hardware.pass(Point::BeforePermit);
        hardware.pass(Point::Permitted);
        hardware.enter(Point::ChildStarted);
        wait_for_file(&hardware.file("probe-running"));
        std::fs::write(hardware.file("release-probe"), b"").unwrap();
        hardware.release();
        hardware.pass(Point::ChildReaped);
    }
    if !probe || second {
        hardware.pass(Point::CiphertextOpened);
    }
    hardware.enter(Point::BeforePermit);
    assert_eq!(hardware.sample(), (FIRST_OWNER, None));
    fixture.close_without_retirement();
    hardware.release();
    hardware.pass(Point::Refused);
    hardware.enter(Point::AttemptFinished);
    assert!(!hardware.file("lease-sops-ran").exists());
    assert_eq!(hardware.file("probe-running").exists(), second);
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    hardware.release();
}

#[test]
fn lease_close_before_the_probe_permit_prevents_spawn() {
    held_permit(true, false);
}

#[test]
fn lease_close_after_the_probe_and_before_the_decrypt_permit_prevents_spawn() {
    held_permit(true, true);
}

#[test]
fn lease_close_after_child_reap_denies_a_completed_decrypt() {
    for closed in [true, false] {
        let fixture = LeaseFixture::start(false);
        let hardware = &fixture.hardware;
        let pending = hardware.request();
        hardware.pass(Point::CiphertextOpened);
        hardware.pass(Point::BeforePermit);
        hardware.pass(Point::Permitted);
        hardware.pass(Point::ChildStarted);
        hardware.enter(Point::ChildReaped);
        assert!(hardware.file("lease-sops-ran").exists());
        if closed {
            fixture.close_without_retirement();
        }
        hardware.release();
        hardware.enter(Point::AttemptFinished);
        assert_eq!(lock_state(&hardware.shared.0).grants.is_empty(), closed);
        let result = pending.join().unwrap();
        if closed {
            assert!(matches!(result, Outcome::Failed(ErrCode::Denied, _)));
        } else {
            assert!(matches!(result, Outcome::Grant(_)));
        }
        hardware.release();
    }
}
