use std::io::Write;

use super::*;

#[test]
fn refused_openers_leave_the_registry_watermark_unchanged() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(2);
    let _a = open(&mut leases, &epoll, &shared, 1, A, "occupied");
    let mut stale = opener(&shared, B, "vacant");
    stale.instance = "12".repeat(16);
    for (candidate, during_open, expected) in [
        (
            opener(&shared, A, "vacant"),
            None,
            "ERR\tBAD_REQUEST\tlease credentials already registered\n",
        ),
        (
            opener(&shared, B, "occupied"),
            None,
            "ERR\tBAD_REQUEST\tlease credentials already registered\n",
        ),
        (
            stale,
            None,
            "ERR\tDENIED\tlease instance is no longer current\n",
        ),
        (
            opener(&shared, B, "vacant"),
            Some(false),
            "ERR\tDENIED\tlease socket or owner already closed\n",
        ),
        (
            opener(&shared, B, "vacant"),
            Some(true),
            "ERR\tBAD_REQUEST\tunexpected input after lease opener\n",
        ),
    ] {
        let (stream, mut client) = socket_pair();
        let owner = crate::peer::identify(&stream).unwrap();
        match during_open {
            Some(false) => client.get_ref().shutdown(Shutdown::Write).unwrap(),
            Some(true) => client.get_mut().write_all(b"extra").unwrap(),
            None => {}
        }
        if during_open.is_some() {
            let mut watched = crate::peer::lease_poll_fds(&stream, &owner);
            assert_eq!(poll(&mut watched, PollTimeout::ZERO).unwrap(), 1);
            assert!(watched.first().unwrap().any().unwrap());
        }
        leases.open(&epoll, &shared, Opening::new(2, stream, owner, candidate));
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert_eq!(ack, expected);
        assert_eq!(
            lock_state(&shared.0).registry.watermark(),
            RegistrationId(1)
        );
    }
    let _b = open(&mut leases, &epoll, &shared, 3, B, "vacant");
    assert_eq!(
        lock_state(&shared.0).registry.watermark(),
        RegistrationId(2)
    );
}

#[test]
fn full_table_reports_each_collision_before_capacity() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let _held = open(&mut leases, &epoll, &shared, 1, A, "occupied");
    let collision = "ERR\tBAD_REQUEST\tlease credentials already registered\n";
    for (token, name, expected) in [
        (A, "vacant", collision),
        (B, "occupied", collision),
        (B, "vacant", "ERR\tINTERNAL\tlease capacity reached\n"),
    ] {
        let (stream, mut client) = socket_pair();
        let owner = crate::peer::identify(&stream).unwrap();
        leases.open(
            &epoll,
            &shared,
            Opening::new(2, stream, owner, opener(&shared, token, name)),
        );
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert_eq!(ack, expected);
        assert_eq!(
            lock_state(&shared.0).registry.watermark(),
            RegistrationId(1)
        );
    }
}
