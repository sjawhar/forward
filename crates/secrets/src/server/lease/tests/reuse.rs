use super::*;

#[test]
fn a_saved_event_cannot_retire_the_lease_on_a_reused_descriptor() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let old = open(&mut leases, &epoll, &shared, 1, A, "same");
    let old_fd = leases.by_connection.get(&1).unwrap().stream.as_raw_fd();
    drop(old);
    let mut events = [EpollEvent::empty(); 4];
    let count = epoll.wait(&mut events, 1000_u16).unwrap();
    let saved = events
        .get(..count)
        .unwrap()
        .iter()
        .find(|event| event.data() == 1)
        .unwrap()
        .data();
    leases.retire_ready(&epoll, &shared, [saved]).unwrap();
    assert!(leases.by_connection.is_empty());
    let new = open(&mut leases, &epoll, &shared, 2, B, "same");
    assert_eq!(
        leases.by_connection.get(&2).unwrap().stream.as_raw_fd(),
        old_fd
    );

    // Close the replacement's write end too. A misrouted stale event would
    // now find terminal state in the replacement, despite its different key.
    new.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(leases.terminal_connections([2]).unwrap(), [2]);
    leases.retire_ready(&epoll, &shared, [saved]).unwrap();
    assert!(
        lock_state(&shared.0)
            .registry
            .by_id(RegistrationId(2))
            .is_some()
    );
    let count = epoll.wait(&mut events, 1000_u16).unwrap();
    let current = events
        .get(..count)
        .unwrap()
        .iter()
        .find(|event| event.data() == 2)
        .unwrap()
        .data();
    leases.retire_ready(&epoll, &shared, [current]).unwrap();
    assert!(
        lock_state(&shared.0)
            .registry
            .by_id(RegistrationId(2))
            .is_none()
    );
}
