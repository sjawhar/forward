use super::*;

#[test]
fn failed_ack_does_not_publish_a_row_or_allocate_an_id() {
    for partial in [false, true] {
        let (_dir, shared) = fixture();
        let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
        let mut leases = Leases::new(1);
        let (stream, mut client) = socket_pair();
        let owner = crate::peer::identify(&stream).unwrap();
        let injected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = Arc::clone(&injected);
        reply::on_send(move |stream, parts| {
            let [header] = parts else {
                panic!("expected one acknowledgement header")
            };
            assert!(header.starts_with(b"OK\tstatus=registered"));
            marker.store(true, std::sync::atomic::Ordering::Relaxed);
            if partial {
                Ok(nix::sys::socket::send(
                    stream.as_raw_fd(),
                    b"OK\t",
                    nix::sys::socket::MsgFlags::MSG_NOSIGNAL,
                )?)
            } else {
                Err(nix::errno::Errno::EAGAIN.into())
            }
        });
        leases.open(
            &epoll,
            &shared,
            Opening::new(1, stream, owner, opener(&shared, A, "same")),
        );
        assert!(injected.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(
            lock_state(&shared.0).registry.watermark(),
            RegistrationId(0)
        );
        assert!(leases.by_connection.is_empty());
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        assert_eq!(wire, if partial { "OK\t" } else { "" });
        let _retry = open(&mut leases, &epoll, &shared, 2, A, "same");
        assert_eq!(
            lock_state(&shared.0).registry.watermark(),
            RegistrationId(1)
        );
    }
}
