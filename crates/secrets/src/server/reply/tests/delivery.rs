use super::*;

#[test]
fn retirement_cannot_take_state_after_the_final_check_before_socket_delivery() {
    for verb in ["GET", "REQUEST", "HELLO", "AUTHORIZE", "REDEEM"] {
        let (_directory, shared) = fixture();
        register(&shared, "fixture", A);
        install(&shared, A, Instant::now(), Duration::from_secs(90));
        let staged = match verb {
            "HELLO" => command(&shared, "HELLO\tversion=4"),
            "AUTHORIZE" => mint(&shared, Some(RegistrationId(1))).0,
            "REDEEM" => {
                let (authorization, wire) = mint(&shared, Some(RegistrationId(1)));
                assert!(deliver_to_client(&shared, authorization).1.is_ok());
                stage_redeem(&shared, &wire)
            }
            _ => command(&shared, &format!("{verb}\tkey=KEY\ttoken={A}")),
        };
        let (validated, entered) = mpsc::sync_channel(0);
        let (release, send_now) = mpsc::sync_channel(0);
        std::thread::scope(|threads| {
            let shared_ref = &shared;
            let deliver = threads.spawn(move || {
                SEND_HOOK.with(|slot| {
                    *slot.borrow_mut() = Some(Box::new(move |stream, slices| {
                        validated.send(()).unwrap();
                        send_now.recv_timeout(Duration::from_secs(2)).unwrap();
                        send_once(stream, slices)
                    }));
                });
                deliver_to_client(shared_ref, staged)
            });
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
            let split = match shared.0.try_lock() {
                Ok(state) => {
                    drop(state);
                    assert!(matches!(
                        command(&shared, "UNREGISTER\tsession=fixture"),
                        Outcome::Ok
                    ));
                    assert!(
                        lock_state(&shared.0)
                            .registry
                            .by_id(RegistrationId(1))
                            .is_none()
                    );
                    true
                }
                Err(std::sync::TryLockError::WouldBlock) => false,
                Err(error) => panic!("trying the reply lock for {verb}: {error}"),
            };
            release.send(()).unwrap();
            let (reply, result) = deliver.join().unwrap();
            assert!(
                !split,
                "retirement committed before {verb} was sent: {reply:?}"
            );
            assert!(
                result.is_ok() && reply.starts_with("OK\t"),
                "{verb}: {reply}"
            );
        });
        assert!(matches!(
            command(&shared, "UNREGISTER\tsession=fixture"),
            Outcome::Ok
        ));
    }
}

#[test]
fn a_transmitted_partial_mint_is_rejected_by_the_protocol_client() {
    let (dir, shared) = fixture();
    let (server, client) = UnixStream::pair().unwrap();
    let (outcome, _) = mint(&shared, None);
    std::thread::scope(|threads| {
        let sender = threads.spawn(|| {
            let mut server = server;
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = crate::server::read_frame(&mut server).unwrap();
            assert_eq!(&request[..], b"AUTHORIZE\tcap=browser\n");
            inject_failed_send(true);
            assert_eq!(
                deliver(&server, &shared, outcome, |_, _| {})
                    .2
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WriteZero
            );
        });
        let broker = ::proto::client::BrokerClient::with_timeouts(
            dir.path().join("unused.sock"),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        assert!(broker.request_on(client, "AUTHORIZE\tcap=browser").is_err());
        sender.join().unwrap();
    });
}

#[test]
fn batch_retirement_publishes_one_new_epoch_before_heartbeat() {
    use std::io::BufRead as _;
    let (_dir, shared) = fixture();
    register(&shared, "first", A);
    register(&shared, "second", B);
    for token in [A, B] {
        install(&shared, token, Instant::now(), Duration::from_secs(90));
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    lock_state(&shared.0).authority_changed = Some(sender);
    let subscribers = std::sync::Arc::clone(&lock_state(&shared.0).subscribers);
    let (server, client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    subscribers
        .attach(&shared, server, crate::peer::current_for_test())
        .unwrap();
    let mut reader = io::BufReader::new(client);
    let mut event = String::new();
    reader.read_line(&mut event).unwrap();
    assert!(event.starts_with("EPOCH 0 instance="));
    for id in [RegistrationId(1), RegistrationId(2)] {
        let (outcome, wire) = mint(&shared, Some(id));
        assert!(deliver_to_client(&shared, outcome).1.is_ok());
        assert!(
            deliver_to_client(&shared, stage_redeem(&shared, &wire))
                .0
                .contains("epoch=0")
        );
        assert!(
            deliver_to_client(&shared, mint(&shared, Some(id)).0)
                .1
                .is_ok()
        );
    }
    {
        let mut state = lock_state(&shared.0);
        let retired_peers = state.retire_registrations([RegistrationId(2), RegistrationId(1)]);
        assert!(state.grants.is_empty());
        assert_eq!(state.capability_grants.len(), 0);
        assert_eq!(
            state.receipts.live(Instant::now()).count(),
            0,
            "retirement skipped a receipt from the unsorted batch"
        );
        // End the stream of wakes. The real publisher still drains the
        // retirement wake, with no heartbeat producer in this fixture.
        state.authority_changed.take();
        drop(state);
        drop(retired_peers);
    }
    crate::server::subscribers::publish(&shared, &receiver);
    event.clear();
    reader.read_line(&mut event).unwrap();
    assert!(event.starts_with("EPOCH 1 instance="));
    reader.get_ref().set_nonblocking(true).unwrap();
    event.clear();
    assert!(
        reader
            .read_line(&mut event)
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock),
        "unexpected second authority update {event:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn newly_granted_terminal_get_and_request_refuse_after_terminal_closes() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Condvar, Mutex};

    let (dir, _) = fixture();
    let root = dir.path();
    let mut config = crate::server::tests::test_config(root);
    config.sops_bin = root.join("sops");
    config.cooldown = Duration::ZERO;
    config.max_grant = Duration::from_secs(90);
    std::fs::write(&config.sops_bin, "#!/bin/sh\nprintf 'KEY=fixture\\n'\n").unwrap();
    std::fs::set_permissions(&config.sops_bin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut state = State::new(config).unwrap();
    state.reply_lookups = Some(crate::server::grant_liveness::LookupPool::start());
    let shared = Arc::new((Mutex::new(state), Condvar::new()));
    crate::server::worker::start(&shared);
    let mut replies = Vec::new();
    for verb in ["GET", "REQUEST"] {
        let terminal = nix::pty::openpty(None, None).unwrap();
        let path = root.join(verb);
        std::os::unix::fs::symlink(nix::unistd::ttyname(&terminal.slave).unwrap(), &path).unwrap();
        let staged = command(&shared, &format!("{verb}\tkey=KEY\ttty={}", path.display()));
        assert!(matches!(staged, Outcome::Grant(_)));
        drop(terminal);
        std::fs::remove_file(&path).unwrap();
        assert!(!lock_state(&shared.0).grants.is_empty());
        replies.push(deliver_to_client(&shared, staged).0);
    }
    lock_state(&shared.0).stopping = true;
    shared.1.notify_all();
    assert!(
        replies
            .iter()
            .all(|reply| reply.starts_with("ERR\tDENIED\t")),
        "{replies:?}"
    );
}
