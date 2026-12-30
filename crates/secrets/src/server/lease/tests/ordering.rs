use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;

use nix::sys::epoll::EpollCreateFlags;
use nix::sys::socket::{MsgFlags, send};

use super::*;

type Hook = RefCell<Option<Box<dyn FnOnce()>>>;
thread_local! {
    static COMMIT: Hook = const { RefCell::new(None) };
    static WATCH: Hook = const { RefCell::new(None) };
}

pub(in crate::server::lease) fn before_commit() {
    if let Some(hook) = COMMIT.with(RefCell::take) {
        hook();
    }
}

pub(in crate::server::lease) fn before_watch_add() {
    if let Some(hook) = WATCH.with(RefCell::take) {
        hook();
    }
}

/// Sol and bug-finder High 1: A closes after the reactor's last scan, while B
/// waits for State. A's retirement must commit before B's acknowledgement.
fn close_while_waiting_for_state(limit: usize, replacement: &str) {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(limit);
    let old = open(&mut leases, &epoll, &shared, 1, A, "same");
    let (instance, completion) = {
        let mut state = lock_state(&shared.0);
        let request = state
            .queue
            .enqueue(
                Scope::Session(RegistrationId(1)),
                SecretName::parse("SECOND").unwrap(),
                Instant::now(),
                None,
            )
            .unwrap();
        (
            state.instance.clone(),
            state.queue.completion(request).unwrap(),
        )
    };
    let candidate = opener(&shared, B, replacement);
    let (stream, mut client) = socket_pair();
    let owner = crate::peer::identify(&stream).unwrap();
    assert!(leases.terminal_connections([1]).unwrap().is_empty());
    let sent = Arc::new(AtomicBool::new(false));
    let state = lock_state(&shared.0);
    std::thread::scope(|scope| {
        let (waiting, entered) = sync_channel(1);
        let check = Arc::clone(&shared);
        let marker = Arc::clone(&sent);
        let reactor_state = &shared;
        let reactor = scope.spawn(move || {
            COMMIT.with(|slot| slot.replace(Some(Box::new(move || waiting.send(()).unwrap()))));
            reply::on_send(move |stream, parts| {
                let [header] = parts else {
                    panic!("expected one acknowledgement header")
                };
                assert!(header.starts_with(b"OK\tstatus=registered"));
                assert!(check.0.try_lock().is_err(), "ack sent outside State");
                assert!(
                    matches!(*completion.lock().unwrap(), Some(Err(ErrCode::Denied))),
                    "A's waiter was still pending at B's acknowledgement"
                );
                marker.store(true, Ordering::Relaxed);
                Ok(send(stream.as_raw_fd(), header, MsgFlags::MSG_NOSIGNAL)?)
            });
            leases.open(
                &epoll,
                reactor_state,
                Opening::new(2, stream, owner, candidate),
            );
            leases
        });
        entered.recv_timeout(Duration::from_secs(3)).unwrap();
        old.get_ref().shutdown(Shutdown::Write).unwrap();
        assert!(state.registry.by_id(RegistrationId(1)).is_some());
        drop(state);
        let leases = reactor.join().unwrap();
        let mut ack = String::new();
        client.read_line(&mut ack).unwrap();
        assert_eq!(
            ack,
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        assert!(sent.load(Ordering::Relaxed));
        assert!(!leases.by_connection.contains_key(&1));
        assert!(
            lock_state(&shared.0)
                .registry
                .by_id(RegistrationId(1))
                .is_none()
        );
    });
}

#[test]
fn a_close_during_the_state_wait_frees_the_last_slot_and_name() {
    close_while_waiting_for_state(1, "same");
}

#[test]
fn a_close_during_the_state_wait_retires_before_a_vacant_acknowledgement() {
    close_while_waiting_for_state(2, "vacant");
}

/// Sol High 2: watch insertion can sleep in the kernel, so it runs before State.
#[test]
fn watch_installation_leaves_the_authority_lock_available() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let check = Arc::clone(&shared);
    WATCH.with(|slot| {
        slot.replace(Some(Box::new(move || {
            assert!(check.0.try_lock().is_ok(), "watch installation held State");
            assert!(matches!(command(&check, "LOCK"), Outcome::Ok));
        })))
    });
    let _holder = open(&mut leases, &epoll, &shared, 1, A, "same");
    assert_eq!(lock_state(&shared.0).authority_epoch, 1);
}
