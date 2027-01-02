mod ack;
mod authority;
mod opener;
pub(super) mod ordering;
mod reuse;

use std::io::{BufRead, BufReader, Read};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use super::*;
use crate::grants::Scope;
use crate::requests::{RequestId, RequestState};
use crate::secret::SecretName;
use crate::server::dispatch::Outcome;
use crate::server::registration_tests::{command, fixture, install};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn socket_pair() -> (UnixStream, BufReader<UnixStream>) {
    let (server, client) = UnixStream::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    (server, BufReader::new(client))
}

fn opener(shared: &Shared, token: &str, name: &str) -> Opener {
    let instance = &lock_state(&shared.0).instance;
    Opener::parse(
        format!("REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}")
            .as_bytes(),
        false,
    )
    .unwrap()
}

fn open(
    leases: &mut Leases,
    epoll: &Epoll,
    shared: &Shared,
    key: u64,
    token: &str,
    name: &str,
) -> BufReader<UnixStream> {
    let (stream, mut client) = socket_pair();
    let owner = crate::peer::identify(&stream).unwrap();
    leases.open(
        epoll,
        shared,
        Opening::new(key, stream, owner, opener(shared, token, name)),
    );
    let mut ack = String::new();
    client.read_line(&mut ack).unwrap();
    assert!(
        ack.starts_with("OK\tstatus=registered version=5 "),
        "{ack:?}"
    );
    client
}

#[test]
fn reconciles_parked_close_before_ack_at_full_capacity() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let old = open(&mut leases, &epoll, &shared, 1, A, "same");
    let scope = install(&shared, A, Instant::now(), Duration::from_secs(90));
    let id = scope.registration().unwrap();
    let staged = command(&shared, &format!("GET\tkey=KEY\ttoken={A}"));
    assert!(matches!(staged, Outcome::Grant(_)));
    let (request, completion) = {
        let mut state = lock_state(&shared.0);
        let request = state
            .queue
            .enqueue(
                Scope::Session(id),
                SecretName::parse("SECOND").unwrap(),
                Instant::now(),
                None,
            )
            .unwrap();
        assert_eq!(request, RequestId(1));
        assert_eq!(state.queue.state_of(request), Some(RequestState::Pending));
        (request, state.queue.completion(request).unwrap())
    };
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    let mut events = [EpollEvent::empty(); 4];
    let count = epoll.wait(&mut events, 1000_u16).unwrap();
    let parked = events
        .get(..count)
        .unwrap()
        .iter()
        .find(|event| event.data() == 1)
        .unwrap();
    assert!(
        parked
            .events()
            .intersects(EpollFlags::EPOLLIN | EpollFlags::EPOLLRDHUP)
    );
    assert_eq!(leases.terminal_connections([1]).unwrap(), vec![1]);
    assert!(lock_state(&shared.0).registry.by_id(id).is_some());
    // The real close event exists, but has not reached retire_ready. The caller
    // owns A's token and is demonstrably in the same ancestry tree.
    assert!(matches!(
        command(&shared, &format!("GET\tkey=KEY\ttoken={A}")),
        Outcome::Failed(ErrCode::ForeignCaller, _)
    ));
    let (sender, mut receiver) = socket_pair();
    assert_eq!(
        reply::deliver(&sender, &shared, staged, |_, _| {}).0,
        "DENIED"
    );
    drop(sender);
    let mut denied = String::new();
    receiver.read_to_string(&mut denied).unwrap();
    assert!(
        denied.starts_with("ERR\tDENIED\t") && denied.lines().count() == 1,
        "{denied:?}"
    );

    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let marker = Arc::clone(&observed);
    let check = Arc::clone(&shared);
    reply::on_send(move |stream, parts| {
        let [header] = parts else {
            panic!("expected one acknowledgement header")
        };
        assert!(header.starts_with(b"OK\tstatus=registered"));
        assert!(
            check.0.try_lock().is_err(),
            "acknowledgement is outside the authority lock"
        );
        assert!(
            matches!(*completion.lock().unwrap(), Some(Err(ErrCode::Denied))),
            "A remained pending at B's acknowledgement"
        );
        marker.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(nix::sys::socket::send(
            stream.as_raw_fd(),
            header,
            nix::sys::socket::MsgFlags::MSG_NOSIGNAL,
        )?)
    });
    let _new = open(&mut leases, &epoll, &shared, 2, B, "same");
    assert!(observed.load(std::sync::atomic::Ordering::Relaxed));
    {
        let state = lock_state(&shared.0);
        assert!(state.registry.by_id(id).is_none());
        assert!(state.queue.is_idle());
        assert_ne!(state.queue.state_of(request), Some(RequestState::Pending));
        assert!(state.grants.is_empty());
        drop(state);
    }
    // Deliver the parked event after B is acknowledged. Its connection key
    // still names A even if the kernel reuses A's numeric descriptor later.
    leases
        .retire_ready(&epoll, &shared, [parked.data()])
        .unwrap();
    assert!(matches!(
        command(&shared, &format!("GET\tkey=KEY\ttoken={A}")),
        Outcome::Failed(ErrCode::UnknownToken, _)
    ));
    install(&shared, B, Instant::now(), Duration::from_secs(90));
    assert!(matches!(
        command(&shared, &format!("GET\tkey=KEY\ttoken={B}")),
        Outcome::Grant(_)
    ));
}
