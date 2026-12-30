use std::net::Shutdown;
use std::thread;

use nix::errno::Errno;
use nix::sys::socket::send;

use super::*;
use crate::grants::{Registration, SessionToken};
use crate::peer::ChildPeer;
use crate::server::{dispatch, parse_request};

const GET: &str = "OK\tlen=13\nfixture-value";
const WAIT: Duration = Duration::from_secs(4);

fn fill_socket(socket: &UnixStream) {
    let write = |bytes: &[u8]| {
        send(
            socket.as_raw_fd(),
            bytes,
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
        )
    };
    let fill = |data: &[u8]| loop {
        match write(data) {
            Ok(n) => assert!(n > 0),
            Err(Errno::EAGAIN) => break,
            Err(error) => panic!("could not fill authority socket: {error}"),
        }
    };
    fill(&[0; 4096]);
    fill(&[0]);
    assert_eq!(write(&[0]), Err(Errno::EAGAIN));
}

#[test]
fn saturated_blocking_socket_cannot_hold_state_during_an_authority_send() {
    let (_dir, shared) = fixture();
    register(&shared, "fixture", A);
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    let frame = format!("GET\tkey=KEY\ttoken={A}");
    assert_eq!(deliver_to_client(&shared, command(&shared, &frame)).0, GET);
    let staged = command(&shared, &frame);
    assert!(matches!(staged, Outcome::Grant(_)));
    let (server, client) = UnixStream::pair().unwrap();
    fill_socket(&server);
    let (sent, observed) = mpsc::channel();
    thread::scope(|threads| {
        let shared = &shared;
        threads.spawn(move || {
            let delivery = deliver(&server, shared, staged, |_, _| {});
            let _ = sent.send(delivery);
        });
        let Ok((decision, bytes, result)) = observed.recv_timeout(WAIT) else {
            client.shutdown(Shutdown::Both).unwrap();
            panic!("authority send blocked on a full socket with State held");
        };
        assert_eq!(decision, "write_failed");
        assert_eq!(bytes, None);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(matches!(command(shared, "LOCK"), Outcome::Ok));
        assert_eq!(lock_state(&shared.0).lock_epoch, 1);
        drop(client);
    });
}

#[test]
fn unreaped_registration_owner_cannot_receive_staged_grants_or_mint() {
    let (_dir, shared) = fixture();
    let mut holder = register_holder(&shared);
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    let staged = ["GET", "REQUEST"].map(|verb| {
        let frame = format!("{verb}\tkey=KEY\ttoken={A}");
        let stage = || {
            dispatch(
                parse_request(frame.as_bytes()).unwrap(),
                &shared,
                holder.identity(),
                RegistrationId(1),
            )
            .outcome
        };
        let (wire, sent) = deliver_to_client(&shared, stage());
        assert!(
            sent.is_ok() && wire.starts_with("OK\t"),
            "live {verb}: {wire:?}"
        );
        (verb, stage())
    });
    let origin = Some(RegistrationId(1));
    let (wire, sent) = deliver_to_client(&shared, mint(&shared, origin).0);
    assert!(sent.is_ok() && wire.starts_with("OK\tstatus=authorized receipt="));
    let (staged_mint, _) = mint(&shared, origin);

    holder.zombify();
    assert_unreaped(&shared, &holder);
    for (verb, outcome) in staged {
        let Outcome::Grant(grant) = &outcome else {
            panic!("{verb} was not staged")
        };
        let state = lock_state(&shared.0);
        let cached = state
            .grants
            .get(&grant.scope, &grant.key, Instant::now())
            .unwrap();
        assert!(grant.id.matches(&cached.id));
        assert_eq!(grant.lock_epoch, state.lock_epoch);
        drop(state);
        assert_denied(&shared, verb, outcome);
    }
    assert_denied(&shared, "AUTHORIZE", staged_mint);
    assert_eq!(
        lock_state(&shared.0).receipts.live(Instant::now()).count(),
        1
    );
}

#[test]
fn unreaped_registration_owner_cannot_redeem_a_staged_live_receipt() {
    let (_dir, shared) = fixture();
    let mut holder = register_holder(&shared);
    let origin = Some(RegistrationId(1));
    let mint_then_stage_redeem = || {
        let (authorization, wire) = mint(&shared, origin);
        let message = deliver_to_client(&shared, authorization).0;
        assert_eq!(
            message,
            format!("OK\tstatus=authorized receipt={}\n", wire.as_str())
        );
        let outcome = stage_redeem(&shared, &wire);
        assert!(matches!(outcome, Outcome::Redeem(_)));
        outcome
    };
    let (wire, result) = deliver_to_client(&shared, mint_then_stage_redeem());
    assert!(result.is_ok() && wire.starts_with("OK\tstatus=redeemed cap=browser"));
    let staged = mint_then_stage_redeem();
    holder.zombify();
    assert_unreaped(&shared, &holder);
    let state = lock_state(&shared.0);
    assert_eq!(state.receipts.live(Instant::now()).count(), 1);
    assert_eq!(state.capability_grants.len(), 1);
    drop(state);
    let Outcome::Redeem(redeem) = &staged else {
        panic!("expected a staged redemption")
    };
    let presented = redeem.presented.clone();
    let cap = redeem.cap.clone();
    assert_eq!(redeem.epoch, 0);
    assert_denied(&shared, "REDEEM", staged);
    let mut state = lock_state(&shared.0);
    assert_eq!(state.capability_grants.len(), 1);
    assert_eq!(
        state
            .receipts
            .take_valid(&presented, &cap, Instant::now(), |id, epoch| {
                assert_eq!((id, epoch), (origin, 0));
                true
            }),
        Some((cap, origin)),
        "the exact receipt remained live after denial"
    );
    drop(state);
}

fn register_holder(shared: &Shared) -> ChildPeer {
    let holder = ChildPeer::spawn();
    let mut state = lock_state(&shared.0);
    state
        .registry
        .register(Registration {
            token: SessionToken::parse_hex(A).unwrap(),
            session: "fixture".to_owned(),
            root: holder.identity().clone(),
        })
        .unwrap();
    assert!(state.registry.by_id(RegistrationId(1)).is_some());
    drop(state);
    holder
}

fn assert_unreaped(shared: &Shared, holder: &ChildPeer) {
    let state = lock_state(&shared.0);
    let row = state.registry.by_id(RegistrationId(1)).unwrap();
    assert_eq!(row.registration.root.pid(), holder.identity().pid());
    assert!(holder.identity().pid().is_some() && !row.registration.root.is_running());
    assert_eq!((state.lock_epoch, state.authority_epoch), (0, 0));
    drop(state);
}

fn assert_denied(shared: &Shared, verb: &str, outcome: Outcome) {
    let (wire, sent) = deliver_to_client(shared, outcome);
    assert!(
        sent.is_ok()
            && wire.starts_with("ERR\tDENIED\t")
            && wire.lines().count() == 1
            && wire.ends_with('\n'),
        "{verb} after owner exit: {wire:?}"
    );
}

#[test]
fn stopping_before_delivery_seals_cached_get_and_staged_mint() {
    let (_dir, shared) = fixture();
    register(&shared, "fixture", A);
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    let frame = format!("GET\tkey=KEY\ttoken={A}");
    let stage_get = || command(&shared, &frame);
    let authorize = || mint(&shared, Some(RegistrationId(1))).0;
    assert_eq!(deliver_to_client(&shared, stage_get()).0, GET);
    assert!(
        deliver_to_client(&shared, authorize())
            .0
            .starts_with("OK\tstatus=authorized receipt=")
    );
    let staged_get = stage_get();
    assert!(matches!(staged_get, Outcome::Grant(_)));
    let staged_mint = authorize();
    lock_state(&shared.0).stopping = true;
    for (verb, outcome) in [("GET", staged_get), ("AUTHORIZE", staged_mint)] {
        let (wire, sent) = deliver_to_client(&shared, outcome);
        assert!(
            sent.is_ok() && wire.is_empty(),
            "{verb} after stop emitted {wire:?}"
        );
    }
    assert_eq!(
        lock_state(&shared.0).receipts.live(Instant::now()).count(),
        1
    );
}
