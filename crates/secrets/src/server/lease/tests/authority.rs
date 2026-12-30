use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::capability::Capability;
use crate::receipts::ReceiptCandidate;
use crate::server::reply::MintReply;

fn deliver(shared: &Shared, outcome: Outcome) -> String {
    let (server, mut client) = socket_pair();
    reply::deliver(&server, shared, outcome, |_, _| {})
        .2
        .unwrap();
    drop(server);
    let mut bytes = String::new();
    client.read_to_string(&mut bytes).unwrap();
    bytes
}

fn mint(shared: &Shared, origin: RegistrationId) -> Outcome {
    let (candidate, wire) = ReceiptCandidate::generate().unwrap();
    Outcome::Mint(MintReply {
        cap: Capability::parse("browser").unwrap(),
        candidate,
        wire,
        origin: Some(origin),
        lock_epoch: lock_state(&shared.0).lock_epoch,
    })
}

#[test]
fn request_status_checks_the_lease_at_send() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let old = open(&mut leases, &epoll, &shared, 1, A, "old");
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    let request = format!("REQUEST\tkey=KEY\ttoken={A}");
    assert_eq!(
        deliver(&shared, command(&shared, &request)),
        "OK\tstatus=granted\n"
    );
    let staged = command(&shared, &request);
    assert!(matches!(staged, Outcome::Grant(_)));
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(leases.terminal_connections([1]).unwrap(), [1]);
    assert!(
        lock_state(&shared.0)
            .registry
            .by_id(RegistrationId(1))
            .is_some()
    );
    assert_eq!(
        deliver(&shared, staged),
        "ERR\tDENIED\tgrant revoked before delivery\n"
    );
}

#[test]
fn authorize_checks_the_lease_and_discards_staged_receipt() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(1);
    let old = open(&mut leases, &epoll, &shared, 1, A, "old");
    assert!(
        deliver(&shared, mint(&shared, RegistrationId(1)))
            .starts_with("OK\tstatus=authorized receipt=")
    );
    let staged = mint(&shared, RegistrationId(1));
    old.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(leases.terminal_connections([1]).unwrap(), [1]);
    assert_eq!(
        deliver(&shared, staged),
        "ERR\tDENIED\tauthorization revoked before delivery\n"
    );
    let state = lock_state(&shared.0);
    assert_eq!(state.receipts.live(Instant::now()).count(), 1);
    assert_eq!(state.authority_epoch, 0);
    assert!(state.registry.by_id(RegistrationId(1)).is_some());
    drop(state);
}

#[test]
fn redeem_rechecks_the_lease_after_reserving_the_capability() {
    let (_dir, shared) = fixture();
    let epoll = Epoll::new(nix::sys::epoll::EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let mut leases = Leases::new(2);
    let old = open(&mut leases, &epoll, &shared, 1, A, "old");
    let _healthy = open(&mut leases, &epoll, &shared, 2, B, "healthy");
    let live = deliver(&shared, mint(&shared, RegistrationId(2)));
    let live_receipt = live
        .strip_prefix("OK\tstatus=authorized receipt=")
        .unwrap()
        .trim_end();
    let live_frame = format!("REDEEM\tcap=browser\treceipt={live_receipt}");
    assert!(
        deliver(&shared, command(&shared, &live_frame))
            .starts_with("OK\tstatus=redeemed cap=browser ")
    );
    let epoch = lock_state(&shared.0).authority_epoch;
    let authorized = deliver(&shared, mint(&shared, RegistrationId(1)));
    let receipt = authorized
        .strip_prefix("OK\tstatus=authorized receipt=")
        .unwrap()
        .trim_end();
    let frame = format!("REDEEM\tcap=browser\treceipt={receipt}");
    let staged = command(&shared, &frame);
    assert!(matches!(staged, Outcome::Redeem(_)));
    let reached = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&reached);
    reply::on_reserved(move |state| {
        assert_eq!(state.capability_grants.len(), 2);
        assert_eq!(state.authority_epoch, epoch);
        assert!(state.registry.active(RegistrationId(1)));
        old.get_ref().shutdown(Shutdown::Write).unwrap();
        assert!(!state.registry.active(RegistrationId(1)));
        observed.store(true, Ordering::Relaxed);
    });
    assert_eq!(
        deliver(&shared, staged),
        "ERR\tDENIED\treceipt origin revoked before delivery\n"
    );
    assert!(reached.load(Ordering::Relaxed));
    let state = lock_state(&shared.0);
    assert_eq!(state.receipts.live(Instant::now()).count(), 0);
    assert_eq!(state.capability_grants.len(), 1);
    assert_eq!(
        state
            .registry
            .by_id(RegistrationId(1))
            .unwrap()
            .exported_epoch,
        None
    );
    drop(state);
    assert!(deliver(&shared, command(&shared, &frame)).starts_with("ERR\tDENIED\t"));
}
