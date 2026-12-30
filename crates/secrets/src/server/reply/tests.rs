use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::server::registration_tests::{command, fixture, install};

mod boundaries;
mod delivery;
mod guards;
mod metadata;
pub(super) mod terminal;
mod terminal_retirement;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

type SendHook = Box<dyn FnOnce(&UnixStream, &[IoSlice<'_>]) -> io::Result<usize>>;
thread_local! { static SEND_HOOK: std::cell::RefCell<Option<SendHook>> = const { std::cell::RefCell::new(None) }; }

pub(super) fn send_hook(stream: &UnixStream, slices: &[IoSlice<'_>]) -> Option<io::Result<usize>> {
    SEND_HOOK
        .with(|slot| slot.take())
        .map(|hook| hook(stream, slices))
}

fn deliver_to_client(shared: &Shared, outcome: Outcome) -> (String, io::Result<()>) {
    let (server, mut client) = UnixStream::pair().unwrap();
    let (_, _, result) = deliver(&server, shared, outcome, |_, _| {});
    drop(server);
    let mut message = String::new();
    client.read_to_string(&mut message).unwrap();
    (message, result)
}

fn register(shared: &Shared, name: &str, token: &str) {
    let outcome = command(
        shared,
        &format!("REGISTER\tsession={name}\ttoken={token}\tpid=1"),
    );
    assert!(matches!(outcome, Outcome::Ok));
}

fn mint(shared: &Shared, origin: Option<RegistrationId>) -> (Outcome, Zeroizing<String>) {
    mint_cap(shared, origin, "browser")
}

fn mint_cap(
    shared: &Shared,
    origin: Option<RegistrationId>,
    cap: &str,
) -> (Outcome, Zeroizing<String>) {
    let (candidate, wire) = ReceiptCandidate::generate().unwrap();
    let lock_epoch = lock_state(&shared.0).lock_epoch;
    (
        Outcome::Mint(MintReply {
            cap: Capability::parse(cap).unwrap(),
            candidate,
            wire: wire.clone(),
            origin,
            lock_epoch,
        }),
        wire,
    )
}

fn stage_redeem(shared: &Shared, wire: &str) -> Outcome {
    command(shared, &format!("REDEEM\treceipt={wire}\tcap=browser"))
}

#[test]
fn retirement_after_export_invalidates_staged_hello_and_redeem_but_keeps_unrelated_receipts() {
    let (_directory, shared) = fixture();
    register(&shared, "exporter", A);
    register(&shared, "survivor", B);
    install(&shared, B, Instant::now(), Duration::from_secs(300));
    let (export, wire) = mint(&shared, Some(RegistrationId(1)));
    assert!(deliver_to_client(&shared, export).1.is_ok());
    assert!(
        deliver_to_client(&shared, stage_redeem(&shared, &wire))
            .0
            .contains("epoch=0")
    );
    let (survivor, wire) = mint(&shared, Some(RegistrationId(2)));
    assert!(deliver_to_client(&shared, survivor).1.is_ok());
    let staged_hello = command(&shared, "HELLO\tversion=4");
    let staged_redeem = stage_redeem(&shared, &wire);
    let (late_mint, _) = mint(&shared, Some(RegistrationId(1)));
    lock_state(&shared.0)
        .capability_grants
        .sweep(Instant::now() + Duration::from_secs(300));
    assert_eq!(lock_state(&shared.0).capability_grants.len(), 0);
    assert!(matches!(
        command(&shared, "UNREGISTER\tsession=exporter"),
        Outcome::Ok
    ));
    assert_eq!(lock_state(&shared.0).lock_epoch, 0);
    assert!(
        deliver_to_client(&shared, staged_hello)
            .0
            .ends_with("epoch=1\n")
    );
    assert!(
        deliver_to_client(&shared, staged_redeem)
            .0
            .starts_with("ERR\tDENIED\t")
    );
    assert!(
        deliver_to_client(&shared, late_mint)
            .0
            .starts_with("ERR\tDENIED\t")
    );
    assert!(
        deliver_to_client(&shared, stage_redeem(&shared, &wire))
            .0
            .contains("epoch=1")
    );
    assert!(
        deliver_to_client(
            &shared,
            command(&shared, &format!("GET\tkey=KEY\ttoken={B}"))
        )
        .0
        .ends_with("fixture-value")
    );
}

#[test]
fn failed_mint_and_redemption_leave_no_staged_authority() {
    for partial in [false, true] {
        let (_directory, shared) = fixture();
        register(&shared, "fixture", A);
        let (surviving_cap, wire) = mint_cap(&shared, None, "survivor");
        assert!(deliver_to_client(&shared, surviving_cap).1.is_ok());
        let redeem = command(
            &shared,
            &format!("REDEEM\treceipt={}\tcap=survivor", wire.as_str()),
        );
        assert!(
            deliver_to_client(&shared, redeem)
                .0
                .starts_with("OK\tstatus=redeemed cap=survivor")
        );
        let (surviving_receipt, surviving_wire) = mint(&shared, None);
        assert!(deliver_to_client(&shared, surviving_receipt).1.is_ok());
        let (outcome, wire) = mint(&shared, Some(RegistrationId(1)));
        inject_failed_send(partial);
        let (prefix, result) = deliver_to_client(&shared, outcome);
        assert!(result.is_err());
        assert_eq!(prefix, if partial { "OK\t" } else { "" });
        assert!(
            deliver_to_client(&shared, stage_redeem(&shared, &wire))
                .0
                .starts_with("ERR\tDENIED\t")
        );
        assert_eq!(
            lock_state(&shared.0).receipts.live(Instant::now()).count(),
            1,
            "receipt rollback"
        );

        let (outcome, wire) = mint(&shared, Some(RegistrationId(1)));
        assert!(
            deliver_to_client(&shared, outcome)
                .0
                .starts_with("OK\tstatus=authorized")
        );
        inject_failed_send(partial);
        let (prefix, result) = deliver_to_client(&shared, stage_redeem(&shared, &wire));
        assert!(result.is_err());
        assert_eq!(prefix, if partial { "OK\t" } else { "" });
        {
            let state = lock_state(&shared.0);
            let now = Instant::now();
            assert!(
                state
                    .capability_grants
                    .live(now)
                    .map(|(cap, _)| cap.as_str())
                    .eq(["survivor"]),
                "capability rollback"
            );
            assert_eq!(state.receipts.live(now).count(), 1, "unrelated receipt");
            drop(state);
        }
        assert!(
            deliver_to_client(&shared, stage_redeem(&shared, &wire))
                .0
                .starts_with("ERR\tDENIED\t")
        );
        command(&shared, "UNREGISTER\tsession=fixture");
        assert_eq!(lock_state(&shared.0).authority_epoch, 0);
        assert!(
            deliver_to_client(&shared, stage_redeem(&shared, &surviving_wire))
                .0
                .starts_with("OK\tstatus=redeemed")
        );
    }
}

#[test]
fn partial_get_reports_only_the_plaintext_accepted_by_the_socket() {
    let (_directory, shared) = fixture();
    register(&shared, "fixture", A);
    install(&shared, A, Instant::now(), Duration::from_secs(30));
    let staged = command(&shared, &format!("GET\tkey=KEY\ttoken={A}"));
    SEND_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(|stream, slices| {
            let header = slices.first().unwrap();
            let prefix = slices.get(1).unwrap().get(..3).unwrap();
            send_once(stream, &[IoSlice::new(header), IoSlice::new(prefix)])
        }));
    });
    let (server, mut client) = UnixStream::pair().unwrap();
    let (_, _, result) = deliver(&server, &shared, staged, |decision, bytes| {
        assert_eq!(decision, "write_failed");
        assert_eq!(bytes, Some(3));
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero);
    drop(server);
    let mut actual = String::new();
    client.read_to_string(&mut actual).unwrap();
    assert_eq!(actual, "OK\tlen=13\nfix");
}

fn inject_failed_send(partial: bool) {
    SEND_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move |mut stream, _| {
            if partial {
                stream.write(b"OK\t")
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }));
    });
}
