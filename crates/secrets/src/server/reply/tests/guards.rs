use super::*;

#[derive(Clone, Copy)]
enum Change {
    Retire,
    Lock,
    Replace,
    Expire,
}

fn grant_refused_after(change: Change, label: &str) {
    for verb in ["GET", "REQUEST"] {
        let (_directory, shared) = fixture();
        register(&shared, "fixture", A);
        let created = Instant::now();
        let ttl = if matches!(change, Change::Expire) {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(90)
        };
        install(&shared, A, created, ttl);
        let frame = format!("{verb}\tkey=KEY\ttoken={A}\tttl={}", ttl.as_secs());
        let staged = command(&shared, &frame);
        assert!(matches!(staged, Outcome::Grant(_)));
        let (permitted, sent) = deliver_to_client(&shared, command(&shared, &frame));
        assert!(
            sent.is_ok() && permitted.starts_with("OK\t"),
            "{permitted:?}"
        );
        match change {
            Change::Retire | Change::Lock => {
                // Keep the very same grant. This arm tests the independent
                // authorization guard even when ordinary revocation removed the row.
                let grant = std::mem::take(&mut lock_state(&shared.0).grants);
                let transition = if matches!(change, Change::Retire) {
                    "UNREGISTER\tsession=fixture"
                } else {
                    "LOCK"
                };
                assert!(matches!(command(&shared, transition), Outcome::Ok));
                lock_state(&shared.0).grants = grant;
            }
            Change::Replace => {
                install(&shared, A, Instant::now(), ttl);
            }
            Change::Expire => {
                std::thread::sleep(ttl.saturating_sub(created.elapsed()));
            }
        }
        assert!(!lock_state(&shared.0).grants.is_empty());
        let (reply, sent) = deliver_to_client(&shared, staged);
        assert!(
            sent.is_ok() && reply.starts_with("ERR\tDENIED\t") && reply.lines().count() == 1,
            "{verb} {label}: {reply:?}"
        );
    }
}

#[test]
fn final_grant_reply_refuses_a_retired_origin_with_the_same_row_present() {
    grant_refused_after(Change::Retire, "retired origin");
}

#[test]
fn final_grant_reply_refuses_a_lock_with_live_origin_and_same_row() {
    grant_refused_after(Change::Lock, "lock epoch");
}

#[test]
fn final_grant_reply_refuses_a_replaced_grant_row() {
    grant_refused_after(Change::Replace, "grant identity");
}

#[test]
fn final_grant_reply_refuses_an_expired_grant_still_in_the_table() {
    grant_refused_after(Change::Expire, "expired grant");
}

#[test]
fn final_request_reply_calculates_the_remaining_requested_lifetime_at_send() {
    let (_directory, shared) = fixture();
    register(&shared, "fixture", A);
    let created = Instant::now();
    let requested = Duration::from_secs(10);
    install(&shared, A, created, requested);
    let frame = format!("REQUEST\tkey=KEY\ttoken={A}\tttl=10");
    let staged = command(&shared, &frame);
    let (early, sent) = deliver_to_client(&shared, command(&shared, &frame));
    assert!(sent.is_ok());
    let remaining = |reply: &str| {
        reply
            .strip_prefix("OK\tstatus=granted ttl=")
            .unwrap()
            .trim_end()
            .parse::<u64>()
            .unwrap()
    };
    let early = remaining(&early);
    std::thread::sleep(Duration::from_millis(1_150));
    let before = created.elapsed();
    let (later, sent) = deliver_to_client(&shared, staged);
    let after = created.elapsed();
    assert!(sent.is_ok());
    let lower = requested.saturating_sub(after).as_secs();
    let upper = requested.saturating_sub(before).as_secs();
    let actual = remaining(&later);
    assert!(
        (lower..=upper).contains(&actual) && actual < early,
        "sent TTL {actual}, expected {lower}..={upper} after {early}"
    );
}

fn mint_and_redeem_refuse_one_authorization_change(change: Change, label: &str) {
    let (_directory, shared) = fixture();
    register(&shared, "fixture", A);
    let origin = Some(RegistrationId(1));
    let (late_mint, _) = mint(&shared, origin);
    let (authorization, wire) = mint(&shared, origin);
    assert!(
        deliver_to_client(&shared, authorization)
            .0
            .starts_with("OK\tstatus=authorized")
    );
    let receipts = std::mem::take(&mut lock_state(&shared.0).receipts);
    let transition = if matches!(change, Change::Retire) {
        "UNREGISTER\tsession=fixture"
    } else {
        "LOCK"
    };
    assert!(matches!(command(&shared, transition), Outcome::Ok));
    lock_state(&shared.0).receipts = receipts;
    let decision = stage_redeem(&shared, &wire);
    assert!(matches!(decision, Outcome::Redeem(_)));
    for (verb, outcome) in [("AUTHORIZE", late_mint), ("REDEEM", decision)] {
        let (reply, sent) = deliver_to_client(&shared, outcome);
        assert!(
            sent.is_ok() && reply.starts_with("ERR\tDENIED\t"),
            "{verb} {label}: {reply:?}"
        );
    }
}

#[test]
fn mint_and_redeem_check_the_origin_independently_of_the_epochs() {
    mint_and_redeem_refuse_one_authorization_change(Change::Retire, "retired origin");
}

#[test]
fn mint_and_redeem_check_the_lock_independently_of_the_live_origin() {
    mint_and_redeem_refuse_one_authorization_change(Change::Lock, "lock epoch");
}

#[test]
fn redeem_refuses_an_expired_receipt_still_in_the_table() {
    let (_directory, shared) = fixture();
    register(&shared, "fixture", A);
    let (candidate, wire) = ReceiptCandidate::generate().unwrap();
    let minted = Instant::now().checked_sub(Duration::from_secs(61)).unwrap();
    lock_state(&shared.0)
        .receipts
        .insert(
            candidate,
            Capability::parse("browser").unwrap(),
            Some(RegistrationId(1)),
            0,
            minted,
        )
        .unwrap();
    let staged = stage_redeem(&shared, &wire);
    assert!(matches!(staged, Outcome::Redeem(_)));
    let (reply, sent) = deliver_to_client(&shared, staged);
    assert!(
        sent.is_ok() && reply.starts_with("ERR\tDENIED\t"),
        "expired receipt: {reply:?}"
    );
}

#[test]
fn redeem_consumes_the_receipt_and_exports_only_with_a_positive_lifetime() {
    for ttl in [0, 30] {
        let (_directory, shared) = fixture();
        register(&shared, "fixture", A);
        lock_state(&shared.0).config.max_grant = Duration::from_secs(ttl);
        let origin = RegistrationId(1);
        let (mint, wire) = mint(&shared, Some(origin));
        assert!(
            deliver_to_client(&shared, mint)
                .0
                .starts_with("OK\tstatus=authorized ")
        );
        let (reply, sent) = deliver_to_client(&shared, stage_redeem(&shared, &wire));
        sent.unwrap();
        {
            let state = lock_state(&shared.0);
            if ttl == 0 {
                assert!(
                    reply.starts_with("ERR\tINTERNAL\t"),
                    "zero lifetime emitted {reply:?}"
                );
                assert_eq!(state.capability_grants.len(), 0);
                assert_eq!(state.registry.by_id(origin).unwrap().exported_epoch, None);
            } else {
                assert!(
                    reply.starts_with("OK\tstatus=redeemed cap=browser instance="),
                    "{reply}"
                );
                assert!(reply.ends_with(" epoch=0 ttl=30\n"), "{reply}");
                assert_eq!(state.capability_grants.len(), 1);
                assert_eq!(
                    state.registry.by_id(origin).unwrap().exported_epoch,
                    Some(0)
                );
            }
            drop(state);
        }
        let repeat = deliver_to_client(&shared, stage_redeem(&shared, &wire)).0;
        assert!(
            repeat.starts_with("ERR\tDENIED\t"),
            "receipt remained redeemable: {repeat:?}"
        );
    }
    eprintln!(
        "zero and positive lifetimes consumed the receipt, and only the positive lifetime exported"
    );
}
