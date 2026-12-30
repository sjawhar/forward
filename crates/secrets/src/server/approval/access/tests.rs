use containment::omp::OmpProcess;

use super::*;
use crate::grants::Registry;
use crate::peer::{PeerIdentity, current_for_test};
use crate::server::dispatch::{Outcome, dispatch};
use crate::server::registration_tests::{fixture, install};

mod holders;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn dispatch_as(shared: &Shared, caller: &PeerIdentity, frame: &str) -> Outcome {
    let stamp = lock_state(&shared.0).registry.watermark();
    dispatch(
        crate::proto::parse_request(frame.as_bytes()).unwrap(),
        shared,
        caller,
        stamp,
    )
    .outcome
}

fn register_as(shared: &Shared, caller: &PeerIdentity, name: &str, token: &str) -> Outcome {
    dispatch_as(
        shared,
        caller,
        &format!("REGISTER\tsession={name}\ttoken={token}\tpid=1"),
    )
}

fn scope(
    shared: &Shared,
    caller: &PeerIdentity,
    token: Option<&str>,
    tty: Option<&str>,
    use_: ScopeUse,
) -> Result<Scope, ErrCode> {
    let stamp = lock_state(&shared.0).registry.watermark();
    let access = Access {
        key: "KEY".to_owned(),
        token_hex: token.map(|token| Zeroizing::new(token.to_owned())),
        tty: tty.map(str::to_owned),
        requested_ttl: None,
    };
    resolve_access(shared, &access, caller, use_, stamp).map(|(scope, _)| scope)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "the fixture locator matches Registry's function pointer"
)]
fn found_omp(_: &PeerIdentity) -> Option<OmpProcess> {
    Some(OmpProcess::new(42, 84))
}

fn register_with_omp(shared: &Shared, caller: &PeerIdentity) {
    lock_state(&shared.0).registry =
        Registry::new_with_omp_locator("test-boot".to_owned(), found_omp);
    assert!(matches!(
        register_as(shared, caller, "ses_a", A),
        Outcome::Ok
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_token_stays_the_scope_when_an_omp_is_available() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    register_with_omp(&shared, &caller);
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Capability),
        Ok(Scope::Session(RegistrationId(1)))
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn rejects_unregistered_token() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    assert_eq!(
        scope(
            &shared,
            &caller,
            Some(B),
            Some("/dev/pts/3"),
            ScopeUse::Secret
        ),
        Err(ErrCode::UnknownToken)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn unknown_token_never_falls_back_to_tokenless() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    register_with_omp(&shared, &caller);
    assert_eq!(
        scope(
            &shared,
            &caller,
            Some(C),
            Some("/dev/pts/9"),
            ScopeUse::Capability
        ),
        Err(ErrCode::UnknownToken)
    );
    assert!(!lock_state(&shared.0).registry.is_agent_tty("/dev/pts/9"));
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_agent_tty_stays_refused_when_an_omp_is_available() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    register_with_omp(&shared, &caller);
    let tty = Some("/dev/pts/3");
    assert_eq!(
        scope(&shared, &caller, Some(A), tty, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(1)))
    );
    assert_eq!(
        scope(&shared, &caller, None, tty, ScopeUse::Capability),
        Err(ErrCode::AgentTty)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn an_unregistered_session_token_no_longer_resolves() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    assert!(matches!(
        dispatch_as(&shared, &caller, "UNREGISTER\tsession=ses_a"),
        Outcome::Ok
    ));
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Secret),
        Err(ErrCode::UnknownToken)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn replacing_a_session_revokes_its_displaced_token_grants_from_the_table() {
    use std::time::{Duration, Instant};
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    assert!(!lock_state(&shared.0).grants.is_empty());
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", B),
        Outcome::Ok
    ));
    assert!(
        lock_state(&shared.0).grants.is_empty(),
        "replacement retained the displaced grant"
    );
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Secret),
        Err(ErrCode::UnknownToken)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn re_registering_same_token_keeps_its_grants() {
    use std::time::{Duration, Instant};
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    install(&shared, A, Instant::now(), Duration::from_secs(90));
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    assert!(!lock_state(&shared.0).grants.is_empty());
    assert!(matches!(
        dispatch_as(&shared, &caller, &format!("GET\tkey=KEY\ttoken={A}")),
        Outcome::Grant(_)
    ));
    assert_eq!(
        lock_state(&shared.0).registry.watermark(),
        RegistrationId(1)
    );
}
