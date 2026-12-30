use std::sync::{Mutex, mpsc};
use std::time::Instant;

use zeroize::Zeroizing;

use super::*;
use crate::server::approval::Access;
use crate::server::reply::{self, MintReply, mint_failure};

#[test]
fn receipt_capacity_is_not_reported_as_an_entropy_failure() {
    let error = std::io::Error::from(std::io::ErrorKind::WouldBlock);

    assert!(matches!(mint_failure(&error), (ErrCode::TooManyPending, _)));
}

#[test]
fn receipt_entropy_failure_is_internal() {
    let error = std::io::Error::from(std::io::ErrorKind::NotFound);

    assert!(matches!(mint_failure(&error), (ErrCode::Internal, _)));
}

#[test]
#[cfg_attr(miri, ignore)]
fn receipt_outcome_debug_is_redacted() {
    let (candidate, wire) = crate::receipts::ReceiptCandidate::generate().unwrap();
    let receipt = Outcome::Mint(MintReply {
        candidate,
        wire,
        cap: crate::capability::Capability::parse("browser").unwrap(),
        origin: None,
        lock_epoch: 0,
    });
    assert_eq!(format!("{receipt:?}"), "Mint(<redacted>)");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "this lock-race regression needs one complete broker state fixture"
)]
fn lock_between_authorization_and_mint_clears_capability_grants_and_refuses_the_receipt() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Condvar};
    use std::time::Duration;

    use crate::grants::{Registration, SessionToken};
    use crate::store::HumanSource;

    let directory = tempfile::tempdir();
    assert!(directory.is_ok());
    let Some(directory) = directory.ok() else {
        return;
    };
    let human_dir = directory.path().join("human");
    assert!(std::fs::create_dir(&human_dir).is_ok());
    assert!(std::fs::write(human_dir.join("CAP_BROWSER.env"), b"ciphertext").is_ok());
    let sops = directory.path().join("fake-sops");
    assert!(std::fs::write(&sops, "#!/bin/sh\nprintf 'CAP_BROWSER=value\\n'\n").is_ok());
    assert!(std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o700)).is_ok());
    let config = crate::Config {
        socket_path: directory.path().join("secretsd.sock"),
        human_sources: vec![HumanSource {
            label: "test".to_owned(),
            dir: human_dir,
        }],
        sops_bin: sops,
        pcsc_socket: None,
        yubikey_probe_argv: Vec::new(),
        yubikey_probe_timeout: Duration::from_secs(2),
        touch_policy: crate::TouchPolicy::Cached,
        max_grant: Duration::from_secs(1),
        max_requested_grant: Duration::from_secs(1),
        cooldown: Duration::ZERO,
        request_ttl: Duration::from_secs(1),
        max_pending_per_scope: 1,
    };
    let state = super::super::State::new(config);
    assert!(state.is_ok());
    let Some(state) = state.ok() else {
        return;
    };
    let shared = Arc::new((Mutex::new(state), Condvar::new()));
    let caller = crate::peer::current_for_test();
    let token_hex = "aa".repeat(32);
    let token = SessionToken::parse_hex(&token_hex);
    assert!(token.is_ok());
    let Some(token) = token.ok() else {
        return;
    };
    let registered = super::super::lock_state(&shared.0)
        .registry
        .register(Registration {
            token,
            session: "session".to_owned(),
            root: caller.clone(),
        });
    assert!(registered.is_ok());
    let cap = crate::capability::Capability::parse("browser");
    assert!(cap.is_ok());
    let Some(cap) = cap.ok() else {
        return;
    };
    let access = Access {
        key: cap.key_name(),
        token_hex: Some(Zeroizing::new(token_hex)),
        tty: None,
        requested_ttl: None,
    };
    super::super::lock_state(&shared.0)
        .capability_grants
        .insert(cap.clone(), Instant::now() + Duration::from_secs(1));
    let epoch_before = super::super::lock_state(&shared.0).lock_epoch;
    super::super::worker::start(&shared);
    let stamp = super::super::lock_state(&shared.0).registry.watermark();
    let decision = dispatch_access(&shared, &access, GrantAction::Authorize, &caller, stamp);
    assert!(decision.request_id.is_some());
    assert!(matches!(&decision.outcome, Outcome::Grant(_)));
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (resume_tx, resume_rx) = mpsc::sync_channel(0);
    let mut pause = mint_pause()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(pause.is_none());
    *pause = Some(MintPause {
        entered: entered_tx,
        resume: resume_rx,
    });
    drop(pause);
    let authorizer = std::thread::spawn(move || finish_authorization(cap, epoch_before, decision));
    assert!(entered_rx.recv_timeout(Duration::from_secs(1)).is_ok());
    lock(&shared);
    assert_eq!(
        super::super::lock_state(&shared.0).capability_grants.len(),
        0
    );
    let _ = resume_tx.send(());
    let result = authorizer.join();
    assert!(result.is_ok());
    let Ok(decision) = result else {
        return;
    };
    let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
    let (code, bytes, sent) = reply::deliver(&server, &shared, decision.outcome, |_, _| {});
    assert_eq!(code, "DENIED");
    assert!(bytes.is_none() && sent.is_ok());
    drop(server);
    let mut response = String::new();
    std::io::Read::read_to_string(&mut client, &mut response).unwrap();
    assert!(response.starts_with("ERR\tDENIED\t"));
}

fn omp_with_wrong_start(
    caller: &crate::peer::PeerIdentity,
) -> Option<containment::omp::OmpProcess> {
    Some(containment::omp::OmpProcess::new(
        u32::try_from(caller.pid()?).ok()?,
        u64::MAX,
    ))
}

#[test]
#[cfg_attr(miri, ignore)]
fn omp_scope_wrong_start_denies_after_one_successful_decrypt_without_a_receipt() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Condvar};
    use std::time::Duration;

    use crate::grants::Registry;
    use crate::store::HumanSource;

    let directory = tempfile::tempdir().unwrap();
    let human_dir = directory.path().join("human");
    std::fs::create_dir(&human_dir).unwrap();
    std::fs::write(human_dir.join("CAP_BROWSER.env"), b"ciphertext").unwrap();
    let sops = directory.path().join("fake-sops");
    std::fs::write(
        &sops,
        "#!/bin/sh\nprintf 'run\\n' >> \"${0}.calls\"\nprintf 'CAP_BROWSER=value\\n'\n",
    )
    .unwrap();
    std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = crate::Config {
        socket_path: directory.path().join("secretsd.sock"),
        human_sources: vec![HumanSource {
            label: "test".to_owned(),
            dir: human_dir,
        }],
        sops_bin: sops.clone(),
        pcsc_socket: None,
        yubikey_probe_argv: Vec::new(),
        yubikey_probe_timeout: Duration::from_secs(2),
        touch_policy: crate::TouchPolicy::Cached,
        max_grant: Duration::from_secs(1),
        max_requested_grant: Duration::from_secs(1),
        cooldown: Duration::ZERO,
        request_ttl: Duration::from_secs(1),
        max_pending_per_scope: 1,
    };
    let mut state = super::super::State::new(config).unwrap();
    state.registry = Registry::new_with_omp_locator("test-boot".to_owned(), omp_with_wrong_start);
    let shared = Arc::new((Mutex::new(state), Condvar::new()));
    let caller = crate::peer::ChildPeer::spawn();
    super::super::worker::start(&shared);

    let decision = authorize(
        &shared,
        "browser",
        None,
        None,
        caller.identity(),
        RegistrationId::default(),
    );

    assert!(matches!(
        &decision.outcome,
        Outcome::Failed(ErrCode::Denied, _)
    ));
    assert!(!matches!(&decision.outcome, Outcome::Mint(_)));
    assert_eq!(
        std::fs::read_to_string(format!("{}.calls", sops.display()))
            .unwrap_or_default()
            .lines()
            .count(),
        1
    );
}

mod retry_omp_scope;
