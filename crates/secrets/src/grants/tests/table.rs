use std::time::Instant;

use super::*;

#[test]
fn grants_are_isolated_between_sessions() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    let scope_a = Scope::Session(RegistrationId(1));
    let scope_b = Scope::Session(RegistrationId(2));
    table.insert(
        scope_a.clone(),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );

    assert_eq!(
        table
            .lookup(&scope_a, &name("K"), now)
            .map(|(value, _, _)| value.as_slice()),
        Some(&b"v"[..])
    );
    assert!(
        table.lookup(&scope_b, &name("K"), now).is_none(),
        "sibling session inherited a grant"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn tty_grants_are_not_shared_between_terminal_instances_at_one_path() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    let (first, _first_pty) = crate::grants::test_scope("/dev/pts/3");
    let (second, _second_pty) = crate::grants::test_scope("/dev/pts/3");
    table.insert(
        first.clone(),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );

    assert_ne!(first, second);
    assert!(table.lookup(&second, &name("K"), now).is_none());
}

#[test]
#[cfg_attr(miri, ignore)]
fn the_sweep_drops_a_closed_terminals_grant_while_a_new_terminal_holds_its_path() {
    let (mut table, now) = (GrantTable::default(), Instant::now());
    // A symlink the test owns stands for the reused `/dev/pts/N`.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tty");
    let (scope, a) = crate::grants::test_scope(path.to_str().unwrap());
    table.insert(
        scope,
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );
    table.revoke_vanished_scopes();
    assert!(!table.is_empty(), "an open terminal lost its grant");

    let b = nix::pty::openpty(None, None).unwrap();
    std::os::unix::fs::symlink(nix::unistd::ttyname(&b.slave).unwrap(), &path).unwrap();
    drop(a);
    table.revoke_vanished_scopes();

    assert!(path.exists(), "the path must name a live terminal");
    assert!(table.is_empty());
}

#[test]
fn revoking_tokens_drops_their_grants() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    table.insert(
        Scope::Session(RegistrationId(1)),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );
    table.revoke_registrations(&[RegistrationId(1)]);
    assert!(table.is_empty());
}

#[test]
fn backstop_expires_old_grants_only() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    let old = now.checked_sub(Duration::from_hours(13)).unwrap();
    table.insert(
        Scope::Session(RegistrationId(1)),
        name("OLD"),
        secret("v"),
        old,
        origin("test"),
        Duration::from_hours(12),
    );
    table.insert(
        Scope::Session(RegistrationId(2)),
        name("NEW"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );

    let removed = table.revoke_expired(now);
    assert_eq!(removed, 1);
    assert!(
        table
            .lookup(&Scope::Session(RegistrationId(2)), &name("NEW"), now)
            .is_some()
    );
    assert!(
        table
            .lookup(&Scope::Session(RegistrationId(1)), &name("OLD"), now)
            .is_none()
    );
}

#[test]
fn lock_revokes_everything() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    table.insert(
        Scope::Session(RegistrationId(1)),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );
    table.revoke_all();
    assert!(table.is_empty());
}

#[test]
fn live_view_never_includes_secret_values() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    table.insert(
        Scope::Session(RegistrationId(1)),
        name("K"),
        secret("super-secret"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );
    assert_eq!(
        listed(&table, now),
        [("K".to_owned(), "session".to_owned(), 43_200)],
        "a grant's listing is its key, scope and seconds left, never its value"
    );
}
#[test]
fn a_shorter_ttl_expires_before_a_longer_one_inserted_at_the_same_time() {
    // Given: two grants inserted together with different requested lifetimes.
    let mut table = GrantTable::default();
    let now = Instant::now();
    table.insert(
        Scope::Session(RegistrationId(1)),
        name("SHORT"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_secs(30),
    );
    table.insert(
        Scope::Session(RegistrationId(2)),
        name("LONG"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_hours(12),
    );

    // When: time passes just beyond the shorter grant's own ttl.
    let later = now + Duration::from_secs(31);
    let removed = table.revoke_expired(later);

    // Then: only the grant that outlived its own recorded ttl is gone.
    assert_eq!(removed, 1);
    assert!(
        table
            .lookup(&Scope::Session(RegistrationId(1)), &name("SHORT"), later)
            .is_none()
    );
    assert!(
        table
            .lookup(&Scope::Session(RegistrationId(2)), &name("LONG"), later)
            .is_some()
    );
}

#[test]
fn remaining_secs_reports_the_live_grants_own_backstop() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    let scope = Scope::Session(RegistrationId(1));
    table.insert(
        scope.clone(),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_secs(100),
    );

    assert_eq!(
        table.remaining_secs(&scope, &name("K"), now + Duration::from_secs(40)),
        Some(60)
    );
}

#[test]
fn remaining_secs_is_none_for_a_missing_or_expired_grant() {
    let mut table = GrantTable::default();
    let now = Instant::now();
    let scope = Scope::Session(RegistrationId(1));
    assert_eq!(table.remaining_secs(&scope, &name("K"), now), None);

    table.insert(
        scope.clone(),
        name("K"),
        secret("v"),
        now,
        origin("test"),
        Duration::from_secs(10),
    );
    assert_eq!(
        table.remaining_secs(&scope, &name("K"), now + Duration::from_secs(11)),
        None
    );
}
