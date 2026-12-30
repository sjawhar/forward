use std::time::Duration;

use super::effective_grant_ttl;

fn max_grant() -> Duration {
    Duration::from_hours(12)
}

fn max_requested_grant() -> Duration {
    Duration::from_hours(24)
}

#[test]
fn omitted_ttl_keeps_todays_default_backstop() {
    assert_eq!(
        effective_grant_ttl(None, max_grant(), max_requested_grant()),
        max_grant()
    );
}

#[test]
fn a_requested_ttl_under_the_ceiling_is_honored_exactly() {
    assert_eq!(
        effective_grant_ttl(Some(3_600), max_grant(), max_requested_grant()),
        Duration::from_secs(3_600)
    );
}

#[test]
fn a_requested_ttl_at_the_ceiling_is_honored_exactly() {
    assert_eq!(
        effective_grant_ttl(
            Some(max_requested_grant().as_secs()),
            max_grant(),
            max_requested_grant()
        ),
        max_requested_grant()
    );
}

#[test]
fn a_requested_ttl_over_the_ceiling_is_clamped_to_it() {
    assert_eq!(
        effective_grant_ttl(Some(999_999_999), max_grant(), max_requested_grant()),
        max_requested_grant()
    );
}

#[test]
fn a_requested_ttl_can_undercut_the_default_backstop() {
    // A shorter --ttl is always honored: the ceiling only ever bounds
    // from above, never forces a grant to live as long as the default.
    assert_eq!(
        effective_grant_ttl(Some(45), max_grant(), max_requested_grant()),
        Duration::from_secs(45)
    );
}
