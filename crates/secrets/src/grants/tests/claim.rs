use super::*;

#[test]
#[cfg_attr(miri, ignore)]
fn a_first_register_for_a_session_nobody_holds_succeeds() {
    // Every session starts this way, so the displacement rule must not stand
    // in front of an identifier no live process holds.
    let mut registry = Registry::default();

    let displaced = registry
        .register(Registration {
            token: token(0xaa),
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    assert!(displaced.is_empty());
    assert_eq!(registry.sessions.len(), 1);
}

#[test]
#[cfg_attr(miri, ignore)]
fn the_holder_may_re_register_its_own_session_with_a_new_token() {
    // omp's recovery path: the daemon restarted, so the harness mints a fresh
    // token and registers the same session identifier again from the same
    // process. Refusing that would strand every session on a daemon restart.
    let mut registry = Registry::default();
    registry
        .register(Registration {
            token: token(0xaa),
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    let displaced = registry
        .register(Registration {
            token: token(0xbb),
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    assert_eq!(displaced, vec![RegistrationId(1)]);
    assert_eq!(
        registry
            .registration(&token(0xbb))
            .map(|entry| entry.registration.session.clone()),
        Some("ses_a".to_owned())
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn the_holder_may_unregister_its_own_session() {
    let mut registry = Registry::default();
    registry
        .register(Registration {
            token: token(0xaa),
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    let revoked = registry
        .unregister("ses_a", &crate::peer::current_for_test())
        .unwrap();

    assert_eq!(revoked, vec![RegistrationId(1)]);
    assert!(registry.sessions.is_empty());
}

#[test]
#[cfg_attr(miri, ignore)]
fn unregistering_a_session_nobody_holds_stays_a_success() {
    // A harness shutting down after the daemon restarted has nothing to
    // remove, and must not be handed an error for work already done.
    let mut registry = Registry::default();

    let revoked = registry
        .unregister("ses_gone", &crate::peer::current_for_test())
        .unwrap();

    assert!(revoked.is_empty());
}
