use super::*;

#[test]
#[cfg_attr(miri, ignore)]
fn re_registering_a_live_token_keeps_the_root_it_was_pinned_to() {
    // A same-uid caller can read a session's token file -- that is an
    // accepted residual -- so REGISTER must never let it become the root of a
    // session that already holds grants. Were the root replaced here, the
    // ancestry check would then pass for that caller and hand it the grant
    // with no touch, defeating the containment FOREIGN_CALLER provides.
    let mut registry = Registry::default();
    let token = token(0xaa);
    registry
        .register(Registration {
            token,
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    // When: the same session and token are presented again.
    registry
        .register(Registration {
            token,
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    // Then: exactly one registration survives, so no second binding can
    // shadow it, and its root is the one the first REGISTER pinned.
    assert_eq!(registry.sessions.len(), 1);
    assert_eq!(
        registry
            .registration(&token)
            .map(|entry| entry.registration.session.clone()),
        Some("ses_a".to_owned())
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn refuses_a_token_already_bound_to_another_session() {
    // One token names exactly one session. Allowing a second binding would
    // make `resolve`'s lookup order-dependent, so a caller that read the
    // token file could register it under a name of its own and race to be
    // the entry that `find` returns.
    let mut registry = Registry::default();
    let token = token(0xaa);
    registry
        .register(Registration {
            token,
            session: "ses_a".to_owned(),
            root: crate::peer::current_for_test(),
        })
        .unwrap();

    let refused = registry.register(Registration {
        token,
        session: "ses_impostor".to_owned(),
        root: crate::peer::current_for_test(),
    });

    assert_eq!(refused.err(), Some(Refusal::TokenBoundElsewhere));
    assert_eq!(registry.sessions.len(), 1);
    assert_eq!(
        registry
            .registration(&token)
            .map(|entry| entry.registration.session.clone()),
        Some("ses_a".to_owned())
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn removing_an_older_row_keeps_a_name_that_already_points_to_its_replacement() {
    let mut registry = registered();
    let caller = crate::peer::current_for_test();
    let stamp = registry.watermark();
    let registration = Registration {
        token: token(0xbb),
        session: "ses_a".to_owned(),
        root: caller.clone(),
    };
    let checked = registry
        .snapshot_register(&registration, stamp)
        .unwrap()
        .map(|target| target.check(&caller));
    let (replacement, previous) = registry
        .prepare_register(registration, stamp, checked)
        .unwrap()
        .unwrap();
    assert_eq!(previous, Some(RegistrationId(1)));
    // Deliberately install first so removing the old row must preserve the
    // new row's name index.
    registry.insert(replacement);
    assert!(registry.remove(RegistrationId(1)).is_some());
    let checked = registry
        .snapshot_unregister("ses_a", registry.watermark())
        .unwrap()
        .map(|target| target.check(&caller));
    assert_eq!(
        registry
            .removable("ses_a", &caller, registry.watermark(), checked)
            .unwrap(),
        Some(RegistrationId(2)),
        "removing the old row erased the replacement's name"
    );
}
