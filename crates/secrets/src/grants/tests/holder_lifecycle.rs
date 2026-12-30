use super::*;

#[test]
#[cfg_attr(miri, ignore)]
fn a_holder_that_has_exited_but_is_unreaped_still_holds_its_session() {
    // "Gone" means the kernel says so. A zombie still has a pid, and the
    // daemon cannot tell a pid it can still read from one whose owner is
    // mid-teardown, so the session stays held until the holder is reaped.
    // Releasing on anything softer would mean releasing on a read that merely
    // failed -- the fail-open this whole check exists to remove.
    let mut registry = Registry::default();
    let mut holder = held_by_a_stranger(&mut registry, "ses_a", token(0xaa));
    holder.zombify();
    assert!(holder.identity().pid().is_some());
    assert_ne!(holder.identity().liveness(), crate::peer::Liveness::Exited);

    let refused = registry.register(Registration {
        token: token(0xbb),
        session: "ses_a".to_owned(),
        root: crate::peer::current_for_test(),
    });

    assert!(matches!(refused.err(), Some(Refusal::ForeignClaim { .. })));

    assert!(matches!(
        registry
            .unregister("ses_a", &crate::peer::current_for_test())
            .err(),
        Some(Refusal::ForeignClaim { .. })
    ));
    assert!(registry.registration(&token(0xaa)).is_some());
}

#[test]
#[cfg_attr(miri, ignore)]
fn an_unreadable_holder_does_not_release_its_registration() {
    // No Pid field is an unknown identity, not positive evidence of death.
    let root =
        crate::peer::PeerIdentity::from_owned_fd(std::fs::File::open("/dev/null").unwrap().into());
    let mut registry = Registry::default();
    registry
        .register(Registration {
            token: token(0xaa),
            session: "ses_a".to_owned(),
            root,
        })
        .unwrap();
    let refusal = Some(Refusal::ForeignClaim { holder_pid: None });
    let caller = crate::peer::current_for_test();

    assert_eq!(
        registry
            .register(Registration {
                token: token(0xbb),
                session: "ses_a".to_owned(),
                root: caller.clone(),
            })
            .err(),
        refusal
    );
    assert_eq!(registry.unregister("ses_a", &caller).err(), refusal);
    assert_eq!(registry.sessions.len(), 1);
    assert!(registry.registration(&token(0xaa)).is_some());
    assert!(registry.registration(&token(0xbb)).is_none());
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_live_descendant_may_unregister_but_a_reaped_caller_cannot() {
    let mut registry = registered();
    let mut caller = ChildPeer::spawn();
    caller.exit();

    assert!(matches!(
        registry.unregister("ses_a", caller.identity()).err(),
        Some(Refusal::ForeignClaim { .. })
    ));
    assert!(registry.registration(&token(0xaa)).is_some());

    let live_caller = ChildPeer::spawn();
    assert_eq!(
        registry
            .unregister("ses_a", live_caller.identity())
            .unwrap(),
        vec![RegistrationId(1)]
    );
    assert!(registry.sessions.is_empty());
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_reaped_holder_can_be_unregistered_by_an_unrelated_caller() {
    let mut registry = Registry::default();
    let mut holder = held_by_a_stranger(&mut registry, "ses_a", token(0xaa));
    holder.exit();

    assert_eq!(
        registry
            .unregister("ses_a", &crate::peer::current_for_test())
            .unwrap(),
        vec![RegistrationId(1)]
    );
    assert!(registry.sessions.is_empty());
}
