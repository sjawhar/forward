use super::*;
use crate::peer::ChildPeer;

fn register_holder(shared: &Shared) -> ChildPeer {
    let holder = ChildPeer::spawn();
    assert!(matches!(
        register_as(shared, holder.identity(), "ses_a", A),
        Outcome::Ok
    ));
    holder
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_descendant_of_the_holder_may_re_register_the_session() {
    let (_dir, shared) = fixture();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    let child = ChildPeer::spawn();
    assert!(matches!(
        register_as(&shared, child.identity(), "ses_a", B),
        Outcome::Ok
    ));
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Secret),
        Err(ErrCode::UnknownToken)
    );
    assert_eq!(
        scope(&shared, child.identity(), Some(B), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(2)))
    );
    assert_eq!(
        scope(&shared, &caller, Some(B), None, ScopeUse::Secret),
        Err(ErrCode::ForeignCaller)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn refuses_a_register_that_would_displace_a_live_holder() {
    let (_dir, shared) = fixture();
    let holder = register_holder(&shared);
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", B),
        Outcome::Failed(ErrCode::ForeignCaller, _)
    ));
    assert_eq!(
        scope(&shared, holder.identity(), Some(A), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(1)))
    );
    assert_eq!(
        scope(&shared, &caller, Some(B), None, ScopeUse::Secret),
        Err(ErrCode::UnknownToken)
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn refuses_an_unregister_from_outside_the_holders_process_tree() {
    let (_dir, shared) = fixture();
    let holder = register_holder(&shared);
    let caller = current_for_test();
    let frame = "UNREGISTER\tsession=ses_a";
    assert!(matches!(
        dispatch_as(&shared, &caller, frame),
        Outcome::Failed(ErrCode::ForeignCaller, _)
    ));
    assert_eq!(
        scope(&shared, holder.identity(), Some(A), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(1)))
    );
    assert!(matches!(
        dispatch_as(&shared, holder.identity(), frame),
        Outcome::Ok
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn a_session_whose_holder_exited_can_be_claimed_again() {
    let (_dir, shared) = fixture();
    let mut holder = register_holder(&shared);
    holder.exit();
    assert_eq!(holder.identity().pid(), None);
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", B),
        Outcome::Ok
    ));
    assert_eq!(
        scope(&shared, &caller, Some(B), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(2)))
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn reclaiming_a_dead_session_needs_a_new_token_not_the_old_one() {
    let (_dir, shared) = fixture();
    let mut holder = register_holder(&shared);
    holder.exit();
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Secret),
        Err(ErrCode::ForeignCaller),
        "re-registering the dead session's current token changed its pinned root"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn known_tokens_cannot_move_or_shadow_either_sessions_registration() {
    let (_dir, shared) = fixture();
    let holder = register_holder(&shared);
    let caller = current_for_test();
    assert!(matches!(
        register_as(&shared, &caller, "ses_b", B),
        Outcome::Ok
    ));
    for (token, session) in [(A, "ses_b"), (B, "ses_a")] {
        assert!(matches!(
            register_as(&shared, &caller, session, token),
            Outcome::Failed(ErrCode::BadRequest, _)
        ));
    }
    assert!(matches!(
        register_as(&shared, &caller, "ses_a", A),
        Outcome::Ok
    ));
    assert_eq!(
        scope(&shared, &caller, Some(A), None, ScopeUse::Secret),
        Err(ErrCode::ForeignCaller)
    );
    assert_eq!(
        scope(&shared, holder.identity(), Some(A), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(1)))
    );
    assert_eq!(
        scope(&shared, &caller, Some(B), None, ScopeUse::Secret),
        Ok(Scope::Session(RegistrationId(2)))
    );
}
