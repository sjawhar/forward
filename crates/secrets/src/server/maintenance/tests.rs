use super::*;
use crate::grants::{Registration, SessionToken};
use crate::peer::ChildPeer;
use crate::server::dispatch::Outcome;
use crate::server::registration_tests::{command, fixture};

const LIVE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const UNREAPED: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

#[test]
fn reap_removes_a_reaped_holder_and_keeps_an_unreaped_one() {
    let (_dir, shared) = fixture();
    let mut dead = ChildPeer::spawn();
    let mut unreaped = ChildPeer::spawn();
    {
        let mut state = lock_state(&shared.0);
        for (token, session, root) in [
            (DEAD, "dead", dead.identity().clone()),
            (UNREAPED, "unreaped", unreaped.identity().clone()),
        ] {
            state
                .registry
                .register(Registration {
                    token: SessionToken::parse_hex(token).unwrap(),
                    session: session.to_owned(),
                    root,
                })
                .unwrap();
        }
    }
    dead.exit();
    unreaped.zombify();
    assert_eq!(dead.identity().liveness(), Liveness::Exited);
    assert!(matches!(
        unreaped.identity().liveness(),
        Liveness::Running(_)
    ));
    reap(&shared);
    let state = lock_state(&shared.0);
    assert!(state.registry.by_id(RegistrationId(1)).is_none());
    assert!(state.registry.by_id(RegistrationId(2)).is_some());
    drop(state);
}

#[test]
fn stale_reap_snapshot_cannot_remove_the_replacement() {
    let (_dir, shared) = fixture();
    let mut holder = ChildPeer::spawn();
    lock_state(&shared.0)
        .registry
        .register(Registration {
            token: SessionToken::parse_hex(LIVE).unwrap(),
            session: "fixture".to_owned(),
            root: holder.identity().clone(),
        })
        .unwrap();
    holder.exit();
    reap_with(&shared, |root| {
        assert_eq!(root.liveness(), Liveness::Exited);
        assert!(matches!(
            command(&shared, "UNREGISTER\tsession=fixture"),
            Outcome::Ok
        ));
        assert!(matches!(
            command(
                &shared,
                &format!("REGISTER\tsession=fixture\ttoken={LIVE}\tpid=1")
            ),
            Outcome::Ok
        ));
        Liveness::Exited
    });
    let state = lock_state(&shared.0);
    assert!(state.registry.by_id(RegistrationId(1)).is_none());
    assert!(state.registry.by_id(RegistrationId(2)).is_some());
    drop(state);
}
