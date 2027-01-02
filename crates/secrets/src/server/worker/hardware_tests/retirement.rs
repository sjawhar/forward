use super::fixture::{TOKEN, request_for};
use super::*;
use crate::grants::RegistrationId;
use crate::peer::{ChildPeer, PeerIdentity, current_for_test};

const REPLACEMENT: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const DECRYPT: &str = r#"#!/bin/sh
touch "$(dirname "$0")/sops-ran"
printf 'KEY=fixture\n'
"#;
const BARRIER_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug)]
enum Retirement {
    Unregister,
    Displacement,
    Reap,
}

impl Retirement {
    fn fixture(self) -> (Fixture, PeerIdentity, Option<ChildPeer>) {
        let holder = matches!(self, Self::Reap).then(ChildPeer::spawn);
        let caller = holder
            .as_ref()
            .map_or_else(current_for_test, |child| child.identity().clone());
        let fixture = Fixture::start_for(Some(DECRYPT), false, TTL, &caller);
        (fixture, caller, holder)
    }

    fn apply(self, shared: &Shared, holder: Option<ChildPeer>) {
        let token = match self {
            Self::Unregister => {
                assert!(matches!(
                    command(shared, "UNREGISTER\tsession=hardware"),
                    Outcome::Ok
                ));
                TOKEN
            }
            Self::Displacement => REPLACEMENT,
            Self::Reap => {
                holder.unwrap().exit();
                crate::server::maintenance::reap(shared);
                TOKEN
            }
        };
        assert!(matches!(
            command(
                shared,
                &format!("REGISTER\tsession=hardware\ttoken={token}\tpid=1")
            ),
            Outcome::Ok
        ));
        let state = lock_state(&shared.0);
        assert!(
            state.registry.by_id(RegistrationId(1)).is_none(),
            "{self:?}"
        );
        assert!(
            state.registry.by_id(RegistrationId(2)).is_some(),
            "{self:?}"
        );
        drop(state);
    }
}

fn at_enqueue(retirement: Retirement) {
    let (fixture, caller, holder) = retirement.fixture();
    let (located, entered) = mpsc::sync_channel(1);
    let (resume, released) = mpsc::sync_channel(1);
    let shared = Arc::clone(&fixture.shared);
    let pending = thread::spawn(move || {
        observation::install(move |point| {
            assert_eq!(point, Point::StoreLocated);
            located.send(()).unwrap();
            released.recv_timeout(BARRIER_TIMEOUT).unwrap();
        });
        request_for(&shared, &caller)
    });
    entered.recv_timeout(BARRIER_TIMEOUT).unwrap();
    retirement.apply(&fixture.shared, holder);
    resume.send(()).unwrap();
    let outcome = pending.join().unwrap();
    assert_eq!(
        lock_state(&fixture.shared.0).queue.state_of(REQUEST),
        None,
        "{retirement:?}: the request entered the queue after retirement"
    );
    let Outcome::Failed(code, _) = outcome else {
        panic!("{retirement:?}: retired request succeeded")
    };
    assert_eq!(
        code,
        ErrCode::Denied,
        "{retirement:?}: retired request was not denied"
    );
    assert_eq!(fixture.sample(), (None, None));
    assert!(!fixture.file("sops-ran").exists());
}

fn at_launch(retirement: Retirement) {
    let (fixture, caller, holder) = retirement.fixture();
    let pending = fixture.request_for(caller);
    fixture.pass(Point::CiphertextOpened);
    fixture.enter(Point::BeforePermit);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    retirement.apply(&fixture.shared, holder);
    assert!(matches!(
        pending.join().unwrap(),
        Outcome::Failed(ErrCode::Denied, _)
    ));
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    fixture.release();
    fixture.pass(Point::Refused);
    fixture.enter(Point::AttemptFinished);
    assert_eq!(fixture.sample(), (None, None));
    assert!(!fixture.file("sops-ran").exists());
    fixture.release();
}

#[test]
#[cfg_attr(miri, ignore)]
fn unregister_between_lookup_and_enqueue_denies() {
    at_enqueue(Retirement::Unregister);
}

#[test]
#[cfg_attr(miri, ignore)]
fn displacement_between_lookup_and_enqueue_denies() {
    at_enqueue(Retirement::Displacement);
}

#[test]
#[cfg_attr(miri, ignore)]
fn reap_between_lookup_and_enqueue_denies() {
    at_enqueue(Retirement::Reap);
}

#[test]
#[cfg_attr(miri, ignore)]
fn unregister_at_the_final_launch_permit_prevents_spawn() {
    at_launch(Retirement::Unregister);
}

#[test]
#[cfg_attr(miri, ignore)]
fn displacement_at_the_final_launch_permit_prevents_spawn() {
    at_launch(Retirement::Displacement);
}

#[test]
#[cfg_attr(miri, ignore)]
fn reap_at_the_final_launch_permit_prevents_spawn() {
    at_launch(Retirement::Reap);
}
