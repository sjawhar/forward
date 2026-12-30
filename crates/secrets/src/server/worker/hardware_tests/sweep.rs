use super::*;
use crate::grants::{RegistrationId, Scope};

#[test]
#[cfg_attr(miri, ignore)]
fn maintenance_expiry_leaves_the_live_worker_slot_until_child_cleanup() {
    let mut fixture = Fixture::start(Some(RUNNING), false, Duration::from_secs(2));
    // Enqueue without an approval waiter so only the maintenance sweep can expire it.
    let completion = {
        let mut state = lock_state(&fixture.shared.0);
        let id = state
            .queue
            .enqueue(
                Scope::Session(RegistrationId(1)),
                SecretName::parse("KEY").unwrap(),
                Instant::now(),
                None,
            )
            .unwrap();
        assert_eq!(id, REQUEST);
        state.queue.completion(id).unwrap()
    };
    fixture.shared.1.notify_all();
    enter_decrypt(&fixture);
    wait_for_file(&fixture.file("child-running"));
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    assert!(completion.lock().unwrap().is_none());

    fixture.start_maintenance();
    {
        let (state, _) = fixture
            .shared
            .1
            .wait_timeout_while(
                lock_state(&fixture.shared.0),
                Duration::from_secs(3),
                |state| state.queue.state_of(REQUEST) == Some(RequestState::Decrypting),
            )
            .unwrap();
        assert_eq!(state.queue.state_of(REQUEST), Some(RequestState::TimedOut));
        assert_eq!(
            state.queue.hardware_state(),
            (FIRST_OWNER, None),
            "maintenance sweep expiry released hardware before child cleanup"
        );
    }
    assert!(matches!(
        *completion.lock().unwrap(),
        Some(Err(ErrCode::Timeout))
    ));
    let started = Instant::now();
    fixture.release();
    let reaped = fixture.enter(Point::ChildReaped);
    assert_eq!(fixture.sample(), (FIRST_OWNER, None));
    fixture.release();
    fixture.enter(Point::AttemptFinished);
    assert_cleanup(fixture.sample(), started, reaped);
    fixture.release();
}
