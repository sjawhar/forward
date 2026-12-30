use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::*;
use crate::requests::{Queue, QueueLimits};
use crate::server::registration_tests::{command, fixture};

#[test]
fn terminal_request_without_completion_fails_instead_of_spinning_under_state() {
    let (_dir, shared) = fixture();
    lock_state(&shared.0).queue = Queue::new(QueueLimits {
        ttl: Duration::from_secs(1),
        cooldown: Duration::ZERO,
        max_pending_per_scope: 1,
    });
    let token = "aa".repeat(32);
    let register = format!("REGISTER\tsession=fixture\ttoken={token}\tpid=1");
    assert!(matches!(command(&shared, &register), Outcome::Ok));
    let (completed, outcome) = mpsc::channel();
    let waiter_shared = Arc::clone(&shared);
    let waiter = std::thread::spawn(move || {
        let outcome = command(&waiter_shared, &format!("REQUEST\tkey=KEY\ttoken={token}"));
        completed.send(outcome).unwrap();
    });
    let id = RequestId(1);
    let (mutex, wake) = &*shared;
    let (mut state, waiting) = wake
        .wait_timeout_while(lock_state(mutex), Duration::from_secs(1), |state| {
            state.queue.state_of(id).is_none()
        })
        .unwrap();
    assert!(!waiting.timed_out(), "the real waiter did not enqueue");
    let now = Instant::now();
    let generation = state.queue.mark_decrypting(id, now).unwrap();
    // The test-only transition deliberately leaves the completion cell empty.
    assert!(state.queue.complete(id, generation, now));
    drop(state);
    let outcome = outcome
        .recv_timeout(Duration::from_secs(2))
        .expect("terminal waiter spun instead of returning INTERNAL");
    assert!(matches!(outcome, Outcome::Failed(ErrCode::Internal, _)));
    waiter.join().unwrap();
    assert!(mutex.try_lock().is_ok());
}
