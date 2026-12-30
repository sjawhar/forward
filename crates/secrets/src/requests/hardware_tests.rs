use std::time::{Duration, Instant};

use super::*;
use crate::grants::{RegistrationId, Scope};
use crate::proto::ErrCode;
use crate::secret::SecretName;

#[test]
fn cancellation_keeps_exact_attempt_owner_and_starts_cooldown_at_cleanup() {
    for path in ["deny", "lock", "waiter", "sweep", "retire"] {
        let start = Instant::now();
        let ttl = Duration::from_secs(10);
        let cooldown = Duration::from_secs(2);
        let mut queue = Queue::new(QueueLimits {
            ttl,
            cooldown,
            max_pending_per_scope: 2,
        });
        let id = queue
            .enqueue(
                Scope::Session(RegistrationId(1)),
                SecretName::parse("KEY").unwrap(),
                start,
                None,
            )
            .unwrap();
        let generation = queue.mark_decrypting(id, start).unwrap();
        let completion = queue.completion(id).unwrap();
        let owner = Some((id, generation));
        assert_eq!(queue.hardware_state(), (owner, None));
        let cancel_time = start + ttl;
        let expected = match path {
            "deny" => {
                assert!(queue.deny(id));
                ErrCode::Denied
            }
            "lock" => {
                queue.deny_attempted();
                ErrCode::Denied
            }
            "waiter" => {
                assert!(queue.timeout(id, cancel_time));
                ErrCode::Timeout
            }
            "sweep" => {
                assert_eq!(queue.sweep_timeouts(cancel_time), vec![id]);
                ErrCode::Timeout
            }
            _ => {
                queue.retire(&[RegistrationId(1)]);
                ErrCode::Denied
            }
        };
        assert!(matches!(*completion.lock().unwrap(), Some(Err(code)) if code == expected));
        assert_eq!(queue.hardware_state(), (owner, None));
        assert!(!queue.release_hardware(id, generation + 1, Some(cancel_time)));
        assert_eq!(queue.hardware_state(), (owner, None));
        let next = queue
            .enqueue(
                Scope::Session(RegistrationId(2)),
                SecretName::parse("KEY").unwrap(),
                cancel_time,
                None,
            )
            .unwrap();
        let cleanup = cancel_time + Duration::from_secs(1);
        assert!(queue.release_hardware(id, generation, Some(cleanup)));
        assert_eq!(queue.hardware_state(), (None, Some(cleanup)));
        assert!(queue.next_ready(cancel_time + cooldown).is_none());
        assert_eq!(queue.next_ready(cleanup + cooldown), Some(next));
        let next_generation = queue.mark_decrypting(next, cleanup + cooldown).unwrap();
        assert!(queue.release_hardware(next, next_generation, None));
        assert_eq!(queue.hardware_state(), (None, Some(cleanup)));
    }
}
