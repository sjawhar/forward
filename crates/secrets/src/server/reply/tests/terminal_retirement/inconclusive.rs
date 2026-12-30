use super::*;

#[test]
fn late_missing_and_unavailable_checks_refuse_without_retiring_cached_grants() {
    for late in [true, false] {
        let (dir, shared) = fixture_store();
        let path = dir.path().join("terminal");
        // The terminal stays open; each arm injects the sample it tests.
        let _terminal = terminal_at(&path);
        let scope = scope(&shared, &path);
        let mut pool = LookupPool::start();
        let entered = testing::instrument(&mut pool);
        testing::set_timeout(&mut pool, Duration::from_secs(1));
        let injected = if late {
            CheckFailure::Missing
        } else {
            CheckFailure::Unavailable
        };
        let samples = testing::instrument_samples(&mut pool, Some(injected));
        let mut state = lock_state(&shared.0);
        state.reply_lookups = Some(pool.clone());
        let [grant, other] = OLD.map(|name| install(&mut state, &scope, name));
        let first = grant.id.clone();
        drop(state);
        thread::scope(|threads| {
            let shared = &shared;
            let waiter = threads.spawn(move || deliver_to_client(shared, Outcome::Grant(grant)));
            let held = entered.recv_timeout(WAIT).unwrap();
            if late {
                assert_denied(waiter.join().unwrap(), "a parked lookup supplied authority");
                held.release.send(()).unwrap();
            } else {
                held.release.send(()).unwrap();
                let sample = samples.recv_timeout(WAIT).unwrap();
                assert!(sample.timely && matches!(sample.result, Err(CheckFailure::Unavailable)));
                sample.release.send(()).unwrap();
                assert_denied(
                    waiter.join().unwrap(),
                    "an unavailable check supplied authority",
                );
            }
        });
        if late {
            let sample = samples.recv_timeout(WAIT).unwrap();
            assert!(!sample.timely && matches!(sample.result, Err(CheckFailure::Missing)));
            sample.release.send(()).unwrap();
        }
        testing::wait_until_idle(&pool);
        let mut state = lock_state(&shared.0);
        for (name, id) in OLD.into_iter().zip([&first, &other.id]) {
            assert!(
                state
                    .grants
                    .get(&scope, &SecretName::parse(name).unwrap(), Instant::now())
                    .is_some_and(|row| row.id.matches(id)),
                "an inconclusive lookup retired {name}"
            );
        }
        state.reply_lookups = Some(LookupPool::start());
        drop(state);
        assert_eq!(
            deliver_to_client(&shared, Outcome::Grant(other)).0,
            "OK\tlen=3\nold"
        );
    }
}
