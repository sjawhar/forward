use super::*;

#[test]
fn the_next_waiting_key_runs_after_the_previous_key_retires() {
    one_worker_rotation(false);
}

#[test]
fn a_new_key_cannot_overtake_a_waiting_key_after_retirement() {
    one_worker_rotation(true);
}

fn one_worker_rotation(churn: bool) {
    let (root, shared) = fixture();
    // The first three keys sort before A. In the churn arm, the new key
    // sorts after the retired B and before the waiting C.
    let [
        (held0, _open0),
        (held1, _open1),
        (held2, _open2),
        (a, _open_a),
        (b, closed_b),
        (newcomer, _open_newcomer),
        (c, closed_c),
    ] = ["00", "01", "02", "A", "B", "BB", "C"].map(|name| terminal(&root.path().join(name)));
    let parked = [held0, held1, held2];
    // B and C are closed terminals; the others stay open.
    drop((closed_b, closed_c));
    let c_ids = {
        let mut state = lock_state(&shared.0);
        for scope in parked.iter().chain([&a]) {
            install(&mut state, scope, "KEY");
        }
        install(&mut state, &b, "KEY");
        let c_ids = [
            install(&mut state, &c, "KEY"),
            install(&mut state, &c, "EXTRA"),
        ];
        drop(state);
        c_ids
    };
    let (entered, calls) = mpsc::channel();
    let (tick, ticks) = mpsc::channel();
    let sweep = Arc::clone(&shared);
    let worker = thread::spawn(move || {
        prune_tokenless_with(
            &sweep,
            move |scope| gated_sample(&entered, scope),
            |pending| {
                let (resume, gate) = mpsc::channel();
                if tick.send((pending.clone(), resume)).is_ok() {
                    let _ = gate.recv_timeout(GUARD);
                } else {
                    lock_state(&sweep.0).stopping = true;
                }
            },
        );
    });

    let held = hold_three_workers(&ticks, &calls, &parked, &a);

    let b_tick = release_turn(
        &ticks,
        &calls,
        &b,
        "B must run with three other workers held",
    );
    {
        let mut state = lock_state(&shared.0);
        assert!(
            live_id(&state, &b, "KEY").is_none(),
            "B was not retired before the next snapshot"
        );
        for (key, id) in ["KEY", "EXTRA"].into_iter().zip(&c_ids) {
            assert!(live_id(&state, &c, key).is_some_and(|row| row.matches(id)));
        }
        if churn {
            install(&mut state, &newcomer, "KEY");
        }
        drop(state);
    }
    b_tick.send(()).unwrap();

    let c_tick = release_turn(
        &ticks,
        &calls,
        &c,
        if churn {
            "new key overtook C after B retired"
        } else {
            "retiring B sent the next admission back ahead of C"
        },
    );
    {
        let mut state = lock_state(&shared.0);
        for key in ["KEY", "EXTRA"] {
            assert!(
                live_id(&state, &c, key).is_none(),
                "C retained its {key} grant"
            );
        }
        if churn {
            state.grants.revoke_scope(&a);
        }
        drop(state);
    }
    if churn {
        c_tick.send(()).unwrap();
        let new_tick = release_turn(&ticks, &calls, &newcomer, "new key did not run after C");
        lock_state(&shared.0).stopping = true;
        new_tick.send(()).unwrap();
    } else {
        lock_state(&shared.0).stopping = true;
        c_tick.send(()).unwrap();
    }
    worker.join().unwrap();
    drop(held);
}

fn hold_three_workers(
    ticks: &mpsc::Receiver<Tick>,
    calls: &mpsc::Receiver<Sample>,
    parked: &[Scope; 3],
    a: &Scope,
) -> Vec<Sample> {
    let (pending, resume) = ticks.recv_timeout(GUARD).unwrap();
    assert_eq!(pending.len(), 4);
    let mut held = Vec::new();
    for _ in 0..4 {
        let (scope, release) = calls.recv_timeout(GUARD).unwrap();
        if &scope == a {
            release.send(()).unwrap();
        } else {
            held.push((scope, release));
        }
    }
    assert!(
        parked
            .iter()
            .all(|scope| held.iter().any(|(actual, _)| actual == scope))
    );
    assert_eq!(held.len(), 3);
    wait_for_three_reservations(&pending);
    resume.send(()).unwrap();
    held
}

fn release_turn(
    ticks: &mpsc::Receiver<Tick>,
    calls: &mpsc::Receiver<Sample>,
    expected: &Scope,
    failure: &str,
) -> mpsc::Sender<()> {
    let (pending, resume) = ticks.recv_timeout(GUARD).unwrap();
    assert_eq!(pending.len(), 4, "{failure}: no fourth reservation");
    let (scope, release) = calls.recv_timeout(GUARD).unwrap();
    assert_eq!(&scope, expected, "{failure}");
    release.send(()).unwrap();
    wait_for_three_reservations(&pending);
    assert!(
        calls.try_recv().is_err(),
        "more than one lookup started in a turn"
    );
    resume
}

fn wait_for_three_reservations(pending: &Reservations<ScopeKey, ()>) {
    let started = Instant::now();
    while pending.len() != 3 {
        assert!(
            started.elapsed() < GUARD,
            "a completed lookup retained the fourth reservation"
        );
        thread::sleep(Duration::from_millis(2));
    }
}
