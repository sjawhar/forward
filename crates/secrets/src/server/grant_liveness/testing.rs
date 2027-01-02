use std::cell::RefCell;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use super::{CheckFailure, LookupPool, Scope};
use crate::server::{Shared, lock_state};

pub(super) const GATE_TIMEOUT: Duration = Duration::from_secs(12);

pub(in crate::server) struct LookupCall {
    pub(in crate::server) scope: Scope,
    pub(in crate::server) release: Sender<()>,
}

pub(in crate::server) fn instrument(pool: &mut LookupPool) -> Receiver<LookupCall> {
    let (calls, observed) = mpsc::channel();
    pool.calls = Some(calls);
    pool.timeout = GATE_TIMEOUT;
    observed
}

pub(super) fn before_sample(calls: Option<&Sender<LookupCall>>, scope: &Scope) {
    if let Some(calls) = calls {
        let (release, resume) = mpsc::channel();
        if calls
            .send(LookupCall {
                scope: scope.clone(),
                release,
            })
            .is_ok()
        {
            let _ = resume.recv_timeout(GATE_TIMEOUT);
        }
    }
}

/// The scope the daemon resolves for `tty` while it names a terminal.
/// Spellings of one live terminal share its pin.
pub(in crate::server) fn resolve(shared: &Shared, tty: &str) -> Scope {
    let terminals = lock_state(&shared.0)
        .registry
        .tokenless_terminal(tty)
        .unwrap();
    terminals.resolve(tty).unwrap()
}

pub(in crate::server) struct SampleCall {
    pub(in crate::server) result: Result<(), CheckFailure>,
    pub(in crate::server) timely: bool,
    pub(in crate::server) release: Sender<()>,
}

#[derive(Clone, Debug)]
pub(super) struct SampleGate {
    sampled: Sender<SampleCall>,
    pub(super) failure: Option<CheckFailure>,
}

pub(in crate::server) fn instrument_samples(
    pool: &mut LookupPool,
    failure: Option<CheckFailure>,
) -> Receiver<SampleCall> {
    let (sampled, observed) = mpsc::channel();
    pool.samples = Some(SampleGate { sampled, failure });
    observed
}

pub(super) fn after_sample(
    gate: Option<&SampleGate>,
    result: Result<(), CheckFailure>,
    timely: bool,
) {
    if let Some(gate) = gate {
        let (release, resume) = mpsc::channel();
        if gate
            .sampled
            .send(SampleCall {
                result,
                timely,
                release,
            })
            .is_ok()
        {
            let _ = resume.recv_timeout(GATE_TIMEOUT);
        }
    }
}

pub(in crate::server) fn set_timeout(pool: &mut LookupPool, timeout: Duration) {
    pool.timeout = timeout;
}

pub(in crate::server) fn wait_until_idle(pool: &LookupPool) {
    let started = std::time::Instant::now();
    while pool.pending.len() != 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "physical lookup did not finish"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

type ReserveObserver = Box<dyn FnOnce(bool)>;
thread_local! {
    static RESERVED: RefCell<Option<ReserveObserver>> = const { RefCell::new(None) };
}

pub(in crate::server) fn on_reserved(observer: impl FnOnce(bool) + 'static) {
    RESERVED.with(|slot| *slot.borrow_mut() = Some(Box::new(observer)));
}

pub(super) fn reserved(accepted: bool) {
    if let Some(observe) = RESERVED.with(|slot| slot.borrow_mut().take()) {
        observe(accepted);
    }
}

#[test]
fn an_expired_caller_does_not_release_a_parked_physical_observation() {
    use std::time::Instant;

    let (dir, shared) = crate::server::registration_tests::fixture();
    let terminal = dir.path().join("terminal");
    let (scope, _pty) = crate::grants::test_scope(terminal.to_str().unwrap());
    let mut pool = LookupPool::start();
    let calls = instrument(&mut pool);
    let wait = Duration::from_secs(4);
    std::thread::scope(|threads| {
        let key = &scope;
        let pool = &pool;
        let shared = &shared;
        let waiter = threads.spawn(move || {
            let deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
            pool.check(shared, key, deadline, || true)
        });
        let held = calls.recv_timeout(wait).unwrap();
        assert_eq!(held.scope, scope);
        assert!(matches!(
            waiter.join().unwrap(),
            Err(super::CheckFailure::Unavailable)
        ));
        let key = super::ScopeKey::of(&scope).unwrap();
        assert!(matches!(
            pool.pending.reserve(key, || panic!(
                "expired caller released its physical reservation"
            )),
            super::Admission::Pending(_)
        ));
        held.release.send(()).unwrap();
        let deadline = Instant::now().checked_add(wait).unwrap();
        while pool.pending.len() != 0 {
            assert!(
                Instant::now() < deadline,
                "finished observation retained its reservation"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let next = threads.spawn(|| {
            let deadline = Instant::now().checked_add(wait).unwrap();
            pool.check(shared, &scope, deadline, || true)
        });
        calls.recv_timeout(wait).unwrap().release.send(()).unwrap();
        assert!(next.join().unwrap().is_ok());
    });
}
