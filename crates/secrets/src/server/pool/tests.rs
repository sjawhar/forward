use std::time::Duration;

use super::*;

#[test]
fn rejected_work_releases_only_its_reservation() {
    let pending = Reservations::new(3);
    let new = |key| match pending.reserve(key, || key) {
        Admission::New(reservation) => reservation,
        _ => panic!("expected a new reservation for {key}"),
    };
    let (entered, arrived) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let work = spawn(1, 1, |work: Box<dyn FnOnce() + Send>| work());
    let running = new(1);
    assert!(
        work.try_submit(Box::new(move || {
            entered.send(()).unwrap();
            let _ = resume.recv_timeout(Duration::from_secs(5));
            drop(running);
        }))
        .is_ok()
    );
    arrived.recv_timeout(Duration::from_secs(5)).unwrap();
    let queued = new(2);
    assert!(work.try_submit(Box::new(move || drop(queued))).is_ok());
    let reject = new(3);
    let Err(TrySendError::Full(rejected)) = work.try_submit(Box::new(move || drop(reject))) else {
        panic!("a blocked worker and one waiting item must fill the channel");
    };
    assert_eq!(pending.len(), 3);
    drop(rejected);
    assert_eq!(pending.len(), 2);
    for key in [1, 2] {
        let Admission::Pending(value) = pending.reserve(key, || panic!("overwrote a live key"))
        else {
            panic!("rejection freed unaffected key {key}");
        };
        assert_eq!(*value, key);
    }
    let disconnected = spawn(0, 1, |_: Reservation<_, _>| {});
    let Err(TrySendError::Disconnected(rejected)) = disconnected.try_submit(new(3)) else {
        panic!("a pool without a receiver accepted work");
    };
    drop(rejected);
    drop(new(3));
    assert_eq!(pending.len(), 2);
    release.send(()).unwrap();
}
