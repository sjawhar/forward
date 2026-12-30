use super::*;

struct SnapshotGate {
    shared: Shared,
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

static SNAPSHOT: Mutex<Option<SnapshotGate>> = Mutex::new(None);

pub(in crate::server) fn before_snapshot(shared: &Shared) {
    let gate = {
        let mut slot = SNAPSHOT.lock().unwrap();
        if !slot
            .as_ref()
            .is_some_and(|gate| Arc::ptr_eq(&gate.shared, shared))
        {
            return;
        }
        slot.take().unwrap()
    };
    let _ = gate.entered.send(());
    let _ = gate.release.recv_timeout(WAIT);
}

fn fill_writer(broker: &Broker) -> (UnixStream, UnixStream) {
    let (parked, server) = broker.send("GRANTS\n", "");
    confirm_backpressure(&parked, server);
    let (queued, server) = broker.send("GRANTS\n", "");
    drop(server);
    assert!(
        broker
            .fast("HELLO\tversion=4\n")
            .unwrap()
            .starts_with("OK\tversion=4 ")
    );
    (parked, queued)
}

#[test]
fn full_metadata_queue_rejects_before_snapshot() {
    let broker = Broker::start();
    let (parked, queued) = fill_writer(&broker);
    let (entered, observed) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    *SNAPSHOT.lock().unwrap() = Some(SnapshotGate {
        shared: Arc::clone(&broker.shared),
        entered,
        release: resume,
    });
    let refusal = broker.fast("GRANTS\n");
    let entered = observed.try_recv().is_ok();
    drop(release);
    drop(SNAPSHOT.lock().unwrap().take());
    assert!(!entered, "refused GRANTS entered the snapshot path");
    assert_eq!(
        refusal.unwrap(),
        "ERR\tINTERNAL\tmetadata writer capacity reached\n"
    );
    eprintln!("full metadata queue refused without reaching the snapshot gate");
    assert_full_listing(&read_reply(parked, WAIT).unwrap());
    assert_full_listing(&read_reply(queued, WAIT).unwrap());
}

#[test]
fn stopping_discards_the_queued_metadata_reply() {
    let broker = Broker::start();
    let (parked, queued) = fill_writer(&broker);
    broker.stop.store(true, Ordering::Relaxed);
    let started = Instant::now();
    while !lock_state(&broker.shared.0).stopping {
        assert!(started.elapsed() < PROMPT, "listener never committed stop");
        thread::yield_now();
    }
    assert_full_listing(&read_reply(parked, WAIT).unwrap());
    let response = read_reply(queued, WAIT).unwrap();
    assert!(
        response.is_empty(),
        "queued metadata started after stop: {} bytes",
        response.len()
    );
    eprintln!("active metadata finished and the queued listing closed without a reply");
}

#[test]
fn lock_completes_through_listener_while_the_writer_is_backpressured() {
    let broker = Broker::start();
    let (parked, server) = broker.send("GRANTS\n", "");
    confirm_backpressure(&parked, server);
    let start = Instant::now();
    let control = broker.fast("LOCK\n");
    assert!(
        control.as_deref().is_ok_and(|reply| reply == "OK\n") && start.elapsed() < PROMPT,
        "LOCK stalled behind the production metadata writer: {control:?}, {:?}",
        start.elapsed()
    );
    assert_full_listing(&read_reply(parked, WAIT).unwrap());
    assert_eq!(
        broker.fast("GRANTS\n").unwrap(),
        "OK\tlen=17\nno active grants\n"
    );
    eprintln!("real listener LOCK finished while the metadata writer was backpressured");
}
