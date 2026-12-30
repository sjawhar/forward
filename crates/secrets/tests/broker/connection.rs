use std::os::unix::net::UnixStream;
use std::time::Duration;

use secrets::proto::PROTOCOL_VERSION;

use super::Harness;

#[test]
fn hello_reports_protocol_version() {
    let harness = Harness::start(&[]);
    let (header, _) = harness.send(&format!("HELLO\tversion={PROTOCOL_VERSION}"));
    assert!(header.starts_with("OK"), "{header}");
    drop(harness);
}

#[test]
fn version_mismatch_is_rejected() {
    let harness = Harness::start(&[]);
    let (header, _) = harness.send("HELLO\tversion=999");
    assert!(header.contains("VERSION_MISMATCH"), "{header}");
    drop(harness);
}

#[test]
fn stalled_connections_are_bounded_and_do_not_block_requests() {
    let harness = Harness::start(&[]);
    let baseline_threads = std::fs::read_dir("/proc/self/task").unwrap().count();
    let mut stalled = Vec::new();
    for _ in 0..32 {
        stalled.push(UnixStream::connect(harness.socket()).unwrap());
    }
    std::thread::sleep(Duration::from_millis(100));

    let threads_after_pressure = std::fs::read_dir("/proc/self/task").unwrap().count();
    assert!(
        threads_after_pressure <= baseline_threads + 12,
        "stalled clients created unbounded handler threads: {baseline_threads} -> {threads_after_pressure}"
    );

    let (header, _) = harness.send(&format!("HELLO\tversion={PROTOCOL_VERSION}"));
    assert!(
        header.starts_with("OK"),
        "request was blocked by stalled clients: {header}"
    );
    drop(stalled);
    drop(harness);
}
