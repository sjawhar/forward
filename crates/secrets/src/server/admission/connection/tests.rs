use std::sync::mpsc::sync_channel;
use std::time::Duration;

use super::*;
use crate::server::registration_tests::{A, OLD, fixture, register};

#[test]
fn the_accept4_and_watermark_share_the_authority_lock() {
    let (dir, shared) = fixture();
    let path = dir.path().join("listener");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    register(&shared, A, OLD);
    let _client = UnixStream::connect(&path).unwrap();
    std::thread::scope(|scope| {
        let (accepted, kernel_accept) = sync_channel(1);
        let (release, can_stamp) = sync_channel(1);
        let acceptor = scope.spawn(|| {
            accept_with_stamp(&shared, move || {
                let (stream, _) = listener.accept()?;
                accepted.send(()).unwrap();
                can_stamp.recv_timeout(Duration::from_secs(2)).unwrap();
                Ok(stream)
            })
            .unwrap()
        });
        kernel_accept.recv_timeout(Duration::from_secs(2)).unwrap();
        let state_locked = matches!(
            shared.0.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        );
        release.send(()).unwrap();
        assert!(
            state_locked,
            "the accepted socket had no authority lock before taking its stamp"
        );
        assert_eq!(acceptor.join().unwrap().stamp, RegistrationId(1));
    });
}
