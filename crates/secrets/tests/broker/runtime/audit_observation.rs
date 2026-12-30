use std::io::Read as _;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::*;

pub(super) fn verify_audit(
    socket: &Path,
    token: &str,
    plaintext: &str,
    daemon: &mut Process,
    pipe: &mut File,
) {
    let mut value = String::new();
    connect(socket, &format!("GET\tkey=FIRST\ttoken={token}"))
        .read_to_string(&mut value)
        .unwrap();
    assert_eq!(value, format!("OK\tlen={}\n{plaintext}", plaintext.len()));
    let audit = finish_audit(daemon, pipe);
    assert!(audit.contains(r"live\\u{0007}fixture"), "{audit}");
    assert!(audit.contains("request handled"), "{audit}");
    assert!(!audit.contains('\u{7}'));
    assert!(!audit.contains(token));
    assert!(!audit.contains(plaintext));
    for record in audit.split_inclusive('\n') {
        assert!(record.len() <= 1_024, "oversized audit record: {record}");
    }
}

fn finish_audit(daemon: &mut Process, pipe: &mut File) -> String {
    let pid = Pid::from_raw(i32::try_from(daemon.0.id()).unwrap());
    kill(pid, Signal::SIGTERM).unwrap();
    let mut bytes = Vec::new();
    // The pipe ends when the daemon, its last writer, exits.
    loop {
        let result = pipe.read_to_end(&mut bytes);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            std::thread::sleep(Duration::from_millis(5));
        } else {
            result.unwrap();
            break;
        }
    }
    assert!(daemon.0.wait().unwrap().success());
    String::from_utf8(bytes).unwrap()
}
