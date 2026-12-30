use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::store::HumanSource;

fn fixture(script: &str) -> (tempfile::TempDir, Decryptor, HumanStore, SecretName) {
    let dir = tempfile::tempdir().unwrap();
    let key = SecretName::parse("KEY").unwrap();
    let sops = dir.path().join("fake-sops");
    std::fs::write(dir.path().join("KEY.env"), b"ciphertext").unwrap();
    std::fs::write(&sops, format!("#!/bin/sh\n{script}")).unwrap();
    std::fs::set_permissions(&sops, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = HumanStore::new(vec![HumanSource {
        label: "test".to_owned(),
        dir: dir.path().to_owned(),
    }]);
    let decryptor = Decryptor::new(
        sops,
        Duration::from_secs(3),
        PcscReachability::new(None, None),
    );
    (dir, decryptor, store, key)
}

#[test]
fn permit_orders_cancellation_before_and_after_each_spawn() {
    let (dir, mut decryptor, store, key) = fixture("printf 'KEY=fixture\\n'\n");
    decryptor.reachability = PcscReachability::new(
        Some(dir.path().to_owned()),
        Some(YubikeyProbe::new(
            "/bin/true".into(),
            vec![],
            Duration::from_secs(1),
        )),
    );
    for (cancel_at_check, after_permit, expected_started) in
        [(1, false, 0), (1, true, 1), (2, false, 1), (2, true, 2)]
    {
        let attempted = Cell::new(0);
        let cancelled = AtomicBool::new(false);
        let mut started = 0;
        let result = decryptor.decrypt_attempt(
            &store,
            &key,
            &mut Launch {
                deadline: Instant::now() + Duration::from_secs(3),
                permitted: &|_| {
                    let check = attempted.get() + 1;
                    attempted.set(check);
                    if check == cancel_at_check {
                        cancelled.store(true, Ordering::Relaxed);
                        return Ok(after_permit);
                    }
                    Ok(true)
                },
                cancelled: &|| cancelled.load(Ordering::Relaxed),
                track_group: None,
                on_started: &mut |_, _| started += 1,
                last_cleanup: None,
            },
        );
        assert!(result.is_err());
        assert_eq!(attempted.get(), cancel_at_check);
        assert_eq!(
            started, expected_started,
            "permit {cancel_at_check}, after={after_permit}"
        );
    }
}

#[test]
fn full_stderr_pipe_drains_but_truncated_stdout_cannot_authorize() {
    let (_directory, decryptor, store, key) =
        fixture("dd if=/dev/zero bs=65536 count=4 >&2 2>/dev/null\nprintf 'KEY=fixture\\n'\n");
    assert_eq!(
        decryptor.decrypt(&store, &key).unwrap().as_slice(),
        b"fixture"
    );
    let (_directory, decryptor, store, key) =
        fixture("printf 'KEY=fixture\\n'\ndd if=/dev/zero bs=65536 count=2 2>/dev/null\n");
    assert_eq!(
        decryptor.decrypt(&store, &key).unwrap_err(),
        ErrCode::Internal
    );
}

#[test]
fn group_cleanup_includes_descendants_that_close_both_pipes() {
    let (dir, decryptor, store, key) = fixture(
        "sleep 60 </dev/null >/dev/null 2>&1 &\nprintf '%s\\n' \"$!\" > \"$0.pid\"\nprintf 'KEY=fixture\\n'\n",
    );
    assert_eq!(
        decryptor.decrypt(&store, &key).unwrap().as_slice(),
        b"fixture"
    );
    assert_descendant_exited(dir.path());
}

#[test]
fn a_descendant_holding_stdout_open_cannot_supply_a_complete_value() {
    let (dir, decryptor, store, key) = fixture(
        "sleep 2 </dev/null 2>/dev/null &\nprintf '%s\\n' \"$!\" > \"$0.pid\"\nprintf 'KEY=fixture\\n'\n",
    );
    let result = decryptor.decrypt(&store, &key);
    assert_descendant_exited(dir.path());
    assert_eq!(result.unwrap_err(), ErrCode::Internal);
}

fn assert_descendant_exited(directory: &std::path::Path) {
    let pid = std::fs::read_to_string(directory.join("fake-sops.pid"))
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    let started = Instant::now();
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        if stat
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            || stat.as_ref().is_ok_and(|line| {
                line.rsplit_once(')')
                    .is_some_and(|(_, tail)| tail.starts_with(" Z "))
            })
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "descendant survived group cleanup"
        );
        std::thread::yield_now();
    }
}
