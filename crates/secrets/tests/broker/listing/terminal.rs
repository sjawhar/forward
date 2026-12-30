use std::os::unix::fs::symlink;
use std::path::Path;

use nix::pty::openpty;
use nix::unistd::ttyname;

use super::*;

/// Point `link` at `target` in one rename, so the path never goes missing.
fn point(link: &Path, target: &Path) {
    let staged = link.with_extension("staged");
    symlink(target, &staged).unwrap();
    std::fs::rename(&staged, link).unwrap();
}

#[test]
fn a_tty_path_that_names_another_terminal_needs_its_own_approval() {
    // A symlink the test owns stands for `/dev/pts/N`: the daemon keeps the
    // submitted string as the label, as it does for a reused number, and the
    // test does not wait for the kernel to hand a number back.
    let harness =
        Harness::start_with_settings(&["TTY_KEY"], "fake-sops-ok", HarnessSettings::fast());
    let (a, b) = (openpty(None, None).unwrap(), openpty(None, None).unwrap());
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("tty");
    point(&link, &ttyname(&a.slave).unwrap());
    let get = format!("GET\tkey=TTY_KEY\ttty={}", link.display());

    assert_eq!(harness.send(&get).1, b"value-for-TTY_KEY");
    assert_eq!(harness.send(&get).1, b"value-for-TTY_KEY");
    assert_eq!(harness.sops_invocations(), 1, "A's grant was not reused");

    point(&link, &ttyname(&b.slave).unwrap());
    drop(a);
    let (header, payload) = harness.send(&get);
    assert_eq!(
        harness.sops_invocations(),
        2,
        "the new terminal was served the closed terminal's grant: {header}"
    );
    assert_eq!(payload, b"value-for-TTY_KEY");
    assert_eq!(harness.send(&get).1, b"value-for-TTY_KEY");
    assert_eq!(
        harness.sops_invocations(),
        2,
        "B's own grant was not reused"
    );
    drop(harness);
}

#[test]
fn a_non_terminal_path_has_no_scope() {
    let harness = Harness::start(&["TTY_KEY"]);
    let file = tempfile::NamedTempFile::new().unwrap();
    let (header, payload) =
        harness.send(&format!("GET\tkey=TTY_KEY\ttty={}", file.path().display()));
    assert!(header.starts_with("ERR\tNO_SCOPE\t"), "{header}");
    assert!(payload.is_empty());
    assert_eq!(harness.sops_invocations(), 0);
    drop(harness);
}
