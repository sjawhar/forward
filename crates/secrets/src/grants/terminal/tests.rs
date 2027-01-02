use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use nix::pty::{OpenptyResult, openpty};
use nix::unistd::ttyname;

use super::{MAX_PINS, Terminals};
use crate::grants::Scope;
use crate::proto::ErrCode;

fn terminals() -> Terminals {
    Terminals::new("boot".to_owned())
}

fn path_of(pty: &OpenptyResult) -> PathBuf {
    ttyname(&pty.slave).unwrap()
}

fn resolve(terminals: &Terminals, path: &Path) -> Result<Scope, ErrCode> {
    terminals.resolve(path.to_str().unwrap())
}

/// Open pseudo-terminals until the kernel hands out `path` again: only a real
/// reuse gives the same device, inode and rdev, which `intern` must tell apart.
/// Linux gives the lowest free number and other processes open terminals too,
/// so this holds each lower number it gets and retries for up to a minute.
fn reopen_at(path: &Path) -> OpenptyResult {
    let number =
        |path: &Path| -> u32 { path.file_name().unwrap().to_str().unwrap().parse().unwrap() };
    let wanted = number(path);
    let started = std::time::Instant::now();
    let mut lower = Vec::new();
    loop {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "{} stayed taken for a minute ({} lower numbers held)",
            path.display(),
            lower.len()
        );
        let pty = openpty(None, None).unwrap();
        let got = path_of(&pty);
        if got == path {
            return pty;
        }
        if number(&got) < wanted {
            lower.push(pty);
        } else {
            drop(pty);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

fn instance(scope: &Scope) -> &super::Terminal {
    let Scope::Tty { instance, .. } = scope else {
        panic!("not a terminal scope: {scope:?}");
    };
    instance
}

#[test]
fn one_open_terminal_resolves_to_one_instance() {
    let terminals = terminals();
    let pty = openpty(None, None).unwrap();
    let path = path_of(&pty);

    let first = resolve(&terminals, &path).unwrap();
    let second = resolve(&terminals, &path).unwrap();

    assert_eq!(first, second);
    assert!(instance(&first).is_live());
    assert_eq!(first.label().to_string(), format!("tty {}", path.display()));
}

#[test]
fn a_terminal_that_reuses_a_closed_terminals_path_is_another_instance() {
    let terminals = terminals();
    let a = openpty(None, None).unwrap();
    let path = path_of(&a);
    let scope_a = resolve(&terminals, &path).unwrap();

    drop(a);
    let b = reopen_at(&path);
    let scope_b = resolve(&terminals, &path).unwrap();

    assert_ne!(scope_a, scope_b);
    assert!(!instance(&scope_a).is_live());
    assert!(instance(&scope_b).is_live());
    assert_eq!(scope_a.label().to_string(), scope_b.label().to_string());
    drop(b);
    assert!(!instance(&scope_b).is_live());
}

#[test]
fn a_path_that_is_no_pseudo_terminal_has_no_scope() {
    let terminals = terminals();
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let missing = directory.path().join("missing");

    let ptmx = Path::new("/dev/pts/ptmx");
    for path in [
        &file,
        directory.path(),
        Path::new("/dev/null"),
        ptmx,
        &missing,
    ] {
        assert_eq!(
            resolve(&terminals, path),
            Err(ErrCode::NoScope),
            "{}",
            path.display()
        );
    }
    assert_eq!(terminals.resolve("/dev/pts/x\0y"), Err(ErrCode::NoScope));
}

#[test]
fn a_symlink_to_a_terminal_keeps_its_own_path_as_the_label() {
    let terminals = terminals();
    let pty = openpty(None, None).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let link = directory.path().join("link");
    symlink(path_of(&pty), &link).unwrap();

    let through_link = resolve(&terminals, &link).unwrap();
    let direct = resolve(&terminals, &path_of(&pty)).unwrap();

    assert_eq!(instance(&through_link), instance(&direct));
    assert_eq!(
        through_link.label().to_string(),
        format!("tty {}", link.display())
    );
}

#[test]
fn live_instances_are_capped_and_a_dropped_scope_frees_its_slot() {
    let terminals = terminals();
    let held: Vec<_> = (0..MAX_PINS)
        .map(|_| openpty(None, None).unwrap())
        .collect();
    let extra = openpty(None, None).unwrap();
    let mut scopes: Vec<_> = held
        .iter()
        .map(|pty| resolve(&terminals, &path_of(pty)).unwrap())
        .collect();

    assert_eq!(
        resolve(&terminals, &path_of(&extra)),
        Err(ErrCode::TooManyPending)
    );
    let first = held.first().unwrap();
    assert_eq!(
        resolve(&terminals, &path_of(first)).ok().as_ref(),
        scopes.first(),
        "a held instance still resolves at the cap"
    );
    scopes.pop();
    assert!(resolve(&terminals, &path_of(&extra)).is_ok());
}
