//! An omp helper process ends a walk: omp's launch broker and its LSP
//! multiplexer each serve more than one session, and the omp above either is
//! whichever session started it.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::anchored::{AnchoredPeer, anchor_for_with, session_label_with};
use crate::omp::{nearest_omp_from_with, omp_anchor_for_with, stat_process};
use crate::tests::SESSION;
use crate::tests::omp_walk::{lookup, table};

const GRANT: &[&str] = &["forward", "browser", "grant"];
const RPC: &[&str] = &["omp", "--model", "@default", "--mode", "rpc"];
const BROKER: &[&str] = &["omp", "__omp_worker_daemon_broker"];

#[test]
fn an_omp_helper_between_the_command_and_an_omp_leaves_no_omp() {
    let cases = [
        (
            "omp's launch broker",
            table(&[
                (40, "forward", GRANT, 39, 400),
                (39, "bash", &["bash", "-c", "forward"], 35, 390),
                (35, "omp daemon brok", BROKER, 30, 350),
                (30, "omp", &["omp", "--resume", SESSION], 1, 300),
            ]),
            None,
            AnchoredPeer::new(39, 390),
        ),
        (
            "omp's lsp multiplexer",
            table(&[
                (40, "forward", GRANT, 35, 400),
                (35, "omp lsp mux", &["omp", "lsp-mux"], 30, 350),
                (30, "omp", RPC, 1, 300),
            ]),
            None,
            AnchoredPeer::new(35, 350),
        ),
        (
            // The control: an omp that a launch-broker service runs is still
            // that service's omp, so the stop is at the helper and not above it.
            "an omp below the launch broker",
            table(&[
                (40, "forward", GRANT, 36, 400),
                (36, "omp", RPC, 35, 360),
                (35, "omp daemon brok", BROKER, 30, 350),
                (30, "omp", &["omp", "--resume", SESSION], 1, 300),
            ]),
            Some(AnchoredPeer::new(36, 360)),
            AnchoredPeer::new(36, 360),
        ),
    ];

    for (name, processes, expected_omp, expected_fallback) in cases {
        let omp = nearest_omp_from_with(40, &mut lookup(processes.clone()));
        let omp_anchor = omp_anchor_for_with(40, &mut lookup(processes.clone()));
        let anchor = anchor_for_with(40, &mut lookup(processes));

        assert_eq!(
            omp_anchor,
            omp.map(|omp| AnchoredPeer::new(omp.pid, omp.start)),
            "{name}"
        );
        assert_eq!(omp_anchor, expected_omp, "{name}");
        assert_eq!(anchor, omp_anchor.or(Some(expected_fallback)), "{name}");
    }
}

#[test]
fn the_session_label_stops_at_an_omp_helper() {
    // A label read past a helper names whichever session started it.
    for (middle, expected) in [("omp daemon brok", None), ("bash", Some(SESSION))] {
        let processes = table(&[
            (40, "bash", &["bash"], 35, 400),
            (35, middle, BROKER, 30, 350),
            (30, "omp", &["omp", "--resume", SESSION], 1, 300),
        ]);
        let label = session_label_with(40, &mut lookup(processes));
        assert_eq!(label.as_deref(), expected, "{middle}");
    }
}

/// A symlink named `name` to `/bin/sh`. Exec takes the process name from the
/// path it ran, and nothing can hold a symlink open for writing, so no parallel
/// fork makes the exec fail with ETXTBSY.
fn shell_named(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    std::os::unix::fs::symlink("/bin/sh", &path).expect("symlink /bin/sh");
    path
}

/// The pid of the `omp` that starts a chain through a process named `middle`,
/// and the nearest omp the walk finds above the chain's innermost shell. That
/// shell prints its pid and waits on stdin; the `; :` after each command keeps
/// its shell from exec'ing it, so every process stays in the chain.
fn nearest_omp_through(dir: &Path, middle: &str) -> (u32, Option<u32>) {
    let omp = shell_named(dir, "omp");
    let middle = shell_named(dir, middle);
    let mut chain = Command::new(&omp)
        .args([
            "-c",
            r#""$1" -c 'sh -c "echo \$\$; read -r line"; :'; :"#,
            "omp",
        ])
        .arg(&middle)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the chain");
    let mut line = String::new();
    BufReader::new(chain.stdout.as_mut().expect("the chain's stdout"))
        .read_line(&mut line)
        .expect("the innermost shell's pid");
    let inner: u32 = line.trim().parse().expect("a pid");
    let found = nearest_omp_from_with(inner, &mut stat_process).map(|omp| omp.pid);
    let started = chain.id();
    drop(chain.stdin.take());
    let _ = chain.wait();
    (started, found)
}

// Spawns processes and reads /proc, which miri's isolation cannot execute.
#[test]
#[cfg_attr(miri, ignore)]
fn a_command_under_omps_launch_broker_finds_no_omp_above_it() {
    let broker = tempfile::tempdir().expect("tempdir");
    let (_, found) = nearest_omp_through(broker.path(), "omp daemon brok");
    assert_eq!(found, None, "the walk passed omp's launch broker");

    // The control: the same chain with a middle process of another name
    // reaches the omp, so the chain itself is sound.
    let control = tempfile::tempdir().expect("tempdir");
    let (omp, found) = nearest_omp_through(control.path(), "service");
    assert_eq!(found, Some(omp), "the control chain");
}
