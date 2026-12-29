use std::collections::HashMap;

use crate::anchored::{AnchoredPeer, Process, anchor_for_with, process_start, session_label_with};
use crate::omp::NameKind;

fn process(argv: &[&str], parent: u32, start: u64, omp: bool) -> Process {
    Process {
        argv: argv.iter().map(|part| (*part).to_owned()).collect(),
        parent,
        start,
        name: if omp { NameKind::Omp } else { NameKind::Other },
    }
}

const SESSION: &str = "01a0223b-94d1-7000-bd0e-5038df7750b0";

/// pid 40 is a worker under `omp --resume` (pid 30, named `omp`) under a shell
/// (pid 20).
fn tree() -> HashMap<u32, Process> {
    HashMap::from([
        (40, process(&["worker"], 30, 4_000, false)),
        (30, process(&["omp", "--resume", SESSION], 20, 3_000, true)),
        (20, process(&["bash"], 1, 2_000, false)),
    ])
}

fn lookup(table: HashMap<u32, Process>) -> impl FnMut(u32) -> Option<Process> {
    move |pid| table.get(&pid).cloned()
}

#[test]
fn ancestry_requires_the_same_process_instance_not_just_the_pid() {
    let anchor = AnchoredPeer::new(30, 3_000);

    assert!(anchor.contains_with(40, &mut lookup(tree())));
    // Same pid, different start time: a recycled pid must not inherit the
    // grant.
    let recycled = AnchoredPeer::new(30, 9_999);
    assert!(!recycled.contains_with(40, &mut lookup(tree())));
}

#[test]
fn ancestry_stops_at_the_hop_cap_and_survives_a_cycle() {
    // 10 -> 11 -> 10 is a cycle; the visited set must end the walk rather than
    // spin to the cap.
    let cyclic = HashMap::from([
        (10, process(&["a"], 11, 1, false)),
        (11, process(&["b"], 10, 2, false)),
    ]);
    let anchor = AnchoredPeer::new(99, 1);

    assert!(!anchor.contains_with(10, &mut lookup(cyclic)));
}

#[test]
fn an_unreadable_process_refuses_rather_than_continuing() {
    let anchor = AnchoredPeer::new(30, 3_000);

    // pid 41 is not in the table at all.
    assert!(!anchor.contains_with(41, &mut lookup(tree())));
}

#[test]
fn the_anchor_is_the_enclosing_session_when_its_name_is_omp() {
    let anchor = anchor_for_with(40, &mut lookup(tree())).expect("anchor resolves");

    assert_eq!(anchor, AnchoredPeer::new(30, 3_000));
}

#[test]
fn a_forged_session_argv_cannot_widen_the_anchor() {
    // pid 30 presents `omp --resume <uuid>` but its name is not omp.
    // Before the omp check was fused into anchor derivation, this
    // returned pid 30 and anchored the grant to a subtree the forger controls.
    // The narrower fallback -- the immediate parent -- is the correct answer.
    let mut forged = tree();
    forged.get_mut(&30).expect("pid 30").name = NameKind::Other;
    let anchor = anchor_for_with(40, &mut lookup(forged.clone())).expect("fallback");

    assert_eq!(
        anchor,
        AnchoredPeer::new(30, 3_000),
        "the immediate parent of the caller is the fallback anchor"
    );
    // And the label, which is display-only, refuses it outright.
    assert_eq!(session_label_with(40, &mut lookup(forged)), None);
}

#[test]
fn the_anchor_falls_back_to_the_immediate_parent_without_a_session() {
    let plain = HashMap::from([
        (40, process(&["worker"], 30, 4_000, false)),
        (30, process(&["bash"], 20, 3_000, false)),
        (20, process(&["sshd"], 1, 2_000, false)),
    ]);

    let anchor = anchor_for_with(40, &mut lookup(plain)).expect("fallback");

    assert_eq!(anchor, AnchoredPeer::new(30, 3_000));
}

#[test]
fn a_caller_whose_parent_is_init_has_no_anchor() {
    let orphan = HashMap::from([(40, process(&["worker"], 1, 4_000, false))]);

    assert!(anchor_for_with(40, &mut lookup(orphan)).is_none());
}

#[test]
fn the_session_label_matches_only_omp_resume_with_a_session_id() {
    let cases: [(&[&str], bool); 5] = [
        (&["omp", "--resume", SESSION], true),
        (&["/usr/bin/omp", "--resume", SESSION], true),
        // Another program taking --resume is not a session.
        (&["other", "--resume", SESSION], false),
        // omp without --resume is not a session.
        (&["omp", "run"], false),
        // --resume without a well-formed session id is not a session.
        (&["omp", "--resume", "not-a-uuid"], false),
    ];

    for (argv, expected) in cases {
        let table = HashMap::from([(40, process(argv, 1, 1, true))]);
        // The single process is named omp; argv still decides only whether
        // its display label is a resumed session.
        let resolved = session_label_with(40, &mut lookup(table));
        assert_eq!(resolved.is_some(), expected, "argv {argv:?}");
    }
}

/// A chain longer than the 12-hop cap: the walk must give up rather than
/// keep climbing, in both the authorization and the labelling direction.
fn deep_chain(depth: u32) -> HashMap<u32, Process> {
    // pid `depth` is the caller and each pid's parent is the next one down, so
    // pid 2 is the session root and the caller sits `depth - 2` hops below it.
    // The root is pid 2, not 1: a walk stops when it sees `parent <= 1`, so a
    // root at pid 1 is never examined.
    let mut table = HashMap::new();
    for pid in 2..=depth {
        let argv: &[&str] = if pid == 2 {
            &["omp", "--resume", SESSION]
        } else {
            &["worker"]
        };
        let entry = process(argv, pid.saturating_sub(1), u64::from(pid), pid == 2);
        table.insert(pid, entry);
    }
    table
}

#[test]
fn over_deep_ancestry_is_not_authorized() {
    // The session root is pid 1, thirty hops above the caller.
    let anchor = AnchoredPeer::new(2, 2);

    assert!(!anchor.contains_with(30, &mut lookup(deep_chain(30))));
    // The same anchor within the cap resolves, so this is the cap and not a
    // broken table.
    assert!(anchor.contains_with(8, &mut lookup(deep_chain(30))));
}

#[test]
fn over_deep_ancestry_does_not_reach_a_session() {
    // Only pid 2 is named omp; the other entries are workers.
    assert_eq!(session_label_with(30, &mut lookup(deep_chain(30))), None);
    assert_eq!(
        session_label_with(8, &mut lookup(deep_chain(30))).as_deref(),
        Some(SESSION)
    );
}

// A resolver front-end: spawns a process and reads /proc, neither of which
// miri's isolation can execute (spec §9).
#[test]
#[cfg_attr(miri, ignore)]
fn a_real_child_process_resolves_as_a_descendant_of_this_process() {
    // The injected-table tests above pin the policy; this one pins that the
    // production `/proc` reader agrees with it on a real process tree.
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn a child");
    let child_pid = child.id();
    let own_pid = std::process::id();
    let own_start = process_start(own_pid).expect("this process has a start time");

    let anchor = AnchoredPeer::new(own_pid, own_start);
    let authorized = anchor.contains(child_pid);

    let mut child = child;
    let _ = child.kill();
    let _ = child.wait();

    assert!(authorized, "a spawned child must descend from this process");
}

// Also a resolver front-end: reads the live /proc process table.
#[test]
#[cfg_attr(miri, ignore)]
fn process_start_reads_the_live_process_table() {
    let first = process_start(std::process::id()).expect("start time");
    let second = process_start(std::process::id()).expect("start time");

    // Stable across reads: it is what distinguishes this process instance from
    // a future one that reuses the pid.
    assert_eq!(first, second);
    assert!(process_start(u32::MAX).is_none());
}

#[test]
fn the_anchor_selects_the_nearest_process_named_omp_not_the_outermost() {
    // Only pids 10 and 11 are named omp; the sh process is not an omp even
    // though it sits between the command and the nearest one.
    let nested = HashMap::from([
        (13, process(&["forward", "browser", "grant"], 12, 10, false)),
        (12, process(&["sh", "-c", "forward"], 11, 20, false)),
        (11, process(&["omp", "--resume", SESSION], 10, 30, true)),
        (10, process(&["omp", "--resume", SESSION], 1, 40, true)),
    ]);

    let anchor = anchor_for_with(13, &mut lookup(nested)).expect("anchor");

    assert_eq!(anchor, AnchoredPeer::new(11, 30));
}

#[test]
fn the_anchor_falls_back_to_the_callers_immediate_parent() {
    let no_session = HashMap::from([
        (12, process(&["forward", "browser", "grant"], 11, 10, false)),
        (11, process(&["sh", "-c", "forward"], 1, 20, false)),
    ]);

    let anchor = anchor_for_with(12, &mut lookup(no_session)).expect("fallback");

    assert_eq!(anchor, AnchoredPeer::new(11, 20));
}

#[path = "tests/pinned_peer.rs"]
mod pinned_peer;

#[path = "tests/omp_anchor.rs"]
mod omp_anchor;

#[path = "tests/omp_walk.rs"]
mod omp_walk;

#[path = "tests/stat.rs"]
mod stat;
