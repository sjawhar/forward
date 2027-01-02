use super::*;

#[path = "retirement/holder.rs"]
mod retire_holder;

const OLD: &str = "fixture";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

#[derive(Clone, Copy)]
enum Trigger {
    Unregister,
    Displace,
    Reap,
    Lease,
}

fn register(fixture: &FaultFixture, session: &str, token: &str) {
    let frame = format!("REGISTER\tsession={session}\ttoken={token}\tpid=1");
    assert_eq!(fixture.response(&frame), "OK\n");
}

fn listing(fixture: &FaultFixture) -> String {
    let mut text = String::new();
    connect(&fixture.socket, "GRANTS")
        .read_to_string(&mut text)
        .unwrap();
    text
}

fn retirement_matrix(trigger: Trigger) {
    let reaps = matches!(trigger, Trigger::Reap);
    let leased = matches!(trigger, Trigger::Lease);
    for (token, name) in [(A, OLD), (A, "other"), (B, OLD)] {
        // Request 2 must still wait in cooldown at retirement, so the
        // cooldown outlasts the test. `a_replacement_decrypts_after_cooldown`
        // covers the request that follows it.
        let fixture = FaultFixture::start_with(|command, _| {
            command.env("SECRETSD_COOLDOWN_SECS", "600");
        });
        let mut events = connect(&fixture.socket, "SUBSCRIBE");
        let heartbeat = line(&mut events);
        assert!(heartbeat.starts_with("EPOCH 0 instance="));
        let frame = |key, token| format!("REQUEST\tkey={key}\ttoken={token}");
        let mut lease = leased.then(|| open_lease(&fixture, A, OLD));
        let (mut waiter, mut holder) = if reaps {
            let (waiter, process) = retire_holder::register_and_queue(&fixture, A, OLD);
            (waiter, Some(process))
        } else {
            if !leased {
                register(&fixture, OLD, A);
            }
            assert_eq!(fixture.response(&frame("FIRST", A)), "OK\tstatus=granted\n");
            (connect(&fixture.socket, &frame("SECOND", A)), None)
        };
        let pending = |text: &str| {
            text.lines().any(|row| {
                row.starts_with("request\tSECOND\t") && row.contains("\tpending, id 2\t")
            })
        };
        loop {
            let ended = answered(&waiter);
            let text = listing(&fixture);
            if pending(&text) {
                assert!(
                    text.lines().any(|row| row.starts_with("FIRST\tsession")),
                    "{text}"
                );
                break;
            }
            assert!(!ended, "request 2 not pending: {text}");
            thread::sleep(Duration::from_millis(5));
        }
        let log = fixture.root.path().join("decrypt-count");
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n");
        match trigger {
            Trigger::Unregister => {
                assert_eq!(fixture.response("UNREGISTER\tsession=fixture"), "OK\n");
            }
            Trigger::Displace => register(&fixture, OLD, D),
            Trigger::Lease => {
                let old = lease.as_mut().unwrap();
                old.get_ref().shutdown(std::net::Shutdown::Write).unwrap();
                assert_eq!(old.read(&mut [0]).unwrap(), 0);
            }
            Trigger::Reap => {
                let process = holder.as_mut().unwrap();
                drop(process.0.stdin.take());
                assert!(process.0.wait().unwrap().success());
                assert_eq!(line(&mut events), heartbeat);
            }
        }
        let _replacement = if leased {
            Some(open_lease(&fixture, token, name))
        } else {
            register(&fixture, name, token);
            None
        };
        let pruned = listing(&fixture);
        assert!(
            !pruned
                .lines()
                .any(|row| row.starts_with("request\tSECOND\t")),
            "retirement left request 2 listed: {pruned:?}"
        );
        let rejected = line(&mut waiter);
        assert!(
            rejected.starts_with("ERR\tDENIED\t"),
            "old waiter: {rejected:?}"
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "FIRST\n");
    }
}

// The replacement's own request waits out a short cooldown and decrypts
// again. Load can only delay the grant. A reap needs a holder that exits with
// no queued request, which `retire_holder` does not provide; a reap retires
// through the same transaction as the triggers here.
#[test]
fn a_replacement_decrypts_after_cooldown() {
    for trigger in [Trigger::Unregister, Trigger::Displace] {
        for (token, name) in [(A, OLD), (A, "other"), (B, OLD)] {
            let fixture = FaultFixture::start_with(|command, _| {
                command.env("SECRETSD_COOLDOWN_SECS", "2");
            });
            let frame = |key, token| format!("REQUEST\tkey={key}\ttoken={token}");
            register(&fixture, OLD, A);
            assert_eq!(fixture.response(&frame("FIRST", A)), "OK\tstatus=granted\n");
            if matches!(trigger, Trigger::Unregister) {
                assert_eq!(fixture.response("UNREGISTER\tsession=fixture"), "OK\n");
            } else {
                register(&fixture, OLD, D);
            }
            register(&fixture, name, token);
            let mut fresh = connect(&fixture.socket, &frame("SECOND", token));
            assert_eq!(line(&mut fresh), "OK\tstatus=granted\n");
            let log = fixture.root.path().join("decrypt-count");
            assert_eq!(std::fs::read_to_string(log).unwrap(), "FIRST\nSECOND\n");
        }
    }
}

#[test]
fn unregister_prunes_a_real_waiter_in_cooldown() {
    retirement_matrix(Trigger::Unregister);
}

#[test]
fn displacement_prunes_a_real_waiter_in_cooldown() {
    retirement_matrix(Trigger::Displace);
}

#[test]
fn reap_prunes_a_real_waiter_in_cooldown() {
    retirement_matrix(Trigger::Reap);
}

fn open_lease(fixture: &FaultFixture, token: &str, session: &str) -> BufReader<UnixStream> {
    let hello = fixture.response("HELLO\tversion=5");
    let (_, suffix) = hello.split_once("instance=").unwrap();
    let (instance, _) = suffix.split_once(" epoch=").unwrap();
    assert_eq!(instance.len(), 32);
    let frame =
        format!("REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={session}");
    let mut stream = connect(&fixture.socket, &frame);
    assert_eq!(
        line(&mut stream),
        format!("OK\tstatus=registered version=5 instance={instance}\n")
    );
    stream
}

#[test]
fn lease_close_prunes_a_real_waiter_in_cooldown() {
    retirement_matrix(Trigger::Lease);
}
