use std::process::{ChildStdin, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use super::*;

const HOLDER: &str = include_str!("holder.py");
const TOKEN: &str = "abababababababababababababababababababababababababababababababab";

struct Holder {
    process: Process,
    stdin: ChildStdin,
    lines: Receiver<String>,
    pid: String,
    socket: PathBuf,
}

impl Holder {
    fn start(daemon: &Daemon) -> Self {
        let instance = daemon.instance();
        let mut process = Process(
            Command::new("python3")
                .args(["-I", "-c", HOLDER])
                .arg(&daemon.socket)
                .args([&instance, TOKEN])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdin = process.0.stdin.take().unwrap();
        let stdout = BufReader::new(process.0.stdout.take().unwrap());
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if sender.send(format!("{line}\n")).is_err() {
                    break;
                }
            }
        });
        let mut holder = Self {
            process,
            stdin,
            lines,
            pid: String::new(),
            socket: PathBuf::new(),
        };
        assert_eq!(
            holder.line(),
            format!("OK\tstatus=registered version=5 instance={instance}\n")
        );
        assert!(holder.line().starts_with("OK\tstatus=granted"));
        let identity = holder.line();
        let (pid, inode) = identity.trim().split_once(' ').unwrap();
        assert_eq!(pid, holder.process.0.id().to_string());
        assert!(inode.parse::<u64>().unwrap() > 0);
        println!("holder and lease socket observed: {identity}");
        pid.clone_into(&mut holder.pid);
        holder.socket = PathBuf::from(format!("socket:[{inode}]"));
        assert!(granted(daemon));
        holder
    }

    /// The holder's next line within the guard. Its EOF reads as empty.
    fn line(&self) -> String {
        let line = self.lines.recv_timeout(GUARD);
        assert!(
            !matches!(line, Err(RecvTimeoutError::Timeout)),
            "holder sent no line within {GUARD:?}"
        );
        line.unwrap_or_default()
    }

    fn act(&mut self, action: &str) {
        writeln!(self.stdin, "{action}").unwrap();
    }

    /// Reads a forked copy's `<pid> <descriptor>` line and checks that copy.
    fn duplicate(&self) -> (Pid, PathBuf) {
        let line = self.line();
        let (pid, fd) = line.trim().split_once(' ').unwrap();
        let copy = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
        assert_eq!(std::fs::read_link(&copy).unwrap(), self.socket);
        (Pid::from_raw(pid.parse().unwrap()), copy)
    }

    /// Whether the owner still runs: present and not a zombie.
    fn alive(&self) -> bool {
        std::fs::read_to_string(format!("/proc/{}/stat", self.pid)).is_ok_and(|stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, fields)| !fields.starts_with('Z'))
        })
    }
}

/// Whether `GRANTS` still lists the holder's grant. Listing cannot retire it.
fn granted(daemon: &Daemon) -> bool {
    String::from_utf8(daemon.short("GRANTS").1)
        .unwrap()
        .contains(KEY)
}

fn assert_retired(daemon: &Daemon, cause: &str) {
    // The host sent no unregister, and no replacement opener reconciles here.
    let start = Instant::now();
    while granted(daemon) {
        assert!(
            start.elapsed() < GUARD,
            "{cause} left its grant in the table"
        );
        thread::sleep(Duration::from_millis(35));
    }
    let (reply, payload) = daemon.short(&format!("GET\tkey={KEY}\ttoken={TOKEN}"));
    assert!(reply.starts_with("ERR\tUNKNOWN_TOKEN\t"), "{reply}");
    assert!(payload.is_empty());
}

/// Opening another lease reconciles every open lease before its
/// acknowledgement, so a still-listed grant means both watches were quiet.
fn assert_quiet_after_reconciliation(daemon: &Daemon) -> BufReader<UnixStream> {
    let barrier = daemon.lease(&"cd".repeat(32), "barrier");
    assert!(granted(daemon), "the lease retired at reconciliation");
    barrier
}

fn holder_retirement(action: &str) {
    let daemon = Daemon::start();
    let mut holder = Holder::start(&daemon);
    match action {
        "kill" => holder.process.0.kill().unwrap(),
        _ => holder.act(action),
    }
    let duplicate = (action == "duplicate").then(|| {
        let copy = holder.duplicate();
        holder.process.0.kill().unwrap();
        copy
    });
    match action {
        "exec" => assert_eq!(holder.line().trim(), holder.pid),
        "shutdown" => assert_eq!(holder.line(), "write-shutdown\n"),
        _ => assert_eq!(holder.line(), ""),
    }
    assert_retired(&daemon, action);
    if let Some((_, copy)) = duplicate {
        assert_eq!(std::fs::read_link(copy).unwrap(), holder.socket);
    }
}

#[test]
fn lease_retires_on_exit() {
    holder_retirement("exit");
}
#[test]
fn lease_retires_on_kill() {
    holder_retirement("kill");
}
#[test]
fn lease_retires_on_same_pid_exec() {
    holder_retirement("exec");
}
#[test]
fn lease_retires_on_shutdown_with_owner_alive() {
    holder_retirement("shutdown");
}

#[test]
fn lease_retires_on_owner_death_while_a_child_holds_the_socket() {
    holder_retirement("duplicate");
}

/// Test-analyzer M1: write shutdown retires the lease even while a forked
/// child holds another reference to the same socket and the owner lives.
#[test]
fn write_shutdown_retires_while_a_duplicate_and_the_owner_remain() {
    let daemon = Daemon::start();
    let mut holder = Holder::start(&daemon);
    holder.act("duplicate-shutdown");
    let (_, copy) = holder.duplicate();
    assert_eq!(holder.line(), "write-shutdown\n");
    assert_retired(&daemon, "write shutdown");
    assert_eq!(std::fs::read_link(copy).unwrap(), holder.socket);
    assert!(holder.alive());
}

/// Code-reviewer C8 negative control: with close-on-exec cleared, the new
/// image in the same PID keeps the socket, and the lease stays until the
/// owner dies.
#[test]
fn a_cleared_close_on_exec_keeps_the_socket_across_same_pid_exec() {
    let daemon = Daemon::start();
    let mut holder = Holder::start(&daemon);
    holder.act("inherit-exec");
    let fd = holder.line();
    assert_eq!(holder.line().trim(), holder.pid);
    let inherited = PathBuf::from(format!("/proc/{}/fd/{}", holder.pid, fd.trim()));
    assert_eq!(std::fs::read_link(inherited).unwrap(), holder.socket);
    let _barrier = assert_quiet_after_reconciliation(&daemon);
    holder.process.0.kill().unwrap();
    assert_retired(&daemon, "owner death");
}

/// Code-reviewer C8 residual: a raw-fork duplicate across the owner's
/// same-PID exec keeps both watches quiet. Closing the duplicate retires it.
#[test]
fn a_raw_fork_duplicate_across_same_pid_exec_keeps_both_watches_quiet() {
    let daemon = Daemon::start();
    let mut holder = Holder::start(&daemon);
    holder.act("fork-exec");
    let (copy, _) = holder.duplicate();
    assert_eq!(holder.line().trim(), holder.pid);
    let _barrier = assert_quiet_after_reconciliation(&daemon);
    kill(copy, Signal::SIGKILL).unwrap();
    assert_retired(&daemon, "closing the duplicate");
    assert!(holder.alive());
}
