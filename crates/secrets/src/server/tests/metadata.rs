use std::cell::RefCell;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::sockopt::SndBuf;
use nix::sys::socket::{MsgFlags, getsockopt, recv, setsockopt};

use super::*;
use crate::grants::{GrantOrigin, Scope};
use crate::secret::{SecretBytes, SecretName};
use crate::server::serving::serve_with_sweep;
use crate::store::{FileIdentity, FileTimestamp};

pub(in crate::server) mod lifecycle;
const WAIT: Duration = Duration::from_secs(5);
const PROMPT: Duration = Duration::from_millis(650);
const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct AdmissionHook {
    accepted: mpsc::Sender<(UnixStream, mpsc::Sender<()>)>,
    routed: mpsc::Sender<Option<ConnectionLane>>,
}

thread_local! {
    static HOOK: RefCell<Option<AdmissionHook>> = const { RefCell::new(None) };
}

pub(in crate::server) fn before_peek(stream: &UnixStream) {
    HOOK.with_borrow(|hook| {
        if let Some(hook) = hook {
            setsockopt(stream, SndBuf, &1024).unwrap();
            assert!(getsockopt(stream, SndBuf).unwrap() <= 4_608);
            let (advance, ready) = mpsc::channel();
            hook.accepted
                .send((stream.try_clone().unwrap(), advance))
                .unwrap();
            ready.recv_timeout(WAIT).unwrap();
        }
    });
}

pub(in crate::server) fn routed(lane: Option<ConnectionLane>) {
    HOOK.with_borrow(|hook| {
        if let Some(hook) = hook {
            hook.routed.send(lane).unwrap();
        }
    });
}

struct Broker {
    _directory: tempfile::TempDir,
    path: PathBuf,
    accepted: mpsc::Receiver<(UnixStream, mpsc::Sender<()>)>,
    routed: mpsc::Receiver<Option<ConnectionLane>>,
    stop: Arc<AtomicBool>,
    shared: Shared,
    server: Option<JoinHandle<io::Result<()>>>,
}

impl Broker {
    fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let config = test_config(directory.path());
        let path = config.socket_path.clone();
        let listener = listener(&config).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let (accepted_tx, accepted) = mpsc::channel();
        let (routed_tx, routed) = mpsc::channel();
        let (state_tx, state_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            HOOK.set(Some(AdmissionHook {
                accepted: accepted_tx,
                routed: routed_tx,
            }));
            serve_with_sweep(listener, config, Some(&server_stop), |shared| {
                state_tx.send(Arc::clone(shared)).unwrap();
            })
        });
        let broker = Self {
            _directory: directory,
            path,
            accepted,
            routed,
            stop,
            shared: state_rx.recv_timeout(WAIT).unwrap(),
            server: Some(server),
        };
        assert_eq!(
            broker
                .fast(&format!(
                    "REGISTER\tsession=fixture\ttoken={TOKEN}\tpid=1\n"
                ))
                .unwrap(),
            "OK\n"
        );
        let stamp = lock_state(&broker.shared.0).registry.watermark();
        let timestamp = FileTimestamp::new(0, 0);
        let mut state = lock_state(&broker.shared.0);
        for index in 0..70 {
            let key = SecretName::parse(&format!("KEY_{index:03}{}", "A".repeat(121))).unwrap();
            state.grants.insert(
                Scope::Session(stamp),
                key,
                SecretBytes::from_vec(b"fixture".to_vec()),
                Instant::now(),
                GrantOrigin {
                    source: "test".to_owned(),
                    identity: FileIdentity::new(1, 2, 3, timestamp.clone(), timestamp.clone()),
                },
                Duration::from_secs(90),
            );
        }
        drop(state);
        broker
    }

    fn send(&self, frame: &str, suffix: &str) -> (UnixStream, UnixStream) {
        let mut client = UnixStream::connect(&self.path).unwrap();
        let (server, advance) = self.accepted.recv_timeout(WAIT).unwrap();
        client.write_all(frame.as_bytes()).unwrap();
        advance.send(()).unwrap();
        let lane = self.routed.recv_timeout(WAIT).unwrap();
        if suffix.is_empty() {
            if frame == "LOCK\n" {
                assert!(matches!(lane, Some(ConnectionLane::Control)), "{lane:?}");
            } else {
                assert!(matches!(lane, Some(ConnectionLane::Fast)), "{lane:?}");
            }
        } else {
            assert!(lane.is_none(), "fragment bypassed the Main lane: {lane:?}");
            client.write_all(suffix.as_bytes()).unwrap();
        }
        (client, server)
    }

    fn fast(&self, frame: &str) -> io::Result<String> {
        let (client, observed) = self.send(frame, "");
        drop(observed);
        read_reply(client, PROMPT)
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.server.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap().unwrap();
        }
    }
}

fn read_reply(mut client: UnixStream, timeout: Duration) -> io::Result<String> {
    client.set_read_timeout(Some(timeout))?;
    let mut reply = String::new();
    client.read_to_string(&mut reply)?;
    Ok(reply)
}

fn confirm_backpressure(client: &UnixStream, server: UnixStream) {
    let mut reader = [PollFd::new(client.as_fd(), PollFlags::POLLIN)];
    assert_eq!(poll(&mut reader, 1000_u16).unwrap(), 1);
    let mut prefix = [0; 4_608];
    let bytes = recv(
        client.as_raw_fd(),
        &mut prefix,
        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
    )
    .unwrap();
    let (header, queued) = std::str::from_utf8(prefix.get(..bytes).unwrap())
        .unwrap()
        .split_once('\n')
        .unwrap();
    let announced: usize = header.strip_prefix("OK\tlen=").unwrap().parse().unwrap();
    assert!(!queued.is_empty() && queued.len() < announced);
    let mut writer = [PollFd::new(server.as_fd(), PollFlags::POLLOUT)];
    assert_eq!(poll(&mut writer, PollTimeout::ZERO).unwrap(), 0);
    drop(server);
    eprintln!(
        "GRANTS backpressure: {} of {announced} payload bytes queued, socket not writable",
        queued.len()
    );
}

#[test]
fn parked_grants_reader_leaves_hello_and_unregister_available() {
    let broker = Broker::start();
    let (parked, server) = broker.send("GRANTS\n", "");
    confirm_backpressure(&parked, server);
    let hello = broker.fast("HELLO\tversion=4\n");
    let unregister = broker.fast("UNREGISTER\tsession=fixture\n");
    assert!(
        hello
            .as_ref()
            .is_ok_and(|frame| frame.starts_with("OK\tversion=4 "))
            && unregister.as_deref().is_ok_and(|frame| frame == "OK\n"),
        "Fast lane stalled while GRANTS reader was parked: HELLO={hello:?}, UNREGISTER={unregister:?}"
    );
    eprintln!("HELLO and UNREGISTER both replied while the GRANTS reader was parked");
    assert_full_listing(&read_reply(parked, WAIT).unwrap());
    assert_eq!(
        broker.fast("GRANTS\n").unwrap(),
        "OK\tlen=17\nno active grants\n"
    );
}

#[test]
fn full_metadata_pool_refuses_grants_behind_a_fragmented_listing() {
    let broker = Broker::start();
    let (parked, server) = broker.send("GRA", "NTS\n");
    confirm_backpressure(&parked, server);
    let (queued, queued_server) = broker.send("GRANTS\n", "");
    drop(queued_server);
    let refused = broker.fast("GRANTS\n");
    assert!(
        refused
            .as_deref()
            .is_ok_and(|frame| frame == "ERR\tINTERNAL\tmetadata writer capacity reached\n"),
        "full metadata pool did not promptly refuse GRANTS: {refused:?}"
    );
    eprintln!("full metadata pool immediately refused the third listing with INTERNAL");
    assert_full_listing(&read_reply(parked, WAIT).unwrap());
    assert_full_listing(&read_reply(queued, WAIT).unwrap());
}

fn assert_full_listing(reply: &str) {
    let (header, payload) = reply.split_once('\n').unwrap();
    assert_eq!(header, format!("OK\tlen={}", payload.len()));
    assert_eq!(payload.lines().count(), 71);
}
