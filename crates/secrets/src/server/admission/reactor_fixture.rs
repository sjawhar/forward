//! A running admission reactor on a private listener for tests that need the
//! real readiness loop rather than single steps driven by hand.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::thread::JoinHandle;
use std::time::Duration;

use super::{Lanes, ShortConnection, run};
use crate::server::connection::handle_short_for_test;
use crate::server::faults::{Plan, install};
use crate::server::pool::test_channel;
use crate::server::registration_tests::fixture;
use crate::server::reply::metadata::Writer;
use crate::server::{Shared, lock_state};

pub(super) const WAIT: Duration = Duration::from_secs(3);

pub(super) struct Reactor {
    pub(super) path: PathBuf,
    pub(super) shared: Shared,
    pub(super) plan: Arc<Plan>,
    short: Receiver<ShortConnection>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
    _dir: tempfile::TempDir,
}

impl Reactor {
    pub(super) fn start(lease_limit: usize) -> Self {
        let (dir, shared) = fixture();
        let path = dir.path().join("reactor");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (submitter, short) = test_channel(8);
        let lanes = Lanes {
            main: submitter.clone(),
            fast: submitter.clone(),
            control: submitter.clone(),
            subscription: submitter,
        };
        let plan = Arc::new(Plan::default());
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (plan, stop, shared) = (Arc::clone(&plan), Arc::clone(&stop), Arc::clone(&shared));
            std::thread::spawn(move || {
                install(&plan);
                let writer = Writer::start();
                run(listener, &lanes, &shared, Some(&stop), lease_limit, &writer)
            })
        };
        Self {
            path,
            shared,
            plan,
            short,
            stop,
            thread: Some(thread),
            _dir: dir,
        }
    }

    pub(super) fn connect(&self) -> BufReader<UnixStream> {
        let stream = UnixStream::connect(&self.path).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        BufReader::new(stream)
    }

    pub(super) fn instance(&self) -> String {
        lock_state(&self.shared.0).instance.clone()
    }

    /// Sends a lease opener on a fresh connection and returns its reply line.
    pub(super) fn open(&self, token: &str, name: &str) -> (BufReader<UnixStream>, String) {
        let instance = self.instance();
        let mut client = self.connect();
        writeln!(
            client.get_mut(),
            "REGISTER_LEASE\tversion=5\tinstance={instance}\ttoken={token}\tsession={name}"
        )
        .unwrap();
        let mut reply = String::new();
        client.read_line(&mut reply).unwrap();
        (client, reply)
    }

    pub(super) fn lease(&self, token: &str, name: &str) -> BufReader<UnixStream> {
        let (client, reply) = self.open(token, name);
        assert_eq!(
            reply,
            format!(
                "OK\tstatus=registered version=5 instance={}\n",
                self.instance()
            )
        );
        client
    }

    /// Answers one short frame on `client` through the test's worker lane.
    pub(super) fn short(&self, client: &mut BufReader<UnixStream>, frame: &str) -> String {
        writeln!(client.get_mut(), "{frame}").unwrap();
        handle_short_for_test(self.short.recv_timeout(WAIT).unwrap(), &self.shared).unwrap();
        let mut reply = String::new();
        client.read_line(&mut reply).unwrap();
        reply
    }

    pub(super) fn fired(&self) -> usize {
        self.plan.fired.load(Ordering::SeqCst)
    }

    pub(super) fn is_running(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }

    pub(super) fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap().unwrap();
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
