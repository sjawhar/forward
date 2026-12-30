use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::thread::JoinHandle;

use super::*;
use crate::peer::{PeerIdentity, current_for_test};
use crate::server::{State, dispatch, parse_request};

pub(super) const TOKEN: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const WAIT: Duration = Duration::from_secs(4);
pub(super) type HardwareState = (Option<(RequestId, u64)>, Option<Instant>);

pub(super) struct Fixture {
    directory: tempfile::TempDir,
    pub(super) shared: Shared,
    events: Option<mpsc::Receiver<Point>>,
    resume: Option<mpsc::Sender<()>>,
    worker: Option<JoinHandle<()>>,
    maintenance: Option<JoinHandle<()>>,
}

impl Fixture {
    pub(super) fn start(script: Option<&str>, probe: bool, ttl: Duration) -> Self {
        Self::start_for(script, probe, ttl, &current_for_test())
    }

    pub(super) fn start_for(
        script: Option<&str>,
        probe: bool,
        ttl: Duration,
        caller: &PeerIdentity,
    ) -> Self {
        Self::start_configured(script, probe, ttl, caller, LookupPool::start(), |_, _| {})
    }

    pub(super) fn start_configured(
        script: Option<&str>,
        probe: bool,
        ttl: Duration,
        caller: &PeerIdentity,
        lookups: LookupPool,
        configure: impl FnOnce(&mut crate::Config, &Path),
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::create_dir(path.join("human")).unwrap();
        std::fs::write(path.join("human/KEY.env"), "synthetic ciphertext").unwrap();
        let mut config = crate::server::tests::test_config(path);
        config.sops_bin = path.join("sops-fixture");
        if let Some(script) = script {
            write_executable(&config.sops_bin, script);
        }
        config.request_ttl = ttl;
        config.cooldown = Duration::ZERO;
        if probe {
            config.pcsc_socket = Some(path.to_owned());
            let probe_path = path.join("probe-fixture");
            write_executable(
                &probe_path,
                r#"#!/bin/sh
root=$(dirname "$0")
touch "$root/probe-running"
while [ ! -e "$root/release-probe" ]; do sleep 0.01; done
"#,
            );
            config.yubikey_probe_argv = vec![probe_path.to_str().unwrap().to_owned()];
        }
        configure(&mut config, path);
        let shared = Arc::new((Mutex::new(State::new(config).unwrap()), Condvar::new()));
        let register = format!("REGISTER\tsession=hardware\ttoken={TOKEN}\tpid=1");
        assert!(matches!(
            command_for(&shared, &register, caller),
            Outcome::Ok
        ));
        let (observed, events) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let hardware = Arc::clone(&shared);
        let worker = thread::spawn(move || {
            observation::install(move |point| {
                if observed.send(point).is_ok() {
                    let _ = released.recv_timeout(WAIT);
                }
            });
            worker(&hardware, &start_validators(&hardware), &lookups);
        });
        Self {
            directory,
            shared,
            events: Some(events),
            resume: Some(resume),
            worker: Some(worker),
            maintenance: None,
        }
    }

    pub(super) fn start_maintenance(&mut self) {
        assert!(self.maintenance.is_none());
        let shared = Arc::clone(&self.shared);
        self.maintenance = Some(thread::spawn(move || {
            crate::server::maintenance::run(&shared);
        }));
    }

    pub(super) fn request(&self) -> JoinHandle<Outcome> {
        self.request_for(current_for_test())
    }

    pub(super) fn request_for(&self, caller: PeerIdentity) -> JoinHandle<Outcome> {
        let shared = Arc::clone(&self.shared);
        thread::spawn(move || request_for(&shared, &caller))
    }

    pub(super) fn enter(&self, expected: Point) -> Instant {
        let actual = self.events.as_ref().unwrap().recv_timeout(WAIT).unwrap();
        assert_eq!(actual, expected, "hardware checkpoint");
        Instant::now()
    }

    pub(super) fn release(&self) {
        self.resume.as_ref().unwrap().send(()).unwrap();
    }

    pub(super) fn pass(&self, expected: Point) {
        self.enter(expected);
        self.release();
    }

    pub(super) fn file(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub(super) fn sample(&self) -> HardwareState {
        lock_state(&self.shared.0).queue.hardware_state()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        lock_state(&self.shared.0).stopping = true;
        self.shared.1.notify_all();
        self.resume.take();
        self.events.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some(maintenance) = self.maintenance.take() {
            let _ = maintenance.join();
        }
    }
}

pub(super) fn request_for(shared: &Shared, caller: &PeerIdentity) -> Outcome {
    command_for(shared, &format!("REQUEST\tkey=KEY\ttoken={TOKEN}"), caller)
}

fn command_for(shared: &Shared, line: &str, caller: &PeerIdentity) -> Outcome {
    let stamp = lock_state(&shared.0).registry.watermark();
    dispatch(
        parse_request(line.as_bytes()).unwrap(),
        shared,
        caller,
        stamp,
    )
    .outcome
}

pub(super) fn wait_for_file(path: &Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(started.elapsed() < WAIT, "child did not reach {path:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn write_executable(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}
