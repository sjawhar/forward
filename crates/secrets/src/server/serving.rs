use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;

use super::admission::{self, Lanes};
use super::connection::{ShortConnection, handle_short};
use super::pool::{self, Submitter};
use super::reply::metadata;
use super::{
    CONNECTION_QUEUE_DEPTH, CONNECTION_READ_TIMEOUT, CONNECTION_WORKERS,
    CONTROL_CONNECTION_QUEUE_DEPTH, CONTROL_CONNECTION_WORKERS, FAST_CONNECTION_QUEUE_DEPTH,
    FAST_CONNECTION_WORKERS, SUBSCRIPTION_CONNECTION_QUEUE_DEPTH, SUBSCRIPTION_CONNECTION_WORKERS,
    Shared, State, grant_liveness, listener, lock_state, maintenance, subscribers, worker,
};
use crate::Config;

fn start_connection_workers(
    shared: &Shared,
    workers: usize,
    depth: usize,
    metadata_writer: &metadata::Writer,
) -> Submitter<ShortConnection> {
    let shared = Arc::clone(shared);
    let metadata_writer = metadata_writer.clone();
    pool::spawn(workers, depth, move |connection| {
        if let Err(error) = handle_short(connection, &shared, &metadata_writer) {
            tracing::warn!(%error, "client connection failed");
        }
    })
}

pub(super) fn serve_listener(
    listener: UnixListener,
    config: Config,
    stop: Option<&AtomicBool>,
) -> std::io::Result<()> {
    serve_with_sweep(listener, config, stop, |shared| {
        let tokenless_shared = Arc::clone(shared);
        thread::spawn(move || grant_liveness::prune_tokenless(&tokenless_shared));
    })
}

pub(super) fn serve_with_sweep(
    listener: UnixListener,
    config: Config,
    stop: Option<&AtomicBool>,
    start_sweeper: impl FnOnce(&Shared),
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let mut state = State::new(config)?;
    let (legacy_limit, lease_limit) = admission::registration_limits()?;
    state.registry.set_legacy_limit(legacy_limit);
    tracing::info!(legacy_limit, lease_limit, "registration capacity");
    state.authority_changed = Some(sender);
    state.reply_lookups = Some(grant_liveness::LookupPool::start());
    let shared = Arc::new((Mutex::new(state), Condvar::new()));
    let maintenance_shared = Arc::clone(&shared);
    let _maintenance = thread::Builder::new()
        .name("secretsd-maint".into())
        .spawn(move || maintenance::run(&maintenance_shared))?;
    start_sweeper(&shared);
    let publisher_shared = Arc::clone(&shared);
    let _publisher = thread::spawn(move || subscribers::publish(&publisher_shared, &receiver));
    worker::start(&shared);
    let metadata_writer = metadata::Writer::start();
    let start =
        |workers, depth| start_connection_workers(&shared, workers, depth, &metadata_writer);
    let main_sender = start(CONNECTION_WORKERS, CONNECTION_QUEUE_DEPTH);
    let fast_sender = start(FAST_CONNECTION_WORKERS, FAST_CONNECTION_QUEUE_DEPTH);
    let control_sender = start(CONTROL_CONNECTION_WORKERS, CONTROL_CONNECTION_QUEUE_DEPTH);
    let subscription_sender = start(
        SUBSCRIPTION_CONNECTION_WORKERS,
        SUBSCRIPTION_CONNECTION_QUEUE_DEPTH,
    );
    let lanes = Lanes {
        main: main_sender,
        fast: fast_sender,
        control: control_sender,
        subscription: subscription_sender,
    };
    let result = admission::run(
        listener,
        &lanes,
        &shared,
        stop,
        lease_limit,
        &metadata_writer,
    );
    let cleaned_up = stop_hardware(&shared, &metadata_writer);
    metadata_writer.wait_idle();
    if result.is_err()
        && let Err(error) = &cleaned_up
    {
        tracing::warn!(%error, "hardware shutdown failed");
    }
    result.and(cleaned_up)
}

fn stop_hardware(shared: &Shared, metadata_writer: &metadata::Writer) -> std::io::Result<()> {
    let (mutex, wake) = &**shared;
    // Reply delivery and its audit record hold this same lock.
    lock_state(mutex).commit_stop(metadata_writer);
    wake.notify_all();
    let mut state = wake
        .wait_timeout_while(lock_state(mutex), CONNECTION_READ_TIMEOUT, |state| {
            !state.queue.hardware_idle()
        })
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0;
    let idle = state.queue.hardware_idle();
    let group = state.hardware_group.take();
    drop(state);
    if idle {
        Ok(())
    } else {
        if let Some(group) = group
            && let Err(error) = group.stop()
        {
            tracing::warn!(%error, "could not signal hardware process group");
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "hardware cleanup timed out",
        ))
    }
}

/// Serve Unix-socket clients until the listener is closed.
pub fn serve(config: Config) -> std::io::Result<()> {
    serve_until(config, None)
}

pub(crate) fn serve_until(config: Config, stop: Option<&AtomicBool>) -> std::io::Result<()> {
    if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Ok(());
    }
    serve_listener(listener(&config)?, config, stop)
}
