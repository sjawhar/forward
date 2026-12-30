use std::time::{Duration, Instant};

use super::{HEARTBEAT_INTERVAL, Shared, lock_state};
use crate::audit::sanitize_audit_value;
use crate::grants::RegistrationId;
use crate::peer::Liveness;

pub(super) fn run(shared: &Shared) {
    let mut last_heartbeat = Instant::now();
    loop {
        let now = Instant::now();
        let (mutex, wake) = &**shared;
        let mut state = lock_state(mutex);
        if state.stopping {
            return;
        }
        let expired = !state.queue.sweep_timeouts(now).is_empty();
        let validations_expired = super::worker::expire_validations(&mut state, now);
        drop(state);
        if expired || validations_expired {
            wake.notify_all();
        }
        if now.duration_since(last_heartbeat) >= HEARTBEAT_INTERVAL {
            reap(shared);
            lock_state(mutex).notify_authority_changed();
            last_heartbeat = Instant::now();
        }
        let delay = HEARTBEAT_INTERVAL
            .saturating_sub(last_heartbeat.elapsed())
            .min(Duration::from_millis(100));
        std::thread::sleep(delay);
    }
}

pub(super) fn reap(shared: &Shared) {
    reap_with(shared, crate::peer::PeerIdentity::liveness);
}

fn reap_with(shared: &Shared, liveness: impl Fn(&crate::peer::PeerIdentity) -> Liveness) {
    let (mutex, wake) = &**shared;
    let through = lock_state(mutex).registry.watermark();
    let mut cursor = RegistrationId::default();
    let mut exited = Vec::new();
    while cursor < through {
        let batch = lock_state(mutex).registry.sweep_batch(cursor, through);
        let Some((last, _)) = batch.last() else { break };
        cursor = *last;
        exited.extend(
            batch
                .into_iter()
                .filter_map(|(id, root)| (liveness(&root) == Liveness::Exited).then_some(id)),
        );
    }
    if exited.is_empty() {
        return;
    }
    let mut state = lock_state(mutex);
    let names: Vec<_> = exited
        .iter()
        .filter_map(|&id| {
            state
                .registry
                .by_id(id)
                .map(|row| sanitize_audit_value(&row.registration.session))
        })
        .collect();
    let retired_peers = state.retire_registrations(exited);
    drop(state);
    wake.notify_all();
    drop(retired_peers);
    for name in names {
        tracing::info!(untrusted_registered_session = ?name, "pruned exited session registration");
    }
}

#[cfg(test)]
mod tests;
