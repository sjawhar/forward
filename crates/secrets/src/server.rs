//! Unix-socket server coordination.

use std::io::Read;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::time::Duration;
#[cfg(test)]
use std::{io::Write, os::unix::net::UnixStream, thread};

#[cfg(test)]
use zeroize::Zeroizing;

use crate::Config;
use crate::capability_grants::CapabilityGrantTable;
use crate::decrypt::{Decryptor, HardwareGroup};
use crate::grants::{GrantTable, RegistrationId, Registry};
#[cfg(test)]
use crate::proto::{ErrCode, Request, parse_request};
use crate::receipts::ReceiptTable;
use crate::requests::{Queue, QueueLimits};
use crate::store::HumanStore;
#[cfg(test)]
use crate::{audit::sanitize_audit_value, grants::SessionToken};

mod admission;
mod approval;
mod connection;
mod dispatch;
mod grant_liveness;
mod listener;
mod maintenance;
mod pool;
#[cfg(test)]
#[path = "server/registration_tests/claims.rs"]
mod registration_claim_tests;
#[cfg(test)]
mod registration_tests;
mod reply;
#[allow(
    clippy::redundant_pub_crate,
    reason = "the daemon calls the crate-private shutdown-aware server entry point"
)]
mod serving;
mod subscribers;
mod worker;

#[cfg(test)]
use admission::{Admitted, ConnectionLane, accept_stamped, ready_request_lane, request_lane};
#[cfg(test)]
use connection::{audit_context, handle, handle_admitted_for_test as handle_admitted, read_frame};
#[cfg(test)]
use dispatch::{Outcome, dispatch};
use listener::listener;
pub use serving::serve;
#[cfg(test)]
use serving::serve_listener;
pub(crate) use serving::serve_until;
use subscribers::SubscriberHub;

type Shared = Arc<(Mutex<State>, Condvar)>;

const CONNECTION_WORKERS: usize = 8;
const CONNECTION_QUEUE_DEPTH: usize = 8;
const FAST_CONNECTION_WORKERS: usize = 1;
const FAST_CONNECTION_QUEUE_DEPTH: usize = 8;
const CONTROL_CONNECTION_WORKERS: usize = 1;
const CONTROL_CONNECTION_QUEUE_DEPTH: usize = 8;
const SUBSCRIPTION_CONNECTION_WORKERS: usize = 1;
const SUBSCRIPTION_CONNECTION_QUEUE_DEPTH: usize = 8;
#[cfg(test)]
const CONNECTION_CAPACITY: usize = CONNECTION_WORKERS + CONNECTION_QUEUE_DEPTH;
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_millis(250);
const CONNECTION_CAPACITY_RESPONSE: &[u8] = b"ERR\tINTERNAL\tconnection capacity reached\n";
pub(super) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct State {
    /// Identifies this daemon process so a harness can notice a restart.
    instance: String,
    registry: Registry,
    grants: GrantTable,
    receipts: ReceiptTable,
    capability_grants: CapabilityGrantTable,
    queue: Queue,
    store: HumanStore,
    decryptor: Decryptor,
    config: Config,
    lock_epoch: u64,
    authority_epoch: u64,
    authority_changed: Option<mpsc::SyncSender<()>>,
    subscribers: Arc<SubscriberHub>,
    stopping: bool,
    hardware_group: Option<HardwareGroup>,
    validation_slots: Vec<worker::ValidationSlot>,
    reply_lookups: Option<grant_liveness::LookupPool>,
}

impl State {
    fn new(config: Config) -> std::io::Result<Self> {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned();
        let instance = random_instance_id()?;
        Ok(Self {
            instance,
            registry: Registry::new(boot_id),
            grants: GrantTable::default(),
            receipts: ReceiptTable::default(),
            capability_grants: CapabilityGrantTable::default(),
            queue: Queue::new(QueueLimits {
                cooldown: config.cooldown,
                ttl: config.request_ttl,
                max_pending_per_scope: config.max_pending_per_scope,
            }),
            store: HumanStore::new(config.human_sources.clone()),
            decryptor: config.decryptor(),
            config,
            lock_epoch: 0,
            authority_epoch: 0,
            authority_changed: None,
            subscribers: Arc::new(SubscriberHub::default()),
            stopping: false,
            hardware_group: None,
            validation_slots: Vec::new(),
            reply_lookups: None,
        })
    }

    fn origin_live(&self, origin: Option<RegistrationId>) -> bool {
        origin.is_none_or(|id| {
            self.registry
                .by_id(id)
                .is_some_and(|row| row.registration.root.is_running())
        })
    }

    fn advance_authority(&mut self) {
        let Some(next) = self.authority_epoch.checked_add(1) else {
            // A reused epoch can validate authority exported before revocation.
            std::process::abort();
        };
        self.authority_epoch = next;
        self.capability_grants.clear();
        self.notify_authority_changed();
    }

    fn notify_authority_changed(&self) {
        if let Some(sender) = &self.authority_changed {
            let _ = sender.try_send(());
        }
    }

    // Return the peer pins to close after the caller releases State.
    fn retire_registrations(
        &mut self,
        ids: impl IntoIterator<Item = RegistrationId>,
    ) -> Vec<crate::peer::PeerIdentity> {
        let mut retired = Vec::new();
        let mut peers = Vec::new();
        let mut exported = false;
        for id in ids {
            if let Some(row) = self.registry.remove(id) {
                retired.push(id);
                exported |= row.exported_epoch == Some(self.authority_epoch);
                peers.push(row.registration.root);
            }
        }
        if retired.is_empty() {
            return peers;
        }
        self.grants.revoke_registrations(&retired);
        self.queue.retire(&retired);
        self.receipts.retire(&retired);
        self.capability_grants.retire(&retired);
        if exported {
            self.advance_authority();
        }
        peers
    }
}

fn lock_state(mutex: &Mutex<State>) -> MutexGuard<'_, State> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn wait_state<'a>(
    condvar: &Condvar,
    guard: MutexGuard<'a, State>,
    duration: Duration,
) -> MutexGuard<'a, State> {
    condvar
        .wait_timeout(guard, duration)
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0
}

/// Generate an identifier unique to this daemon process.
///
/// Grants and registrations are memory-only, so a restart silently invalidates
/// every registration a harness is holding. Reporting this value in the
/// handshake lets the harness detect that and re-register before its requests
/// start failing. It is an identity marker, not a credential: it authorizes
/// nothing, and a touch is still required for every new grant.
fn random_instance_id() -> std::io::Result<String> {
    use std::fmt::Write as _;

    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes
        .iter()
        .fold(String::with_capacity(32), |mut id, byte| {
            let _ = write!(id, "{byte:02x}");
            id
        }))
}

#[cfg(test)]
mod tests;
