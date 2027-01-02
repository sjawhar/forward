//! Broker-owned grants for non-secret capabilities.
//!
//! These entries are authority records, not secret values. The broker expires
//! them on its monotonic clock and clears them atomically with `LOCK`.

use std::time::Instant;

use crate::capability::Capability;
use crate::grants::RegistrationId;

struct Entry {
    cap: Capability,
    deadline: Instant,
    origin: Option<RegistrationId>,
}

impl Entry {
    /// The whole seconds left before this grant's deadline, or `None` when the
    /// deadline is not later than `now`.
    fn remaining_secs(&self, now: Instant) -> Option<u64> {
        (self.deadline > now).then(|| self.deadline.saturating_duration_since(now).as_secs())
    }
}

/// Capability authority issued by receipt redemption.
///
/// Capability entries deliberately do not share [`crate::grants::GrantTable`]:
/// secret lookup grants have no per-entry deadline, while these entries do.
#[derive(Default)]
pub struct CapabilityGrantTable {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for CapabilityGrantTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CapabilityGrantTable")
            .field("active", &self.entries.len())
            .finish()
    }
}

impl CapabilityGrantTable {
    /// Record a redeemed capability until the broker's authoritative deadline.
    pub(crate) fn reserve(
        &mut self,
        cap: Capability,
        deadline: Instant,
        origin: Option<RegistrationId>,
    ) -> usize {
        self.entries.push(Entry {
            cap,
            deadline,
            origin,
        });
        self.entries.len().saturating_sub(1)
    }

    #[cfg(test)]
    pub(crate) fn insert(&mut self, cap: Capability, deadline: Instant) -> usize {
        self.reserve(cap, deadline, None)
    }

    pub(crate) fn remove(&mut self, index: usize) {
        self.entries.swap_remove(index);
    }

    pub(crate) fn retire(&mut self, ids: &[RegistrationId]) {
        self.entries
            .retain(|entry| entry.origin.is_none_or(|id| !ids.contains(&id)));
    }

    #[cfg(test)]
    /// Return the broker-owned remaining lifetime for the just-recorded grant.
    pub(crate) fn remaining_secs(&self, index: usize, now: Instant) -> Option<u64> {
        self.entries.get(index)?.remaining_secs(now)
    }

    /// Each grant whose deadline is later than `now`, in table order: its
    /// capability and its whole seconds left.
    pub(crate) fn live(&self, now: Instant) -> impl Iterator<Item = (&Capability, u64)> {
        self.entries
            .iter()
            .filter_map(move |entry| Some((&entry.cap, entry.remaining_secs(now)?)))
    }

    /// Remove grants whose broker-owned deadline has passed.
    pub(crate) fn sweep(&mut self, now: Instant) {
        self.entries
            .retain(|entry| entry.remaining_secs(now).is_some());
    }

    /// Forget every live capability grant as part of `LOCK`.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    pub(crate) const fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn browser() -> Capability {
        Capability::parse("browser").unwrap()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn grants_expire_at_their_authoritative_deadlines() {
        let now = Instant::now();
        let mut grants = CapabilityGrantTable::default();

        grants.insert(browser(), now + Duration::from_secs(1));
        let second = grants.insert(browser(), now + Duration::from_secs(2));
        assert_eq!(grants.remaining_secs(second, now), Some(2));
        grants.sweep(now + Duration::from_secs(1));

        assert_eq!(grants.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn clear_forgets_live_capability_grants() {
        let now = Instant::now();
        let mut grants = CapabilityGrantTable::default();
        grants.insert(browser(), now + Duration::from_secs(1));

        grants.clear();

        assert_eq!(grants.len(), 0);
    }

    #[test]
    fn deadline_is_live_only_strictly_before_expiry() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let entry = Entry {
            cap: browser(),
            deadline,
            origin: None,
        };

        assert_eq!(entry.remaining_secs(now), Some(1));
        assert_eq!(entry.remaining_secs(deadline), None);
    }

    #[test]
    fn an_unsorted_retirement_removes_each_matching_capability() {
        let now = Instant::now();
        let deadline = now.checked_add(Duration::from_secs(1)).unwrap();
        let mut grants = CapabilityGrantTable::default();
        let first = RegistrationId(1);
        let second = RegistrationId(2);
        for origin in [first, second] {
            grants.reserve(browser(), deadline, Some(origin));
        }
        grants.insert(Capability::parse("survivor").unwrap(), deadline);
        grants.retire(&[second, first]);
        assert!(
            grants
                .live(now)
                .map(|(cap, _)| cap.as_str())
                .eq(["survivor"]),
            "an unsorted retirement retained a retired capability"
        );
    }
}
