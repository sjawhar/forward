//! Single-use attestation receipts for capability authorizations.
//!
//! A receipt lets a process outside the session tree (forward serve) verify
//! with this daemon that a touch ceremony completed, without becoming able to
//! read anything. Receipts are not secrets-shaped: never persisted, never
//! logged, dead after one redeem or sixty seconds.

use std::io::Read as _;
use std::time::{Duration, Instant};

use hygiene::hex;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::capability::Capability;
use crate::grants::RegistrationId;

/// Receipt entropy in bytes; hex-encoded on the wire (double this length).
pub const RECEIPT_LEN: usize = 32;
/// A receipt is redeemed by the very next hop; a minute is generous.
pub const RECEIPT_TTL: Duration = Duration::from_mins(1);
/// Receipts are minted one per successful touch ceremony; this bound exists
/// only so a pathological caller cannot grow the table. Minting fails rather
/// than invalidating a live receipt when the bound is reached.
const MAX_RECEIPTS: usize = 32;

pub(crate) struct ReceiptCandidate(Zeroizing<Box<[u8]>>);

impl ReceiptCandidate {
    pub(crate) fn generate() -> std::io::Result<(Self, Zeroizing<String>)> {
        let mut id = Zeroizing::new(vec![0_u8; RECEIPT_LEN].into_boxed_slice());
        std::fs::File::open("/dev/urandom")?.read_exact(id.as_mut())?;
        let wire = hex::encode(id.as_ref());
        Ok((Self(id), wire))
    }
}

struct Entry {
    // The Vec moves this pointer, not credential bytes, during reallocation,
    // removal, and retention.
    id: Zeroizing<Box<[u8]>>,
    cap: Capability,
    minted: Instant,
    origin: Option<RegistrationId>,
    lock_epoch: u64,
}

impl Entry {
    /// Whether this receipt is younger than `RECEIPT_TTL` at `now`.
    fn is_live(&self, now: Instant) -> bool {
        now.duration_since(self.minted) < RECEIPT_TTL
    }
}

/// Outstanding receipts. No values live here.
#[derive(Default)]
pub struct ReceiptTable {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for ReceiptTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReceiptTable")
            .field("outstanding", &self.entries.len())
            .finish()
    }
}

impl ReceiptTable {
    #[cfg(test)]
    pub(crate) fn mint(
        &mut self,
        cap: &Capability,
        now: Instant,
    ) -> std::io::Result<Zeroizing<String>> {
        let (candidate, wire) = ReceiptCandidate::generate()?;
        self.insert(candidate, cap.clone(), None, 0, now)?;
        Ok(wire)
    }

    pub(crate) fn insert(
        &mut self,
        candidate: ReceiptCandidate,
        cap: Capability,
        origin: Option<RegistrationId>,
        lock_epoch: u64,
        now: Instant,
    ) -> std::io::Result<usize> {
        self.sweep(now);
        if self.entries.len() >= MAX_RECEIPTS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "too many outstanding receipts",
            ));
        }
        if self.position(candidate.0.as_ref()).is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "duplicate receipt",
            ));
        }
        let index = self.entries.len();
        self.entries.push(Entry {
            id: candidate.0,
            cap,
            origin,
            lock_epoch,
            minted: now,
        });
        Ok(index)
    }

    // Indices only travel within one locked send transaction.
    pub(crate) fn remove(&mut self, index: usize) {
        self.entries.swap_remove(index);
    }

    fn position(&self, presented: &[u8]) -> Option<usize> {
        let mut position = 0;
        let mut found = subtle::Choice::from(0);
        for (index, entry) in self.entries.iter().enumerate() {
            let stored: &[u8] = entry.id.as_ref();
            let matches = stored.ct_eq(presented);
            let mask = 0_usize.wrapping_sub(usize::from((matches & !found).unwrap_u8()));
            position = (position & !mask) | (index & mask);
            found |= matches;
        }
        bool::from(found).then_some(position)
    }

    pub(crate) fn take_valid(
        &mut self,
        presented: &[u8],
        expected: &Capability,
        now: Instant,
        valid: impl FnOnce(Option<RegistrationId>, u64) -> bool,
    ) -> Option<(Capability, Option<RegistrationId>)> {
        let index = self.position(presented)?;
        let entry = self.entries.get(index)?;
        if entry.cap != *expected || !entry.is_live(now) || !valid(entry.origin, entry.lock_epoch) {
            return None;
        }
        let entry = self.entries.swap_remove(index);
        Some((entry.cap, entry.origin))
    }

    #[cfg(test)]
    pub(crate) fn redeem(
        &mut self,
        text: &str,
        expected: &Capability,
        now: Instant,
    ) -> Option<Capability> {
        let presented = hex::decode_exact(text, RECEIPT_LEN)?;
        self.take_valid(presented.as_ref(), expected, now, |_, _| true)
            .map(|(cap, _)| cap)
    }

    pub(crate) fn retire(&mut self, ids: &[RegistrationId]) {
        self.entries
            .retain(|entry| entry.origin.is_none_or(|id| !ids.contains(&id)));
    }

    /// Drop expired receipts.
    pub fn sweep(&mut self, now: Instant) {
        self.entries.retain(|entry| entry.is_live(now));
    }

    /// Each receipt not yet redeemed and younger than `RECEIPT_TTL`, in table
    /// order: its capability and its whole seconds left. Never the receipt.
    pub(crate) fn live(&self, now: Instant) -> impl Iterator<Item = (&Capability, u64)> {
        self.entries
            .iter()
            .filter(move |entry| entry.is_live(now))
            .map(move |entry| {
                let left = RECEIPT_TTL.saturating_sub(now.duration_since(entry.minted));
                (&entry.cap, left.as_secs())
            })
    }

    /// Forget every outstanding receipt. `LOCK` calls this in the same
    /// critical section that revokes grants: a receipt is standing authority
    /// exactly like a grant, and an attestation minted before a lock must not
    /// outlive it.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests;
