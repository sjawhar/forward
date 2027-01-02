#[cfg(test)]
use std::sync::{LazyLock, Mutex, mpsc};

use zeroize::Zeroizing;

use super::{Decision, Outcome};
use crate::capability::Capability;
use crate::grants::RegistrationId;
use crate::proto::ErrCode;
use crate::receipts::{RECEIPT_LEN, ReceiptCandidate};
use crate::server::approval::{Access, GrantAction, dispatch_access};
use crate::server::reply::{MintReply, RedeemReply};
use crate::server::{Shared, lock_state};

#[cfg(test)]
pub(super) struct MintPause {
    pub(super) entered: mpsc::SyncSender<()>,
    pub(super) resume: mpsc::Receiver<()>,
}

#[cfg(test)]
pub(super) fn mint_pause() -> &'static Mutex<Option<MintPause>> {
    static PAUSE: LazyLock<Mutex<Option<MintPause>>> = LazyLock::new(|| Mutex::new(None));
    &PAUSE
}

#[cfg(test)]
fn pause_before_receipt_mint() {
    let pause = mint_pause()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(pause) = pause {
        let _ = pause.entered.send(());
        let _ = pause.resume.recv();
    }
}

pub(super) fn finish_authorization(
    cap: Capability,
    epoch_before: u64,
    mut decision: Decision,
) -> Decision {
    if let Outcome::Grant(grant) = &decision.outcome {
        if decision.request_id.is_none() {
            decision.outcome = Outcome::Failed(ErrCode::Internal, "missing authorization ceremony");
            return decision;
        }
        #[cfg(test)]
        pause_before_receipt_mint();
        let origin = grant.scope.registration();
        decision.outcome = match ReceiptCandidate::generate() {
            Ok((candidate, wire)) => Outcome::Mint(MintReply {
                cap,
                candidate,
                wire,
                origin,
                lock_epoch: epoch_before,
            }),
            Err(_) => Outcome::Failed(ErrCode::Internal, "receipt entropy unavailable"),
        };
    }
    decision
}

pub(super) fn authorize(
    shared: &Shared,
    cap: &str,
    token_hex: Option<Zeroizing<String>>,
    tty: Option<String>,
    caller: &crate::peer::PeerIdentity,
    stamp: RegistrationId,
) -> Decision {
    let cap = match Capability::parse(cap) {
        Ok(cap) => cap,
        Err(error) => return Decision::new(Outcome::Failed(error, "invalid capability name")),
    };
    let access = Access {
        key: cap.key_name(),
        token_hex,
        tty,
        requested_ttl: None,
    };
    let epoch_before = lock_state(&shared.0).lock_epoch;
    let decision = dispatch_access(shared, &access, GrantAction::Authorize, caller, stamp);
    finish_authorization(cap, epoch_before, decision)
}

pub(super) fn redeem(shared: &Shared, receipt_hex: &str, expected_cap: &str) -> Decision {
    let cap = match Capability::parse(expected_cap) {
        Ok(cap) => cap,
        Err(error) => return Decision::new(Outcome::Failed(error, "invalid capability name")),
    };
    let Some(presented) = hygiene::hex::decode_exact(receipt_hex, RECEIPT_LEN) else {
        return Decision::new(Outcome::Failed(
            ErrCode::Denied,
            "receipt is not redeemable",
        ));
    };
    let epoch = lock_state(&shared.0).authority_epoch;
    Decision::new(Outcome::Redeem(RedeemReply {
        cap,
        presented,
        epoch,
    }))
}
