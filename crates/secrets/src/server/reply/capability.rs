use std::io::{self, IoSlice};
use std::os::unix::net::UnixStream;
use std::time::Instant;

use zeroize::Zeroizing;

use super::{Delivery, State, header, refused, send, success};
use crate::capability::Capability;
use crate::grants::RegistrationId;
use crate::proto::{ErrCode, Response};
use crate::receipts::ReceiptCandidate;

pub(in crate::server) struct MintReply {
    pub(in crate::server) cap: Capability,
    pub(in crate::server) candidate: ReceiptCandidate,
    pub(in crate::server) wire: Zeroizing<String>,
    pub(in crate::server) origin: Option<RegistrationId>,
    pub(in crate::server) lock_epoch: u64,
}

pub(in crate::server) struct RedeemReply {
    pub(in crate::server) cap: Capability,
    pub(in crate::server) presented: Zeroizing<Box<[u8]>>,
    pub(in crate::server) epoch: u64,
}

pub(in crate::server) fn mint_failure(error: &io::Error) -> (ErrCode, &'static str) {
    if error.kind() == io::ErrorKind::WouldBlock {
        (ErrCode::TooManyPending, "too many outstanding receipts")
    } else {
        (ErrCode::Internal, "receipt entropy unavailable")
    }
}

impl MintReply {
    pub(super) fn send(self, stream: &UnixStream, state: &mut State) -> Delivery {
        if state.lock_epoch != self.lock_epoch {
            return refused(
                stream,
                ErrCode::Denied,
                "authorization revoked before delivery",
            );
        }
        let index = match state.receipts.insert(
            self.candidate,
            self.cap,
            self.origin,
            self.lock_epoch,
            Instant::now(),
        ) {
            Ok(index) => index,
            Err(error) => {
                let (code, reason) = mint_failure(&error);
                return refused(stream, code, reason);
            }
        };
        if !state.origin_live(self.origin) {
            state.receipts.remove(index);
            return refused(
                stream,
                ErrCode::Denied,
                "authorization revoked before delivery",
            );
        }
        let result = send(
            stream,
            &[
                IoSlice::new(b"OK\tstatus=authorized receipt="),
                IoSlice::new(self.wire.as_bytes()),
                IoSlice::new(b"\n"),
            ],
        );
        if result.is_err() {
            state.receipts.remove(index);
        }
        success(result, None)
    }
}

impl RedeemReply {
    pub(super) fn send(self, stream: &UnixStream, state: &mut State) -> Delivery {
        let now = Instant::now();
        if self.epoch != state.authority_epoch {
            return refused(
                stream,
                ErrCode::Denied,
                "authority changed before redemption",
            );
        }
        let Some(deadline) = now.checked_add(state.config.max_grant) else {
            return refused(
                stream,
                ErrCode::Internal,
                "capability grant deadline is out of range",
            );
        };
        let ttl = state.config.max_grant.as_secs();
        let registry = &state.registry;
        let lock_epoch = state.lock_epoch;
        let Some((cap, origin)) =
            state
                .receipts
                .take_valid(self.presented.as_ref(), &self.cap, now, |origin, epoch| {
                    epoch == lock_epoch && origin.is_none_or(|id| registry.active(id))
                })
        else {
            return refused(stream, ErrCode::Denied, "receipt is not redeemable");
        };
        if ttl == 0 {
            return refused(
                stream,
                ErrCode::Internal,
                "capability grant lifetime is zero",
            );
        }
        let index = state.capability_grants.reserve(cap, deadline, origin);
        #[cfg(test)]
        super::tests::after_reserve(state);
        let fields = format!(
            "status=redeemed cap={} instance={} epoch={} ttl={ttl}",
            self.cap.as_str(),
            state.instance,
            state.authority_epoch
        );
        if !state.origin_live(origin) {
            state.capability_grants.remove(index);
            return refused(
                stream,
                ErrCode::Denied,
                "receipt origin revoked before delivery",
            );
        }
        let result = header(stream, &Response::OkFields(&fields));
        if result.is_err() {
            state.capability_grants.remove(index);
        } else if let Some(id) = origin {
            state.registry.mark_exported(id, state.authority_epoch);
        }
        success(result, None)
    }
}
