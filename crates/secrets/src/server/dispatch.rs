use std::fmt;

use super::Shared;
use super::approval::{GrantAction, dispatch_access};
use super::lease::LEASE_VERSION;
use super::reply::{GrantReply, MintReply, RedeemReply};
use crate::grants::{RegistrationId, ScopeKind};
use crate::proto::{ErrCode, PROTOCOL_VERSION, Request};
use crate::requests::RequestId;

mod capability;
mod control;

#[cfg(test)]
use capability::{MintPause, finish_authorization, mint_pause};
use capability::{authorize, redeem};
use control::{deny, lock, register, unregister};

pub(super) enum Outcome {
    Ok,
    Hello(u32),
    Grant(GrantReply),
    Mint(MintReply),
    Redeem(RedeemReply),
    Failed(ErrCode, &'static str),
}

impl fmt::Debug for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => formatter.write_str("Ok"),
            Self::Hello(version) => formatter.debug_tuple("Hello").field(version).finish(),
            Self::Grant(_) => formatter.write_str("Grant"),
            Self::Mint(_) => formatter.write_str("Mint(<redacted>)"),
            Self::Redeem(_) => formatter.write_str("Redeem(<redacted>)"),
            Self::Failed(code, message) => formatter
                .debug_tuple("Failed")
                .field(code)
                .field(message)
                .finish(),
        }
    }
}

#[derive(Debug)]
pub(super) struct Decision {
    pub(super) outcome: Outcome,
    pub(super) scope_kind: Option<ScopeKind>,
    pub(super) scope_omp_pid: Option<u32>,
    pub(super) source: Option<String>,
    pub(super) request_id: Option<RequestId>,
}

impl Decision {
    pub(super) const fn new(outcome: Outcome) -> Self {
        Self {
            outcome,
            scope_kind: None,
            scope_omp_pid: None,
            source: None,
            request_id: None,
        }
    }
}

pub(super) fn dispatch(
    request: Request,
    shared: &Shared,
    caller: &crate::peer::PeerIdentity,
    stamp: RegistrationId,
) -> Decision {
    match request {
        Request::Hello { version } => {
            Decision::new(if matches!(version, PROTOCOL_VERSION | LEASE_VERSION) {
                Outcome::Hello(version)
            } else {
                Outcome::Failed(ErrCode::VersionMismatch, "unsupported protocol version")
            })
        }
        Request::Register {
            token_hex,
            session,
            pid: _wire_pid,
        } => register(shared, &token_hex, &session, caller, stamp),
        Request::Unregister { session } => unregister(shared, &session, caller, stamp),
        Request::Get { key, .. } | Request::RequestGrant { key, .. }
            if key.starts_with(crate::capability::CAPABILITY_KEY_PREFIX) =>
        {
            Decision::new(Outcome::Failed(
                ErrCode::NotHumanKey,
                "capability keys hold no retrievable value",
            ))
        }
        Request::Get {
            key,
            token_hex,
            tty,
            ttl_secs,
        } => {
            let access = super::approval::Access {
                key,
                token_hex,
                tty,
                requested_ttl: ttl_secs,
            };
            dispatch_access(shared, &access, GrantAction::Read, caller, stamp)
        }
        Request::RequestGrant {
            key,
            token_hex,
            tty,
            ttl_secs,
        } => {
            let access = super::approval::Access {
                key,
                token_hex,
                tty,
                requested_ttl: ttl_secs,
            };
            dispatch_access(shared, &access, GrantAction::Request, caller, stamp)
        }
        Request::Deny { id } => deny(shared, id),
        Request::Lock => lock(shared),
        Request::Grants | Request::Subscribe => Decision::new(Outcome::Failed(
            ErrCode::BadRequest,
            "request is connection-scoped",
        )),
        Request::Authorize {
            cap,
            token_hex,
            tty,
        } => authorize(shared, &cap, token_hex, tty, caller, stamp),
        Request::Redeem { receipt_hex, cap } => redeem(shared, &receipt_hex, &cap),
    }
}

pub(super) fn request_key(request: &Request) -> Option<&str> {
    match request {
        Request::Get { key, .. } | Request::RequestGrant { key, .. } => Some(key),
        Request::Hello { .. }
        | Request::Register { .. }
        | Request::Unregister { .. }
        | Request::Grants
        | Request::Deny { .. }
        | Request::Lock
        | Request::Subscribe
        | Request::Authorize { .. }
        | Request::Redeem { .. } => None,
    }
}

#[cfg(test)]
mod tests;
