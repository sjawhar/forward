use std::io::{self, IoSlice};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use nix::sys::socket::{MsgFlags, sendmsg};
use zeroize::Zeroizing;

use super::dispatch::Outcome;
use super::{Shared, State, lock_state};
use crate::capability::Capability;
use crate::grants::RegistrationId;
use crate::proto::{ErrCode, PROTOCOL_VERSION, Response, format_response};
use crate::receipts::ReceiptCandidate;

mod grant;
pub(super) mod metadata;

pub(super) use grant::GrantReply;

pub(super) struct MintReply {
    pub(super) cap: Capability,
    pub(super) candidate: ReceiptCandidate,
    pub(super) wire: Zeroizing<String>,
    pub(super) origin: Option<RegistrationId>,
    pub(super) lock_epoch: u64,
}

pub(super) struct RedeemReply {
    pub(super) cap: Capability,
    pub(super) presented: Zeroizing<Box<[u8]>>,
    pub(super) epoch: u64,
}

type Delivery = (&'static str, Option<usize>, io::Result<()>);

fn send_once(stream: &UnixStream, slices: &[IoSlice<'_>]) -> io::Result<usize> {
    Ok(sendmsg::<()>(
        stream.as_raw_fd(),
        slices,
        &[],
        MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
        None,
    )?)
}

fn send_counted(stream: &UnixStream, slices: &[IoSlice<'_>]) -> io::Result<usize> {
    #[cfg(test)]
    if let Some(result) = tests::send_hook(stream, slices) {
        return result;
    }
    send_once(stream, slices)
}

fn require_full(sent: usize, expected: usize) -> io::Result<()> {
    if sent != expected {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "partial response"));
    }
    Ok(())
}

fn send(stream: &UnixStream, slices: &[IoSlice<'_>]) -> io::Result<()> {
    require_full(
        send_counted(stream, slices)?,
        slices.iter().map(|part| part.len()).sum(),
    )
}

fn header(stream: &UnixStream, response: &Response<'_>) -> io::Result<()> {
    send(
        stream,
        &[IoSlice::new(format_response(response).as_bytes())],
    )
}

pub(super) fn failed(stream: &UnixStream, code: ErrCode, reason: &'static str) -> io::Result<()> {
    header(stream, &Response::Failed(code, reason))
}

fn refused(stream: &UnixStream, code: ErrCode, reason: &'static str) -> Delivery {
    (code.wire(), None, failed(stream, code, reason))
}

const fn success(result: io::Result<()>, bytes: Option<usize>) -> Delivery {
    if result.is_ok() {
        ("ok", bytes, result)
    } else {
        ("write_failed", None, result)
    }
}

pub(super) fn deliver(
    stream: &UnixStream,
    shared: &Shared,
    outcome: Outcome,
    report: impl FnOnce(&'static str, Option<usize>),
) -> Delivery {
    let terminal_check = match &outcome {
        Outcome::Grant(grant) => grant.check_terminal(shared),
        _ => grant::TerminalCheck::NotRequired,
    };
    #[cfg(test)]
    if let grant::TerminalCheck::Checked(Ok(evidence)) = terminal_check {
        tests::terminal::sampled(evidence.deadline());
    }
    let mut state = lock_state(&shared.0);
    if state.stopping {
        return ("denied", None, Ok(()));
    }
    let delivery = match outcome {
        Outcome::Ok => success(header(stream, &Response::Ok), None),
        Outcome::Failed(code, reason) => refused(stream, code, reason),
        Outcome::Hello => {
            let fields = format!(
                "version={PROTOCOL_VERSION} instance={} epoch={}",
                state.instance, state.authority_epoch
            );
            let sent = header(stream, &Response::OkFields(&fields));
            success(sent, None)
        }
        Outcome::Grant(grant) => grant.send(stream, &state, terminal_check),
        Outcome::Mint(mint) => mint.send(stream, &mut state),
        Outcome::Redeem(redeem) => {
            let cap = redeem.cap.clone();
            let delivered = redeem.send(stream, &mut state);
            tracing::info!(cap = %cap.as_str(), redeemed = delivered.0 == "ok", "capability receipt redemption");
            delivered
        }
    };
    report(delivery.0, delivery.1);
    drop(state);
    delivery
}

pub(super) fn mint_failure(error: &io::Error) -> (ErrCode, &'static str) {
    if error.kind() == io::ErrorKind::WouldBlock {
        (ErrCode::TooManyPending, "too many outstanding receipts")
    } else {
        (ErrCode::Internal, "receipt entropy unavailable")
    }
}

impl MintReply {
    fn send(self, stream: &UnixStream, state: &mut State) -> Delivery {
        if state.lock_epoch != self.lock_epoch || !state.origin_live(self.origin) {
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
    fn send(self, stream: &UnixStream, state: &mut State) -> Delivery {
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
                    epoch == lock_epoch
                        && origin.is_none_or(|id| {
                            registry
                                .by_id(id)
                                .is_some_and(|row| row.registration.root.is_running())
                        })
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
        let fields = format!(
            "status=redeemed cap={} instance={} epoch={} ttl={ttl}",
            self.cap.as_str(),
            state.instance,
            state.authority_epoch
        );
        let result = header(stream, &Response::OkFields(&fields));
        if result.is_err() {
            state.capability_grants.remove(index);
        } else if let Some(id) = origin {
            state.registry.mark_exported(id, state.authority_epoch);
        }
        success(result, None)
    }
}

#[cfg(test)]
mod tests;
