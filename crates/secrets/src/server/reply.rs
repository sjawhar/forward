use std::io::{self, IoSlice};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use nix::sys::socket::{MsgFlags, sendmsg};

use super::dispatch::Outcome;
use super::{Shared, State, lock_state};
use crate::proto::{ErrCode, Response, format_response};

mod capability;
mod grant;
pub(super) mod metadata;

#[cfg(test)]
pub(super) use capability::mint_failure;
pub(super) use capability::{MintReply, RedeemReply};
pub(super) use grant::GrantReply;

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

pub(super) fn header(stream: &UnixStream, response: &Response<'_>) -> io::Result<()> {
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
        Outcome::Hello(version) => {
            let fields = format!(
                "version={version} instance={} epoch={}",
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

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::{on_reserved, on_send};
