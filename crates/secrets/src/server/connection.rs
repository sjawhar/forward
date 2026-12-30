use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use containment::uid::same_user;
use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use nix::unistd::geteuid;
use zeroize::Zeroizing;

use super::admission::Admitted;
use super::dispatch::{dispatch, request_key};
use super::reply::metadata;
use super::{CONNECTION_READ_TIMEOUT, Shared, lock_state, reply};
use crate::audit::sanitize_audit_value;
use crate::grants::{RegistrationId, SessionToken};
use crate::proto::{ErrCode, MAX_FRAME_BYTES, Request, parse_request};

#[derive(Debug)]
pub(super) struct AuditContext {
    key: String,
    untrusted_registered_session: Option<String>,
    registered_root_pid: Option<i32>,
}

pub(super) fn audit_context(
    request: &Request,
    shared: &Shared,
    stamp: RegistrationId,
) -> AuditContext {
    let mut audit = AuditContext {
        key: match request {
            Request::Authorize { cap, .. } => {
                sanitize_audit_value(&format!("CAP_{}", cap.to_ascii_uppercase()))
            }
            _ => request_key(request).map_or_else(|| "-".to_owned(), sanitize_audit_value),
        },
        untrusted_registered_session: None,
        registered_root_pid: None,
    };
    let token_hex = match request {
        Request::Get { token_hex, .. }
        | Request::RequestGrant { token_hex, .. }
        | Request::Authorize { token_hex, .. } => token_hex,
        Request::Register { session, .. } => {
            // The pid on the wire is not recorded: `caller_pid` on the log line
            // carries the kernel's view of who actually registered.
            audit.untrusted_registered_session = Some(sanitize_audit_value(session));
            return audit;
        }
        Request::Hello { .. }
        | Request::Unregister { .. }
        | Request::Grants
        | Request::Deny { .. }
        | Request::Lock
        | Request::Subscribe
        | Request::Redeem { .. } => return audit,
    };
    let Some(token) = token_hex
        .as_deref()
        .and_then(|token_hex| SessionToken::parse_hex(token_hex.as_str()).ok())
    else {
        return audit;
    };
    let (mutex, _) = &**shared;
    let state = lock_state(mutex);
    let Some(registration) = state
        .registry
        .registration(&token)
        .filter(|row| row.id <= stamp)
        .map(|row| row.registration.clone())
    else {
        return audit;
    };
    drop(state);
    audit.untrusted_registered_session = Some(sanitize_audit_value(&registration.session));
    audit.registered_root_pid = registration.root.pid();
    audit
}

pub(super) fn read_frame(stream: &mut UnixStream) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut read_buffer = Zeroizing::new(vec![0_u8; MAX_FRAME_BYTES + 1]);
    let mut frame = Zeroizing::new(Vec::with_capacity(MAX_FRAME_BYTES + 1));
    loop {
        let remaining = (MAX_FRAME_BYTES + 1).saturating_sub(frame.len());
        if remaining == 0 {
            break;
        }
        let writable = read_buffer
            .get_mut(..remaining)
            .ok_or_else(|| std::io::Error::other("frame buffer bounds invalid"))?;
        let bytes = stream.read(writable)?;
        if bytes == 0 {
            break;
        }
        let chunk = read_buffer
            .get(..bytes)
            .ok_or_else(|| std::io::Error::other("frame read exceeded buffer"))?;
        if let Some(newline) = chunk.iter().position(|byte| *byte == b'\n') {
            let line = chunk
                .get(..=newline)
                .ok_or_else(|| std::io::Error::other("frame newline exceeded buffer"))?;
            frame.extend_from_slice(line);
            break;
        }
        frame.extend_from_slice(chunk);
    }
    Ok(frame)
}

#[cfg(test)]
pub(super) fn handle(stream: UnixStream, shared: &Shared) -> std::io::Result<()> {
    let stamp = lock_state(&shared.0).registry.watermark();
    handle_admitted_for_test(Admitted { stream, stamp }, shared)
}

#[cfg(test)]
pub(super) fn handle_admitted_for_test(admitted: Admitted, shared: &Shared) -> std::io::Result<()> {
    static WRITER: std::sync::LazyLock<metadata::Writer> =
        std::sync::LazyLock::new(metadata::Writer::start);
    handle_admitted(admitted, shared, &WRITER)
}

pub(super) fn handle_admitted(
    Admitted { mut stream, stamp }: Admitted,
    shared: &Shared,
    metadata_writer: &metadata::Writer,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CONNECTION_READ_TIMEOUT))?;
    let peer = getsockopt(&stream, PeerCredentials).map_err(std::io::Error::other)?;
    if !same_user(peer.uid(), geteuid().as_raw()) {
        tracing::warn!(peer_uid = peer.uid(), "connection rejected for foreign uid");
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    let peer_pid = peer.pid();
    // Pin the caller before reading the frame so later ancestry checks can
    // reject a caller whose numeric PID was recycled.
    let caller = crate::peer::identify(&stream).map_err(|_| {
        std::io::Error::other("peer identity unavailable; refusing to authorize the connection")
    })?;
    let request = {
        let frame = read_frame(&mut stream)?;
        frame
            .strip_suffix(b"\n")
            .filter(|line| line.len() <= MAX_FRAME_BYTES)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid frame"))
            .and_then(|line| {
                parse_request(line).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "bad request")
                })
            })
    };
    #[cfg(test)]
    if let Ok(request) = &request {
        super::tests::delay_register_handler(request);
    }
    if matches!(&request, Ok(Request::Subscribe)) {
        let subscribers = {
            let (mutex, _) = &**shared;
            Arc::clone(&lock_state(mutex).subscribers)
        };
        tracing::info!(peer_pid = ?peer_pid, caller_pid = ?caller.pid(), "subscription attached");
        return subscribers.attach(shared, stream, caller);
    }
    let Ok(request) = request else {
        return reply::failed(&stream, ErrCode::BadRequest, "invalid request frame");
    };
    let caller_pid = if matches!(request, Request::Lock | Request::Deny { .. }) {
        Some(peer_pid)
    } else {
        caller.pid()
    };
    let uid = peer.uid();
    if matches!(request, Request::Grants) {
        return metadata_writer.submit(stream, shared, move |result| {
            tracing::info!(
                peer_uid = uid,
                peer_pid = ?peer_pid,
                caller_pid = ?caller_pid,
                operation = "GRANTS",
                decision = result,
                "request handled"
            );
        });
    }
    let audit = audit_context(&request, shared, stamp);
    let decision = dispatch(request, shared, &caller, stamp);
    let source = decision
        .source
        .as_deref()
        .map_or_else(|| "-".to_owned(), sanitize_audit_value);
    reply::deliver(
        &stream,
        shared,
        decision.outcome,
        |result, released_bytes| {
            tracing::info!(
                key = %audit.key,
                source = %source,
                peer_uid = uid,
                peer_pid = ?peer_pid,
                caller_pid = ?caller_pid,
                scope_kind = ?decision.scope_kind,
                scope_omp_pid = ?decision.scope_omp_pid,
                untrusted_registered_session = ?audit.untrusted_registered_session,
                registered_root_pid = ?audit.registered_root_pid,
                request_id = ?decision.request_id,
                decision = result,
                released_bytes = ?released_bytes,
                "request handled"
            );
        },
    )
    .2
}
