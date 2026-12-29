use std::path::PathBuf;

use super::BrokerError;
use super::reply::valid_field;

/// Build the `AUTHORIZE` request, preferring a session token over a terminal.
pub fn authorize_request(
    cap: &str,
    token: Option<String>,
    tty: Option<String>,
) -> Result<String, BrokerError> {
    if !valid_field(cap) {
        return Err(BrokerError::Protocol(
            "authorization request contains an invalid field".to_owned(),
        ));
    }
    let scope = match (token, tty) {
        (Some(token), _) => Some(("token", token)),
        (None, Some(tty)) => Some(("tty", tty)),
        (None, None) => None,
    };
    let request = match scope {
        Some((scope_name, scope)) => {
            if !valid_field(&scope) {
                return Err(BrokerError::Protocol(
                    "authorization request contains an invalid field".to_owned(),
                ));
            }
            format!("AUTHORIZE\tcap={cap}\t{scope_name}={scope}")
        }
        None => format!("AUTHORIZE\tcap={cap}"),
    };
    if request.len().saturating_add(1) > proto::MAX_FRAME_BYTES {
        return Err(BrokerError::Protocol(
            "authorization request exceeds the broker frame limit".to_owned(),
        ));
    }
    Ok(request)
}

/// Read the inherited session token. Only an unset path allows tokenless scope.
pub fn session_token() -> Result<Option<String>, BrokerError> {
    let Some(path) = std::env::var_os("SECRETSD_SESSION_TOKEN_FILE") else {
        return Ok(None);
    };
    if path.is_empty() {
        return Err(BrokerError::EmptySessionTokenPath);
    }
    let path = PathBuf::from(path);
    let token = proto::read_token_file(&path).map_err(|_| match path.try_exists() {
        Ok(false) => BrokerError::MissingSessionTokenFile { path },
        _ => BrokerError::Protocol("session token file is unreadable or malformed".to_owned()),
    })?;
    if valid_field(&token) {
        Ok(Some(token))
    } else {
        Err(BrokerError::Protocol(
            "session token contains an invalid field".to_owned(),
        ))
    }
}

/// Return the caller's terminal path when standard input is a terminal.
pub fn caller_tty() -> Option<String> {
    proto::caller_tty()
}
