use crate::grants::SessionToken;
use crate::proto::ErrCode;

pub(in crate::server) const LEASE_VERSION: u32 = 5;
pub(in crate::server) const VERB: &[u8] = b"REGISTER_LEASE";
pub(in crate::server) const MAX_OPENER_BYTES: usize = 320; // includes newline
const MALFORMED: Failure = Failure(ErrCode::BadRequest, "invalid lease opener");

#[derive(Debug)]
pub(in crate::server) struct Failure(
    pub(in crate::server) ErrCode,
    pub(in crate::server) &'static str,
);

#[derive(Debug)]
pub(in crate::server) struct Opener {
    pub(in crate::server) instance: String,
    pub(in crate::server) session: String,
    pub(in crate::server) token: SessionToken,
}

fn lowercase_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Opener {
    pub(in crate::server) fn parse(line: &[u8], trailing: bool) -> Result<Self, Failure> {
        if trailing || line.len() >= MAX_OPENER_BYTES {
            return Err(MALFORMED);
        }
        let mut fields = std::str::from_utf8(line)
            .map_err(|_| MALFORMED)?
            .split('\t')
            .skip(1);
        let (mut version, mut instance, mut token, mut session) = (None, None, None, None);
        for field in &mut fields {
            let (name, value) = field.split_once('=').ok_or(MALFORMED)?;
            let target = match name {
                "version" => &mut version,
                "instance" => &mut instance,
                "token" => &mut token,
                "session" => &mut session,
                _ => return Err(MALFORMED),
            };
            if target.replace(value).is_some() {
                return Err(MALFORMED);
            }
        }
        let (Some(version), Some(instance), Some(token), Some(session)) =
            (version, instance, token, session)
        else {
            return Err(MALFORMED);
        };
        if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(MALFORMED);
        }
        if !lowercase_hex(instance, 32)
            || !lowercase_hex(token, 64)
            || session.len() > 128
            || !session
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            || !session
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(MALFORMED);
        }
        if version != "5" {
            return Err(Failure(
                ErrCode::VersionMismatch,
                "unsupported protocol version",
            ));
        }
        Ok(Self {
            instance: instance.to_owned(),
            session: session.to_owned(),
            token: SessionToken::parse_hex(token).map_err(|_| MALFORMED)?,
        })
    }
}
