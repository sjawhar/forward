//! Running sops to decrypt one key.

use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, fcntl};

use crate::audit::sanitize_audit_value;
use crate::proto::{ErrCode, MAX_FRAME_BYTES};
use crate::secret::{SecretBytes, SecretName, parse_single_assignment};
use crate::store::{FileIdentity, HumanStore, OpenedHumanFile};

mod attempt;
mod child;
mod classify;
mod group;
#[allow(
    clippy::redundant_pub_crate,
    reason = "the server worker uses the crate-private launch and child types"
)]
mod launch;
#[cfg(test)]
pub(crate) mod observation;
mod reachability;

pub(crate) use attempt::AttemptError;
use classify::{classify_sops_stderr, sops_failure};
pub(crate) use group::HardwareGroup;
pub(crate) use launch::{ChildKind, Launch};
pub use reachability::{PcscReachability, YubikeyProbe};

fn duplicate_ciphertext_fd(validated: &std::fs::File) -> Result<std::fs::File, ErrCode> {
    // sops opens the validated ciphertext through an inherited descriptor.
    let inherited_raw_fd = fcntl(validated, FcntlArg::F_DUPFD(3)).map_err(|_| ErrCode::Internal)?;
    // SAFETY: F_DUPFD returned a fresh descriptor whose ownership passes to File.
    Ok(unsafe { std::fs::File::from_raw_fd(inherited_raw_fd) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryKind {
    Never,
    Reachability,
    MissedTouch,
    SopsTransport,
}

/// Runs sops against one ciphertext file.
#[derive(Debug, Clone)]
pub struct Decryptor {
    sops_bin: PathBuf,
    timeout: Duration,
    reachability: PcscReachability,
}

#[derive(Debug)]
pub(crate) struct DecryptedHumanFile {
    pub(crate) source: String,
    pub(crate) identity: FileIdentity,
    pub(crate) value: SecretBytes,
}

impl Decryptor {
    /// Build a decryptor.
    pub const fn new(sops_bin: PathBuf, timeout: Duration, reachability: PcscReachability) -> Self {
        Self {
            sops_bin,
            timeout,
            reachability,
        }
    }

    pub(crate) fn probe_socket_available(&self) -> bool {
        self.reachability.socket_available()
    }

    /// Whether hardware is reachable without triggering a touch.
    pub fn reachable(&self) -> bool {
        let now = Instant::now();
        let deadline = now
            .checked_add(
                self.reachability
                    .probe
                    .as_ref()
                    .map_or(self.timeout, |probe| probe.timeout),
            )
            .unwrap_or(now);
        self.reachability
            .check(&mut Launch {
                deadline,
                permitted: &|_| Ok(true),
                cancelled: &|| false,
                track_group: None,
                on_started: &mut |_, _| {},
                last_cleanup: None,
            })
            .is_ok()
    }

    /// Decrypt one validated human-tier file.
    pub fn decrypt(&self, store: &HumanStore, key: &SecretName) -> Result<SecretBytes, ErrCode> {
        self.decrypt_with_start(store, key, |_| {})
    }

    /// Decrypt one validated human-tier file and report its process group at spawn.
    pub fn decrypt_with_start<F>(
        &self,
        store: &HumanStore,
        key: &SecretName,
        on_started: F,
    ) -> Result<SecretBytes, ErrCode>
    where
        F: FnOnce(i32),
    {
        let mut on_started = Some(on_started);
        let now = Instant::now();
        let deadline = now.checked_add(self.timeout).ok_or(ErrCode::Internal)?;
        self.decrypt_attempt(
            store,
            key,
            &mut Launch {
                deadline,
                permitted: &|_| Ok(true),
                cancelled: &|| false,
                track_group: None,
                on_started: &mut |kind, group| {
                    if matches!(kind, ChildKind::Decrypt)
                        && let Some(on_started) = on_started.take()
                    {
                        on_started(group);
                    }
                },
                last_cleanup: None,
            },
        )
        .map(|decrypted| decrypted.value)
        .map_err(|error| error.code)
    }

    pub(crate) fn decrypt_attempt(
        &self,
        store: &HumanStore,
        key: &SecretName,
        attempt: &mut Launch<'_>,
    ) -> Result<DecryptedHumanFile, AttemptError> {
        self.reachability.check(attempt)?;
        let OpenedHumanFile {
            label: source,
            identity,
            file: validated,
        } = store.open(key).map_err(AttemptError::from)?;
        #[cfg(test)]
        observation::note(observation::Point::CiphertextOpened);
        let inherited = duplicate_ciphertext_fd(&validated).map_err(AttemptError::from)?;
        let fd_path = format!("/proc/self/fd/{}", inherited.as_raw_fd());
        let mut command = Command::new(&self.sops_bin);
        command
            .args(["-d", "--input-type", "dotenv", "--output-type", "dotenv"])
            .arg(fd_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        attempt.prepare_child(&mut command, ChildKind::Decrypt)?;
        let child = command.spawn().map_err(|error| {
            tracing::warn!(sops_bin = %sanitize_audit_value(&self.sops_bin.to_string_lossy()), %error, "could not spawn sops");
            AttemptError::non_retryable(ErrCode::Internal, "sops-spawn-failed")
        })?;
        let group = child.id().cast_signed();
        (attempt.on_started)(ChildKind::Decrypt, group);
        let output = attempt.wait_child(child, attempt.deadline)?;
        if !output.status.success() {
            let failure = classify_sops_stderr(&output.stderr);
            tracing::warn!(status = %output.status, sops_failure = failure, sops_stderr_bytes = output.stderr.len(), "sops decrypt failed");
            return Err(sops_failure(failure));
        }
        let value = parse_single_assignment(&output.stdout, key).map_err(AttemptError::from)?;
        if value.len() > MAX_FRAME_BYTES {
            return Err(AttemptError::non_retryable(
                ErrCode::Internal,
                "secret-exceeds-frame-limit",
            ));
        }
        Ok(DecryptedHumanFile {
            source,
            identity,
            value,
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lifecycle_tests;
