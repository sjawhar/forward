use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{AttemptError, ChildKind, Launch};

/// A bounded command that verifies a PC/SC bridge reaches the `YubiKey`.
#[derive(Debug, Clone)]
pub struct YubikeyProbe {
    command: PathBuf,
    args: Vec<String>,
    pub(super) timeout: Duration,
}

impl YubikeyProbe {
    /// Build a probe command with an explicit timeout.
    pub const fn new(command: PathBuf, args: Vec<String>, timeout: Duration) -> Self {
        Self {
            command,
            args,
            timeout,
        }
    }

    /// Build the configured probe, or no probe when its command is empty.
    pub fn from_argv(command_argv: &[String], timeout: Duration) -> Option<Self> {
        let (command, args) = command_argv.split_first()?;
        Some(Self::new(PathBuf::from(command), args.to_vec(), timeout))
    }

    fn run(&self, attempt: &mut Launch<'_>) -> Result<(), AttemptError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .map_or(attempt.deadline, |deadline| deadline.min(attempt.deadline));
        let mut command = Command::new(&self.command);
        command
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        attempt.prepare_child(&mut command, ChildKind::Probe)?;
        let child = command
            .spawn()
            .map_err(|_| AttemptError::unreachable_probe())?;
        (attempt.on_started)(ChildKind::Probe, child.id().cast_signed());
        let responds = attempt
            .wait_child(child, deadline)
            .is_ok_and(|output| output.status.success());
        if responds {
            Ok(())
        } else {
            Err(AttemptError::unreachable_probe())
        }
    }
}

/// PC/SC socket and optional far-end liveness probe used before a decrypt.
#[derive(Debug, Clone)]
pub struct PcscReachability {
    socket: Option<PathBuf>,
    pub(super) probe: Option<YubikeyProbe>,
}

impl PcscReachability {
    /// Build a reachability check for direct or bridged PC/SC access.
    pub const fn new(socket: Option<PathBuf>, probe: Option<YubikeyProbe>) -> Self {
        Self { socket, probe }
    }

    pub(super) fn socket_available(&self) -> bool {
        self.socket.as_ref().is_none_or(|path| path.exists())
    }

    pub(super) fn check(&self, attempt: &mut Launch<'_>) -> Result<(), AttemptError> {
        if !self.socket_available() {
            return Err(AttemptError::unreachable_probe());
        }
        if self.socket.is_some()
            && let Some(probe) = &self.probe
        {
            probe.run(attempt)?;
        }
        Ok(())
    }
}
