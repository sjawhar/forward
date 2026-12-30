use std::process::{Child, Command};
use std::time::Instant;

use super::AttemptError;
use super::child::{self, wait_group};
use super::group::{HardwareGroup, hardware_child};
#[cfg(test)]
use super::observation;
use crate::proto::ErrCode;

pub(crate) struct Launch<'a> {
    pub(crate) deadline: Instant,
    pub(crate) permitted: &'a dyn Fn(ChildKind) -> Result<bool, AttemptError>,
    pub(crate) cancelled: &'a dyn Fn() -> bool,
    pub(crate) track_group: Option<&'a dyn Fn(HardwareGroup) -> bool>,
    pub(crate) on_started: &'a mut dyn FnMut(ChildKind, i32),
    pub(crate) last_cleanup: Option<Instant>,
}

pub(crate) enum ChildKind {
    Probe,
    Decrypt,
}

impl Launch<'_> {
    pub(super) fn prepare_child(
        &self,
        command: &mut Command,
        kind: ChildKind,
    ) -> Result<(), AttemptError> {
        let report = if let Some(track) = self.track_group {
            let (group, sender) = HardwareGroup::channel().map_err(|error| {
                tracing::warn!(%error, "could not track hardware child");
                AttemptError::non_retryable(ErrCode::Internal, "hardware-group-unavailable")
            })?;
            if !track(group) {
                return Err(launch_cancelled());
            }
            Some(sender)
        } else {
            None
        };
        hardware_child(command, report);
        if (self.permitted)(kind)? && Instant::now() < self.deadline {
            #[cfg(test)]
            observation::note(observation::Point::Permitted);
            Ok(())
        } else {
            #[cfg(test)]
            observation::note(observation::Point::Refused);
            Err(launch_cancelled())
        }
    }

    pub(super) fn wait_child(
        &mut self,
        child: Child,
        deadline: Instant,
    ) -> Result<child::Output, AttemptError> {
        #[cfg(test)]
        observation::note(observation::Point::ChildStarted);
        let output = wait_group(child, deadline, self.cancelled);
        self.last_cleanup = Some(Instant::now());
        #[cfg(test)]
        observation::note(observation::Point::ChildReaped);
        output
    }
}

const fn launch_cancelled() -> AttemptError {
    AttemptError::non_retryable(ErrCode::Denied, "launch-cancelled")
}
