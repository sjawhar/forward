use std::io;
use std::sync::mpsc::TrySendError;

use super::{ConnectionLane, ShortConnection, reply, request_lane};
use crate::proto::ErrCode;
use crate::server::pool::Submitter;

pub(in crate::server) struct Lanes {
    pub(in crate::server) main: Submitter<ShortConnection>,
    pub(in crate::server) fast: Submitter<ShortConnection>,
    pub(in crate::server) control: Submitter<ShortConnection>,
    pub(in crate::server) subscription: Submitter<ShortConnection>,
}

impl Lanes {
    pub(in crate::server) fn submit(&self, connection: ShortConnection) -> io::Result<()> {
        let lane = request_lane(&connection.request);
        #[cfg(test)]
        crate::server::tests::metadata::routed(lane);
        let sender = match lane {
            ConnectionLane::Main => &self.main,
            ConnectionLane::Fast => &self.fast,
            ConnectionLane::Control => &self.control,
            ConnectionLane::Subscription => &self.subscription,
        };
        match sender.try_submit(connection) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(connection)) => {
                let _ = reply::failed(
                    &connection.stream,
                    ErrCode::Internal,
                    "connection capacity reached",
                );
                tracing::warn!(?lane, "connection rejected at capacity");
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => {
                Err(io::Error::other("connection worker pool stopped"))
            }
        }
    }
}
