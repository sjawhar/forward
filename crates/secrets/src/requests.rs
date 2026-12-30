//! Pending approval requests and the single-flight hardware queue.

mod expiry;
#[allow(
    clippy::redundant_pub_crate,
    reason = "the types in this module cross crate-internal boundaries"
)]
mod queue;
pub(crate) mod retry;
mod types;

pub use queue::Queue;
pub use types::{Clock, QueueLimits, RequestId, RequestState, SystemClock};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod retry_tests;

#[cfg(test)]
mod hardware_tests;
