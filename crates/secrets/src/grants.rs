//! Who is asking, and what they are allowed to see.
//!
//! Authorization inputs are the presented token (verified) and the caller's
//! tty. A claimed session identifier is never an authorization input.

use crate::store::FileIdentity;

mod refusal;
#[allow(
    clippy::redundant_pub_crate,
    reason = "the types in this module cross crate-internal boundaries"
)]
mod registry;
mod scope;
#[allow(
    clippy::redundant_pub_crate,
    reason = "the types in this module cross crate-internal boundaries"
)]
mod table;
mod terminal;
mod token;

pub use refusal::Refusal;
#[cfg(test)]
pub(crate) use registry::on_checked;
pub use registry::{Registration, RegistrationId, Registry, ScopeUse};
pub use scope::{Scope, ScopeKind};
pub(crate) use table::GrantId;
pub use table::GrantTable;
pub use terminal::Terminal;
#[cfg(test)]
pub(crate) use terminal::test_scope;
pub use token::SessionToken;

#[derive(Debug)]
pub(crate) struct GrantOrigin {
    pub(crate) source: String,
    pub(crate) identity: FileIdentity,
}

#[cfg(test)]
mod tests;
