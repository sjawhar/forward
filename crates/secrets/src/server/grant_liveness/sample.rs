use std::time::Instant;

use super::{CheckFailure, Scope, Shared, lock_state};

pub(super) fn observe(
    shared: &Shared,
    scope: &Scope,
    deadline: Instant,
    read: impl FnOnce() -> Result<(), CheckFailure>,
    after_sample: impl FnOnce(Result<(), CheckFailure>, bool),
) -> Result<(), CheckFailure> {
    let ids = lock_state(&shared.0).grants.ids_for_scope(scope);
    if Instant::now() >= deadline {
        return Err(CheckFailure::Unavailable);
    }
    let result = read();
    let timely = Instant::now() < deadline;
    after_sample(result, timely);
    if !timely {
        return Err(CheckFailure::Unavailable);
    }
    if matches!(result, Err(CheckFailure::Missing)) {
        lock_state(&shared.0).grants.revoke_ids(&ids);
    }
    // State is released before the caller publishes the result or wakes a waiter.
    result
}
