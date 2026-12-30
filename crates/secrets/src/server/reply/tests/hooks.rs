//! Thread-local test hooks at the final send and capability reservation.

use std::cell::RefCell;
use std::io::{self, IoSlice};
use std::os::unix::net::UnixStream;

use crate::server::State;

type SendHook = Box<dyn FnOnce(&UnixStream, &[IoSlice<'_>]) -> io::Result<usize>>;
type ReserveHook = Box<dyn FnOnce(&State)>;

thread_local! {
    pub(in crate::server::reply) static SEND_HOOK: RefCell<Option<SendHook>> = const { RefCell::new(None) };
    static RESERVE_HOOK: RefCell<Option<ReserveHook>> = const { RefCell::new(None) };
}

pub(in crate::server) fn on_reserved(hook: impl FnOnce(&State) + 'static) {
    RESERVE_HOOK.with(|slot| assert!(slot.borrow_mut().replace(Box::new(hook)).is_none()));
}

pub(in crate::server::reply) fn after_reserve(state: &State) {
    if let Some(hook) = RESERVE_HOOK.with(RefCell::take) {
        hook(state);
    }
}

pub(in crate::server) fn on_send(
    hook: impl FnOnce(&UnixStream, &[IoSlice<'_>]) -> io::Result<usize> + 'static,
) {
    SEND_HOOK.with(|slot| assert!(slot.borrow_mut().replace(Box::new(hook)).is_none()));
}

pub(in crate::server::reply) fn send_hook(
    stream: &UnixStream,
    slices: &[IoSlice<'_>],
) -> Option<io::Result<usize>> {
    SEND_HOOK
        .with(RefCell::take)
        .map(|hook| hook(stream, slices))
}
