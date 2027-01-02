#![allow(
    clippy::redundant_pub_crate,
    reason = "the decrypt and server worker tests share these crate-internal observations"
)]

use std::cell::RefCell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Point {
    BeforeCachedCiphertextClose,
    StoreLocated,
    RetryPreflight,
    BeforePermit,
    Permitted,
    Refused,
    CiphertextOpened,
    ChildStarted,
    ChildReaped,
    AttemptFinished,
}

type Observer = Box<dyn FnMut(Point)>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

pub(crate) fn install(observer: impl FnMut(Point) + 'static) {
    OBSERVER.with(|slot| *slot.borrow_mut() = Some(Box::new(observer)));
}

pub(crate) fn note(point: Point) {
    OBSERVER.with(|slot| {
        if let Some(observer) = slot.borrow_mut().as_mut() {
            observer(point);
        }
    });
}
