use std::collections::HashMap;
use std::hash::Hash;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

pub(super) struct Submitter<T>(SyncSender<T>);

impl<T> std::fmt::Debug for Submitter<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("Submitter").field(&self.0).finish()
    }
}

impl<T> Clone for Submitter<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[cfg(test)]
pub(super) fn test_channel<T>(capacity: usize) -> (Submitter<T>, mpsc::Receiver<T>) {
    let (sender, receiver) = mpsc::sync_channel(capacity);
    (Submitter(sender), receiver)
}

impl<T> Submitter<T> {
    pub(super) fn try_submit(&self, work: T) -> Result<(), TrySendError<T>> {
        self.0.try_send(work)
    }
}

pub(super) fn spawn<T: Send + 'static>(
    workers: usize,
    capacity: usize,
    handle: impl Fn(T) + Clone + Send + 'static,
) -> Submitter<T> {
    let (sender, receiver) = mpsc::sync_channel(capacity);
    let receiver = Arc::new(Mutex::new(receiver));
    for _ in 0..workers {
        let receiver = Arc::clone(&receiver);
        let handle = handle.clone();
        thread::spawn(move || {
            loop {
                let work = lock(&receiver).recv();
                let Ok(work) = work else { return };
                handle(work);
            }
        });
    }
    Submitter(sender)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) enum Admission<K: Eq + Hash, V> {
    New(Reservation<K, V>),
    Pending(Arc<V>),
    Full,
}

type Entries<K, V> = Arc<Mutex<HashMap<K, Arc<V>>>>;

#[derive(Debug)]
pub(super) struct Reservations<K, V> {
    entries: Entries<K, V>,
    capacity: usize,
}

impl<K, V> Clone for Reservations<K, V> {
    fn clone(&self) -> Self {
        Self {
            entries: Arc::clone(&self.entries),
            capacity: self.capacity,
        }
    }
}

impl<K: Eq + Hash + Clone, V> Reservations<K, V> {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: Arc::default(),
            capacity,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        lock(&self.entries).len()
    }

    pub(super) fn reserve(&self, key: K, initialize: impl FnOnce() -> V) -> Admission<K, V> {
        let mut entries = lock(&self.entries);
        if let Some(value) = entries.get(&key) {
            return Admission::Pending(Arc::clone(value));
        }
        if entries.len() >= self.capacity {
            return Admission::Full;
        }
        let value = Arc::new(initialize());
        entries.insert(key.clone(), Arc::clone(&value));
        drop(entries);
        Admission::New(Reservation {
            key,
            value,
            entries: Arc::clone(&self.entries),
        })
    }
}

pub(super) struct Reservation<K: Eq + Hash, V> {
    key: K,
    pub(super) value: Arc<V>,
    entries: Entries<K, V>,
}

impl<K: Eq + Hash, V> Drop for Reservation<K, V> {
    fn drop(&mut self) {
        let mut entries = lock(&self.entries);
        if entries
            .get(&self.key)
            .is_some_and(|value| Arc::ptr_eq(value, &self.value))
        {
            entries.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests;
