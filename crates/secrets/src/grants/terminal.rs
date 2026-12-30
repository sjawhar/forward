use std::fs::File;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::sync::{Arc, Mutex, Weak};

use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use nix::sys::statfs::{DEVPTS_SUPER_MAGIC, fstatfs};

use super::Scope;
use crate::proto::ErrCode;

/// Live terminal instances held at once. Each holds one descriptor.
const MAX_PINS: usize = 128;

/// An `O_PATH` descriptor of one devpts node. It keeps the node's inode, not
/// the terminal: it neither opens the tty driver nor keeps the terminal alive.
#[derive(Debug)]
struct Pin {
    node: (u64, u64, u64),
    file: File,
}

impl Pin {
    fn open(tty: &str) -> Result<Self, ErrCode> {
        let fd = open(tty, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
            .map_err(|_| ErrCode::NoScope)?;
        if fstatfs(&fd)
            .map_err(|_| ErrCode::NoScope)?
            .filesystem_type()
            != DEVPTS_SUPER_MAGIC
        {
            return Err(ErrCode::NoScope);
        }
        let file = File::from(fd);
        let stat = file.metadata().map_err(|_| ErrCode::NoScope)?;
        // devpts reserves inodes 1 and 2 for its root and ptmx.
        if !stat.file_type().is_char_device() || stat.ino() < 3 {
            return Err(ErrCode::NoScope);
        }
        Ok(Self {
            node: (stat.dev(), stat.ino(), stat.rdev()),
            file,
        })
    }

    /// Whether the node is still linked. devpts unlinks a terminal's node when
    /// its master closes and never links that inode again; a failed `fstat`
    /// counts as unlinked.
    fn linked(&self) -> bool {
        self.file.metadata().is_ok_and(|stat| stat.nlink() != 0)
    }
}

/// One pseudo-terminal instance. Two values are equal only when they hold the
/// same pin, so a later terminal at the same path is a different instance.
#[derive(Debug, Clone)]
pub struct Terminal(Arc<Pin>);

impl PartialEq for Terminal {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Terminal {}

impl Terminal {
    /// Whether this instance still exists. An `fstat` of a held descriptor:
    /// no path lookup.
    pub(crate) fn is_live(&self) -> bool {
        self.0.linked()
    }
}

/// The terminal instances that scopes still refer to.
#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "`resolve_access` in `server::approval` resolves terminals outside `State`"
)]
pub(crate) struct Terminals {
    boot_id: String,
    pins: Mutex<Vec<Weak<Pin>>>,
}

impl Terminals {
    pub(super) const fn new(boot_id: String) -> Self {
        Self {
            boot_id,
            pins: Mutex::new(Vec::new()),
        }
    }

    /// The scope of the terminal now at `tty`. Opens the path, so a caller
    /// must not hold `State`.
    pub(crate) fn resolve(&self, tty: &str) -> Result<Scope, ErrCode> {
        let instance = self.intern(Pin::open(tty)?)?;
        Ok(Scope::Tty {
            tty: tty.to_owned(),
            boot_id: self.boot_id.clone(),
            instance,
        })
    }

    fn intern(&self, sample: Pin) -> Result<Terminal, ErrCode> {
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pins.retain(|pin| pin.strong_count() != 0);
        let prior = newest_with_node(&pins, sample.node);
        // The sample was linked from its open to its own check below, and the
        // prior's check falls between the two. devpts never links two inodes
        // of one index at once, so both checks true means one inode. A sample
        // of an older terminal is unlinked by the time a newer one exists.
        let prior_linked = prior.as_ref().is_some_and(|pin| pin.linked());
        if !sample.linked() {
            return Err(ErrCode::NoScope);
        }
        if let Some(pin) = prior
            && prior_linked
        {
            return Ok(Terminal(pin));
        }
        if pins.len() >= MAX_PINS {
            return Err(ErrCode::TooManyPending);
        }
        let pin = Arc::new(sample);
        pins.push(Arc::downgrade(&pin));
        drop(pins);
        Ok(Terminal(pin))
    }
}

fn newest_with_node(pins: &[Weak<Pin>], node: (u64, u64, u64)) -> Option<Arc<Pin>> {
    pins.iter()
        .rev()
        .filter_map(Weak::upgrade)
        .find(|pin| pin.node == node)
}

/// A live pseudo-terminal and a scope the daemon resolved for it, written as
/// `label`. The scope stays live while the returned terminal is open.
#[cfg(test)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "tests in other modules build terminal scopes"
)]
pub(crate) fn test_scope(label: &str) -> (Scope, nix::pty::OpenptyResult) {
    let pty = nix::pty::openpty(None, None).unwrap();
    let path = nix::unistd::ttyname(&pty.slave).unwrap();
    let resolved = Terminals::new("boot".to_owned()).resolve(path.to_str().unwrap());
    let Ok(Scope::Tty {
        boot_id, instance, ..
    }) = resolved
    else {
        panic!("{} did not resolve: {resolved:?}", path.display());
    };
    let tty = label.to_owned();
    (
        Scope::Tty {
            tty,
            boot_id,
            instance,
        },
        pty,
    )
}

#[cfg(test)]
mod tests;
