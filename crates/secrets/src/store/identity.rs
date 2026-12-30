#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::exhaustive_structs,
    reason = "timestamp fields are deliberately limited to fstat identity comparisons"
)]
/// A modification or status-change timestamp captured from `fstat`.
pub struct FileTimestamp {
    seconds: nix::libc::time_t,
    nanoseconds: nix::libc::c_long,
}

impl FileTimestamp {
    /// Construct a timestamp from its seconds and nanoseconds components.
    pub const fn new(seconds: nix::libc::time_t, nanoseconds: nix::libc::c_long) -> Self {
        Self {
            seconds,
            nanoseconds,
        }
    }
}

/// Metadata from `fstat` on the exact ciphertext file selected for decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::exhaustive_structs,
    reason = "file identity fields are deliberately limited to the stale-grant comparison contract"
)]
pub struct FileIdentity {
    device: nix::libc::dev_t,
    inode: nix::libc::ino_t,
    size: nix::libc::off_t,
    modified: FileTimestamp,
    changed: FileTimestamp,
}

impl FileIdentity {
    /// Construct the identity fields captured from a file descriptor's `fstat` result.
    pub const fn new(
        device: nix::libc::dev_t,
        inode: nix::libc::ino_t,
        size: nix::libc::off_t,
        modified: FileTimestamp,
        changed: FileTimestamp,
    ) -> Self {
        Self {
            device,
            inode,
            size,
            modified,
            changed,
        }
    }

    pub(super) const fn from_stat(stat: &nix::sys::stat::FileStat) -> Self {
        Self::new(
            stat.st_dev,
            stat.st_ino,
            stat.st_size,
            FileTimestamp::new(stat.st_mtime, stat.st_mtime_nsec),
            FileTimestamp::new(stat.st_ctime, stat.st_ctime_nsec),
        )
    }
}
