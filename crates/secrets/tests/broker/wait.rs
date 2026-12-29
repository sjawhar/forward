/// Wait until a fixture's marker exists. A fixture publishes each marker by
/// rename, so a reader that sees the file reads it whole.
fn wait_for_path(path: &Path) {
    let started = std::time::Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "marker did not appear: {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether the kernel lists `socket` as a listening Unix socket. The node
/// exists from `bind`, before `listen`, and a connection in that gap is refused.
fn listening(socket: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(table) = std::fs::read("/proc/net/unix") else {
        return false;
    };
    // Each row is seven columns (Num RefCount Protocol Flags Type St Inode),
    // one space, then the path, which may itself hold spaces or any byte.
    // Flags 0x10000 is `__SO_ACCEPTCON`, set by `listen`.
    let path = [b" ", socket.as_os_str().as_bytes()].concat();
    table.split(|byte| *byte == b'\n').skip(1).any(|row| {
        let Some(columns) = row.strip_suffix(path.as_slice()) else {
            return false;
        };
        let columns: Vec<&str> = std::str::from_utf8(columns)
            .map(|columns| columns.split_whitespace().collect())
            .unwrap_or_default();
        columns.len() == 7
            && columns
                .get(3)
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & 0x1_0000 != 0)
    })
}
