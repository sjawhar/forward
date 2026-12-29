/// Wait until a fixture's marker exists, while `request`, the request that
/// runs the fixture, is in flight. A fixture publishes each marker by rename,
/// so a reader that sees the file reads it whole. A request that ends without
/// the marker fails the wait at once, so a run's outcome never rests on a time
/// budget; the 10 s limit only stops a wedged daemon from hanging the run.
fn wait_for_marker<T>(path: &Path, request: &std::thread::JoinHandle<T>) {
    let started = std::time::Instant::now();
    while !path.exists() {
        if request.is_finished() {
            // Look again: the marker may have landed just before the request ended.
            assert!(
                path.exists(),
                "the request ended before its fixture published {}",
                path.display()
            );
            return;
        }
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
    // one space, the path as raw bytes, and a newline. A path may hold spaces,
    // newlines or any other byte, so split the table on the whole path with its
    // leading space and trailing newline: whatever a match leaves before it
    // ends with that row's columns. Flags 0x10000 is `__SO_ACCEPTCON`, set by
    // `listen`.
    let needle = [b" ", socket.as_os_str().as_bytes(), b"\n"].concat();
    let mut before = Vec::new();
    let mut rest = table.as_slice();
    while let Some(at) = rest
        .windows(needle.len())
        .position(|window| window == needle)
    {
        let (head, tail) = rest.split_at(at);
        before.push(head);
        rest = tail.get(needle.len()..).unwrap_or_default();
    }
    before.into_iter().any(|head| {
        let row = head.rsplit(|byte| *byte == b'\n').next().unwrap_or_default();
        let columns: Vec<&str> = std::str::from_utf8(row)
            .map(|columns| columns.split_whitespace().collect())
            .unwrap_or_default();
        columns.len() == 7
            && columns
                .get(3)
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & 0x1_0000 != 0)
    })
}
