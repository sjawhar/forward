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
    let Ok(table) = std::fs::read_to_string("/proc/net/unix") else {
        return false;
    };
    // Columns: Num RefCount Protocol Flags Type St Inode Path; Flags 0x10000 is
    // `__SO_ACCEPTCON`, set by `listen`.
    table.lines().skip(1).any(|line| {
        let mut fields = line.split_whitespace();
        let flags = fields.nth(3).and_then(|flags| u32::from_str_radix(flags, 16).ok());
        let path = fields.nth(3);
        path == socket.to_str() && flags.is_some_and(|flags| flags & 0x1_0000 != 0)
    })
}
