/// Wait until a fixture's marker exists, while `request`, the request that
/// runs the fixture, is in flight. A fixture publishes each marker by rename,
/// so a reader that sees the file reads it whole. A request that ends without
/// the marker fails the wait at once. Nothing here is bounded by time: a
/// healthy run ends on its event however slow the box is, and a wedged daemon
/// is ended by the runner's `slow-timeout` (`.config/nextest.toml`).
fn wait_for_marker<T>(path: &Path, request: &std::thread::JoinHandle<T>) {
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
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether `socket` is a listening Unix socket, answered by the kernel: it
/// refuses a connection to a socket that is bound but not yet listening, so a
/// connection it accepts is the readiness signal itself. Reading
/// `/proc/net/unix` instead cannot be trusted, because a socket path may hold
/// any byte, newlines included, so another socket's path can be read as a row.
/// The daemon sees a connection that sends nothing and closes it.
fn listening(socket: &Path) -> bool {
    UnixStream::connect(socket).is_ok()
}
