/// Send one frame from a *separate process*, so the daemon pins a peer identity
/// that is not this test process, and return the reply line. The process is a
/// child of this one, so it is inside any session this process registered.
/// python3 is how `e2e-client-harness.sh` already writes protocol frames. A
/// reply cut off before its newline fails the sender, so a partial frame never
/// reads as one.
fn send_from_another_process(socket: &Path, line: &str) -> String {
    let script = concat!(
        "import socket,sys\n",
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n",
        "s.connect(sys.argv[1])\n",
        "s.sendall(sys.argv[2].encode()+b'\\n')\n",
        "reply=s.makefile('rb').readline()\n",
        "if not reply.endswith(b'\\n'): sys.exit('unterminated reply: %r' % reply)\n",
        "sys.stdout.write(reply.decode())\n",
    );
    let spawned = std::process::Command::new("python3")
        .args(["-c", script])
        .arg(socket)
        .arg(line)
        .output();
    assert!(spawned.is_ok(), "python3 is required to send a foreign frame: {spawned:?}");
    let output = spawned.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the foreign sender failed: {stderr}"
    );
    String::from_utf8(output.stdout).unwrap()
}
