// Sending protocol frames from a fake omp process, for the omp-scope tests.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// One reply per frame, read to its newline: the daemon writes a receipt reply in
// three writes, so one `recv` can return only `OK\tstatus=authorized receipt=`.
// A reply cut short of its newline fails the script, and through `|| exit 1`
// the wrapper, rather than reading as a shorter reply.
const PYTHON_FRAMES: &str = concat!(
    "import socket,sys\n",
    "for frame in sys.argv[2:]:\n",
    " s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n",
    " s.settimeout(30)\n",
    " s.connect(sys.argv[1])\n",
    " s.sendall(frame.encode()+b'\\n')\n",
    " reply=s.makefile('rb').readline().decode()\n",
    " if not reply.endswith('\\n'): sys.exit('unterminated reply: '+repr(reply))\n",
    " sys.stdout.write(reply)\n",
);
// The trailing `:` keeps each shell from exec'ing its last command, so every
// shell stays an ancestor of the python that sends the frame.
const NO_OMP_WRAPPER: &str = concat!(
    "depth=$1\n",
    "shift\n",
    "if [ \"$depth\" -gt 0 ]; then\n",
    " sh -c \"$0\" \"$0\" \"$((depth - 1))\" \"$@\" || exit 1; :\n",
    "else\n",
    " python3 -c \"$1\" \"$2\" \"$3\" || exit 1; :\n",
    "fi\n",
);

fn require_python() {
    let available = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    assert!(available, "python3 is required to send the omp-scope frames");
}

fn fake_omp(directory: &Path) -> PathBuf {
    let omp = directory.join("omp");
    std::fs::copy("/bin/sh", &omp).unwrap();
    let mut permissions = std::fs::metadata(&omp).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&omp, permissions).unwrap();
    omp
}

fn fake_omp_command(omp: &Path, socket: &Path, frames: &[&str]) -> Command {
    let mut command = Command::new(omp);
    command
        .arg("-c")
        .arg("python3 -c \"$0\" \"$@\" || exit 1; :")
        .arg(PYTHON_FRAMES)
        .arg(socket)
        .args(frames)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

fn fake_omp_frames(omp: &Path, socket: &Path, frames: &[&str]) -> (u32, String) {
    let child = fake_omp_command(omp, socket, frames).spawn().unwrap();
    let pid = child.id();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    (pid, String::from_utf8(output.stdout).unwrap())
}

fn no_omp_frame(socket: &Path, frame: &str) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg(NO_OMP_WRAPPER)
        .arg(NO_OMP_WRAPPER)
        // Counts down to 0: one shell past the hop cap, so no omp running this test is seen.
        .arg(containment::MAX_ANCESTRY_HOPS.to_string())
        .arg(PYTHON_FRAMES)
        .arg(socket)
        .arg(frame)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

