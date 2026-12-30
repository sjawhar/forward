use std::io::IoSliceMut;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixListener;

use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};

use super::*;

pub(super) fn register_and_queue(
    fixture: &FaultFixture,
    token: &str,
    name: &str,
) -> (BufReader<UnixStream>, Process) {
    let handoff = fixture.root.path().join("waiter-fd");
    let listener = UnixListener::bind(&handoff).unwrap();
    let marker = fixture.root.path().join("waiter-handed-off");
    let process = Process(
        Command::new("python3")
            .args(["-I", "-c", r"
import array
import pathlib
import socket
import sys

broker, handoff, marker, token, name = sys.argv[1:]

def connect(path):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.connect(path)
    return connection

def request(frame, expected):
    with connect(broker) as peer:
        peer.sendall((frame + '\n').encode())
        with peer.makefile('rb') as response:
            reply = response.readline()
            assert reply == expected, reply

request('REGISTER\ttoken=%s\tsession=%s\tpid=1' % (token, name), b'OK\n')
request('REQUEST\tkey=FIRST\ttoken=%s' % token, b'OK\tstatus=granted\n')
with connect(broker) as waiter, connect(handoff) as bridge:
    waiter.sendall(('REQUEST\tkey=SECOND\ttoken=%s\n' % token).encode())
    bridge.sendmsg([b'w'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [waiter.fileno()]))])
    pathlib.Path(marker).touch()
    sys.stdin.buffer.read()
"])
            .arg(&fixture.socket)
            .arg(&handoff)
            .arg(marker)
            .args([token, name])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    fixture.wait_for("waiter-handed-off");
    let (bridge, _) = listener.accept().unwrap();
    let mut marker = [0_u8];
    let mut io = [IoSliceMut::new(&mut marker)];
    let mut control = nix::cmsg_space!(libc::c_int);
    let message = recvmsg::<()>(
        bridge.as_raw_fd(),
        &mut io,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )
    .unwrap();
    assert_eq!(message.bytes, 1);
    let mut descriptors = Vec::new();
    for entry in message.cmsgs().unwrap() {
        if let ControlMessageOwned::ScmRights(received) = entry {
            descriptors.extend(received.into_iter().map(|fd| {
                // SAFETY: SCM_RIGHTS gives this process a fresh owned descriptor.
                unsafe { OwnedFd::from_raw_fd(fd) }
            }));
        }
    }
    assert_eq!(marker, *b"w");
    assert_eq!(descriptors.len(), 1);
    let waiter = UnixStream::from(descriptors.pop().unwrap());
    waiter.set_nonblocking(false).unwrap();
    (BufReader::new(waiter), process)
}
