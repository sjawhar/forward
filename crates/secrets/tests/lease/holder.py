import os, socket, sys

GUARD = 8  # seconds; bounds every read from the daemon's sockets


def command(frame):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(GUARD)
        stream.connect(sys.argv[1])
        stream.sendall(frame.encode() + b'\n')
        with stream.makefile('rb') as reply:
            return reply.readline().decode().rstrip('\n')


def duplicate():
    """Forks a child that keeps its copy of the lease until it is killed."""
    ready_read, ready_write = os.pipe()
    copy = os.fork()
    if copy == 0:
        os.close(ready_read)
        os.close(1)
        os.write(ready_write, b'ready')
        os.close(ready_write)
        sys.stdin.readline()
        os._exit(0)
    os.close(ready_write)
    assert os.read(ready_read, 5) == b'ready'
    os.close(ready_read)
    print(f'{copy} {lease.fileno()}', flush=True)


def wait_image():
    """Replaces this image in the same process and waits there."""
    os.execl(sys.executable, sys.executable, '-I', '-c',
             'import os,sys; print(os.getpid(), flush=True); sys.stdin.readline()')


lease = socket.socket(socket.AF_UNIX)
lease.settimeout(GUARD)
lease.connect(sys.argv[1])
lease.sendall(f'REGISTER_LEASE\tversion=5\tinstance={sys.argv[2]}\ttoken={sys.argv[3]}\tsession=holder\n'.encode())
with lease.makefile('rb') as response:
    print(response.readline().decode().rstrip('\n'), flush=True)
assert not os.get_inheritable(lease.fileno())
print(command(f'REQUEST\tkey=LEASE_TEST\ttoken={sys.argv[3]}'), flush=True)
print(f'{os.getpid()} {os.fstat(lease.fileno()).st_ino}', flush=True)
action = sys.stdin.readline().strip()
if action == 'duplicate':
    duplicate()
    sys.stdin.readline()
if action == 'exec':
    wait_image()
if action == 'shutdown':
    lease.shutdown(socket.SHUT_WR)
    print('write-shutdown', flush=True)
    sys.stdin.readline()
if action == 'duplicate-shutdown':
    duplicate()
    lease.shutdown(socket.SHUT_WR)
    print('write-shutdown', flush=True)
    sys.stdin.readline()
if action == 'inherit-exec':
    # Negative control: a cleared close-on-exec flag keeps the socket open.
    os.set_inheritable(lease.fileno(), True)
    print(lease.fileno(), flush=True)
    wait_image()
if action == 'fork-exec':
    # Residual: a raw-fork duplicate survives the owner's same-PID exec.
    duplicate()
    wait_image()
