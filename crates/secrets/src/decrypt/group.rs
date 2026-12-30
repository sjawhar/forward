use std::io::{self, IoSliceMut};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::Command;

use nix::errno::Errno;
use nix::libc;
use nix::sys::prctl;
use nix::sys::signal::Signal;
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, send};
use nix::unistd::{getpgrp, getpid, getppid};

// Linux's SCM_PIDFD is not yet decoded by nix.
const SCM_PIDFD: libc::c_int = 0x04;

#[derive(Debug)]
#[allow(
    clippy::redundant_pub_crate,
    reason = "the broker owns the group while the decrypt module builds the channel"
)]
pub(crate) struct HardwareGroup(UnixDatagram);

impl HardwareGroup {
    pub(super) fn channel() -> io::Result<(Self, UnixDatagram)> {
        let (receiver, sender) = UnixDatagram::pair()?;
        let enabled: libc::c_int = 1;
        let length =
            libc::socklen_t::try_from(std::mem::size_of_val(&enabled)).map_err(io::Error::other)?;
        // SAFETY: setsockopt reads one c_int from a live stack address.
        let result = unsafe {
            libc::setsockopt(
                receiver.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSPIDFD,
                std::ptr::from_ref(&enabled).cast(),
                length,
            )
        };
        Errno::result(result)?;
        Ok((Self(receiver), sender))
    }

    pub(crate) fn stop(self) -> io::Result<()> {
        // Seal the channel first. Linux leaves a queued publication readable
        // but refuses any later send, which prevents that child from execing.
        self.0.shutdown(Shutdown::Read)?;
        let mut byte = [0];
        let mut slices = [IoSliceMut::new(&mut byte)];
        let mut control = nix::cmsg_space!(libc::c_int);
        let message = match recvmsg::<()>(
            self.0.as_raw_fd(),
            &mut slices,
            Some(&mut control),
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(message) => message,
            Err(Errno::EAGAIN) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if message.bytes == 0 {
            return Ok(());
        }
        for item in message.cmsgs()? {
            if let ControlMessageOwned::Unknown(item) = item
                && item.cmsg_header.cmsg_level == libc::SOL_SOCKET
                && item.cmsg_header.cmsg_type == SCM_PIDFD
                && let Ok(raw) = item.data_bytes.as_slice().try_into()
            {
                // SAFETY: SCM_PIDFD supplies a fresh descriptor for the sending task.
                let pidfd = unsafe { OwnedFd::from_raw_fd(libc::c_int::from_ne_bytes(raw)) };
                return kill_group(&pidfd);
            }
        }
        Err(io::Error::other(
            "hardware child did not supply a process descriptor",
        ))
    }
}

fn kill_group(pidfd: &OwnedFd) -> io::Result<()> {
    // SAFETY: The syscall uses the live descriptor and no siginfo buffer.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            libc::PIDFD_SIGNAL_PROCESS_GROUP,
        )
    };
    match Errno::result(result) {
        Ok(_) | Err(Errno::ESRCH) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn hardware_child(command: &mut Command, report: Option<UnixDatagram>) {
    let daemon = getpid();
    // SAFETY: The hook uses only kernel calls and constructs an errno on failure.
    // std sets the process group before running this hook.
    unsafe {
        command.process_group(0).pre_exec(move || {
            prctl::set_pdeathsig(Signal::SIGKILL)?;
            if getppid() != daemon {
                return Err(nix::errno::Errno::ESRCH.into());
            }
            if let Some(socket) = &report {
                if getpgrp() != getpid() {
                    return Err(nix::errno::Errno::EPERM.into());
                }
                send(
                    socket.as_raw_fd(),
                    &[1],
                    MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL,
                )?;
            }
            Ok(())
        });
    }
}
