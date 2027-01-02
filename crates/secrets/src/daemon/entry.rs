use std::sync::atomic::{AtomicBool, Ordering};

use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

use super::{Config, run_until};
use crate::hardening::MemlockPolicy;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: nix::libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_stop_handlers() -> std::io::Result<()> {
    let action = SigAction::new(
        SigHandler::Handler(request_stop),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for signal in [Signal::SIGTERM, Signal::SIGINT] {
        // SAFETY: the handler only stores to a lock-free atomic. Child execs
        // reset the caught disposition instead of inheriting a blocked signal.
        unsafe { sigaction(signal, &action) }?;
    }
    Ok(())
}

/// Start the hardened daemon until the process is stopped.
pub fn serve_main() -> std::process::ExitCode {
    let (writer, drain) = crate::audit::AuditWriter::channel();
    tracing_subscriber::fmt()
        .with_writer(writer.clone())
        .with_ansi(false)
        .with_target(false)
        .init();

    let hardening = install_stop_handlers()
        .map_err(|error| error.to_string())
        .and_then(|()| memlock_policy().map_err(str::to_owned))
        .and_then(|policy| crate::hardening::apply(policy).map_err(|error| error.to_string()));
    if drain.start(std::io::stderr()).is_err() {
        return std::process::ExitCode::FAILURE;
    }
    if let Err(error) = hardening {
        let _ = writer.drain(Some(format!(
            "refusing to start without process hardening: {error}"
        )));
        return std::process::ExitCode::FAILURE;
    }
    // With a writable stderr, hardening warnings reach it before the socket is bound.
    let _ = writer.drain(None);

    let result = Config::from_env().and_then(|config| run_until(config, Some(&STOP_REQUESTED)));
    match result {
        Ok(()) => {
            let _ = writer.drain(None);
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            let _ = writer.drain(Some(format!("secretsd exited: {error}")));
            std::process::ExitCode::FAILURE
        }
    }
}

fn memlock_policy() -> Result<MemlockPolicy, &'static str> {
    match std::env::var("SECRETSD_MEMLOCK") {
        Ok(value) => match value.as_str() {
            "require" => Ok(MemlockPolicy::Require),
            "optional" => Ok(MemlockPolicy::Optional),
            _ => Err("SECRETSD_MEMLOCK must be require (default) or optional"),
        },
        Err(std::env::VarError::NotPresent) => Ok(MemlockPolicy::Require),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("SECRETSD_MEMLOCK must be require (default) or optional")
        }
    }
}
