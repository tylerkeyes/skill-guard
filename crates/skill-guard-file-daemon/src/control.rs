use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

pub fn stop_process(pid: i32) -> Result<()> {
    send_signal(pid, libc::SIGSTOP).with_context(|| format!("stopping pid {pid}"))
}

pub fn resume_process(pid: i32) -> Result<()> {
    send_signal(pid, libc::SIGCONT).with_context(|| format!("resuming pid {pid}"))
}

pub fn kill_process(pid: i32) -> Result<()> {
    send_signal(pid, libc::SIGKILL).with_context(|| format!("killing pid {pid}"))
}

fn send_signal(pid: i32, signal: i32) -> Result<()> {
    let rc = unsafe { libc::kill(pid, signal) };
    if rc == 0 {
        return Ok(());
    }

    Err(std::io::Error::last_os_error())
        .with_context(|| format!("failed to send signal {signal} to pid {pid}"))
}
