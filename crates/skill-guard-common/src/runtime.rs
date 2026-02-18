use anyhow::Result;
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tracing::info;

/// Check if running with sufficient privileges (root required for process introspection).
pub fn check_privileges(binary_name: &str) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!(
            "{binary_name} requires root privileges for process inspection.\n\
             Run with: sudo {binary_name} --config /path/to/config.toml"
        );
    }

    Ok(())
}

/// Wait for a shutdown signal.
pub async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm = unix_signal(SignalKind::terminate())?;
        tokio::select! {
            _ = signal::ctrl_c() => {
                info!("received SIGINT, exiting");
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, exiting");
            }
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    {
        signal::ctrl_c().await?;
        info!("received shutdown signal, exiting");
        Ok(())
    }
}
