use anyhow::Result;
use tracing::info;

/// Check if running with sufficient privileges (root required for libproc on other processes).
pub fn check_privileges() -> Result<()> {
    if !nix_is_root() {
        anyhow::bail!(
            "skill-guard requires root privileges to inspect process sockets.\n\
             Run with: sudo cargo run -- --config /path/to/skill-guard.toml"
        );
    }
    Ok(())
}

fn nix_is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Log daemon startup information.
pub fn log_startup(watch_list: &[String]) {
    info!(
        processes = ?watch_list,
        "skill-guard daemon starting"
    );
}
