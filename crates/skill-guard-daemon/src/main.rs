mod alert;
mod config;
mod daemon;
mod logging;
mod monitor;
mod policy;
mod state;

use crate::alert::AlertDispatcher;
use crate::config::Config;
use crate::monitor::{ProcessTracker, SocketPoller};
use crate::policy::PolicyEngine;
use crate::state::DaemonState;
use anyhow::Result;
use skill_guard_types::{Alert, NetworkConnection, Verdict};
use std::path::PathBuf;
use std::time::SystemTime;
use tokio::signal;
use tokio::time::{interval, Duration};
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<()> {
    // Load config
    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("config/skill-guard.toml"));

    let config = if config_path.exists() {
        Config::load(&config_path)?
    } else {
        info!("No config found at {}, using defaults", config_path.display());
        Config::default_config()
    };

    // Initialize logging (hold guard for lifetime of program)
    let _log_guard = logging::init(&config.daemon.log_file, &config.daemon.log_level)?;

    // Check privileges
    daemon::check_privileges()?;

    // Log startup
    daemon::log_startup(&config.processes.watch);

    // Initialize components
    let mut tracker = ProcessTracker::new(config.processes.watch.clone());
    let policy = PolicyEngine::from_config(&config.policy);
    let dispatcher = AlertDispatcher::new(
        config.notifications.enabled,
        &config.notifications.min_severity,
    );
    let mut state = DaemonState::new(config.notifications.cooldown_seconds);

    let poll_duration = Duration::from_millis(config.daemon.poll_interval_ms);
    let mut poll_timer = interval(poll_duration);

    info!("skill-guard daemon running (poll interval: {}ms)", config.daemon.poll_interval_ms);

    loop {
        tokio::select! {
            _ = poll_timer.tick() => {
                if let Err(e) = poll_cycle(&mut tracker, &policy, &dispatcher, &mut state) {
                    error!(error = %e, "poll cycle error");
                }
            }
            _ = signal::ctrl_c() => {
                info!("received shutdown signal, exiting");
                break;
            }
        }
    }

    info!("skill-guard daemon stopped");
    Ok(())
}

fn poll_cycle(
    tracker: &mut ProcessTracker,
    policy: &PolicyEngine,
    dispatcher: &AlertDispatcher,
    state: &mut DaemonState,
) -> Result<()> {
    // Refresh process list
    let processes = tracker.refresh();
    state.update_processes(processes);

    // Poll sockets for each tracked process
    let pids: Vec<(i32, String)> = state
        .processes
        .iter()
        .map(|(pid, info)| (*pid, info.name.clone()))
        .collect();

    for (pid, name) in pids {
        let current_sockets = match SocketPoller::poll_pid(pid) {
            Ok(s) => s,
            Err(e) => {
                // Process may have exited between discovery and polling
                tracing::trace!(pid, error = %e, "failed to poll pid");
                continue;
            }
        };

        let new_sockets = state.update_sockets(pid, current_sockets);

        for socket in new_sockets {
            // Skip listen sockets and loopback-only connections
            if socket.state == skill_guard_types::SocketState::Listen {
                continue;
            }
            if socket.remote_addr.ip().is_loopback()
                && socket.local_addr.ip().is_loopback()
            {
                continue;
            }

            let conn = NetworkConnection {
                pid,
                process_name: name.clone(),
                socket: socket.clone(),
                first_seen: SystemTime::now(),
            };

            let verdict = policy.evaluate(&conn);

            if let Verdict::Deny { ref reason, ref risk } = verdict {
                if state.should_alert(&conn) {
                    let alert = Alert {
                        connection: conn,
                        verdict: verdict.clone(),
                        risk: *risk,
                        message: reason.clone(),
                    };
                    dispatcher.dispatch(&alert);
                }
            }
        }
    }

    Ok(())
}
