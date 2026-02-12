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
use anyhow::{bail, Result};
use skill_guard_types::{Alert, NetworkConnection, Verdict};
use std::path::PathBuf;
use std::time::SystemTime;
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{signal as unix_signal, SignalKind};
use tokio::time::{interval, Duration};
use tracing::{error, info};

struct CliArgs {
    config_path: Option<PathBuf>,
    log_level: Option<String>,
}

fn print_help() {
    eprintln!("Usage: skill-guard-daemon [OPTIONS]");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --config <PATH>      Path to config file");
    eprintln!("  --log-level <LEVEL>  Override log level (trace, debug, info, warn, error)");
    eprintln!("  --help               Show help");
}

fn parse_args() -> Result<CliArgs> {
    let mut args = std::env::args().skip(1);
    let mut cli = CliArgs {
        config_path: None,
        log_level: None,
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--config requires a value"))?;
                cli.config_path = Some(PathBuf::from(value));
            }
            "--log-level" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--log-level requires a value"))?;
                match value.as_str() {
                    "trace" | "debug" | "info" | "warn" | "error" => {}
                    _ => bail!(
                        "invalid log level '{}': expected trace, debug, info, warn, or error",
                        value
                    ),
                }
                cli.log_level = Some(value);
            }
            other => {
                bail!("unknown argument '{}'. Use --help for usage.", other);
            }
        }
    }

    Ok(cli)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Parse CLI arguments
    let args = parse_args()?;

    // Load config with layered approach
    let config = Config::load_layered(args.config_path.as_deref(), args.log_level.as_deref())?;
    let min_severity = config.notifications.parsed_min_severity()?;

    // Initialize logging (hold guard for lifetime of program)
    let _log_guard = logging::init(
        &config.daemon.log_file,
        &config.daemon.log_level,
        config.daemon.log_rotation_max_bytes,
        config.daemon.log_rotation_keep_files,
    )?;

    // Check privileges
    daemon::check_privileges()?;

    // Log startup
    daemon::log_startup(&config.processes.watch);

    // Initialize components
    let mut tracker = ProcessTracker::new(config.processes.watch.clone());
    let policy = PolicyEngine::from_config(&config.policy)?;
    let dispatcher = AlertDispatcher::new(config.notifications.enabled, min_severity);
    let mut state = DaemonState::new(config.notifications.cooldown_seconds);
    #[cfg(feature = "endpoint-security")]
    {
        let es_monitor = crate::monitor::es_monitor::EndpointSecurityMonitor::new();
        es_monitor.start()?;
    }

    let poll_duration = Duration::from_millis(config.daemon.poll_interval_ms);
    let mut poll_timer = interval(poll_duration);
    let mut shutdown = Box::pin(shutdown_signal());

    info!(
        "skill-guard daemon running (poll interval: {}ms)",
        config.daemon.poll_interval_ms
    );

    loop {
        tokio::select! {
            _ = poll_timer.tick() => {
                if let Err(e) = poll_cycle(&mut tracker, &policy, &dispatcher, &mut state) {
                    error!(error = %e, "poll cycle error");
                }
            }
            result = &mut shutdown => {
                if let Err(e) = result {
                    error!(error = %e, "shutdown signal handler error");
                }
                break;
            }
        }
    }

    info!("skill-guard daemon stopped");
    Ok(())
}

async fn shutdown_signal() -> Result<()> {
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
            if socket.remote_addr.ip().is_loopback() && socket.local_addr.ip().is_loopback() {
                continue;
            }
            let high_rate = state.record_connection(pid);

            let conn = NetworkConnection {
                pid,
                process_name: name.clone(),
                socket: socket.clone(),
                first_seen: SystemTime::now(),
            };

            let verdict = policy.evaluate_with_context(&conn, high_rate);

            if let Verdict::Deny {
                ref reason,
                ref risk,
            } = verdict
            {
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
