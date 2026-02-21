mod alert;
mod config;
mod daemon;
mod engine;
mod logging;
mod monitor;
mod policy;
mod simulation;
mod state;

use crate::alert::AlertDispatcher;
use crate::config::Config;
use crate::engine::MonitorBackend;
use crate::monitor::{ProcessTracker, SocketPoller};
use crate::policy::PolicyEngine;
use crate::state::DaemonState;
use anyhow::{Result, bail};
use skill_guard_types::{Alert, ProcessInfo, SocketInfo};
use std::collections::HashSet;
use std::path::PathBuf;
use tokio::signal;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tokio::time::{Duration, interval};
use tracing::{error, info};

struct CliArgs {
    config_path: Option<PathBuf>,
    log_level: Option<String>,
    simulate_path: Option<PathBuf>,
}

fn print_help() {
    eprintln!("Usage: skill-guard-daemon [OPTIONS]");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --config <PATH>      Path to config file");
    eprintln!("  --log-level <LEVEL>  Override log level (trace, debug, info, warn, error)");
    eprintln!("  --simulate <PATH>    Run deterministic simulation scenario (JSON) and exit");
    eprintln!("  --help               Show help");
}

fn parse_args() -> Result<CliArgs> {
    let mut args = std::env::args().skip(1);
    let mut cli = CliArgs {
        config_path: None,
        log_level: None,
        simulate_path: None,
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
            "--simulate" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--simulate requires a value"))?;
                cli.simulate_path = Some(PathBuf::from(value));
            }
            other => {
                bail!("unknown argument '{}'. Use --help for usage.", other);
            }
        }
    }

    Ok(cli)
}

struct SystemMonitorBackend {
    tracker: ProcessTracker,
}

impl SystemMonitorBackend {
    fn new(watch_targets: Vec<String>) -> Self {
        Self {
            tracker: ProcessTracker::new(watch_targets),
        }
    }
}

impl MonitorBackend for SystemMonitorBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
        self.tracker.refresh()
    }

    fn poll_sockets(&mut self, pid: i32) -> Result<HashSet<SocketInfo>> {
        SocketPoller::poll_pid(pid)
    }
}

impl crate::engine::AlertSink for AlertDispatcher {
    fn dispatch(&self, alert: &Alert) {
        AlertDispatcher::dispatch(self, alert);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let config = Config::load_layered(args.config_path.as_deref(), args.log_level.as_deref())?;
    let min_severity = config.notifications.parsed_min_severity()?;

    let _log_guard = logging::init(
        &config.daemon.log_file,
        &config.daemon.log_level,
        config.daemon.log_rotation_max_bytes,
        config.daemon.log_rotation_keep_files,
    )?;

    let policy = PolicyEngine::from_config(&config.policy)?;

    if let Some(simulation_path) = args.simulate_path.as_deref() {
        info!(scenario = %simulation_path.display(), "running network simulation scenario");
        let report = simulation::run(
            simulation_path,
            &policy,
            config.notifications.cooldown_seconds,
        )?;
        info!(
            ticks = report.ticks_processed,
            alerts = report.alerts.len(),
            "network simulation completed"
        );
        for alert in report.alerts {
            info!(
                pid = alert.connection.pid,
                process = %alert.connection.process_name,
                remote_addr = %alert.connection.socket.remote_addr,
                risk = ?alert.risk,
                reason = %alert.message,
                "simulation alert"
            );
        }
        return Ok(());
    }

    daemon::check_privileges()?;
    daemon::log_startup(&config.processes.watch);

    let mut backend = SystemMonitorBackend::new(config.processes.watch.clone());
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
                if let Err(error) = engine::poll_cycle(&mut backend, &policy, &dispatcher, &mut state) {
                    error!(error = %error, "poll cycle error");
                }
            }
            result = &mut shutdown => {
                if let Err(error) = result {
                    error!(error = %error, "shutdown signal handler error");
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
