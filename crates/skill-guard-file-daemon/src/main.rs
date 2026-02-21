mod alert;
mod config;
mod control;
mod engine;
mod monitor;
mod scanner;
mod simulation;
mod state;

use crate::alert::AlertDispatcher;
use crate::config::{Config, TimeoutDecisionSetting};
use crate::control::Decision;
use crate::engine::{DecisionProvider, FileMonitorBackend, ProcessController};
use crate::monitor::{FilePoller, ProcessTracker};
use crate::scanner::FileScanner;
use crate::state::DaemonState;
use anyhow::{Result, bail};
use skill_guard_types::ProcessInfo;
use std::path::PathBuf;
use tokio::time::{Duration, interval};
use tracing::{error, info};

struct CliArgs {
    config_path: Option<PathBuf>,
    log_level: Option<String>,
    simulate_path: Option<PathBuf>,
}

fn print_help() {
    eprintln!("Usage: skill-guard-file-daemon [OPTIONS]");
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

struct SystemFileMonitorBackend {
    tracker: ProcessTracker,
    file_poller: FilePoller,
}

impl SystemFileMonitorBackend {
    fn new(config: &Config) -> Result<Self> {
        Ok(Self {
            tracker: ProcessTracker::new(config.processes.watch.clone()),
            file_poller: FilePoller::new(&config.file_monitor, &config.processes.watch)?,
        })
    }
}

impl FileMonitorBackend for SystemFileMonitorBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
        self.tracker.refresh()
    }

    fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
        self.file_poller.poll_new_files(pid)
    }
}

impl DecisionProvider for AlertDispatcher {
    fn request_decision(&self, alert: &crate::alert::FileAlert) -> crate::alert::DecisionOutcome {
        AlertDispatcher::request_decision(self, alert)
    }
}

struct OsProcessController;

impl ProcessController for OsProcessController {
    fn stop(&self, pid: i32) -> Result<()> {
        crate::control::stop_process(pid)
    }

    fn resume(&self, pid: i32) -> Result<()> {
        crate::control::resume_process(pid)
    }

    fn kill(&self, pid: i32) -> Result<()> {
        crate::control::kill_process(pid)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let config = Config::load_layered(args.config_path.as_deref(), args.log_level.as_deref())?;
    let deny_action = config.file_monitor.parsed_deny_action()?;
    let timeout_decision = match config.notifications.parsed_timeout_decision()? {
        TimeoutDecisionSetting::Approve => Decision::Approve,
        TimeoutDecisionSetting::Deny => Decision::Deny,
    };

    let _guard = skill_guard_common::logging::init(
        &config.daemon.log_file,
        &config.daemon.log_level,
        config.daemon.log_rotation_max_bytes,
        config.daemon.log_rotation_keep_files,
    )?;

    let scanner = FileScanner::from_config(&config.file_monitor);

    if let Some(simulation_path) = args.simulate_path.as_deref() {
        info!(scenario = %simulation_path.display(), "running file simulation scenario");
        let report = simulation::run(
            simulation_path,
            &scanner,
            config.notifications.cooldown_seconds,
            deny_action,
        )?;
        info!(
            ticks = report.ticks_processed,
            alerts = report.alerts.len(),
            control_actions = report.control_actions.len(),
            "file simulation completed"
        );
        for alert in report.alerts {
            info!(
                pid = alert.pid,
                process = %alert.process_name,
                file = %alert.file_path.display(),
                matches = ?alert.matches,
                "simulation file alert"
            );
        }
        for action in report.control_actions {
            info!(action, "simulation process-control action");
        }
        return Ok(());
    }

    skill_guard_common::runtime::check_privileges("skill-guard-file-daemon")?;
    info!(processes = ?config.processes.watch, "skill-guard file daemon starting");

    let mut backend = SystemFileMonitorBackend::new(&config)?;
    let dispatcher = AlertDispatcher::new(
        config.notifications.enabled,
        Duration::from_secs(config.notifications.decision_timeout_seconds),
        timeout_decision,
    );
    let controller = OsProcessController;
    let mut state = DaemonState::new(config.notifications.cooldown_seconds);

    let poll_duration = Duration::from_millis(config.daemon.poll_interval_ms);
    let mut poll_timer = interval(poll_duration);
    let mut shutdown = Box::pin(skill_guard_common::runtime::shutdown_signal());

    info!(
        poll_interval_ms = config.daemon.poll_interval_ms,
        "skill-guard file daemon running"
    );

    loop {
        tokio::select! {
            _ = poll_timer.tick() => {
                if let Err(error) = engine::poll_cycle(
                    &mut backend,
                    &scanner,
                    &dispatcher,
                    &controller,
                    &mut state,
                    config.file_monitor.enabled,
                    deny_action,
                ) {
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

    info!("skill-guard file daemon stopped");
    Ok(())
}
