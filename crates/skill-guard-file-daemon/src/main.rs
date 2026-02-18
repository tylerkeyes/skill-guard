mod alert;
mod config;
mod control;
mod monitor;
mod scanner;
mod state;

use crate::alert::{AlertDispatcher, FileAlert};
use crate::config::{Config, DenyAction, TimeoutDecisionSetting};
use crate::control::Decision;
use crate::monitor::{FilePoller, ProcessTracker};
use crate::scanner::FileScanner;
use crate::state::DaemonState;
use anyhow::{Result, bail};
use std::path::PathBuf;
use tokio::time::{Duration, interval};
use tracing::{error, info, trace, warn};

struct CliArgs {
    config_path: Option<PathBuf>,
    log_level: Option<String>,
}

fn print_help() {
    eprintln!("Usage: skill-guard-file-daemon [OPTIONS]");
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

    skill_guard_common::runtime::check_privileges("skill-guard-file-daemon")?;

    info!(processes = ?config.processes.watch, "skill-guard file daemon starting");

    let mut tracker = ProcessTracker::new(config.processes.watch.clone());
    let mut file_poller = FilePoller::new(&config.file_monitor, &config.processes.watch)?;
    let scanner = FileScanner::from_config(&config.file_monitor);
    let dispatcher = AlertDispatcher::new(
        config.notifications.enabled,
        Duration::from_secs(config.notifications.decision_timeout_seconds),
        timeout_decision,
    );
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
                if let Err(error) = poll_cycle(
                    &mut tracker,
                    &mut file_poller,
                    &scanner,
                    &dispatcher,
                    &mut state,
                    &config,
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

fn poll_cycle(
    tracker: &mut ProcessTracker,
    file_poller: &mut FilePoller,
    scanner: &FileScanner,
    dispatcher: &AlertDispatcher,
    state: &mut DaemonState,
    config: &Config,
    deny_action: DenyAction,
) -> Result<()> {
    let processes = tracker.refresh();
    state.update_processes(processes);

    if !config.file_monitor.enabled {
        return Ok(());
    }

    let pids: Vec<(i32, String)> = state
        .processes
        .iter()
        .map(|(pid, process)| (*pid, process.name.clone()))
        .collect();

    for (pid, process_name) in pids {
        let newly_opened = match file_poller.poll_new_files(pid) {
            Ok(files) => files,
            Err(error) => {
                trace!(pid, error = %error, "failed to poll newly opened files for pid");
                continue;
            }
        };

        for path in newly_opened {
            if !scanner.should_scan(&path) {
                continue;
            }

            let scan = match scanner.scan_file(&path) {
                Ok(result) => result,
                Err(error) => {
                    trace!(pid, file = %path.display(), error = %error, "failed to scan file");
                    continue;
                }
            };

            if scan.matches.is_empty() {
                continue;
            }

            if !state.should_alert(pid, &path) {
                continue;
            }

            if let Err(error) = control::stop_process(pid) {
                trace!(pid, error = %error, "failed to stop process before decision prompt");
                continue;
            }

            let alert = FileAlert {
                pid,
                process_name: process_name.clone(),
                file_path: path.clone(),
                matches: scan.matches,
                bytes_scanned: scan.bytes_scanned,
                truncated: scan.truncated,
            };

            let decision_outcome = dispatcher.request_decision(&alert);
            let enforcement_action = apply_decision(pid, decision_outcome.decision, deny_action)?;
            alert::log_alert::emit_decision_audit(&alert, decision_outcome, enforcement_action);

            info!(
                pid,
                file = %path.display(),
                decision = ?decision_outcome.decision,
                source = ?decision_outcome.source,
                enforcement_action,
                "processed user decision for suspicious file"
            );
        }
    }

    Ok(())
}

fn apply_decision(pid: i32, decision: Decision, deny_action: DenyAction) -> Result<&'static str> {
    match decision {
        Decision::Approve => {
            control::resume_process(pid)?;
            Ok("resumed")
        }
        Decision::Deny => match deny_action {
            DenyAction::Kill => {
                if let Err(error) = control::kill_process(pid) {
                    warn!(pid, error = %error, "failed to kill denied process");
                    return Ok("kill-failed");
                }
                Ok("killed")
            }
            DenyAction::KeepStopped => {
                info!(pid, "deny action selected: process will remain stopped");
                Ok("kept-stopped")
            }
        },
    }
}
