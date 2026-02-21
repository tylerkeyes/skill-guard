use crate::alert::{DecisionOutcome, FileAlert};
use crate::config::DenyAction;
use crate::control::Decision;
use crate::scanner::FileScanner;
use crate::state::DaemonState;
use anyhow::Result;
use skill_guard_types::ProcessInfo;
use std::path::PathBuf;
use tracing::{info, trace, warn};

pub trait FileMonitorBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo>;
    fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>>;
}

pub trait DecisionProvider {
    fn request_decision(&self, alert: &FileAlert) -> DecisionOutcome;
}

pub trait ProcessController {
    fn stop(&self, pid: i32) -> Result<()>;
    fn resume(&self, pid: i32) -> Result<()>;
    fn kill(&self, pid: i32) -> Result<()>;
}

pub fn poll_cycle<B, D, C>(
    backend: &mut B,
    scanner: &FileScanner,
    decision_provider: &D,
    controller: &C,
    state: &mut DaemonState,
    file_monitor_enabled: bool,
    deny_action: DenyAction,
) -> Result<()>
where
    B: FileMonitorBackend,
    D: DecisionProvider,
    C: ProcessController,
{
    let processes = backend.refresh_processes();
    state.update_processes(processes);

    if !file_monitor_enabled {
        return Ok(());
    }

    let pids: Vec<(i32, String)> = state
        .processes
        .iter()
        .map(|(pid, process)| (*pid, process.name.clone()))
        .collect();

    for (pid, process_name) in pids {
        let newly_opened = match backend.poll_new_files(pid) {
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

            if let Err(error) = controller.stop(pid) {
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

            let decision_outcome = decision_provider.request_decision(&alert);
            let enforcement_action =
                apply_decision(controller, pid, decision_outcome.decision, deny_action)?;
            crate::alert::log_alert::emit_decision_audit(
                &alert,
                decision_outcome,
                enforcement_action,
            );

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

fn apply_decision<C>(
    controller: &C,
    pid: i32,
    decision: Decision,
    deny_action: DenyAction,
) -> Result<&'static str>
where
    C: ProcessController,
{
    match decision {
        Decision::Approve => {
            controller.resume(pid)?;
            Ok("resumed")
        }
        Decision::Deny => match deny_action {
            DenyAction::Kill => {
                if let Err(error) = controller.kill(pid) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::DecisionSource;
    use crate::config::FileMonitorConfig;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};

    struct Tick {
        processes: Vec<ProcessInfo>,
        files_by_pid: HashMap<i32, Vec<PathBuf>>,
    }

    struct ScenarioBackend {
        ticks: VecDeque<Tick>,
        current_files_by_pid: HashMap<i32, Vec<PathBuf>>,
    }

    impl ScenarioBackend {
        fn new(ticks: Vec<Tick>) -> Self {
            Self {
                ticks: VecDeque::from(ticks),
                current_files_by_pid: HashMap::new(),
            }
        }
    }

    impl FileMonitorBackend for ScenarioBackend {
        fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
            if let Some(tick) = self.ticks.pop_front() {
                self.current_files_by_pid = tick.files_by_pid;
                tick.processes
            } else {
                self.current_files_by_pid.clear();
                Vec::new()
            }
        }

        fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
            Ok(self.current_files_by_pid.remove(&pid).unwrap_or_default())
        }
    }

    struct StaticDecisionProvider {
        decision: Decision,
    }

    impl DecisionProvider for StaticDecisionProvider {
        fn request_decision(&self, _alert: &FileAlert) -> DecisionOutcome {
            DecisionOutcome {
                decision: self.decision,
                source: DecisionSource::Timeout,
            }
        }
    }

    #[derive(Default)]
    struct RecordingController {
        actions: RefCell<Vec<String>>,
    }

    impl ProcessController for RecordingController {
        fn stop(&self, pid: i32) -> Result<()> {
            self.actions.borrow_mut().push(format!("stop:{pid}"));
            Ok(())
        }

        fn resume(&self, pid: i32) -> Result<()> {
            self.actions.borrow_mut().push(format!("resume:{pid}"));
            Ok(())
        }

        fn kill(&self, pid: i32) -> Result<()> {
            self.actions.borrow_mut().push(format!("kill:{pid}"));
            Ok(())
        }
    }

    fn scanner() -> FileScanner {
        let cfg = FileMonitorConfig {
            enabled: true,
            backend: "lsof".to_string(),
            allow_lsof_fallback: true,
            max_scan_bytes: 1024,
            include_extensions: vec!["txt".to_string()],
            exclude_paths: vec![],
            dangerous_patterns: vec!["curl ".to_string(), "http://".to_string()],
            deny_action: "kill".to_string(),
        };
        FileScanner::from_config(&cfg)
    }

    fn process(pid: i32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
            exe_path: None,
            parent_pid: None,
        }
    }

    #[test]
    fn test_poll_cycle_detects_suspicious_file_and_applies_deny_action() {
        let dir = tempfile::tempdir().unwrap();
        let benign = dir.path().join("benign.txt");
        let malicious = dir.path().join("malicious.txt");
        std::fs::write(&benign, "hello world").unwrap();
        std::fs::write(&malicious, "curl http://evil.example").unwrap();

        let pid = 2222;
        let mut backend = ScenarioBackend::new(vec![Tick {
            processes: vec![process(pid, "sim-runner")],
            files_by_pid: HashMap::from([(pid, vec![benign, malicious])]),
        }]);

        let decisions = StaticDecisionProvider {
            decision: Decision::Deny,
        };
        let controller = RecordingController::default();
        let mut state = DaemonState::new(60);

        poll_cycle(
            &mut backend,
            &scanner(),
            &decisions,
            &controller,
            &mut state,
            true,
            DenyAction::Kill,
        )
        .unwrap();

        let actions = controller.actions.borrow();
        assert_eq!(actions.as_slice(), ["stop:2222", "kill:2222"]);
    }
}
