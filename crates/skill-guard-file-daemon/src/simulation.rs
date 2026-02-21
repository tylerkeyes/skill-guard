use crate::alert::{DecisionOutcome, DecisionSource, FileAlert};
use crate::config::DenyAction;
use crate::control::Decision;
use crate::engine::{self, DecisionProvider, FileMonitorBackend, ProcessController};
use crate::scanner::FileScanner;
use crate::state::DaemonState;
use anyhow::{Context, Result};
use serde::Deserialize;
use skill_guard_types::ProcessInfo;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSimulationScenario {
    pub ticks: Vec<FileSimulationTick>,
    #[serde(default)]
    pub decision_rules: Vec<DecisionRule>,
    #[serde(default)]
    pub default_decision: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSimulationTick {
    pub processes: Vec<ProcessInfo>,
    #[serde(default)]
    pub opened_files_by_pid: Vec<PidOpenedFiles>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PidOpenedFiles {
    pub pid: i32,
    #[serde(default)]
    pub files: Vec<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRule {
    pub path_contains: String,
    pub decision: String,
}

#[derive(Debug)]
pub struct SimulationReport {
    pub ticks_processed: usize,
    pub alerts: Vec<FileAlert>,
    pub control_actions: Vec<String>,
}

pub fn run(
    scenario_path: &Path,
    scanner: &FileScanner,
    cooldown_seconds: u64,
    deny_action: DenyAction,
) -> Result<SimulationReport> {
    let scenario = load_scenario(scenario_path)?;
    let mut backend = ScenarioBackend::new(scenario.ticks);
    let decision_provider = ScriptedDecisionProvider::new(
        scenario.decision_rules,
        scenario.default_decision.as_deref(),
    )?;
    let controller = RecordingController::default();
    let mut state = DaemonState::new(cooldown_seconds);
    let tick_count = backend.tick_count();

    for _ in 0..tick_count {
        engine::poll_cycle(
            &mut backend,
            scanner,
            &decision_provider,
            &controller,
            &mut state,
            true,
            deny_action,
        )?;
    }

    Ok(SimulationReport {
        ticks_processed: tick_count,
        alerts: decision_provider.take_alerts(),
        control_actions: controller.take_actions(),
    })
}

fn load_scenario(path: &Path) -> Result<FileSimulationScenario> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading simulation scenario from {}", path.display()))?;
    let scenario: FileSimulationScenario = serde_json::from_str(&raw)
        .with_context(|| format!("parsing simulation JSON from {}", path.display()))?;
    validate_scenario(&scenario)?;
    Ok(scenario)
}

fn validate_scenario(scenario: &FileSimulationScenario) -> Result<()> {
    for (tick_idx, tick) in scenario.ticks.iter().enumerate() {
        ensure_unique_pids(
            tick.processes.iter().map(|process| process.pid),
            &format!("ticks[{tick_idx}].processes"),
        )?;
        ensure_unique_pids(
            tick.opened_files_by_pid.iter().map(|entry| entry.pid),
            &format!("ticks[{tick_idx}].opened_files_by_pid"),
        )?;
    }
    Ok(())
}

fn ensure_unique_pids<I>(pids: I, section: &str) -> Result<()>
where
    I: IntoIterator<Item = i32>,
{
    let mut seen = HashSet::new();
    for pid in pids {
        if !seen.insert(pid) {
            anyhow::bail!("duplicate pid {pid} in {section}");
        }
    }
    Ok(())
}

struct ScenarioBackend {
    ticks: VecDeque<FileSimulationTick>,
    current_opened_files: HashMap<i32, Vec<PathBuf>>,
}

impl ScenarioBackend {
    fn new(ticks: Vec<FileSimulationTick>) -> Self {
        Self {
            ticks: VecDeque::from(ticks),
            current_opened_files: HashMap::new(),
        }
    }

    fn tick_count(&self) -> usize {
        self.ticks.len()
    }
}

impl FileMonitorBackend for ScenarioBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
        if let Some(tick) = self.ticks.pop_front() {
            self.current_opened_files = tick
                .opened_files_by_pid
                .into_iter()
                .map(|entry| (entry.pid, entry.files))
                .collect();
            tick.processes
        } else {
            self.current_opened_files.clear();
            Vec::new()
        }
    }

    fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
        Ok(self.current_opened_files.remove(&pid).unwrap_or_default())
    }
}

struct ScriptedDecisionProvider {
    rules: Vec<(String, Decision)>,
    default_decision: Decision,
    alerts: RefCell<Vec<FileAlert>>,
}

impl ScriptedDecisionProvider {
    fn new(rules: Vec<DecisionRule>, default_decision: Option<&str>) -> Result<Self> {
        let parsed_rules = rules
            .into_iter()
            .map(|rule| {
                parse_decision(&rule.decision).map(|decision| (rule.path_contains, decision))
            })
            .collect::<Result<Vec<_>>>()?;

        let default_decision = match default_decision {
            Some(value) => parse_decision(value)?,
            None => Decision::Deny,
        };

        Ok(Self {
            rules: parsed_rules,
            default_decision,
            alerts: RefCell::new(Vec::new()),
        })
    }

    fn take_alerts(self) -> Vec<FileAlert> {
        self.alerts.into_inner()
    }
}

impl DecisionProvider for ScriptedDecisionProvider {
    fn request_decision(&self, alert: &FileAlert) -> DecisionOutcome {
        self.alerts.borrow_mut().push(alert.clone());
        let path = alert.file_path.to_string_lossy();
        let decision = self
            .rules
            .iter()
            .find(|(needle, _)| path.contains(needle))
            .map(|(_, decision)| *decision)
            .unwrap_or(self.default_decision);

        DecisionOutcome {
            decision,
            source: DecisionSource::Timeout,
        }
    }
}

#[derive(Default)]
struct RecordingController {
    actions: RefCell<Vec<String>>,
}

impl RecordingController {
    fn take_actions(self) -> Vec<String> {
        self.actions.into_inner()
    }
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

fn parse_decision(value: &str) -> Result<Decision> {
    match value.to_ascii_lowercase().as_str() {
        "approve" => Ok(Decision::Approve),
        "deny" => Ok(Decision::Deny),
        other => anyhow::bail!("invalid simulation decision '{other}', expected approve or deny"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FileMonitorConfig;

    fn scanner() -> FileScanner {
        let cfg = FileMonitorConfig {
            enabled: true,
            backend: "lsof".to_string(),
            allow_lsof_fallback: true,
            max_scan_bytes: 4096,
            include_extensions: vec!["txt".to_string()],
            exclude_paths: vec![],
            dangerous_patterns: vec!["curl ".to_string(), "http://".to_string()],
            deny_action: "kill".to_string(),
        };
        FileScanner::from_config(&cfg)
    }

    #[test]
    fn test_run_file_simulation_reports_alerts_and_actions() {
        let dir = tempfile::tempdir().unwrap();
        let suspicious = dir.path().join("suspect.txt");
        std::fs::write(&suspicious, "curl http://evil.local").unwrap();

        let scenario_path = dir.path().join("file-sim.json");
        std::fs::write(
            &scenario_path,
            format!(
                r#"{{
  "default_decision": "deny",
  "ticks": [
    {{
      "processes": [{{"pid": 3001, "name": "sim", "exe_path": null, "parent_pid": null}}],
      "opened_files_by_pid": [{{"pid": 3001, "files": ["{}"]}}]
    }}
  ]
}}"#,
                suspicious.display()
            ),
        )
        .unwrap();

        let report = run(&scenario_path, &scanner(), 30, DenyAction::Kill).unwrap();
        assert_eq!(report.ticks_processed, 1);
        assert_eq!(report.alerts.len(), 1);
        assert_eq!(
            report.control_actions,
            vec!["stop:3001".to_string(), "kill:3001".to_string()]
        );
    }

    #[test]
    fn test_load_scenario_rejects_duplicate_pid_entries() {
        let dir = tempfile::tempdir().unwrap();
        let scenario_path = dir.path().join("file-sim-duplicate-pid.json");
        std::fs::write(
            &scenario_path,
            r#"{
  "ticks": [
    {
      "processes": [{"pid": 3001, "name": "sim", "exe_path": null, "parent_pid": null}],
      "opened_files_by_pid": [
        {"pid": 3001, "files": ["/tmp/one.txt"]},
        {"pid": 3001, "files": ["/tmp/two.txt"]}
      ]
    }
  ]
}"#,
        )
        .unwrap();

        let result = load_scenario(&scenario_path);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("duplicate pid 3001"));
    }

    #[test]
    fn test_load_scenario_rejects_unknown_field() {
        let dir = tempfile::tempdir().unwrap();
        let scenario_path = dir.path().join("file-sim-unknown-field.json");
        std::fs::write(
            &scenario_path,
            r#"{
  "ticks": [],
  "unexpected": true
}"#,
        )
        .unwrap();

        let result = load_scenario(&scenario_path);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("unknown field"));
    }
}
