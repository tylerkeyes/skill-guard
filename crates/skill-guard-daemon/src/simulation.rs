use crate::engine::{self, AlertSink, MonitorBackend};
use crate::policy::PolicyEngine;
use crate::state::DaemonState;
use anyhow::{Context, Result};
use serde::Deserialize;
use skill_guard_types::{Alert, ProcessInfo, SocketInfo};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSimulationScenario {
    pub ticks: Vec<NetworkSimulationTick>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSimulationTick {
    pub processes: Vec<ProcessInfo>,
    #[serde(default)]
    pub sockets_by_pid: Vec<PidSockets>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PidSockets {
    pub pid: i32,
    #[serde(default)]
    pub sockets: Vec<SocketInfo>,
}

#[derive(Debug)]
pub struct SimulationReport {
    pub ticks_processed: usize,
    pub alerts: Vec<Alert>,
}

pub fn run(
    scenario_path: &Path,
    policy: &PolicyEngine,
    cooldown_seconds: u64,
) -> Result<SimulationReport> {
    let scenario = load_scenario(scenario_path)?;
    let mut backend = ScenarioBackend::new(scenario.ticks);
    let sink = CollectingSink::default();
    let mut state = DaemonState::new(cooldown_seconds);
    let tick_count = backend.tick_count();

    for _ in 0..tick_count {
        engine::poll_cycle(&mut backend, policy, &sink, &mut state)?;
    }

    Ok(SimulationReport {
        ticks_processed: tick_count,
        alerts: sink.take_alerts(),
    })
}

fn load_scenario(path: &Path) -> Result<NetworkSimulationScenario> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading simulation scenario from {}", path.display()))?;
    let scenario: NetworkSimulationScenario = serde_json::from_str(&raw)
        .with_context(|| format!("parsing simulation JSON from {}", path.display()))?;
    validate_scenario(&scenario)?;
    Ok(scenario)
}

fn validate_scenario(scenario: &NetworkSimulationScenario) -> Result<()> {
    for (tick_idx, tick) in scenario.ticks.iter().enumerate() {
        ensure_unique_pids(
            tick.processes.iter().map(|process| process.pid),
            &format!("ticks[{tick_idx}].processes"),
        )?;
        ensure_unique_pids(
            tick.sockets_by_pid.iter().map(|entry| entry.pid),
            &format!("ticks[{tick_idx}].sockets_by_pid"),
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
    ticks: VecDeque<NetworkSimulationTick>,
    current_sockets_by_pid: HashMap<i32, HashSet<SocketInfo>>,
}

impl ScenarioBackend {
    fn new(ticks: Vec<NetworkSimulationTick>) -> Self {
        Self {
            ticks: VecDeque::from(ticks),
            current_sockets_by_pid: HashMap::new(),
        }
    }

    fn tick_count(&self) -> usize {
        self.ticks.len()
    }
}

impl MonitorBackend for ScenarioBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
        if let Some(tick) = self.ticks.pop_front() {
            self.current_sockets_by_pid = tick
                .sockets_by_pid
                .into_iter()
                .map(|entry| (entry.pid, HashSet::from_iter(entry.sockets)))
                .collect();
            tick.processes
        } else {
            self.current_sockets_by_pid.clear();
            Vec::new()
        }
    }

    fn poll_sockets(&mut self, pid: i32) -> Result<HashSet<SocketInfo>> {
        Ok(self
            .current_sockets_by_pid
            .get(&pid)
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Default)]
struct CollectingSink {
    alerts: RefCell<Vec<Alert>>,
}

impl CollectingSink {
    fn take_alerts(self) -> Vec<Alert> {
        self.alerts.into_inner()
    }
}

impl AlertSink for CollectingSink {
    fn dispatch(&self, alert: &Alert) {
        self.alerts.borrow_mut().push(alert.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AllowConfig, PolicyConfig};
    use crate::policy::PolicyEngine;

    fn policy() -> PolicyEngine {
        let cfg = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["127.0.0.1".into()],
                ports: vec![443],
            },
            block: None,
        };
        PolicyEngine::from_config(&cfg).unwrap()
    }

    #[test]
    fn test_run_replay_scenario_emits_expected_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network-sim.json");
        std::fs::write(
            &path,
            r#"{
  "ticks": [
    {
      "processes": [{"pid": 1001, "name": "sim", "exe_path": null, "parent_pid": null}],
      "sockets_by_pid": [{"pid": 1001, "sockets": [{"family":"IPv4","local_addr":"10.0.0.2:50000","remote_addr":"127.0.0.1:443","state":"Established"}]}]
    },
    {
      "processes": [{"pid": 1001, "name": "sim", "exe_path": null, "parent_pid": null}],
      "sockets_by_pid": [{"pid": 1001, "sockets": [
        {"family":"IPv4","local_addr":"10.0.0.2:50000","remote_addr":"127.0.0.1:443","state":"Established"},
        {"family":"IPv4","local_addr":"10.0.0.2:50001","remote_addr":"93.184.216.34:8080","state":"Established"}
      ]}]
    }
  ]
}"#,
        )
        .unwrap();

        let report = run(&path, &policy(), 60).unwrap();
        assert_eq!(report.ticks_processed, 2);
        assert_eq!(report.alerts.len(), 1);
        assert_eq!(
            report.alerts[0].connection.socket.remote_addr,
            "93.184.216.34:8080".parse().unwrap()
        );
    }

    #[test]
    fn test_load_scenario_rejects_duplicate_pid_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network-sim-duplicate-pid.json");
        std::fs::write(
            &path,
            r#"{
  "ticks": [
    {
      "processes": [{"pid": 7, "name": "sim", "exe_path": null, "parent_pid": null}],
      "sockets_by_pid": [
        {"pid": 7, "sockets": []},
        {"pid": 7, "sockets": []}
      ]
    }
  ]
}"#,
        )
        .unwrap();

        let result = load_scenario(&path);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("duplicate pid 7"));
    }

    #[test]
    fn test_load_scenario_rejects_unknown_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network-sim-unknown-field.json");
        std::fs::write(
            &path,
            r#"{
  "ticks": [],
  "unexpected": true
}"#,
        )
        .unwrap();

        let result = load_scenario(&path);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("unknown field"));
    }
}
