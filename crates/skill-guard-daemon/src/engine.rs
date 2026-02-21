use crate::policy::PolicyEngine;
use crate::state::DaemonState;
use anyhow::Result;
use skill_guard_types::{Alert, NetworkConnection, ProcessInfo, SocketInfo, SocketState, Verdict};
use std::collections::HashSet;
use std::time::SystemTime;

pub trait MonitorBackend {
    fn refresh_processes(&mut self) -> Vec<ProcessInfo>;
    fn poll_sockets(&mut self, pid: i32) -> Result<HashSet<SocketInfo>>;
}

pub trait AlertSink {
    fn dispatch(&self, alert: &Alert);
}

pub fn poll_cycle<B, S>(
    backend: &mut B,
    policy: &PolicyEngine,
    sink: &S,
    state: &mut DaemonState,
) -> Result<()>
where
    B: MonitorBackend,
    S: AlertSink,
{
    let processes = backend.refresh_processes();
    state.update_processes(processes);

    let pids: Vec<(i32, String)> = state
        .processes
        .iter()
        .map(|(pid, info)| (*pid, info.name.clone()))
        .collect();

    for (pid, name) in pids {
        let current_sockets = match backend.poll_sockets(pid) {
            Ok(sockets) => sockets,
            Err(error) => {
                tracing::trace!(pid, error = %error, "failed to poll pid");
                continue;
            }
        };

        let new_sockets = state.update_sockets(pid, current_sockets);

        for socket in new_sockets {
            if socket.state == SocketState::Listen {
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
                && state.should_alert(&conn)
            {
                let alert = Alert {
                    connection: conn,
                    verdict: verdict.clone(),
                    risk: *risk,
                    message: reason.clone(),
                };
                sink.dispatch(&alert);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AllowConfig, PolicyConfig};
    use crate::policy::PolicyEngine;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::net::SocketAddr;

    struct Tick {
        processes: Vec<ProcessInfo>,
        sockets_by_pid: HashMap<i32, HashSet<SocketInfo>>,
    }

    struct ScenarioBackend {
        ticks: VecDeque<Tick>,
        current_sockets_by_pid: HashMap<i32, HashSet<SocketInfo>>,
    }

    impl ScenarioBackend {
        fn new(ticks: Vec<Tick>) -> Self {
            Self {
                ticks: VecDeque::from(ticks),
                current_sockets_by_pid: HashMap::new(),
            }
        }
    }

    impl MonitorBackend for ScenarioBackend {
        fn refresh_processes(&mut self) -> Vec<ProcessInfo> {
            if let Some(tick) = self.ticks.pop_front() {
                self.current_sockets_by_pid = tick.sockets_by_pid;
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

    impl AlertSink for CollectingSink {
        fn dispatch(&self, alert: &Alert) {
            self.alerts.borrow_mut().push(alert.clone());
        }
    }

    fn socket(remote: &str) -> SocketInfo {
        let remote_addr = remote.parse::<SocketAddr>().unwrap();
        let family = if remote_addr.is_ipv4() {
            skill_guard_types::SocketFamily::IPv4
        } else {
            skill_guard_types::SocketFamily::IPv6
        };
        SocketInfo {
            family,
            local_addr: "10.0.0.2:54000".parse().unwrap(),
            remote_addr,
            state: SocketState::Established,
        }
    }

    fn process(pid: i32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
            exe_path: None,
            parent_pid: None,
        }
    }

    fn policy() -> PolicyEngine {
        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["127.0.0.1".into()],
                ports: vec![443],
            },
            block: None,
        };
        PolicyEngine::from_config(&config).unwrap()
    }

    #[test]
    fn test_poll_cycle_flags_only_denied_connections() {
        let pid = 4242;
        let mut backend = ScenarioBackend::new(vec![
            Tick {
                processes: vec![process(pid, "sim-client")],
                sockets_by_pid: HashMap::from([(pid, HashSet::from([socket("127.0.0.1:443")]))]),
            },
            Tick {
                processes: vec![process(pid, "sim-client")],
                sockets_by_pid: HashMap::from([(
                    pid,
                    HashSet::from([socket("127.0.0.1:443"), socket("93.184.216.34:8080")]),
                )]),
            },
        ]);
        let sink = CollectingSink::default();
        let mut state = DaemonState::new(60);
        let policy = policy();

        poll_cycle(&mut backend, &policy, &sink, &mut state).unwrap();
        poll_cycle(&mut backend, &policy, &sink, &mut state).unwrap();

        let alerts = sink.alerts.borrow();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            alerts[0].connection.socket.remote_addr,
            "93.184.216.34:8080".parse().unwrap()
        );
    }
}
