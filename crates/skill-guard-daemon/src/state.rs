use lru::LruCache;
use skill_guard_types::{NetworkConnection, ProcessInfo, SocketInfo};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

const ALERT_CACHE_CAPACITY: usize = 1024;

/// Shared daemon state tracking processes, connections, and alert dedup.
pub struct DaemonState {
    /// Currently tracked processes by PID.
    pub processes: HashMap<i32, ProcessInfo>,
    /// Current snapshot of open sockets per PID.
    pub connections: HashMap<i32, HashSet<SocketInfo>>,
    /// Alert deduplication cache: (pid, process_name, remote_addr) -> last alert time.
    alert_cache: LruCache<(i32, String, SocketAddr), Instant>,
    /// Cooldown period for alert dedup.
    cooldown: Duration,
    /// Connection timestamps per PID for rate limiting detection.
    connection_counts: HashMap<i32, VecDeque<Instant>>,
}

impl DaemonState {
    pub fn new(cooldown_seconds: u64) -> Self {
        Self {
            processes: HashMap::new(),
            connections: HashMap::new(),
            alert_cache: LruCache::new(NonZeroUsize::new(ALERT_CACHE_CAPACITY).unwrap()),
            cooldown: Duration::from_secs(cooldown_seconds),
            connection_counts: HashMap::new(),
        }
    }

    /// Returns true if this connection should trigger an alert (not in cooldown).
    pub fn should_alert(&mut self, conn: &NetworkConnection) -> bool {
        let key = conn.connection_key();
        if let Some(last) = self.alert_cache.get(&key) {
            if last.elapsed() < self.cooldown {
                return false;
            }
        }
        self.alert_cache.put(key, Instant::now());
        true
    }

    /// Update tracked processes, removing stale PIDs.
    pub fn update_processes(&mut self, new_processes: Vec<ProcessInfo>) {
        let new_pids: HashSet<i32> = new_processes.iter().map(|p| p.pid).collect();

        // Remove state for processes that no longer exist.
        self.connections.retain(|pid, _| new_pids.contains(pid));
        self.connection_counts
            .retain(|pid, _| new_pids.contains(pid));
        let mut filtered = LruCache::new(NonZeroUsize::new(ALERT_CACHE_CAPACITY).unwrap());
        for (key, last_seen) in self.alert_cache.iter() {
            if new_pids.contains(&key.0) {
                filtered.put(key.clone(), *last_seen);
            }
        }
        self.alert_cache = filtered;

        self.processes.clear();
        for proc in new_processes {
            self.processes.insert(proc.pid, proc);
        }
    }

    /// Record a new connection for `pid` and return whether the connection rate
    /// is high (more than 20 connections within the last 60 seconds).
    pub fn record_connection(&mut self, pid: i32) -> bool {
        let window = Duration::from_secs(60);
        let now = Instant::now();
        let timestamps = self.connection_counts.entry(pid).or_default();
        timestamps.push_back(now);

        // Remove entries older than the 60-second window
        while let Some(&front) = timestamps.front() {
            if now.duration_since(front) > window {
                timestamps.pop_front();
            } else {
                break;
            }
        }

        timestamps.len() > 20
    }

    /// Update socket snapshot for a PID. Returns newly observed sockets.
    pub fn update_sockets(&mut self, pid: i32, current: HashSet<SocketInfo>) -> Vec<SocketInfo> {
        let previous = self.connections.entry(pid).or_default();
        let new_sockets: Vec<SocketInfo> = current.difference(previous).cloned().collect();
        *previous = current;
        new_sockets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skill_guard_types::{SocketFamily, SocketState};
    use std::net::SocketAddr;

    fn socket(local: &str, remote: &str) -> SocketInfo {
        SocketInfo {
            family: SocketFamily::IPv4,
            local_addr: local.parse::<SocketAddr>().unwrap(),
            remote_addr: remote.parse::<SocketAddr>().unwrap(),
            state: SocketState::Established,
        }
    }

    fn conn(pid: i32, process_name: &str, remote: &str) -> NetworkConnection {
        NetworkConnection {
            pid,
            process_name: process_name.to_string(),
            socket: socket("127.0.0.1:50000", remote),
            first_seen: std::time::SystemTime::now(),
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

    #[test]
    fn test_update_sockets_detects_new_connections_and_ignores_removed() {
        let mut state = DaemonState::new(60);
        let pid = 42;
        let s1 = socket("127.0.0.1:50001", "1.1.1.1:443");
        let s2 = socket("127.0.0.1:50002", "2.2.2.2:443");

        let first = state.update_sockets(pid, HashSet::from([s1.clone()]));
        assert_eq!(first.len(), 1);
        assert!(first.contains(&s1));

        let second = state.update_sockets(pid, HashSet::from([s1.clone()]));
        assert!(second.is_empty());

        let third = state.update_sockets(pid, HashSet::from([s2.clone()]));
        assert_eq!(third.len(), 1);
        assert!(third.contains(&s2));
        assert_eq!(state.connections.get(&pid).unwrap().len(), 1);
        assert!(state.connections.get(&pid).unwrap().contains(&s2));
    }

    #[test]
    fn test_should_alert_respects_cooldown() {
        let mut state = DaemonState::new(60);
        let c = conn(100, "curl", "93.184.216.34:443");

        assert!(state.should_alert(&c));
        assert!(!state.should_alert(&c));
    }

    #[test]
    fn test_record_connection_not_high_rate_below_threshold() {
        let mut state = DaemonState::new(60);
        let pid = 99;
        for _ in 0..20 {
            assert!(!state.record_connection(pid));
        }
    }

    #[test]
    fn test_record_connection_high_rate_above_threshold() {
        let mut state = DaemonState::new(60);
        let pid = 99;
        for _ in 0..20 {
            state.record_connection(pid);
        }
        // The 21st connection within the window should report high rate
        assert!(state.record_connection(pid));
    }

    #[test]
    fn test_record_connection_pids_tracked_independently() {
        let mut state = DaemonState::new(60);
        for _ in 0..21 {
            state.record_connection(1);
        }
        // PID 2 has no connections yet so should not be high rate
        assert!(!state.record_connection(2));
    }

    #[test]
    fn test_update_processes_clears_connection_counts_for_stale_pid() {
        let mut state = DaemonState::new(60);
        for _ in 0..21 {
            state.record_connection(42);
        }
        assert!(state.connection_counts.contains_key(&42));
        state.update_processes(vec![]); // remove all
        assert!(!state.connection_counts.contains_key(&42));
    }

    #[test]
    fn test_update_processes_removes_stale_pid_state() {
        let mut state = DaemonState::new(60);
        state.update_processes(vec![process(1, "curl"), process(2, "node")]);
        state.update_sockets(1, HashSet::from([socket("127.0.0.1:51001", "1.1.1.1:443")]));
        state.update_sockets(2, HashSet::from([socket("127.0.0.1:51002", "2.2.2.2:443")]));
        let removed_pid_conn = conn(2, "node", "2.2.2.2:443");

        assert!(state.should_alert(&removed_pid_conn));
        assert!(!state.should_alert(&removed_pid_conn));

        state.update_processes(vec![process(1, "curl")]);

        assert!(state.processes.contains_key(&1));
        assert!(!state.processes.contains_key(&2));
        assert!(state.connections.contains_key(&1));
        assert!(!state.connections.contains_key(&2));

        // Stale PID alert state should be dropped with process cleanup.
        assert!(state.should_alert(&removed_pid_conn));
    }
}
