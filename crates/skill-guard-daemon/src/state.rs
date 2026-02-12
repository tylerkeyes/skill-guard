use lru::LruCache;
use skill_guard_types::{NetworkConnection, ProcessInfo, SocketInfo};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

/// Shared daemon state tracking processes, connections, and alert dedup.
pub struct DaemonState {
    /// Currently tracked processes by PID.
    pub processes: HashMap<i32, ProcessInfo>,
    /// Current snapshot of open sockets per PID.
    pub connections: HashMap<i32, HashSet<SocketInfo>>,
    /// Alert deduplication cache: (pid, remote_addr) -> last alert time.
    alert_cache: LruCache<(i32, SocketAddr), Instant>,
    /// Cooldown period for alert dedup.
    cooldown: Duration,
}

impl DaemonState {
    pub fn new(cooldown_seconds: u64) -> Self {
        Self {
            processes: HashMap::new(),
            connections: HashMap::new(),
            alert_cache: LruCache::new(NonZeroUsize::new(1024).unwrap()),
            cooldown: Duration::from_secs(cooldown_seconds),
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

        // Remove connections for processes that no longer exist
        self.connections.retain(|pid, _| new_pids.contains(pid));

        self.processes.clear();
        for proc in new_processes {
            self.processes.insert(proc.pid, proc);
        }
    }

    /// Update socket snapshot for a PID. Returns newly observed sockets.
    pub fn update_sockets(&mut self, pid: i32, current: HashSet<SocketInfo>) -> Vec<SocketInfo> {
        let previous = self.connections.entry(pid).or_default();
        let new_sockets: Vec<SocketInfo> = current.difference(previous).cloned().collect();
        *previous = current;
        new_sockets
    }
}
