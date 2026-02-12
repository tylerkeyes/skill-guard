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
