use lru::LruCache;
use skill_guard_types::ProcessInfo;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ALERT_CACHE_CAPACITY: usize = 2048;

/// In-memory daemon state for tracked processes and alert cooldown.
pub struct DaemonState {
    pub processes: HashMap<i32, ProcessInfo>,
    alert_cache: LruCache<(i32, PathBuf), Instant>,
    cooldown: Duration,
}

impl DaemonState {
    pub fn new(cooldown_seconds: u64) -> Self {
        Self {
            processes: HashMap::new(),
            alert_cache: LruCache::new(NonZeroUsize::new(ALERT_CACHE_CAPACITY).unwrap()),
            cooldown: Duration::from_secs(cooldown_seconds),
        }
    }

    pub fn update_processes(&mut self, processes: Vec<ProcessInfo>) {
        let active_pids: HashSet<i32> = processes.iter().map(|process| process.pid).collect();

        let mut filtered = LruCache::new(NonZeroUsize::new(ALERT_CACHE_CAPACITY).unwrap());
        for (key, timestamp) in self.alert_cache.iter() {
            if active_pids.contains(&key.0) {
                filtered.put(key.clone(), *timestamp);
            }
        }
        self.alert_cache = filtered;

        self.processes.clear();
        for process in processes {
            self.processes.insert(process.pid, process);
        }
    }

    /// Returns true when the file should trigger a prompt (not in cooldown window).
    pub fn should_alert(&mut self, pid: i32, path: &Path) -> bool {
        let key = (pid, path.to_path_buf());
        if let Some(last) = self.alert_cache.get(&key)
            && last.elapsed() < self.cooldown
        {
            return false;
        }

        self.alert_cache.put(key, Instant::now());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: i32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
            exe_path: None,
            parent_pid: None,
        }
    }

    #[test]
    fn test_should_alert_respects_cooldown() {
        let mut state = DaemonState::new(60);
        let path = PathBuf::from("/tmp/suspicious.md");

        assert!(state.should_alert(99, &path));
        assert!(!state.should_alert(99, &path));
    }

    #[test]
    fn test_update_processes_prunes_stale_pid_state() {
        let mut state = DaemonState::new(30);
        state.update_processes(vec![process(1, "a"), process(2, "b")]);
        let stale = PathBuf::from("/tmp/old.txt");
        assert!(state.should_alert(2, &stale));

        state.update_processes(vec![process(1, "a")]);

        assert!(!state.processes.contains_key(&2));
        assert!(state.should_alert(2, &stale));
    }
}
