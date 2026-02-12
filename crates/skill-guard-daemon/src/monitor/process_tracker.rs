use skill_guard_types::ProcessInfo;
use sysinfo::System;

/// Discovers processes matching configured watch names.
pub struct ProcessTracker {
    watch_names: Vec<String>,
    system: System,
}

impl ProcessTracker {
    pub fn new(watch_names: Vec<String>) -> Self {
        Self {
            watch_names: watch_names
                .into_iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            system: System::new(),
        }
    }

    /// Refresh process list and return all matching processes.
    pub fn refresh(&mut self) -> Vec<ProcessInfo> {
        self.system
            .refresh_processes(sysinfo::ProcessesToUpdate::All);

        let mut results = Vec::new();

        for (pid, process) in self.system.processes() {
            let name = process.name().to_string_lossy().to_string();
            let normalized_name = name.to_ascii_lowercase();
            let matches = self
                .watch_names
                .iter()
                .any(|watch| normalized_name == watch.as_str());

            if matches {
                results.push(ProcessInfo {
                    pid: pid.as_u32() as i32,
                    name,
                    exe_path: process.exe().map(|p| p.to_string_lossy().to_string()),
                    parent_pid: process.parent().map(|p| p.as_u32() as i32),
                });
            }
        }

        results
    }
}
