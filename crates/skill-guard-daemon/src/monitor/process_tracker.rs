use skill_guard_types::ProcessInfo;
use sysinfo::System;

/// Discovers processes matching configured watch names.
pub struct ProcessTracker {
    watch_names: Vec<String>,
    watch_paths: Vec<String>,
    system: System,
}

impl ProcessTracker {
    pub fn new(watch_targets: Vec<String>) -> Self {
        let mut watch_names = Vec::new();
        let mut watch_paths = Vec::new();

        for target in watch_targets {
            if target.contains('/') {
                watch_paths.push(target.to_ascii_lowercase());
            } else {
                watch_names.push(target.to_ascii_lowercase());
            }
        }

        Self {
            watch_names,
            watch_paths,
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
            let exe_path = process.exe().map(|p| p.to_string_lossy().to_string());
            let normalized_path = exe_path.as_ref().map(|p| p.to_ascii_lowercase());

            let name_match = self
                .watch_names
                .iter()
                .any(|watch| normalized_name == watch.as_str());
            let path_match = normalized_path
                .as_ref()
                .is_some_and(|path| self.watch_paths.iter().any(|watch_path| path == watch_path));
            let matches = name_match || path_match;

            if matches {
                results.push(ProcessInfo {
                    pid: pid.as_u32() as i32,
                    name,
                    exe_path,
                    parent_pid: process.parent().map(|p| p.as_u32() as i32),
                });
            }
        }

        results
    }
}
