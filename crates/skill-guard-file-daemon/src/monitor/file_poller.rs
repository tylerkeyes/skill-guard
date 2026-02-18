use crate::config::{FileMonitorConfig, MonitorBackendSetting};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::{debug, trace, warn};

/// Poller abstraction that can source file-open data from Endpoint Security or `lsof`.
pub struct FilePoller {
    backend: Backend,
}

enum Backend {
    EndpointSecurity(EndpointSecurityPoller),
    Lsof(LsofPoller),
}

impl FilePoller {
    pub fn new(file_monitor: &FileMonitorConfig, watch_targets: &[String]) -> Result<Self> {
        match file_monitor.parsed_backend()? {
            MonitorBackendSetting::EndpointSecurity => {
                match EndpointSecurityPoller::new(watch_targets) {
                    Ok(poller) => Ok(Self {
                        backend: Backend::EndpointSecurity(poller),
                    }),
                    Err(error) => {
                        if file_monitor.allow_lsof_fallback {
                            warn!(
                                error = %error,
                                "failed to initialize endpoint-security backend; falling back to lsof"
                            );
                            Ok(Self {
                                backend: Backend::Lsof(LsofPoller::new()),
                            })
                        } else {
                            Err(error)
                        }
                    }
                }
            }
            MonitorBackendSetting::Lsof => Ok(Self {
                backend: Backend::Lsof(LsofPoller::new()),
            }),
        }
    }

    pub fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
        match &mut self.backend {
            Backend::EndpointSecurity(poller) => poller.poll_new_files(pid),
            Backend::Lsof(poller) => poller.poll_new_files(pid),
        }
    }
}

struct LsofPoller {
    snapshots: HashMap<i32, HashSet<PathBuf>>,
}

impl LsofPoller {
    fn new() -> Self {
        Self {
            snapshots: HashMap::new(),
        }
    }

    fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
        let current = poll_lsof_snapshot(pid)?;
        let previous = self.snapshots.entry(pid).or_default();
        let newly_opened = current.difference(previous).cloned().collect();
        *previous = current;
        Ok(newly_opened)
    }
}

struct EndpointSecurityPoller {
    child: Child,
    queue: Arc<Mutex<HashMap<i32, HashSet<PathBuf>>>>,
    reader_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl EndpointSecurityPoller {
    fn new(watch_targets: &[String]) -> Result<Self> {
        let mut command = Command::new("/usr/bin/eslogger");
        command.arg("--format").arg("json").arg("open");

        // Restrict by executable path prefixes when available.
        for target in watch_targets {
            if target.contains('/') {
                command.arg("--select").arg(target);
            }
        }

        command.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .with_context(|| "spawning endpoint-security event stream via eslogger")?;

        let stdout = child
            .stdout
            .take()
            .context("eslogger did not provide stdout")?;
        let stderr = child
            .stderr
            .take()
            .context("eslogger did not provide stderr")?;

        let queue = Arc::new(Mutex::new(HashMap::<i32, HashSet<PathBuf>>::new()));
        let reader_queue = Arc::clone(&queue);

        let reader_thread = thread::Builder::new()
            .name("skill-guard-es-reader".to_string())
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    let Ok(line) = line else {
                        break;
                    };

                    let Some((pid, path)) = parse_open_event_line(&line) else {
                        continue;
                    };

                    let Ok(mut queue) = reader_queue.lock() else {
                        break;
                    };

                    queue.entry(pid).or_default().insert(path);
                }
            })
            .context("spawning eslogger reader thread")?;

        let stderr_thread = thread::Builder::new()
            .name("skill-guard-es-stderr".to_string())
            .spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines() {
                    let Ok(line) = line else {
                        break;
                    };
                    if !line.trim().is_empty() {
                        trace!("eslogger stderr: {line}");
                    }
                }
            })
            .context("spawning eslogger stderr thread")?;

        // Detect startup failures early (for example: missing privileges/TCC).
        thread::sleep(Duration::from_millis(150));
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("eslogger exited during startup with status {status}");
        }

        debug!("endpoint-security backend initialized via eslogger");

        Ok(Self {
            child,
            queue,
            reader_thread: Some(reader_thread),
            stderr_thread: Some(stderr_thread),
        })
    }

    fn poll_new_files(&mut self, pid: i32) -> Result<Vec<PathBuf>> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("eslogger exited unexpectedly with status {status}");
        }

        let mut queue = self
            .queue
            .lock()
            .map_err(|_| anyhow::anyhow!("eslogger queue lock poisoned"))?;

        Ok(queue.remove(&pid).unwrap_or_default().into_iter().collect())
    }
}

impl Drop for EndpointSecurityPoller {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            // Ignore failures when process already exited.
            if error.kind() != std::io::ErrorKind::InvalidInput {
                trace!(error = %error, "failed to terminate eslogger process");
            }
        }

        let _ = self.child.wait();

        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

fn parse_open_event_line(line: &str) -> Option<(i32, PathBuf)> {
    let value: Value = serde_json::from_str(line).ok()?;

    let pid = value
        .pointer("/process/audit_token/pid")
        .and_then(Value::as_i64)
        .or_else(|| value.pointer("/process/pid").and_then(Value::as_i64))? as i32;

    let path = value
        .pointer("/event/open/file/path")
        .and_then(Value::as_str)
        .or_else(|| value.pointer("/event/open/path").and_then(Value::as_str))
        .or_else(|| value.pointer("/event/open/file").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .or_else(|| value.pointer("/event/open").and_then(find_first_file_path))?;

    if !path.starts_with('/') {
        return None;
    }

    Some((pid, PathBuf::from(path)))
}

fn find_first_file_path(value: &Value) -> Option<String> {
    match value {
        Value::String(path) if path.starts_with('/') => Some(path.clone()),
        Value::Object(map) => {
            if let Some(path) = map.get("path").and_then(Value::as_str)
                && path.starts_with('/')
            {
                return Some(path.to_string());
            }

            for nested in map.values() {
                if let Some(path) = find_first_file_path(nested) {
                    return Some(path);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(path) = find_first_file_path(item) {
                    return Some(path);
                }
            }
            None
        }
        _ => None,
    }
}

fn poll_lsof_snapshot(pid: i32) -> Result<HashSet<PathBuf>> {
    let pid_str = pid.to_string();
    let output = run_lsof(&pid_str)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        anyhow::bail!("lsof failed for pid {pid}: {stderr}");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut files = HashSet::new();

    for line in stdout.lines() {
        let Some(path) = line.strip_prefix('n') else {
            continue;
        };

        if !path.starts_with('/') {
            continue;
        }

        files.insert(PathBuf::from(path));
    }

    Ok(files)
}

fn run_lsof(pid: &str) -> Result<std::process::Output> {
    let args = ["-Fn", "-p", pid];

    match Command::new("/usr/sbin/lsof").args(args).output() {
        Ok(output) => Ok(output),
        Err(primary_error) => Command::new("lsof")
            .args(args)
            .output()
            .map_err(|fallback_error| {
                anyhow::anyhow!(
                    "failed to run lsof via /usr/sbin/lsof ({primary_error}) and PATH lookup ({fallback_error})"
                )
            })
            .with_context(|| "invoking lsof"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_open_event_with_explicit_path_field() {
        let line = r#"{"process":{"audit_token":{"pid":123}},"event":{"open":{"file":{"path":"/tmp/a.txt"}}}}"#;
        let parsed = parse_open_event_line(line).unwrap();
        assert_eq!(parsed.0, 123);
        assert_eq!(parsed.1, PathBuf::from("/tmp/a.txt"));
    }

    #[test]
    fn test_parse_open_event_with_nested_array_path() {
        let line = r#"{"process":{"audit_token":{"pid":7}},"event":{"open":{"target":[{"meta":{"path":"/Users/test/project.md"}}]}}}"#;
        let parsed = parse_open_event_line(line).unwrap();
        assert_eq!(parsed.0, 7);
        assert_eq!(parsed.1, PathBuf::from("/Users/test/project.md"));
    }

    #[test]
    fn test_parse_open_event_ignores_non_filesystem_paths() {
        let line = r#"{"process":{"audit_token":{"pid":7}},"event":{"open":{"file":{"path":"socket:[1234]"}}}}"#;
        assert!(parse_open_event_line(line).is_none());
    }
}
