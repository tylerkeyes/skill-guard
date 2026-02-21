use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub processes: ProcessConfig,
    pub file_monitor: FileMonitorConfig,
    pub notifications: NotificationConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    pub poll_interval_ms: u64,
    pub log_file: PathBuf,
    pub log_level: String,
    #[serde(default = "default_log_rotation_max_bytes")]
    pub log_rotation_max_bytes: u64,
    #[serde(default = "default_log_rotation_keep_files")]
    pub log_rotation_keep_files: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessConfig {
    pub watch: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMonitorConfig {
    pub enabled: bool,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_allow_lsof_fallback")]
    pub allow_lsof_fallback: bool,
    pub max_scan_bytes: usize,
    #[serde(default)]
    pub include_extensions: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<PathBuf>,
    pub dangerous_patterns: Vec<String>,
    #[serde(default = "default_deny_action")]
    pub deny_action: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub cooldown_seconds: u64,
    #[serde(default = "default_decision_timeout_seconds")]
    pub decision_timeout_seconds: u64,
    #[serde(default = "default_timeout_decision")]
    pub timeout_decision: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyAction {
    Kill,
    KeepStopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorBackendSetting {
    EndpointSecurity,
    Lsof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutDecisionSetting {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigOverlay {
    daemon: Option<DaemonConfigOverlay>,
    processes: Option<ProcessConfigOverlay>,
    file_monitor: Option<FileMonitorConfigOverlay>,
    notifications: Option<NotificationConfigOverlay>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonConfigOverlay {
    poll_interval_ms: Option<u64>,
    log_file: Option<PathBuf>,
    log_level: Option<String>,
    log_rotation_max_bytes: Option<u64>,
    log_rotation_keep_files: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessConfigOverlay {
    watch: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMonitorConfigOverlay {
    enabled: Option<bool>,
    backend: Option<String>,
    allow_lsof_fallback: Option<bool>,
    max_scan_bytes: Option<usize>,
    include_extensions: Option<Vec<String>>,
    exclude_paths: Option<Vec<PathBuf>>,
    dangerous_patterns: Option<Vec<String>>,
    deny_action: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationConfigOverlay {
    enabled: Option<bool>,
    cooldown_seconds: Option<u64>,
    decision_timeout_seconds: Option<u64>,
    timeout_decision: Option<String>,
}

fn user_config_path() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|home| PathBuf::from(home).join(".config/skill-guard/skill-guard-file-daemon.toml"))
}

fn default_log_rotation_max_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_log_rotation_keep_files() -> usize {
    5
}

fn default_deny_action() -> String {
    "kill".to_string()
}

fn default_backend() -> String {
    "endpoint-security".to_string()
}

fn default_allow_lsof_fallback() -> bool {
    true
}

fn default_decision_timeout_seconds() -> u64 {
    45
}

fn default_timeout_decision() -> String {
    "deny".to_string()
}

impl Config {
    pub fn default_config() -> Self {
        Self {
            daemon: DaemonConfig {
                poll_interval_ms: 1000,
                log_file: PathBuf::from("/usr/local/var/log/skill-guard/file-daemon.log"),
                log_level: "info".to_string(),
                log_rotation_max_bytes: default_log_rotation_max_bytes(),
                log_rotation_keep_files: default_log_rotation_keep_files(),
            },
            processes: ProcessConfig {
                watch: vec!["claude-code".to_string(), "claude".to_string()],
            },
            file_monitor: FileMonitorConfig {
                enabled: true,
                backend: default_backend(),
                allow_lsof_fallback: default_allow_lsof_fallback(),
                max_scan_bytes: 64 * 1024,
                include_extensions: vec![
                    "md".to_string(),
                    "txt".to_string(),
                    "sh".to_string(),
                    "bash".to_string(),
                    "zsh".to_string(),
                    "json".to_string(),
                    "yaml".to_string(),
                    "yml".to_string(),
                    "toml".to_string(),
                    "py".to_string(),
                    "js".to_string(),
                    "ts".to_string(),
                ],
                exclude_paths: vec![PathBuf::from("/System"), PathBuf::from("/Library")],
                dangerous_patterns: vec![
                    "curl ".to_string(),
                    "wget ".to_string(),
                    "nc ".to_string(),
                    "ncat ".to_string(),
                    "bash -c".to_string(),
                    "sh -c".to_string(),
                    "rm -rf".to_string(),
                    "scp ".to_string(),
                    "ssh ".to_string(),
                    "http://".to_string(),
                    "https://".to_string(),
                ],
                deny_action: default_deny_action(),
            },
            notifications: NotificationConfig {
                enabled: true,
                cooldown_seconds: 30,
                decision_timeout_seconds: default_decision_timeout_seconds(),
                timeout_decision: default_timeout_decision(),
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.daemon.poll_interval_ms == 0 {
            anyhow::bail!("daemon.poll_interval_ms must be > 0");
        }
        if self.file_monitor.max_scan_bytes == 0 {
            anyhow::bail!("file_monitor.max_scan_bytes must be > 0");
        }
        if self.file_monitor.dangerous_patterns.is_empty() {
            anyhow::bail!("file_monitor.dangerous_patterns must not be empty");
        }
        self.file_monitor.parsed_deny_action()?;
        self.file_monitor.parsed_backend()?;
        self.notifications.parsed_timeout_decision()?;
        if self.notifications.decision_timeout_seconds == 0 {
            anyhow::bail!("notifications.decision_timeout_seconds must be > 0");
        }
        Ok(())
    }

    /// Load config using a layered approach:
    /// 1. Built-in defaults
    /// 2. /etc/skill-guard/skill-guard-file-daemon.toml (if present)
    /// 3. ~/.config/skill-guard/skill-guard-file-daemon.toml (if present)
    /// 4. CLI --config file (if provided)
    /// 5. CLI --log-level override
    pub fn load_layered(cli_path: Option<&Path>, cli_log_level: Option<&str>) -> Result<Self> {
        let user_path = user_config_path();
        Self::load_layered_with_paths(
            Some(Path::new("/etc/skill-guard/skill-guard-file-daemon.toml")),
            user_path.as_deref(),
            cli_path,
            cli_log_level,
        )
    }

    fn load_layered_with_paths(
        system_path: Option<&Path>,
        user_path: Option<&Path>,
        cli_path: Option<&Path>,
        cli_log_level: Option<&str>,
    ) -> Result<Self> {
        let mut config = Config::default_config();

        if let Some(path) = system_path
            && path.exists()
        {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading system config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        if let Some(path) = user_path
            && path.exists()
        {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading user config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        if let Some(path) = cli_path {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading CLI config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        if let Some(level) = cli_log_level {
            config.daemon.log_level = level.to_string();
        }

        config.validate()?;
        Ok(config)
    }

    fn apply_overlay(&mut self, overlay: ConfigOverlay) {
        if let Some(daemon) = overlay.daemon {
            daemon.apply_to(&mut self.daemon);
        }
        if let Some(processes) = overlay.processes {
            processes.apply_to(&mut self.processes);
        }
        if let Some(file_monitor) = overlay.file_monitor {
            file_monitor.apply_to(&mut self.file_monitor);
        }
        if let Some(notifications) = overlay.notifications {
            notifications.apply_to(&mut self.notifications);
        }
    }
}

impl FileMonitorConfig {
    pub fn parsed_deny_action(&self) -> Result<DenyAction> {
        match self.deny_action.to_ascii_lowercase().as_str() {
            "kill" => Ok(DenyAction::Kill),
            "keep-stopped" => Ok(DenyAction::KeepStopped),
            other => anyhow::bail!(
                "invalid file_monitor.deny_action '{other}'; expected 'kill' or 'keep-stopped'"
            ),
        }
    }

    pub fn parsed_backend(&self) -> Result<MonitorBackendSetting> {
        match self.backend.to_ascii_lowercase().as_str() {
            "endpoint-security" | "endpoint_security" | "es" => {
                Ok(MonitorBackendSetting::EndpointSecurity)
            }
            "lsof" => Ok(MonitorBackendSetting::Lsof),
            other => anyhow::bail!(
                "invalid file_monitor.backend '{other}'; expected 'endpoint-security' or 'lsof'"
            ),
        }
    }
}

impl NotificationConfig {
    pub fn parsed_timeout_decision(&self) -> Result<TimeoutDecisionSetting> {
        match self.timeout_decision.to_ascii_lowercase().as_str() {
            "approve" => Ok(TimeoutDecisionSetting::Approve),
            "deny" => Ok(TimeoutDecisionSetting::Deny),
            other => anyhow::bail!(
                "invalid notifications.timeout_decision '{other}'; expected 'approve' or 'deny'"
            ),
        }
    }
}

impl ConfigOverlay {
    fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading config: {}", path.display()))?;
        toml::from_str(&content).with_context(|| "parsing config TOML")
    }
}

impl DaemonConfigOverlay {
    fn apply_to(self, target: &mut DaemonConfig) {
        if let Some(value) = self.poll_interval_ms {
            target.poll_interval_ms = value;
        }
        if let Some(value) = self.log_file {
            target.log_file = value;
        }
        if let Some(value) = self.log_level {
            target.log_level = value;
        }
        if let Some(value) = self.log_rotation_max_bytes {
            target.log_rotation_max_bytes = value;
        }
        if let Some(value) = self.log_rotation_keep_files {
            target.log_rotation_keep_files = value;
        }
    }
}

impl ProcessConfigOverlay {
    fn apply_to(self, target: &mut ProcessConfig) {
        if let Some(value) = self.watch {
            target.watch = value;
        }
    }
}

impl FileMonitorConfigOverlay {
    fn apply_to(self, target: &mut FileMonitorConfig) {
        if let Some(value) = self.enabled {
            target.enabled = value;
        }
        if let Some(value) = self.backend {
            target.backend = value;
        }
        if let Some(value) = self.allow_lsof_fallback {
            target.allow_lsof_fallback = value;
        }
        if let Some(value) = self.max_scan_bytes {
            target.max_scan_bytes = value;
        }
        if let Some(value) = self.include_extensions {
            target.include_extensions = value;
        }
        if let Some(value) = self.exclude_paths {
            target.exclude_paths = value;
        }
        if let Some(value) = self.dangerous_patterns {
            target.dangerous_patterns = value;
        }
        if let Some(value) = self.deny_action {
            target.deny_action = value;
        }
    }
}

impl NotificationConfigOverlay {
    fn apply_to(self, target: &mut NotificationConfig) {
        if let Some(value) = self.enabled {
            target.enabled = value;
        }
        if let Some(value) = self.cooldown_seconds {
            target.cooldown_seconds = value;
        }
        if let Some(value) = self.decision_timeout_seconds {
            target.decision_timeout_seconds = value;
        }
        if let Some(value) = self.timeout_decision {
            target.timeout_decision = value;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_overlay_overrides_only_provided_fields() {
        let mut config = Config::default_config();
        let overlay = ConfigOverlay {
            daemon: Some(DaemonConfigOverlay {
                poll_interval_ms: Some(250),
                log_file: None,
                log_level: None,
                log_rotation_max_bytes: None,
                log_rotation_keep_files: None,
            }),
            processes: None,
            file_monitor: None,
            notifications: None,
        };

        let original_watch = config.processes.watch.clone();
        config.apply_overlay(overlay);

        assert_eq!(config.daemon.poll_interval_ms, 250);
        assert_eq!(config.processes.watch, original_watch);
    }

    #[test]
    fn test_deny_action_validation() {
        let mut config = Config::default_config();
        config.file_monitor.deny_action = "keep-stopped".into();
        assert_eq!(
            config.file_monitor.parsed_deny_action().unwrap(),
            DenyAction::KeepStopped
        );

        config.file_monitor.deny_action = "drop".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_backend_validation() {
        let mut config = Config::default_config();
        config.file_monitor.backend = "lsof".into();
        assert_eq!(
            config.file_monitor.parsed_backend().unwrap(),
            MonitorBackendSetting::Lsof
        );

        config.file_monitor.backend = "unknown".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_timeout_decision_validation() {
        let mut config = Config::default_config();
        config.notifications.timeout_decision = "approve".into();
        assert_eq!(
            config.notifications.parsed_timeout_decision().unwrap(),
            TimeoutDecisionSetting::Approve
        );

        config.notifications.timeout_decision = "later".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_partial_toml_load() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-file-config-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"[daemon]
log_level = "debug"

[file_monitor]
max_scan_bytes = 4096
"#,
        )
        .unwrap();

        let config = Config::load_layered_with_paths(None, None, Some(&cfg_path), None).unwrap();
        assert_eq!(config.daemon.log_level, "debug");
        assert_eq!(config.file_monitor.max_scan_bytes, 4096);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_unknown_field_in_toml_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("unknown-field.toml");
        std::fs::write(
            &cfg_path,
            r#"[daemon]
unknown_daemon_key = 1
"#,
        )
        .unwrap();

        let result = Config::load_layered_with_paths(None, None, Some(&cfg_path), None);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("unknown field"));
    }
}
