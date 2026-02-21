use anyhow::{Context, Result};
use serde::Deserialize;
use skill_guard_types::RiskLevel;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub processes: ProcessConfig,
    pub policy: PolicyConfig,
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
pub struct PolicyConfig {
    pub mode: String,
    pub allow: AllowConfig,
    pub block: Option<BlockConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowConfig {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockConfig {
    pub hosts: Vec<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationConfig {
    pub enabled: bool,
    pub min_severity: String,
    pub cooldown_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyModeSetting {
    DefaultDeny,
    DefaultAllow,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigOverlay {
    daemon: Option<DaemonConfigOverlay>,
    processes: Option<ProcessConfigOverlay>,
    policy: Option<PolicyConfigOverlay>,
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
struct PolicyConfigOverlay {
    mode: Option<String>,
    allow: Option<AllowConfigOverlay>,
    block: Option<BlockConfigOverlay>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowConfigOverlay {
    hosts: Option<Vec<String>>,
    ports: Option<Vec<u16>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockConfigOverlay {
    hosts: Option<Vec<String>>,
    severity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationConfigOverlay {
    enabled: Option<bool>,
    min_severity: Option<String>,
    cooldown_seconds: Option<u64>,
}

fn user_config_path() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config/skill-guard/skill-guard.toml"))
}

fn default_log_rotation_max_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_log_rotation_keep_files() -> usize {
    5
}

impl Config {
    #[cfg(test)]
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_layered_with_paths(None, None, Some(path), None)
    }

    pub fn validate(&self) -> Result<()> {
        self.policy.parsed_mode()?;
        self.policy.parsed_block_severity()?;
        self.notifications.parsed_min_severity()?;
        Ok(())
    }

    pub fn default_config() -> Self {
        Config {
            daemon: DaemonConfig {
                poll_interval_ms: 500,
                log_file: PathBuf::from("/usr/local/var/log/skill-guard/daemon.log"),
                log_level: "info".into(),
                log_rotation_max_bytes: default_log_rotation_max_bytes(),
                log_rotation_keep_files: default_log_rotation_keep_files(),
            },
            processes: ProcessConfig {
                watch: vec![
                    "claude".into(),
                    "node".into(),
                    "python3".into(),
                    "curl".into(),
                    "wget".into(),
                ],
            },
            policy: PolicyConfig {
                mode: "default-deny".into(),
                allow: AllowConfig {
                    hosts: vec![
                        "*.anthropic.com".into(),
                        "*.github.com".into(),
                        "*.githubusercontent.com".into(),
                        "*.npmjs.org".into(),
                        "*.pypi.org".into(),
                        "127.0.0.1".into(),
                        "::1".into(),
                    ],
                    ports: vec![443, 80],
                },
                block: Some(BlockConfig {
                    hosts: vec!["*.ngrok.io".into(), "*.serveo.net".into()],
                    severity: Some("high".into()),
                }),
            },
            notifications: NotificationConfig {
                enabled: true,
                min_severity: "medium".into(),
                cooldown_seconds: 60,
            },
        }
    }

    /// Load config using a layered approach:
    /// 1. Start with defaults
    /// 2. Merge system config from /etc/skill-guard/skill-guard.toml (if exists)
    /// 3. Merge user config from ~/.config/skill-guard/skill-guard.toml (if exists)
    /// 4. Merge CLI-specified config file (errors if specified but missing)
    /// 5. Apply CLI log_level override
    pub fn load_layered(cli_path: Option<&Path>, cli_log_level: Option<&str>) -> Result<Self> {
        let user_path = user_config_path();
        Self::load_layered_with_paths(
            Some(Path::new("/etc/skill-guard/skill-guard.toml")),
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

        // Layer 2: system config
        if let Some(path) = system_path
            && path.exists()
        {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading system config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        // Layer 3: user config
        if let Some(path) = user_path
            && path.exists()
        {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading user config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        // Layer 4: CLI-specified config file
        if let Some(path) = cli_path {
            let overlay = ConfigOverlay::load(path)
                .with_context(|| format!("loading CLI config from {}", path.display()))?;
            config.apply_overlay(overlay);
        }

        // Layer 5: CLI log_level override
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
        if let Some(policy) = overlay.policy {
            policy.apply_to(&mut self.policy);
        }
        if let Some(notifications) = overlay.notifications {
            notifications.apply_to(&mut self.notifications);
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

impl PolicyConfigOverlay {
    fn apply_to(self, target: &mut PolicyConfig) {
        if let Some(value) = self.mode {
            target.mode = value;
        }
        if let Some(allow) = self.allow {
            allow.apply_to(&mut target.allow);
        }
        if let Some(block) = self.block {
            if let Some(existing) = target.block.as_mut() {
                block.apply_to(existing);
            } else {
                let mut new_block = BlockConfig {
                    hosts: Vec::new(),
                    severity: None,
                };
                block.apply_to(&mut new_block);
                target.block = Some(new_block);
            }
        }
    }
}

impl AllowConfigOverlay {
    fn apply_to(self, target: &mut AllowConfig) {
        if let Some(value) = self.hosts {
            target.hosts = value;
        }
        if let Some(value) = self.ports {
            target.ports = value;
        }
    }
}

impl BlockConfigOverlay {
    fn apply_to(self, target: &mut BlockConfig) {
        if let Some(value) = self.hosts {
            target.hosts = value;
        }
        if let Some(value) = self.severity {
            target.severity = Some(value);
        }
    }
}

impl NotificationConfigOverlay {
    fn apply_to(self, target: &mut NotificationConfig) {
        if let Some(value) = self.enabled {
            target.enabled = value;
        }
        if let Some(value) = self.min_severity {
            target.min_severity = value;
        }
        if let Some(value) = self.cooldown_seconds {
            target.cooldown_seconds = value;
        }
    }
}

impl PolicyConfig {
    pub fn parsed_mode(&self) -> Result<PolicyModeSetting> {
        match self.mode.to_ascii_lowercase().as_str() {
            "default-deny" => Ok(PolicyModeSetting::DefaultDeny),
            "default-allow" => Ok(PolicyModeSetting::DefaultAllow),
            other => anyhow::bail!(
                "invalid policy.mode value '{other}'; expected 'default-deny' or 'default-allow'"
            ),
        }
    }

    pub fn parsed_block_severity(&self) -> Result<Option<RiskLevel>> {
        let Some(block) = &self.block else {
            return Ok(None);
        };
        let Some(raw) = &block.severity else {
            return Ok(Some(RiskLevel::Medium));
        };
        parse_risk_level(raw, "policy.block.severity").map(Some)
    }
}

impl NotificationConfig {
    pub fn parsed_min_severity(&self) -> Result<RiskLevel> {
        parse_risk_level(&self.min_severity, "notifications.min_severity")
    }
}

fn parse_risk_level(value: &str, field: &str) -> Result<RiskLevel> {
    match value.to_ascii_lowercase().as_str() {
        "low" => Ok(RiskLevel::Low),
        "medium" => Ok(RiskLevel::Medium),
        "high" => Ok(RiskLevel::High),
        "critical" => Ok(RiskLevel::Critical),
        other => anyhow::bail!(
            "invalid {field} value '{other}'; expected one of: low, medium, high, critical"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_apply_overlay_overrides_only_provided_fields() {
        let mut base = Config::default_config();
        let overlay = ConfigOverlay {
            daemon: Some(DaemonConfigOverlay {
                poll_interval_ms: Some(1000),
                log_file: None,
                log_level: None,
                log_rotation_max_bytes: None,
                log_rotation_keep_files: None,
            }),
            processes: None,
            policy: None,
            notifications: None,
        };
        let original_watch = base.processes.watch.clone();

        base.apply_overlay(overlay);

        assert_eq!(base.daemon.poll_interval_ms, 1000);
        assert_eq!(base.processes.watch, original_watch);
    }

    #[test]
    fn test_notification_severity_is_case_insensitive() {
        let mut config = Config::default_config();
        config.notifications.min_severity = "HIGH".into();
        assert_eq!(
            config.notifications.parsed_min_severity().unwrap(),
            RiskLevel::High
        );
    }

    #[test]
    fn test_notification_severity_invalid_rejected() {
        let mut config = Config::default_config();
        config.notifications.min_severity = "urgent".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_policy_mode_invalid_rejected() {
        let mut config = Config::default_config();
        config.policy.mode = "allow-all".into();
        assert!(config.validate().is_err());
    }

    fn write_test_config(
        path: &Path,
        poll_interval_ms: u64,
        log_level: &str,
        watch: &str,
        allow_host: &str,
    ) {
        let contents = format!(
            r#"[daemon]
poll_interval_ms = {poll_interval_ms}
log_file = "/tmp/skill-guard-test.log"
log_level = "{log_level}"
log_rotation_max_bytes = 1048576
log_rotation_keep_files = 3

[processes]
watch = ["{watch}"]

[policy]
mode = "default-deny"

[policy.allow]
hosts = ["{allow_host}"]
ports = [443]

[policy.block]
hosts = ["*.ngrok.io"]
severity = "high"

[notifications]
enabled = true
min_severity = "medium"
cooldown_seconds = 60
"#
        );
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn test_load_valid_toml_file() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-load-valid-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        write_test_config(&path, 250, "debug", "node", "*.github.com");

        let config = Config::load(&path).unwrap();
        assert_eq!(config.daemon.poll_interval_ms, 250);
        assert_eq!(config.daemon.log_level, "debug");
        assert_eq!(config.processes.watch, vec!["node".to_string()]);
        assert_eq!(config.policy.allow.hosts, vec!["*.github.com".to_string()]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_load_missing_file_returns_error() {
        let result = Config::load(Path::new("/nonexistent/path/config.toml"));
        assert!(result.is_err());
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("reading config"),
            "error message should mention the read failure: {msg}"
        );
    }

    #[test]
    fn test_load_invalid_toml_returns_error() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-load-invalid-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.toml");
        std::fs::write(&path, b"this is not valid toml = [[[").unwrap();

        let result = Config::load(&path);
        assert!(result.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_load_unknown_field_returns_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("unknown-field.toml");
        std::fs::write(
            &path,
            r#"[daemon]
unknown_daemon_key = 1
"#,
        )
        .unwrap();

        let result = Config::load(&path);
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("unknown field"));
    }

    #[test]
    fn test_parsed_block_severity_defaults_to_medium_when_omitted() {
        let mut config = Config::default_config();
        // Remove the severity field from the block config
        if let Some(block) = config.policy.block.as_mut() {
            block.severity = None;
        }
        let severity = config.policy.parsed_block_severity().unwrap();
        assert_eq!(severity, Some(skill_guard_types::RiskLevel::Medium));
    }

    #[test]
    fn test_parsed_block_severity_all_levels() {
        for (input, expected) in &[
            ("low", skill_guard_types::RiskLevel::Low),
            ("medium", skill_guard_types::RiskLevel::Medium),
            ("high", skill_guard_types::RiskLevel::High),
            ("critical", skill_guard_types::RiskLevel::Critical),
        ] {
            let mut config = Config::default_config();
            if let Some(block) = config.policy.block.as_mut() {
                block.severity = Some((*input).to_string());
            }
            assert_eq!(
                config.policy.parsed_block_severity().unwrap().unwrap(),
                *expected,
                "failed for input '{input}'"
            );
        }
    }

    #[test]
    fn test_layered_config_uses_defaults_when_no_files_present() {
        // All optional paths point to nonexistent files; result should equal defaults
        let config = Config::load_layered_with_paths(
            Some(Path::new("/nonexistent/system.toml")),
            Some(Path::new("/nonexistent/user.toml")),
            None,
            None,
        )
        .unwrap();
        let defaults = Config::default_config();
        assert_eq!(
            config.daemon.poll_interval_ms,
            defaults.daemon.poll_interval_ms
        );
        assert_eq!(config.processes.watch, defaults.processes.watch);
    }

    #[test]
    fn test_layered_precedence_system_user_cli_and_log_level_override() {
        let temp_dir = TempDir::new().unwrap();
        let system_path = temp_dir.path().join("system.toml");
        let user_path = temp_dir.path().join("user.toml");
        let cli_path = temp_dir.path().join("cli.toml");

        write_test_config(&system_path, 700, "warn", "system-proc", "127.0.0.1");
        write_test_config(&user_path, 900, "info", "user-proc", "192.168.0.0/16");
        write_test_config(&cli_path, 1100, "debug", "cli-proc", "*.github.com");

        let config = Config::load_layered_with_paths(
            Some(&system_path),
            Some(&user_path),
            Some(&cli_path),
            Some("error"),
        )
        .unwrap();

        assert_eq!(config.daemon.poll_interval_ms, 1100);
        assert_eq!(config.processes.watch, vec!["cli-proc".to_string()]);
        assert_eq!(config.policy.allow.hosts, vec!["*.github.com".to_string()]);
        assert_eq!(config.daemon.log_level, "error");
    }

    #[test]
    fn test_load_supports_partial_config_file() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join("partial.toml");
        std::fs::write(
            &config_path,
            r#"[daemon]
log_level = "debug"

[notifications]
min_severity = "high"
"#,
        )
        .unwrap();

        let loaded = Config::load_layered_with_paths(None, None, Some(&config_path), None).unwrap();
        let defaults = Config::default_config();

        assert_eq!(loaded.daemon.log_level, "debug");
        assert_eq!(
            loaded.daemon.poll_interval_ms,
            defaults.daemon.poll_interval_ms
        );
        assert_eq!(loaded.notifications.min_severity, "high");
        assert_eq!(loaded.processes.watch, defaults.processes.watch);
        assert_eq!(loaded.policy.mode, defaults.policy.mode);
    }
}
