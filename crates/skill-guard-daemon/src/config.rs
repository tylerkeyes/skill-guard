use anyhow::{Context, Result};
use serde::Deserialize;
use skill_guard_types::RiskLevel;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub processes: ProcessConfig,
    pub policy: PolicyConfig,
    pub notifications: NotificationConfig,
}

#[derive(Debug, Clone, Deserialize)]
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
pub struct ProcessConfig {
    pub watch: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    pub mode: String,
    pub allow: AllowConfig,
    pub block: Option<BlockConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllowConfig {
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlockConfig {
    pub hosts: Vec<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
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
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("reading config: {}", path.display()))?;
        let config: Self = toml::from_str(&content).with_context(|| "parsing config TOML")?;
        config.validate()?;
        Ok(config)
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

    /// Merge another config into self, overwriting all fields with values from `other`.
    pub fn merge(&mut self, other: Config) {
        self.daemon = other.daemon;
        self.processes = other.processes;
        self.policy = other.policy;
        self.notifications = other.notifications;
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
        if let Some(path) = system_path {
            if path.exists() {
                let system_config = Config::load(path)
                    .with_context(|| format!("loading system config from {}", path.display()))?;
                config.merge(system_config);
            }
        }

        // Layer 3: user config
        if let Some(path) = user_path {
            if path.exists() {
                let user_config = Config::load(path)
                    .with_context(|| format!("loading user config from {}", path.display()))?;
                config.merge(user_config);
            }
        }

        // Layer 4: CLI-specified config file
        if let Some(path) = cli_path {
            let cli_config = Config::load(path)
                .with_context(|| format!("loading CLI config from {}", path.display()))?;
            config.merge(cli_config);
        }

        // Layer 5: CLI log_level override
        if let Some(level) = cli_log_level {
            config.daemon.log_level = level.to_string();
        }

        config.validate()?;
        Ok(config)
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

    #[test]
    fn test_config_merge_overrides() {
        let mut base = Config::default_config();
        let mut overlay = Config::default_config();
        overlay.daemon.poll_interval_ms = 1000;
        overlay.processes.watch = vec!["custom".into()];
        base.merge(overlay);
        assert_eq!(base.daemon.poll_interval_ms, 1000);
        assert_eq!(base.processes.watch, vec!["custom".to_string()]);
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
        assert_eq!(
            config.policy.allow.hosts,
            vec!["*.github.com".to_string()]
        );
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
        let base = std::env::temp_dir().join(format!(
            "skill-guard-config-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let system_path = base.join("system.toml");
        let user_path = base.join("user.toml");
        let cli_path = base.join("cli.toml");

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

        std::fs::remove_dir_all(base).unwrap();
    }
}
