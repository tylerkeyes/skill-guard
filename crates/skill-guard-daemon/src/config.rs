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
        let mut config = Config::default_config();

        // Layer 2: system config
        let system_path = Path::new("/etc/skill-guard/skill-guard.toml");
        if system_path.exists() {
            let system_config = Config::load(system_path)
                .with_context(|| "loading system config from /etc/skill-guard/skill-guard.toml")?;
            config.merge(system_config);
        }

        // Layer 3: user config
        if let Some(user_path) = user_config_path() {
            if user_path.exists() {
                let user_config = Config::load(&user_path)
                    .with_context(|| format!("loading user config from {}", user_path.display()))?;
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
}
