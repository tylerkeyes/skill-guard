use anyhow::{Context, Result};
use serde::Deserialize;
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

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content =
            std::fs::read_to_string(path).with_context(|| format!("reading config: {}", path.display()))?;
        toml::from_str(&content).with_context(|| "parsing config TOML")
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
}
