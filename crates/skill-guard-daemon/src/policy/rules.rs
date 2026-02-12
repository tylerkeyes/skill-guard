use crate::config::PolicyConfig;
use skill_guard_types::RiskLevel;

/// Compiled set of allow/block rules.
pub struct RuleSet {
    allow_hosts: Vec<String>,
    allow_ports: Vec<u16>,
    block_hosts: Vec<(String, RiskLevel)>,
}

impl RuleSet {
    pub fn from_config(config: &PolicyConfig) -> Self {
        let block_hosts = config
            .block
            .as_ref()
            .map(|b| {
                let severity = match b.severity.as_deref() {
                    Some("critical") => RiskLevel::Critical,
                    Some("high") => RiskLevel::High,
                    Some("low") => RiskLevel::Low,
                    _ => RiskLevel::Medium,
                };
                b.hosts.iter().map(|h| (h.clone(), severity)).collect()
            })
            .unwrap_or_default();

        Self {
            allow_hosts: config.allow.hosts.clone(),
            allow_ports: config.allow.ports.clone(),
            block_hosts,
        }
    }

    /// Check if a host matches any block rule. Returns the severity if matched.
    pub fn matches_block(&self, host: &str) -> Option<RiskLevel> {
        for (pattern, severity) in &self.block_hosts {
            if glob_match(pattern, host) {
                return Some(*severity);
            }
        }
        None
    }

    /// Check if a host matches any allow rule.
    pub fn matches_allow_host(&self, host: &str) -> bool {
        self.allow_hosts.iter().any(|pattern| glob_match(pattern, host))
    }

    /// Check if a port is in the allow list.
    pub fn matches_allow_port(&self, port: u16) -> bool {
        self.allow_ports.contains(&port)
    }
}

/// Simple glob matching supporting leading `*` wildcard.
/// e.g., "*.github.com" matches "api.github.com"
fn glob_match(pattern: &str, value: &str) -> bool {
    if pattern == value {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return value.ends_with(suffix);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_match_exact() {
        assert!(glob_match("127.0.0.1", "127.0.0.1"));
        assert!(!glob_match("127.0.0.1", "127.0.0.2"));
    }

    #[test]
    fn test_glob_match_wildcard() {
        assert!(glob_match("*.github.com", "api.github.com"));
        assert!(glob_match("*.github.com", "raw.github.com"));
        assert!(!glob_match("*.github.com", "github.io"));
    }

    #[test]
    fn test_glob_match_double_dot() {
        assert!(glob_match("*.ngrok.io", "abc123.ngrok.io"));
        assert!(!glob_match("*.ngrok.io", "ngrok.com"));
    }
}
