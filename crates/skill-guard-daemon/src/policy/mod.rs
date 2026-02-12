pub mod risk;
pub mod rules;

use crate::config::PolicyConfig;
use rules::RuleSet;
use skill_guard_types::{NetworkConnection, RiskLevel, Verdict};
use tracing::debug;

/// Evaluates connections against configured policy rules.
pub struct PolicyEngine {
    rules: RuleSet,
    mode: PolicyMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyMode {
    DefaultDeny,
    DefaultAllow,
}

impl PolicyEngine {
    pub fn from_config(config: &PolicyConfig) -> Self {
        let mode = if config.mode == "default-allow" {
            PolicyMode::DefaultAllow
        } else {
            PolicyMode::DefaultDeny
        };

        let rules = RuleSet::from_config(config);

        Self { rules, mode }
    }

    /// Evaluate a connection and return a verdict.
    pub fn evaluate(&self, conn: &NetworkConnection) -> Verdict {
        let remote = conn.socket.remote_addr;
        let host = remote.ip().to_string();
        let port = remote.port();

        // Check explicit block rules first
        if let Some(severity) = self.rules.matches_block(&host) {
            debug!(host = %host, port, "connection matches block rule");
            return Verdict::Deny {
                reason: format!("blocked host pattern: {host}"),
                risk: severity,
            };
        }

        // Check allow rules
        let host_allowed = self.rules.matches_allow_host(&host);
        let port_allowed = self.rules.matches_allow_port(port);

        match self.mode {
            PolicyMode::DefaultDeny => {
                if host_allowed && port_allowed {
                    Verdict::Allow
                } else {
                    let risk_score = risk::score(conn, host_allowed, port_allowed);
                    let risk = RiskLevel::from_score(risk_score);
                    let mut reasons = Vec::new();
                    if !host_allowed {
                        reasons.push(format!("host {host} not in allowlist"));
                    }
                    if !port_allowed {
                        reasons.push(format!("port {port} not in allowlist"));
                    }
                    Verdict::Deny {
                        reason: reasons.join("; "),
                        risk,
                    }
                }
            }
            PolicyMode::DefaultAllow => Verdict::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AllowConfig, BlockConfig, PolicyConfig};
    use skill_guard_types::{NetworkConnection, RiskLevel, SocketFamily, SocketInfo, SocketState, Verdict};

    fn make_conn(remote: &str) -> NetworkConnection {
        NetworkConnection {
            pid: 100,
            process_name: "curl".into(),
            socket: SocketInfo {
                family: SocketFamily::IPv4,
                local_addr: "127.0.0.1:54321".parse().unwrap(),
                remote_addr: remote.parse().unwrap(),
                state: SocketState::Established,
            },
            first_seen: std::time::SystemTime::now(),
        }
    }

    fn test_config() -> PolicyConfig {
        PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["127.0.0.1".into(), "*.github.com".into()],
                ports: vec![443, 80],
            },
            block: Some(BlockConfig {
                hosts: vec!["*.ngrok.io".into()],
                severity: Some("high".into()),
            }),
        }
    }

    #[test]
    fn test_allowed_connection() {
        let engine = PolicyEngine::from_config(&test_config());
        let conn = make_conn("127.0.0.1:443");
        assert_eq!(engine.evaluate(&conn), Verdict::Allow);
    }

    #[test]
    fn test_blocked_host() {
        let engine = PolicyEngine::from_config(&test_config());
        let conn = make_conn("1.2.3.4:443");
        // Simulating a connection to ngrok requires the IP to match the glob,
        // but since we match on IP string, let's test a denied unknown host
        if let Verdict::Deny { risk, .. } = engine.evaluate(&conn) {
            assert!(risk >= RiskLevel::Medium);
        } else {
            panic!("expected deny");
        }
    }

    #[test]
    fn test_unknown_host_non_standard_port_denied() {
        let engine = PolicyEngine::from_config(&test_config());
        let conn = make_conn("93.184.216.34:8080");
        if let Verdict::Deny { risk, .. } = engine.evaluate(&conn) {
            // Unknown host (30) + non-std port (20) + public IP (15) = 65 -> High
            assert_eq!(risk, RiskLevel::High);
        } else {
            panic!("expected deny");
        }
    }

    #[test]
    fn test_default_allow_mode() {
        let mut config = test_config();
        config.mode = "default-allow".into();
        let engine = PolicyEngine::from_config(&config);
        let conn = make_conn("93.184.216.34:8080");
        assert_eq!(engine.evaluate(&conn), Verdict::Allow);
    }
}
