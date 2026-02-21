use crate::config::PolicyConfig;
use anyhow::{Result, bail};
use skill_guard_types::RiskLevel;
use std::net::IpAddr;

/// A parsed CIDR range (e.g. "10.0.0.0/8" or "fd00::/8").
#[derive(Debug, Clone)]
pub struct CidrRange {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrRange {
    /// Parse a CIDR string like "10.0.0.0/8" or "fd00::/8".
    /// Returns `None` if the format is invalid.
    pub fn parse(s: &str) -> Option<Self> {
        let (ip_str, prefix_str) = s.split_once('/')?;
        let ip: IpAddr = ip_str.parse().ok()?;
        let prefix_len: u8 = prefix_str.parse().ok()?;

        // Validate prefix length
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_prefix {
            return None;
        }

        // Mask the IP to its network address
        let network = apply_mask(ip, prefix_len);
        Some(Self {
            network,
            prefix_len,
        })
    }

    /// Returns true if `ip` falls within this CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        // Must be same address family
        match (&self.network, &ip) {
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
            _ => apply_mask(ip, self.prefix_len) == self.network,
        }
    }
}

/// Apply a prefix-length mask to an IP address, zeroing out host bits.
fn apply_mask(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

/// Compiled set of allow/block rules.
pub struct RuleSet {
    allow_hosts: Vec<String>,
    allow_cidrs: Vec<CidrRange>,
    allow_ports: Vec<u16>,
    block_hosts: Vec<(String, RiskLevel)>,
    block_cidrs: Vec<(CidrRange, RiskLevel)>,
}

impl RuleSet {
    pub fn from_config(config: &PolicyConfig) -> Result<Self> {
        let mut allow_hosts = Vec::new();
        let mut allow_cidrs = Vec::new();

        for entry in &config.allow.hosts {
            if entry.contains('/') {
                let Some(cidr) = CidrRange::parse(entry) else {
                    bail!("invalid allow CIDR entry '{entry}'");
                };
                allow_cidrs.push(cidr);
            } else {
                allow_hosts.push(normalize_host_token(entry));
            }
        }

        let mut block_hosts = Vec::new();
        let mut block_cidrs = Vec::new();

        if let Some(b) = config.block.as_ref() {
            let severity = config.parsed_block_severity()?.unwrap_or(RiskLevel::Medium);
            for h in &b.hosts {
                if h.contains('/') {
                    let Some(cidr) = CidrRange::parse(h) else {
                        bail!("invalid block CIDR entry '{h}'");
                    };
                    block_cidrs.push((cidr, severity));
                } else {
                    block_hosts.push((normalize_host_token(h), severity));
                }
            }
        }

        Ok(Self {
            allow_hosts,
            allow_cidrs,
            allow_ports: config.allow.ports.clone(),
            block_hosts,
            block_cidrs,
        })
    }

    /// Check if a host matches any block rule. Returns the severity if matched.
    pub fn matches_block(&self, host: &str) -> Option<RiskLevel> {
        let normalized_host = normalize_host_token(host);

        for (pattern, severity) in &self.block_hosts {
            if glob_match(pattern, &normalized_host) {
                return Some(*severity);
            }
        }
        // If host is an IP, check CIDR block rules
        if let Ok(ip) = normalized_host.parse::<IpAddr>() {
            for (cidr, severity) in &self.block_cidrs {
                if cidr.contains(ip) {
                    return Some(*severity);
                }
            }
        }
        None
    }

    /// Check if a host matches any allow rule.
    pub fn matches_allow_host(&self, host: &str) -> bool {
        let normalized_host = normalize_host_token(host);

        if self
            .allow_hosts
            .iter()
            .any(|pattern| glob_match(pattern, &normalized_host))
        {
            return true;
        }
        // If host is an IP, check CIDR allow rules
        if let Ok(ip) = normalized_host.parse::<IpAddr>()
            && self.allow_cidrs.iter().any(|cidr| cidr.contains(ip))
        {
            return true;
        }
        false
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

fn normalize_host_token(value: &str) -> String {
    value.trim_end_matches('.').to_ascii_lowercase()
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

    // --- CIDR tests ---

    #[test]
    fn test_cidr_parse_ipv4() {
        let cidr = CidrRange::parse("10.0.0.0/8").unwrap();
        assert_eq!(cidr.prefix_len, 8);
        assert_eq!(cidr.network, "10.0.0.0".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_cidr_parse_ipv6() {
        let cidr = CidrRange::parse("fd00::/8").unwrap();
        assert_eq!(cidr.prefix_len, 8);
        assert_eq!(cidr.network, "fd00::".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_cidr_parse_invalid() {
        assert!(CidrRange::parse("not-an-ip/8").is_none());
        assert!(CidrRange::parse("10.0.0.0/33").is_none());
        assert!(CidrRange::parse("10.0.0.0").is_none());
    }

    #[test]
    fn test_cidr_contains_ipv4() {
        let cidr = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains("10.1.2.3".parse().unwrap()));
        assert!(cidr.contains("10.255.255.255".parse().unwrap()));
        assert!(!cidr.contains("11.0.0.1".parse().unwrap()));
        assert!(!cidr.contains("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn test_cidr_contains_ipv4_16() {
        let cidr = CidrRange::parse("192.168.0.0/16").unwrap();
        assert!(cidr.contains("192.168.1.1".parse().unwrap()));
        assert!(cidr.contains("192.168.255.255".parse().unwrap()));
        assert!(!cidr.contains("192.169.0.1".parse().unwrap()));
    }

    #[test]
    fn test_cidr_contains_ipv6() {
        let cidr = CidrRange::parse("fd00::/8").unwrap();
        assert!(cidr.contains("fd12::1".parse().unwrap()));
        assert!(cidr.contains("fdff:ffff::1".parse().unwrap()));
        assert!(!cidr.contains("fe00::1".parse().unwrap()));
    }

    #[test]
    fn test_cidr_no_cross_family() {
        let cidr = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(!cidr.contains("fd00::1".parse().unwrap()));
    }

    #[test]
    fn test_cidr_masks_host_bits_on_parse() {
        // 10.1.2.3/8 should have network 10.0.0.0
        let cidr = CidrRange::parse("10.1.2.3/8").unwrap();
        assert_eq!(cidr.network, "10.0.0.0".parse::<IpAddr>().unwrap());
        assert!(cidr.contains("10.99.99.99".parse().unwrap()));
    }

    #[test]
    fn test_ruleset_allow_cidr() {
        use crate::config::{AllowConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["10.0.0.0/8".into(), "*.github.com".into()],
                ports: vec![443],
            },
            block: None,
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert!(rules.matches_allow_host("10.1.2.3"));
        assert!(!rules.matches_allow_host("11.0.0.1"));
        // glob still works
        assert!(rules.matches_allow_host("api.github.com"));
    }

    #[test]
    fn test_ruleset_invalid_allow_cidr_is_rejected() {
        use crate::config::{AllowConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["10.0.0.0/33".into()],
                ports: vec![443],
            },
            block: None,
        };

        let result = RuleSet::from_config(&config);
        match result {
            Ok(_) => panic!("expected invalid allow CIDR to fail"),
            Err(error) => assert!(format!("{:#}", error).contains("invalid allow CIDR")),
        }
    }

    #[test]
    fn test_ruleset_host_matching_normalizes_case_and_trailing_dot() {
        use crate::config::{AllowConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec!["*.GitHub.com".into()],
                ports: vec![443],
            },
            block: None,
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert!(rules.matches_allow_host("API.GITHUB.COM."));
    }

    #[test]
    fn test_matches_allow_port_hit_and_miss() {
        use crate::config::{AllowConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![80, 443],
            },
            block: None,
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert!(rules.matches_allow_port(80));
        assert!(rules.matches_allow_port(443));
        assert!(!rules.matches_allow_port(8080));
        assert!(!rules.matches_allow_port(0));
    }

    #[test]
    fn test_glob_match_wildcard_does_not_match_base_domain_without_subdomain() {
        // "*.github.com" should NOT match "github.com" (no subdomain)
        assert!(!glob_match("*.github.com", "github.com"));
    }

    #[test]
    fn test_matches_block_returns_none_for_allowed_host() {
        use crate::config::{AllowConfig, BlockConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![],
            },
            block: Some(BlockConfig {
                hosts: vec!["*.ngrok.io".into()],
                severity: None,
            }),
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert!(rules.matches_block("abc.ngrok.io").is_some());
        assert!(rules.matches_block("example.com").is_none());
    }

    #[test]
    fn test_ruleset_block_cidr() {
        use crate::config::{AllowConfig, BlockConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![],
            },
            block: Some(BlockConfig {
                hosts: vec!["192.168.0.0/16".into()],
                severity: Some("critical".into()),
            }),
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert_eq!(
            rules.matches_block("192.168.1.100"),
            Some(RiskLevel::Critical)
        );
        assert_eq!(rules.matches_block("10.0.0.1"), None);
    }

    #[test]
    fn test_ruleset_invalid_block_cidr_is_rejected() {
        use crate::config::{AllowConfig, BlockConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![],
            },
            block: Some(BlockConfig {
                hosts: vec!["192.168.0.0/50".into()],
                severity: Some("high".into()),
            }),
        };

        let result = RuleSet::from_config(&config);
        match result {
            Ok(_) => panic!("expected invalid block CIDR to fail"),
            Err(error) => assert!(format!("{:#}", error).contains("invalid block CIDR")),
        }
    }

    #[test]
    fn test_matches_block_returns_none_for_non_blocked_host() {
        use crate::config::{AllowConfig, BlockConfig, PolicyConfig};

        let config = PolicyConfig {
            mode: "default-deny".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![],
            },
            block: Some(BlockConfig {
                hosts: vec!["*.ngrok.io".into()],
                severity: Some("high".into()),
            }),
        };
        let rules = RuleSet::from_config(&config).unwrap();
        assert_eq!(rules.matches_block("example.com"), None);
    }
}
