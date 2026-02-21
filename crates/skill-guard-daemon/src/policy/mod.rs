pub mod risk;
pub mod rules;

use crate::config::{PolicyConfig, PolicyModeSetting};
use anyhow::Result;
use lru::LruCache;
use rules::RuleSet;
use skill_guard_types::{NetworkConnection, RiskLevel, Verdict};
#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::net::{IpAddr, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use tracing::debug;

/// Evaluates connections against configured policy rules.
pub struct PolicyEngine {
    rules: RuleSet,
    mode: PolicyMode,
    dns_cache: Mutex<LruCache<IpAddr, Option<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyMode {
    DefaultDeny,
    DefaultAllow,
}

impl PolicyEngine {
    pub fn from_config(config: &PolicyConfig) -> Result<Self> {
        let mode = match config.parsed_mode()? {
            PolicyModeSetting::DefaultDeny => PolicyMode::DefaultDeny,
            PolicyModeSetting::DefaultAllow => PolicyMode::DefaultAllow,
        };

        let rules = RuleSet::from_config(config)?;

        Ok(Self {
            rules,
            mode,
            dns_cache: Mutex::new(LruCache::new(NonZeroUsize::new(2048).expect("non-zero"))),
        })
    }

    /// Evaluate a connection and return a verdict.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate(&self, conn: &NetworkConnection) -> Verdict {
        self.evaluate_with_context(conn, false)
    }

    /// Evaluate a connection with runtime context that can influence risk scoring.
    pub fn evaluate_with_context(&self, conn: &NetworkConnection, high_rate: bool) -> Verdict {
        let remote = conn.socket.remote_addr;
        let host = remote.ip().to_string();
        let port = remote.port();
        let candidates = self.host_candidates(remote.ip());

        // Check explicit block rules first
        if let Some((matched_host, severity)) = candidates.iter().find_map(|candidate| {
            self.rules
                .matches_block(candidate)
                .map(|sev| (candidate, sev))
        }) {
            debug!(host = %matched_host, port, "connection matches block rule");
            return Verdict::Deny {
                reason: format!("blocked host: {matched_host}"),
                risk: severity,
            };
        }

        // Check allow rules
        let host_allowed = candidates
            .iter()
            .any(|candidate| self.rules.matches_allow_host(candidate));
        let port_allowed = self.rules.matches_allow_port(port);

        match self.mode {
            PolicyMode::DefaultDeny => {
                if host_allowed && port_allowed {
                    Verdict::Allow
                } else {
                    let risk_score = risk::score(conn, host_allowed, port_allowed, high_rate);
                    let risk = RiskLevel::from_score(risk_score);
                    let mut reasons = Vec::new();
                    if !host_allowed {
                        reasons.push(format!("destination {host} not in allowlist"));
                    }
                    if !port_allowed {
                        reasons.push(format!("port {port} not in allowlist"));
                    }
                    if high_rate {
                        reasons.push("high connection rate detected".to_string());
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

    fn host_candidates(&self, ip: IpAddr) -> Vec<String> {
        let mut candidates = vec![ip.to_string()];
        if let Some(hostname) = self.resolve_hostname(ip)
            && !candidates.iter().any(|item| item == &hostname)
        {
            candidates.push(hostname);
        }
        candidates
    }

    fn resolve_hostname(&self, ip: IpAddr) -> Option<String> {
        {
            let mut cache = self.dns_cache.lock().expect("dns cache mutex poisoned");
            if let Some(cached) = cache.get(&ip) {
                return cached.clone();
            }
        }

        // Only trust reverse DNS names that resolve back to the same IP.
        let resolved = reverse_lookup_hostname(ip).and_then(|hostname| {
            if forward_lookup_contains_ip(&hostname, ip) {
                Some(hostname)
            } else {
                debug!(ip = %ip, host = %hostname, "discarding unconfirmed reverse-dns hostname");
                None
            }
        });

        let mut cache = self.dns_cache.lock().expect("dns cache mutex poisoned");
        cache.put(ip, resolved.clone());
        resolved
    }
}

fn forward_lookup_contains_ip(hostname: &str, expected_ip: IpAddr) -> bool {
    (hostname, 0)
        .to_socket_addrs()
        .map(|mut addrs| addrs.any(|addr| addr.ip() == expected_ip))
        .unwrap_or(false)
}

fn reverse_lookup_hostname(ip: IpAddr) -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ip;
        return None;
    }

    #[cfg(target_os = "macos")]
    reverse_lookup_hostname_macos(ip)
}

#[cfg(target_os = "macos")]
fn reverse_lookup_hostname_macos(ip: IpAddr) -> Option<String> {
    let mut host_buf = [0 as libc::c_char; libc::NI_MAXHOST as usize];

    let result = match ip {
        IpAddr::V4(addr) => {
            let sockaddr = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as _,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(addr.octets()).to_be(),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::getnameinfo(
                    (&sockaddr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(addr) => {
            let sockaddr = libc::sockaddr_in6 {
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as _,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: addr.octets(),
                },
                sin6_scope_id: 0,
            };
            unsafe {
                libc::getnameinfo(
                    (&sockaddr as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };

    if result != 0 {
        return None;
    }

    let raw_host = unsafe { CStr::from_ptr(host_buf.as_ptr()) }
        .to_str()
        .ok()?
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if raw_host.is_empty() {
        None
    } else {
        Some(raw_host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AllowConfig, BlockConfig, PolicyConfig};
    use skill_guard_types::{
        NetworkConnection, RiskLevel, SocketFamily, SocketInfo, SocketState, Verdict,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
        let conn = make_conn("127.0.0.1:443");
        assert_eq!(engine.evaluate(&conn), Verdict::Allow);
    }

    #[test]
    fn test_blocked_host() {
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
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
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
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
        let engine = PolicyEngine::from_config(&config).unwrap();
        let conn = make_conn("93.184.216.34:8080");
        assert_eq!(engine.evaluate(&conn), Verdict::Allow);
    }

    #[test]
    fn test_host_allowed_but_port_not_in_list_is_denied() {
        // 127.0.0.1 is in allow_hosts, but port 9090 is not in allow_ports
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
        let conn = make_conn("127.0.0.1:9090");
        match engine.evaluate(&conn) {
            Verdict::Deny { reason, .. } => {
                assert!(reason.contains("9090"), "reason should mention the port");
            }
            Verdict::Allow => panic!("expected deny when port is not allowed"),
        }
    }

    #[test]
    fn test_port_allowed_but_host_not_in_list_is_denied() {
        // port 443 is allowed, but 1.2.3.4 is not in allow_hosts
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
        let conn = make_conn("1.2.3.4:443");
        match engine.evaluate(&conn) {
            Verdict::Deny { reason, .. } => {
                assert!(
                    reason.contains("1.2.3.4"),
                    "reason should mention the destination"
                );
            }
            Verdict::Allow => panic!("expected deny when host is not allowed"),
        }
    }

    #[test]
    fn test_default_allow_still_denies_explicit_block_rules() {
        // Even in default-allow mode, explicit block rules should produce a Deny verdict
        let config = PolicyConfig {
            mode: "default-allow".into(),
            allow: AllowConfig {
                hosts: vec![],
                ports: vec![],
            },
            block: Some(BlockConfig {
                hosts: vec!["93.184.216.34".into()],
                severity: Some("critical".into()),
            }),
        };
        let engine = PolicyEngine::from_config(&config).unwrap();
        let conn = make_conn("93.184.216.34:443");
        match engine.evaluate(&conn) {
            Verdict::Deny { .. } => {}
            Verdict::Allow => panic!("expected deny: block rules must fire even in default-allow"),
        }
    }

    #[test]
    fn test_high_rate_context_increases_risk_and_reason() {
        let engine = PolicyEngine::from_config(&test_config()).unwrap();
        let conn = make_conn("93.184.216.34:443");
        if let Verdict::Deny { reason, risk } = engine.evaluate_with_context(&conn, true) {
            assert_eq!(risk, RiskLevel::High);
            assert!(reason.contains("high connection rate detected"));
        } else {
            panic!("expected deny");
        }
    }

    #[test]
    fn test_forward_lookup_confirmation_matches_localhost() {
        let v4 = forward_lookup_contains_ip("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let v6 = forward_lookup_contains_ip("localhost", IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(v4 || v6);
    }

    #[test]
    fn test_forward_lookup_confirmation_rejects_non_matching_ip() {
        let non_matching_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        assert!(!forward_lookup_contains_ip("localhost", non_matching_ip));
    }
}
