use skill_guard_types::NetworkConnection;

/// Compute a risk score for a connection based on heuristics.
///
/// Scoring:
/// - Unknown destination (not in allowlist): +30
/// - Non-standard port (not 80/443): +20
/// - Raw IP address (no DNS resolution indicator): +15
/// - High connection rate from the same PID: +25
pub fn score(
    conn: &NetworkConnection,
    host_allowed: bool,
    port_allowed: bool,
    high_rate: bool,
) -> u32 {
    let mut score = 0u32;

    if !host_allowed {
        score += 30;
    }

    if !port_allowed {
        let port = conn.socket.remote_addr.port();
        // Standard web ports get lower penalty
        if port != 80 && port != 443 {
            score += 20;
        }
    }

    // Raw IP heuristic: if connecting to a non-private, non-localhost IP
    let ip = conn.socket.remote_addr.ip();
    if !ip.is_loopback() && !is_private(&ip) {
        score += 15;
    }

    if high_rate {
        score += 25;
    }

    score
}

fn is_private(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skill_guard_types::{SocketFamily, SocketInfo, SocketState};
    use std::net::SocketAddr;

    fn test_conn(remote: &str) -> NetworkConnection {
        let remote_addr = remote.parse::<SocketAddr>().unwrap();
        let family = if remote_addr.is_ipv4() {
            SocketFamily::IPv4
        } else {
            SocketFamily::IPv6
        };

        NetworkConnection {
            pid: 1234,
            process_name: "test".to_string(),
            socket: SocketInfo {
                family,
                local_addr: "127.0.0.1:12345".parse().unwrap(),
                remote_addr,
                state: SocketState::Established,
            },
            first_seen: std::time::SystemTime::now(),
        }
    }

    #[test]
    fn test_allowed_connection_zero_score() {
        let conn = test_conn("127.0.0.1:443");
        assert_eq!(score(&conn, true, true, false), 0);
    }

    #[test]
    fn test_unknown_host_scores_30() {
        let conn = test_conn("127.0.0.1:443");
        assert_eq!(score(&conn, false, true, false), 30);
    }

    #[test]
    fn test_non_standard_port_scores_20() {
        let conn = test_conn("127.0.0.1:8080");
        assert_eq!(score(&conn, true, false, false), 20);
    }

    #[test]
    fn test_public_ip_adds_15() {
        let conn = test_conn("93.184.216.34:443");
        // unknown host (30) + public IP (15) = 45
        assert_eq!(score(&conn, false, true, false), 45);
    }

    #[test]
    fn test_high_rate_adds_25() {
        let conn = test_conn("127.0.0.1:443");
        assert_eq!(score(&conn, true, true, true), 25);
    }

    #[test]
<<<<<<< Updated upstream
    fn test_standard_port_80_no_port_penalty() {
        // port_allowed=false but port is 80, which is considered standard
        let conn = test_conn("127.0.0.1:80");
        assert_eq!(score(&conn, true, false, false), 0);
    }

    #[test]
    fn test_private_rfc1918_ip_no_ip_penalty() {
        // 192.168.x.x is private; should not add 15
        let conn = test_conn("192.168.1.1:8080");
        // host not allowed (+30), port not standard (+20), private IP (no +15)
        assert_eq!(score(&conn, false, false, false), 50);
    }

    #[test]
    fn test_private_10_block_ip_no_ip_penalty() {
        let conn = test_conn("10.0.0.1:443");
        // host not allowed (+30), private IP (no +15)
        assert_eq!(score(&conn, false, true, false), 30);
    }

    #[test]
    fn test_link_local_ip_no_ip_penalty() {
        let conn = test_conn("169.254.0.1:443");
        assert_eq!(score(&conn, false, true, false), 30);
    }

    #[test]
    fn test_all_factors_combined() {
        // public IP + unknown host + non-standard port + high rate
        let conn = test_conn("93.184.216.34:9999");
        // unknown host (+30) + non-standard port (+20) + public IP (+15) + high rate (+25) = 90
        assert_eq!(score(&conn, false, false, true), 90);
        assert_eq!(
            skill_guard_types::RiskLevel::from_score(90),
            skill_guard_types::RiskLevel::Critical
        );
    }

    #[test]
    fn test_ipv6_public_adds_ip_penalty() {
        // IPv6 is never considered private in the current impl, so always +15
        let conn = NetworkConnection {
            pid: 1234,
            process_name: "test".to_string(),
            socket: SocketInfo {
                family: SocketFamily::IPv6,
                local_addr: "[::1]:12345".parse().unwrap(),
                remote_addr: "[2606:2800:220:1:248:1893:25c8:1946]:443"
                    .parse()
                    .unwrap(),
                state: SocketState::Established,
            },
            first_seen: std::time::SystemTime::now(),
        };
        // host allowed, port allowed, not high rate; but non-loopback IPv6 adds 15
        assert_eq!(score(&conn, true, true, false), 15);
||||||| Stash base
=======
    fn test_ipv6_ula_adds_no_ip_penalty() {
        let conn = test_conn("[fd12::1]:443");
        // unknown host (30) + private ULA IP (0) = 30
        assert_eq!(score(&conn, false, true, false), 30);
    }

    #[test]
    fn test_public_ipv6_adds_15() {
        let conn = test_conn("[2606:2800:220:1:248:1893:25c8:1946]:443");
        // unknown host (30) + public IP (15) = 45
        assert_eq!(score(&conn, false, true, false), 45);
>>>>>>> Stashed changes
    }
}
