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
        std::net::IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skill_guard_types::{SocketFamily, SocketInfo, SocketState};
    use std::net::SocketAddr;

    fn test_conn(remote: &str) -> NetworkConnection {
        NetworkConnection {
            pid: 1234,
            process_name: "test".to_string(),
            socket: SocketInfo {
                family: SocketFamily::IPv4,
                local_addr: "127.0.0.1:12345".parse().unwrap(),
                remote_addr: remote.parse::<SocketAddr>().unwrap(),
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
}
