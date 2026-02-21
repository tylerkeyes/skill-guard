use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocketFamily {
    IPv4,
    IPv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SocketState {
    Established,
    Listen,
    SynSent,
    SynReceived,
    CloseWait,
    TimeWait,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketInfo {
    pub family: SocketFamily,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub state: SocketState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub pid: i32,
    pub process_name: String,
    pub socket: SocketInfo,
    #[serde(with = "timestamp_serde")]
    pub first_seen: std::time::SystemTime,
}

impl NetworkConnection {
    pub fn connection_key(&self) -> (i32, String, SocketAddr) {
        (self.pid, self.process_name.clone(), self.socket.remote_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn make_conn(pid: i32, process_name: &str, remote: &str) -> NetworkConnection {
        NetworkConnection {
            pid,
            process_name: process_name.to_string(),
            socket: SocketInfo {
                family: SocketFamily::IPv4,
                local_addr: "127.0.0.1:50000".parse().unwrap(),
                remote_addr: remote.parse().unwrap(),
                state: SocketState::Established,
            },
            first_seen: SystemTime::now(),
        }
    }

    #[test]
    fn test_connection_key_same_for_identical_connection() {
        let c = make_conn(1, "curl", "1.2.3.4:443");
        assert_eq!(c.connection_key(), c.connection_key());
    }

    #[test]
    fn test_connection_key_differs_by_pid() {
        let a = make_conn(1, "curl", "1.2.3.4:443");
        let b = make_conn(2, "curl", "1.2.3.4:443");
        assert_ne!(a.connection_key(), b.connection_key());
    }

    #[test]
    fn test_connection_key_differs_by_process_name() {
        let a = make_conn(1, "curl", "1.2.3.4:443");
        let b = make_conn(1, "wget", "1.2.3.4:443");
        assert_ne!(a.connection_key(), b.connection_key());
    }

    #[test]
    fn test_connection_key_differs_by_remote_addr() {
        let a = make_conn(1, "curl", "1.2.3.4:443");
        let b = make_conn(1, "curl", "1.2.3.4:80");
        assert_ne!(a.connection_key(), b.connection_key());
    }

    #[test]
    fn test_timestamp_serde_roundtrip() {
        // Use a fixed timestamp (seconds precision) to avoid sub-microsecond drift
        let original = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let conn = NetworkConnection {
            pid: 1,
            process_name: "test".into(),
            socket: SocketInfo {
                family: SocketFamily::IPv4,
                local_addr: "127.0.0.1:1".parse().unwrap(),
                remote_addr: "127.0.0.1:2".parse().unwrap(),
                state: SocketState::Established,
            },
            first_seen: original,
        };

        let json = serde_json::to_string(&conn).expect("serialize");
        let decoded: NetworkConnection = serde_json::from_str(&json).expect("deserialize");

        // Allow ±1ms tolerance for floating-point roundtrip
        let diff = decoded
            .first_seen
            .duration_since(original)
            .unwrap_or_else(|e| e.duration());
        assert!(
            diff < Duration::from_millis(1),
            "timestamp drifted by {diff:?}"
        );
    }
}

mod timestamp_serde {
    use serde::{self, Deserialize, Deserializer, Serializer};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub fn serialize<S>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        serializer.serialize_f64(duration.as_secs_f64())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SystemTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let secs = f64::deserialize(deserializer)?;
        Ok(UNIX_EPOCH + std::time::Duration::from_secs_f64(secs))
    }
}
