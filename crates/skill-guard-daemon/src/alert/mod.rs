pub mod log_alert;
pub mod notification;

use skill_guard_types::{Alert, RiskLevel};
use tracing::debug;

/// Dispatches alerts to configured outputs.
pub struct AlertDispatcher {
    notify_enabled: bool,
    min_severity: RiskLevel,
}

impl AlertDispatcher {
    pub fn new(notify_enabled: bool, min_severity: RiskLevel) -> Self {
        Self {
            notify_enabled,
            min_severity,
        }
    }

    fn should_notify(&self, alert: &Alert) -> bool {
        self.notify_enabled && alert.risk >= self.min_severity
    }

    #[cfg(test)]
    pub fn meets_notification_threshold(&self, alert: &Alert) -> bool {
        self.should_notify(alert)
    }

    /// Dispatch an alert to all configured outputs.
    pub fn dispatch(&self, alert: &Alert) {
        // Always log the alert
        log_alert::emit(alert);

        // Send macOS notification if enabled and severity meets threshold
        if self.should_notify(alert)
            && let Err(e) = notification::send(alert)
        {
            debug!(error = %e, "failed to send macOS notification");
        }
    }

    /// Returns true if this alert meets the notification severity threshold.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn meets_notification_threshold(&self, alert: &Alert) -> bool {
        self.notify_enabled && alert.risk >= self.min_severity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skill_guard_types::{
        NetworkConnection, RiskLevel, SocketFamily, SocketInfo, SocketState, Verdict,
    };

    fn make_alert(risk: RiskLevel) -> Alert {
        Alert {
            connection: NetworkConnection {
                pid: 42,
                process_name: "curl".into(),
                socket: SocketInfo {
                    family: SocketFamily::IPv4,
                    local_addr: "127.0.0.1:54321".parse().unwrap(),
                    remote_addr: "93.184.216.34:443".parse().unwrap(),
                    state: SocketState::Established,
                },
                first_seen: std::time::SystemTime::now(),
            },
            verdict: Verdict::Deny {
                reason: "test".into(),
                risk,
            },
            risk,
            message: "test alert".into(),
        }
    }

    #[test]
    fn test_dispatcher_below_threshold_does_not_notify() {
        let d = AlertDispatcher::new(true, RiskLevel::High);
        assert!(!d.meets_notification_threshold(&make_alert(RiskLevel::Low)));
        assert!(!d.meets_notification_threshold(&make_alert(RiskLevel::Medium)));
    }

    #[test]
    fn test_dispatcher_at_and_above_threshold_notifies() {
        let d = AlertDispatcher::new(true, RiskLevel::High);
        assert!(d.meets_notification_threshold(&make_alert(RiskLevel::High)));
        assert!(d.meets_notification_threshold(&make_alert(RiskLevel::Critical)));
    }

    #[test]
    fn test_dispatcher_notifications_disabled_never_notifies() {
        let d = AlertDispatcher::new(false, RiskLevel::Low);
        // Even Critical alerts should not trigger notifications when disabled
        assert!(!d.meets_notification_threshold(&make_alert(RiskLevel::Critical)));
    }

    #[test]
    fn test_dispatch_does_not_panic() {
        // dispatch always logs; notification silently fails outside macOS
        let d = AlertDispatcher::new(false, RiskLevel::Low);
        d.dispatch(&make_alert(RiskLevel::High)); // should not panic
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skill_guard_types::{NetworkConnection, SocketFamily, SocketInfo, SocketState, Verdict};
    use std::net::SocketAddr;

    fn make_alert(risk: RiskLevel) -> Alert {
        Alert {
            connection: NetworkConnection {
                pid: 1234,
                process_name: "curl".into(),
                socket: SocketInfo {
                    family: SocketFamily::IPv4,
                    local_addr: "127.0.0.1:51000".parse::<SocketAddr>().unwrap(),
                    remote_addr: "93.184.216.34:443".parse::<SocketAddr>().unwrap(),
                    state: SocketState::Established,
                },
                first_seen: std::time::SystemTime::now(),
            },
            verdict: Verdict::Deny {
                reason: "blocked".into(),
                risk,
            },
            risk,
            message: "test alert".into(),
        }
    }

    #[test]
    fn test_meets_notification_threshold_respects_severity() {
        let dispatcher = AlertDispatcher::new(true, RiskLevel::Medium);
        assert!(!dispatcher.meets_notification_threshold(&make_alert(RiskLevel::Low)));
        assert!(dispatcher.meets_notification_threshold(&make_alert(RiskLevel::Medium)));
        assert!(dispatcher.meets_notification_threshold(&make_alert(RiskLevel::High)));
    }

    #[test]
    fn test_meets_notification_threshold_respects_notify_enabled_flag() {
        let dispatcher = AlertDispatcher::new(false, RiskLevel::Low);
        assert!(!dispatcher.meets_notification_threshold(&make_alert(RiskLevel::Critical)));
    }

    #[test]
    fn test_dispatch_does_not_panic_when_notification_path_attempted() {
        let dispatcher = AlertDispatcher::new(true, RiskLevel::Low);
        let alert = make_alert(RiskLevel::High);
        let result = std::panic::catch_unwind(|| dispatcher.dispatch(&alert));
        assert!(result.is_ok());
    }
}
