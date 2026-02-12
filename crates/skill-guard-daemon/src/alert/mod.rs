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
    pub fn new(notify_enabled: bool, min_severity_str: &str) -> Self {
        let min_severity = match min_severity_str {
            "low" => RiskLevel::Low,
            "high" => RiskLevel::High,
            "critical" => RiskLevel::Critical,
            _ => RiskLevel::Medium,
        };
        Self {
            notify_enabled,
            min_severity,
        }
    }

    /// Dispatch an alert to all configured outputs.
    pub fn dispatch(&self, alert: &Alert) {
        // Always log the alert
        log_alert::emit(alert);

        // Send macOS notification if enabled and severity meets threshold
        if self.notify_enabled && alert.risk >= self.min_severity {
            if let Err(e) = notification::send(alert) {
                debug!(error = %e, "failed to send macOS notification");
            }
        }
    }
}
