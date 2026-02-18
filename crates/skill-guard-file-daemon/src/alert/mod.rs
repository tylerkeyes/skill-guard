pub mod log_alert;
pub mod notification;

use crate::control::Decision;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct FileAlert {
    pub pid: i32,
    pub process_name: String,
    pub file_path: PathBuf,
    pub matches: Vec<String>,
    pub bytes_scanned: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionSource {
    UserAction,
    Timeout,
    NotificationsDisabled,
    NotificationError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionOutcome {
    pub decision: Decision,
    pub source: DecisionSource,
}

pub struct AlertDispatcher {
    notify_enabled: bool,
    decision_timeout: Duration,
    timeout_decision: Decision,
}

impl AlertDispatcher {
    pub fn new(
        notify_enabled: bool,
        decision_timeout: Duration,
        timeout_decision: Decision,
    ) -> Self {
        Self {
            notify_enabled,
            decision_timeout,
            timeout_decision,
        }
    }

    pub fn request_decision(&self, alert: &FileAlert) -> DecisionOutcome {
        log_alert::emit(alert);

        if !self.notify_enabled {
            return DecisionOutcome {
                decision: self.timeout_decision,
                source: DecisionSource::NotificationsDisabled,
            };
        }

        match notification::request(alert, self.decision_timeout, self.timeout_decision) {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "failed to deliver decision notification; defaulting to configured timeout decision"
                );
                DecisionOutcome {
                    decision: self.timeout_decision,
                    source: DecisionSource::NotificationError,
                }
            }
        }
    }
}
