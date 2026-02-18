use crate::alert::{DecisionOutcome, FileAlert};
use tracing::{info, warn};

pub fn emit(alert: &FileAlert) {
    warn!(
        pid = alert.pid,
        process = %alert.process_name,
        file = %alert.file_path.display(),
        matched = ?alert.matches,
        bytes_scanned = alert.bytes_scanned,
        truncated = alert.truncated,
        "ALERT: suspicious file content detected"
    );
}

pub fn emit_decision_audit(alert: &FileAlert, outcome: DecisionOutcome, enforcement_action: &str) {
    info!(
        pid = alert.pid,
        process = %alert.process_name,
        file = %alert.file_path.display(),
        matched = ?alert.matches,
        bytes_scanned = alert.bytes_scanned,
        truncated = alert.truncated,
        decision = ?outcome.decision,
        decision_source = ?outcome.source,
        enforcement_action = enforcement_action,
        "AUDIT: decision recorded for suspicious file access"
    );
}
