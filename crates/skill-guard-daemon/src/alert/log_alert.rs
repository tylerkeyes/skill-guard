use skill_guard_types::Alert;
use tracing::warn;

/// Emit a structured log alert via tracing.
pub fn emit(alert: &Alert) {
    warn!(
        pid = alert.connection.pid,
        process = %alert.connection.process_name,
        remote_addr = %alert.connection.socket.remote_addr,
        local_addr = %alert.connection.socket.local_addr,
        risk = ?alert.risk,
        message = %alert.message,
        "ALERT: suspicious connection detected"
    );
}
