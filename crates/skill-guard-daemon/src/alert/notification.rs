use anyhow::Result;
use mac_notification_sys::{Notification, MainButton};
use skill_guard_types::Alert;

/// Send a macOS notification for an alert.
pub fn send(alert: &Alert) -> Result<()> {
    let title = format!(
        "Skill-Guard [{:?}]",
        alert.risk
    );
    let body = format!(
        "{} (PID {}) -> {}\n{}",
        alert.connection.process_name,
        alert.connection.pid,
        alert.connection.socket.remote_addr,
        alert.message,
    );

    let _ = Notification::new()
        .title(&title)
        .message(&body)
        .main_button(MainButton::SingleAction("Dismiss"))
        .send()?;

    Ok(())
}
