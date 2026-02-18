use crate::alert::{DecisionOutcome, DecisionSource, FileAlert};
use crate::control::Decision;
use anyhow::Result;
use mac_notification_sys::{MainButton, Notification, NotificationResponse};
use std::sync::mpsc;
use std::time::Duration;

pub fn request(
    alert: &FileAlert,
    timeout: Duration,
    timeout_decision: Decision,
) -> Result<DecisionOutcome> {
    let title = "Skill-Guard File Decision Required".to_string();
    let mut body = format!(
        "{} (PID {}) opened {}\nMatches: {}",
        alert.process_name,
        alert.pid,
        alert.file_path.display(),
        alert.matches.join(", "),
    );

    if alert.truncated {
        body.push_str("\n(scan truncated)");
    }

    let (tx, rx) = mpsc::channel();

    std::thread::spawn(move || {
        let response = send_and_wait_for_response(&title, &body);
        let _ = tx.send(response);
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(decision)) => Ok(DecisionOutcome {
            decision,
            source: DecisionSource::UserAction,
        }),
        Ok(Err(error)) => Err(error),
        Err(mpsc::RecvTimeoutError::Timeout) => Ok(DecisionOutcome {
            decision: timeout_decision,
            source: DecisionSource::Timeout,
        }),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            anyhow::bail!("notification response channel disconnected")
        }
    }
}

fn send_and_wait_for_response(title: &str, body: &str) -> Result<Decision> {
    const ACTIONS: [&str; 2] = ["Approve", "Deny"];

    let response = Notification::new()
        .title(title)
        .message(body)
        .main_button(MainButton::DropdownActions("Decision", &ACTIONS))
        .close_button("Deny")
        .wait_for_click(true)
        .send()?;

    Ok(response_to_decision(response))
}

fn response_to_decision(response: NotificationResponse) -> Decision {
    match response {
        NotificationResponse::ActionButton(value) if value.eq_ignore_ascii_case("Approve") => {
            Decision::Approve
        }
        NotificationResponse::ActionButton(value) if value.eq_ignore_ascii_case("Deny") => {
            Decision::Deny
        }
        NotificationResponse::CloseButton(_) => Decision::Deny,
        NotificationResponse::Click => Decision::Deny,
        NotificationResponse::Reply(_) => Decision::Deny,
        NotificationResponse::None => Decision::Deny,
        NotificationResponse::ActionButton(_) => Decision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_response_mapping() {
        assert_eq!(
            response_to_decision(NotificationResponse::ActionButton("Approve".to_string())),
            Decision::Approve
        );
        assert_eq!(
            response_to_decision(NotificationResponse::ActionButton("Deny".to_string())),
            Decision::Deny
        );
        assert_eq!(
            response_to_decision(NotificationResponse::Click),
            Decision::Deny
        );
    }
}
