use anyhow::Result;
use std::path::Path;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Initialize structured JSON logging.
/// Returns a guard that must be held alive for the lifetime of the program
/// to ensure all log records are flushed.
pub fn init(log_file: &Path, log_level: &str) -> Result<WorkerGuard> {
    let log_dir = log_file
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"));
    let log_filename = log_file
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("daemon.log");

    // Ensure log directory exists
    std::fs::create_dir_all(log_dir)?;

    let file_appender = tracing_appender::rolling::daily(log_dir, log_filename);
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(filter)
        .with(
            fmt::layer()
                .json()
                .with_writer(non_blocking)
                .with_target(true)
                .with_thread_ids(true),
        )
        .with(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(false)
                .compact(),
        )
        .init();

    Ok(guard)
}
