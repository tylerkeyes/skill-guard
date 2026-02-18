<<<<<<< Updated upstream
use anyhow::Result;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Clone)]
struct SizeRotatingFile {
    inner: Arc<Mutex<RotationState>>,
}

struct RotationState {
    base_path: PathBuf,
    max_bytes: u64,
    keep_files: usize,
    current_size: u64,
    file: std::fs::File,
}

impl SizeRotatingFile {
    fn new(base_path: &Path, max_bytes: u64, keep_files: usize) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(base_path)?;
        let current_size = file.metadata()?.len();
        Ok(Self {
            inner: Arc::new(Mutex::new(RotationState {
                base_path: base_path.to_path_buf(),
                max_bytes,
                keep_files,
                current_size,
                file,
            })),
        })
    }
}

impl RotationState {
    fn backup_path(&self, index: usize) -> PathBuf {
        let file_name = self
            .base_path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("daemon.log");
        self.base_path
            .with_file_name(format!("{file_name}.{index}"))
    }

    fn rotate_if_needed(&mut self, incoming_bytes: usize) -> Result<()> {
        if self.max_bytes == 0 {
            return Ok(());
        }

        if self.current_size + incoming_bytes as u64 <= self.max_bytes {
            return Ok(());
        }

        self.file.flush()?;
        drop(std::mem::replace(
            &mut self.file,
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.base_path)?,
        ));

        if self.keep_files == 0 {
            std::fs::File::create(&self.base_path)?;
        } else {
            let oldest = self.backup_path(self.keep_files);
            if oldest.exists() {
                let _ = std::fs::remove_file(&oldest);
            }

            for idx in (1..self.keep_files).rev() {
                let src = self.backup_path(idx);
                let dst = self.backup_path(idx + 1);
                if src.exists() {
                    let _ = std::fs::rename(src, dst);
                }
            }

            if self.base_path.exists() {
                let _ = std::fs::rename(&self.base_path, self.backup_path(1));
            }
        }

        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.base_path)?;
        self.current_size = 0;
        Ok(())
    }
}

impl Write for SizeRotatingFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log rotation mutex poisoned"))?;

        state
            .rotate_if_needed(buf.len())
            .map_err(std::io::Error::other)?;
        let written = state.file.write(buf)?;
        state.current_size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log rotation mutex poisoned"))?;
        state.file.flush()
    }
}

/// Initialize structured JSON logging.
/// Returns a guard that must be held alive for the lifetime of the program
/// to ensure all log records are flushed.
pub fn init(
    log_file: &Path,
    log_level: &str,
    rotation_max_bytes: u64,
    rotation_keep_files: usize,
) -> Result<WorkerGuard> {
    let log_dir = log_file.parent().unwrap_or_else(|| Path::new("/tmp"));

    // Ensure log directory exists
    std::fs::create_dir_all(log_dir)?;

    let rotating_file = SizeRotatingFile::new(log_file, rotation_max_bytes, rotation_keep_files)?;
    let (non_blocking, guard) = tracing_appender::non_blocking(rotating_file);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_rotation_when_max_bytes_zero() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-log-test-nobytes-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");

        // max_bytes=0 means rotation is disabled
        let mut writer = SizeRotatingFile::new(&log_path, 0, 3).unwrap();
        writer.write_all(&[b'x'; 200]).unwrap();
        writer.write_all(&[b'y'; 200]).unwrap();
        writer.flush().unwrap();

        // Only the main log should exist; no backups
        assert!(log_path.exists());
        assert!(!log_path.with_file_name("daemon.log.1").exists());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_keep_files_zero_truncates_without_backup() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-log-test-keepzero-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");

        // keep_files=0: on rotation the current file is simply truncated, no backups
        let mut writer = SizeRotatingFile::new(&log_path, 64, 0).unwrap();
        writer.write_all(&[b'a'; 80]).unwrap(); // triggers rotation
        writer.flush().unwrap();

        assert!(log_path.exists());
        assert!(!log_path.with_file_name("daemon.log.1").exists());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_write_below_limit_does_not_rotate() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-log-test-norate-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");

        let mut writer = SizeRotatingFile::new(&log_path, 1024, 2).unwrap();
        writer.write_all(&[b'z'; 50]).unwrap();
        writer.flush().unwrap();

        assert!(log_path.exists());
        // File should contain the data written, not be truncated
        assert_eq!(std::fs::metadata(&log_path).unwrap().len(), 50);
        assert!(!log_path.with_file_name("daemon.log.1").exists());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_size_rotation_creates_and_limits_backups() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-log-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");

        let mut writer = SizeRotatingFile::new(&log_path, 64, 2).unwrap();
        writer.write_all(&[b'a'; 80]).unwrap();
        writer.write_all(&[b'b'; 80]).unwrap();
        writer.write_all(&[b'c'; 80]).unwrap();
        writer.flush().unwrap();

        assert!(log_path.exists());
        assert!(log_path.with_file_name("daemon.log.1").exists());
        assert!(log_path.with_file_name("daemon.log.2").exists());
        assert!(!log_path.with_file_name("daemon.log.3").exists());

        std::fs::remove_dir_all(dir).unwrap();
    }
}
||||||| Stash base
use anyhow::Result;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Clone)]
struct SizeRotatingFile {
    inner: Arc<Mutex<RotationState>>,
}

struct RotationState {
    base_path: PathBuf,
    max_bytes: u64,
    keep_files: usize,
    current_size: u64,
    file: std::fs::File,
}

impl SizeRotatingFile {
    fn new(base_path: &Path, max_bytes: u64, keep_files: usize) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(base_path)?;
        let current_size = file.metadata()?.len();
        Ok(Self {
            inner: Arc::new(Mutex::new(RotationState {
                base_path: base_path.to_path_buf(),
                max_bytes,
                keep_files,
                current_size,
                file,
            })),
        })
    }
}

impl RotationState {
    fn backup_path(&self, index: usize) -> PathBuf {
        let file_name = self
            .base_path
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or("daemon.log");
        self.base_path
            .with_file_name(format!("{file_name}.{index}"))
    }

    fn rotate_if_needed(&mut self, incoming_bytes: usize) -> Result<()> {
        if self.max_bytes == 0 {
            return Ok(());
        }

        if self.current_size + incoming_bytes as u64 <= self.max_bytes {
            return Ok(());
        }

        self.file.flush()?;
        drop(std::mem::replace(
            &mut self.file,
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.base_path)?,
        ));

        if self.keep_files == 0 {
            std::fs::File::create(&self.base_path)?;
        } else {
            let oldest = self.backup_path(self.keep_files);
            if oldest.exists() {
                let _ = std::fs::remove_file(&oldest);
            }

            for idx in (1..self.keep_files).rev() {
                let src = self.backup_path(idx);
                let dst = self.backup_path(idx + 1);
                if src.exists() {
                    let _ = std::fs::rename(src, dst);
                }
            }

            if self.base_path.exists() {
                let _ = std::fs::rename(&self.base_path, self.backup_path(1));
            }
        }

        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.base_path)?;
        self.current_size = 0;
        Ok(())
    }
}

impl Write for SizeRotatingFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log rotation mutex poisoned"))?;

        state
            .rotate_if_needed(buf.len())
            .map_err(std::io::Error::other)?;
        let written = state.file.write(buf)?;
        state.current_size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("log rotation mutex poisoned"))?;
        state.file.flush()
    }
}

/// Initialize structured JSON logging.
/// Returns a guard that must be held alive for the lifetime of the program
/// to ensure all log records are flushed.
pub fn init(
    log_file: &Path,
    log_level: &str,
    rotation_max_bytes: u64,
    rotation_keep_files: usize,
) -> Result<WorkerGuard> {
    let log_dir = log_file.parent().unwrap_or_else(|| Path::new("/tmp"));

    // Ensure log directory exists
    std::fs::create_dir_all(log_dir)?;

    let rotating_file = SizeRotatingFile::new(log_file, rotation_max_bytes, rotation_keep_files)?;
    let (non_blocking, guard) = tracing_appender::non_blocking(rotating_file);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_size_rotation_creates_and_limits_backups() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-log-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("daemon.log");

        let mut writer = SizeRotatingFile::new(&log_path, 64, 2).unwrap();
        writer.write_all(&[b'a'; 80]).unwrap();
        writer.write_all(&[b'b'; 80]).unwrap();
        writer.write_all(&[b'c'; 80]).unwrap();
        writer.flush().unwrap();

        assert!(log_path.exists());
        assert!(log_path.with_file_name("daemon.log.1").exists());
        assert!(log_path.with_file_name("daemon.log.2").exists());
        assert!(!log_path.with_file_name("daemon.log.3").exists());

        std::fs::remove_dir_all(dir).unwrap();
    }
}
=======
pub use skill_guard_common::logging::init;
>>>>>>> Stashed changes
