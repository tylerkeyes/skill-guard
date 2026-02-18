use crate::config::FileMonitorConfig;
use anyhow::{Context, Result};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub matches: Vec<String>,
    pub bytes_scanned: usize,
    pub truncated: bool,
}

/// Fast content scanner for suspicious command patterns.
pub struct FileScanner {
    max_scan_bytes: usize,
    include_extensions: Vec<String>,
    exclude_paths: Vec<PathBuf>,
    patterns: Vec<String>,
}

impl FileScanner {
    pub fn from_config(config: &FileMonitorConfig) -> Self {
        Self {
            max_scan_bytes: config.max_scan_bytes,
            include_extensions: config
                .include_extensions
                .iter()
                .map(|ext| ext.trim_start_matches('.').to_ascii_lowercase())
                .collect(),
            exclude_paths: config.exclude_paths.clone(),
            patterns: config
                .dangerous_patterns
                .iter()
                .map(|value| value.to_ascii_lowercase())
                .collect(),
        }
    }

    pub fn should_scan(&self, path: &Path) -> bool {
        if self
            .exclude_paths
            .iter()
            .any(|prefix| path.starts_with(prefix))
        {
            return false;
        }

        if self.include_extensions.is_empty() {
            return true;
        }

        let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
            return false;
        };

        let normalized = extension.to_ascii_lowercase();
        self.include_extensions
            .iter()
            .any(|allowed| allowed == &normalized)
    }

    pub fn scan_file(&self, path: &Path) -> Result<ScanResult> {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;

        if !metadata.is_file() {
            return Ok(ScanResult {
                matches: Vec::new(),
                bytes_scanned: 0,
                truncated: false,
            });
        }

        let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut buffer = vec![0u8; self.max_scan_bytes];
        let bytes_scanned = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        buffer.truncate(bytes_scanned);

        // Skip binary-ish files to avoid noisy matching.
        if buffer.contains(&0) {
            return Ok(ScanResult {
                matches: Vec::new(),
                bytes_scanned,
                truncated: metadata.len() > bytes_scanned as u64,
            });
        }

        let body = String::from_utf8_lossy(&buffer).to_ascii_lowercase();
        let mut matches = Vec::new();
        for pattern in &self.patterns {
            if body.contains(pattern) {
                matches.push(pattern.clone());
            }
        }

        Ok(ScanResult {
            matches,
            bytes_scanned,
            truncated: metadata.len() > bytes_scanned as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner(patterns: &[&str]) -> FileScanner {
        FileScanner {
            max_scan_bytes: 1024,
            include_extensions: vec!["txt".to_string()],
            exclude_paths: vec![],
            patterns: patterns.iter().map(|value| value.to_string()).collect(),
        }
    }

    #[test]
    fn test_should_scan_respects_extension_filter() {
        let scanner = scanner(&["curl "]);
        assert!(scanner.should_scan(Path::new("/tmp/file.txt")));
        assert!(!scanner.should_scan(Path::new("/tmp/file.bin")));
    }

    #[test]
    fn test_scan_file_finds_patterns_case_insensitive() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-file-scan-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("sample.txt");
        std::fs::write(&path, "Run CURL https://example.com now").unwrap();

        let scanner = scanner(&["curl ", "wget "]);
        let result = scanner.scan_file(&path).unwrap();

        assert_eq!(result.matches, vec!["curl ".to_string()]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_scan_file_skips_binary_content() {
        let dir = std::env::temp_dir().join(format!(
            "skill-guard-file-scan-binary-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("sample.txt");
        std::fs::write(&path, [0u8, 1, 2, 3, b'c', b'u', b'r', b'l']).unwrap();

        let scanner = scanner(&["curl "]);
        let result = scanner.scan_file(&path).unwrap();

        assert!(result.matches.is_empty());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
