//! Append-only audit log. Records metadata only — never secret values.

use anyhow::{Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::Path;

#[derive(Serialize)]
pub struct AuditEntry {
    pub ts: String,
    pub agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditEntry {
    pub fn new(agent: impl Into<String>, action: impl Into<String>, result: impl Into<String>) -> Self {
        AuditEntry {
            ts: chrono::Utc::now().to_rfc3339(),
            agent: agent.into(),
            pid: None,
            action: action.into(),
            secret: None,
            result: result.into(),
            detail: None,
        }
    }
    pub fn pid(mut self, pid: Option<i32>) -> Self {
        self.pid = pid;
        self
    }
    pub fn secret(mut self, name: impl Into<String>) -> Self {
        self.secret = Some(name.into());
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }
}

/// Append one entry as a JSON line. The file is created 0600.
pub fn append(path: &Path, entry: &AuditEntry) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).ok();
    }
    let mut f = open_append(path)?;
    // Build the record and its newline into one buffer and emit it with a single write.
    // `writeln!` issues separate writes for the record and the `\n`; under O_APPEND each
    // write is atomic but a *pair* is not, so two concurrent appends (the daemon handles
    // each connection on its own thread) could interleave and corrupt the JSONL. One
    // write_all of "<json>\n" keeps each entry a single atomic append.
    let mut line = serde_json::to_string(entry).context("serializing audit entry")?;
    line.push('\n');
    f.write_all(line.as_bytes()).context("writing audit log")?;
    Ok(())
}

#[cfg(unix)]
fn open_append(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))
}

#[cfg(not(unix))]
fn open_append(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Many threads appending concurrently to one log must not interleave: every entry
    /// stays one whole, parseable JSON line, and the count is exact. Before the
    /// single-write fix the record and its newline were separate writes that could splice
    /// together under O_APPEND.
    #[test]
    fn concurrent_appends_do_not_interleave() {
        const THREADS: usize = 8;
        const PER: usize = 200;
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().join("audit.log"));

        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let path = Arc::clone(&path);
                std::thread::spawn(move || {
                    for i in 0..PER {
                        let entry = AuditEntry::new("agent", "get", "granted")
                            .secret(format!("s{t}-{i}"))
                            .detail("x".repeat(64));
                        append(&path, &entry).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        let content = std::fs::read_to_string(&*path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(
            lines.len(),
            THREADS * PER,
            "line count mismatch — concurrent writes interleaved"
        );
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("corrupt audit line {line:?}: {e}"));
        }
    }
}
