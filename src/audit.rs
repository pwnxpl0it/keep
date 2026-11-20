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
    let line = serde_json::to_string(entry).context("serializing audit entry")?;
    writeln!(f, "{line}").context("writing audit log")?;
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
