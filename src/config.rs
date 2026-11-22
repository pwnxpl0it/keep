//! Filesystem paths and runtime configuration for `keep`.

use anyhow::{Context, Result};
use directories::ProjectDirs;
use std::path::PathBuf;

/// Resolve the project directories, honoring `KEEP_HOME` for tests/overrides.
pub struct Paths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        if let Ok(home) = std::env::var("KEEP_HOME") {
            let base = PathBuf::from(home);
            return Ok(Self {
                data_dir: base.join("data"),
                config_dir: base.join("config"),
                runtime_dir: base.join("run"),
            });
        }
        let pd = ProjectDirs::from("", "", "keep")
            .context("could not determine home/config directories")?;
        let runtime_dir = pd
            .runtime_dir()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| pd.data_dir().to_path_buf());
        Ok(Self {
            data_dir: pd.data_dir().to_path_buf(),
            config_dir: pd.config_dir().to_path_buf(),
            runtime_dir,
        })
    }

    pub fn vault_file(&self) -> PathBuf {
        self.data_dir.join("vault.age")
    }

    pub fn audit_file(&self) -> PathBuf {
        self.data_dir.join("audit.log")
    }

    /// Cleartext (0600) index of non-sensitive descriptors — no values, no allow-lists —
    /// so metadata commands can run without the passphrase.
    pub fn index_file(&self) -> PathBuf {
        self.data_dir.join("vault.index.json")
    }

    pub fn socket_file(&self) -> PathBuf {
        self.runtime_dir.join("keep.sock")
    }

    #[allow(dead_code)] // reserved for config.toml loading (TTL, defaults)
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Ensure data/config/runtime directories exist with private (0700) perms.
    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [&self.data_dir, &self.config_dir, &self.runtime_dir] {
            std::fs::create_dir_all(d)
                .with_context(|| format!("creating directory {}", d.display()))?;
            set_private_dir(d)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn set_private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perm = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir, perm)
        .with_context(|| format!("setting 0700 on {}", dir.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_dir(_dir: &std::path::Path) -> Result<()> {
    Ok(())
}
