//! The encrypted vault: secret model plus age encrypt/decrypt and atomic persistence.

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// One stored credential plus its metadata/policy.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Secret {
    /// The secret value. Never logged, never printed by `list`.
    pub value: String,
    /// Default environment variable name used by `exec`/`env` (e.g. `GITHUB_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    /// Agents allowed to read this secret; `["*"]` means any same-user caller.
    #[serde(default = "default_allow")]
    pub allowed_agents: Vec<String>,
    /// Hosts this secret authenticates to, for the git credential helper.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
}

fn default_allow() -> Vec<String> {
    vec!["*".to_string()]
}

impl Secret {
    /// Resolve the env var name: explicit `env`, else derived from the secret name.
    pub fn env_name(&self, secret_name: &str) -> String {
        self.env.clone().unwrap_or_else(|| derive_env_name(secret_name))
    }
}

/// `github/work` -> `GITHUB_WORK`.
pub fn derive_env_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect()
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Vault {
    pub version: u32,
    #[serde(default)]
    pub secrets: BTreeMap<String, Secret>,
}

impl Vault {
    pub fn new() -> Self {
        Vault { version: 1, secrets: BTreeMap::new() }
    }

    /// Serialize to JSON then age-encrypt with the passphrase.
    pub fn encrypt(&self, passphrase: &SecretString) -> Result<Vec<u8>> {
        let json = Zeroizing::new(serde_json::to_vec(self).context("serializing vault")?);
        let encryptor = age::Encryptor::with_user_passphrase(clone_secret(passphrase));
        let mut out = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut out)
            .context("initializing age encryptor")?;
        writer.write_all(&json).context("encrypting vault")?;
        writer.finish().context("finalizing age stream")?;
        Ok(out)
    }

    /// age-decrypt then parse JSON.
    pub fn decrypt(bytes: &[u8], passphrase: &SecretString) -> Result<Vault> {
        let decryptor = age::Decryptor::new(bytes).context("reading age header")?;
        let identity = age::scrypt::Identity::new(clone_secret(passphrase));
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|e| anyhow::anyhow!("wrong passphrase or corrupt vault: {e}"))?;
        let mut plaintext = Zeroizing::new(Vec::new());
        reader.read_to_end(&mut plaintext).context("decrypting vault")?;
        let vault: Vault = serde_json::from_slice(&plaintext).context("parsing vault JSON")?;
        Ok(vault)
    }

    pub fn load(path: &Path, passphrase: &SecretString) -> Result<Vault> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading vault {}", path.display()))?;
        Vault::decrypt(&bytes, passphrase)
    }

    /// Encrypt and write atomically with 0600 permissions.
    pub fn save(&self, path: &Path, passphrase: &SecretString) -> Result<()> {
        let bytes = self.encrypt(passphrase)?;
        write_private_atomic(path, &bytes)
    }

    /// Derive the public index: non-sensitive descriptors only. It reuses `SecretMeta`,
    /// which has no `value` or `allowed_agents` field, so the index *cannot* carry a secret
    /// or an allow-list — the compiler enforces it.
    pub fn public_index(&self) -> PublicIndex {
        PublicIndex {
            version: 1,
            secrets: self
                .secrets
                .iter()
                .map(|(name, s)| crate::protocol::SecretMeta {
                    name: name.clone(),
                    env: s.env.clone(),
                    hosts: s.hosts.clone(),
                    description: s.description.clone(),
                    updated: s.updated.clone(),
                })
                .collect(),
        }
    }
}

/// The on-disk public metadata index (`vault.index.json`).
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct PublicIndex {
    pub version: u32,
    pub secrets: Vec<crate::protocol::SecretMeta>,
}

/// Write the public index atomically. Kept 0600 like the vault: the descriptors are
/// low-sensitivity, but there's no reason to make them world-readable. Same-user processes
/// (including agents) can still read it, which is what lets metadata commands skip the key.
pub fn write_public_index(path: &Path, index: &PublicIndex) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(index).context("serializing public index")?;
    write_private_atomic(path, &bytes)
}

/// Read the public index, if present.
pub fn read_public_index(path: &Path) -> Result<PublicIndex> {
    let bytes =
        std::fs::read(path).with_context(|| format!("reading index {}", path.display()))?;
    serde_json::from_slice(&bytes).context("parsing public index")
}

/// Write `bytes` to `path` atomically (temp file + rename), 0600 on the created file.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).ok();
    let tmp = path.with_extension("tmp");
    {
        let mut f = open_private(&tmp)?;
        f.write_all(bytes).context("writing vault temp file")?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path).context("renaming vault into place")?;
    Ok(())
}

#[cfg(unix)]
fn open_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    Ok(f)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    Ok(f)
}

/// Prompt for a passphrase without echo. If `confirm`, require it twice to match.
pub fn prompt_passphrase(prompt: &str, confirm: bool) -> Result<SecretString> {
    let p1 = rpassword::prompt_password(prompt).context("reading passphrase")?;
    if confirm {
        let p2 = rpassword::prompt_password("Confirm passphrase: ")
            .context("reading passphrase confirmation")?;
        if p1 != p2 {
            bail!("passphrases do not match");
        }
    }
    if p1.is_empty() {
        bail!("passphrase must not be empty");
    }
    Ok(SecretString::from(p1))
}

/// Passphrase from `KEEP_PASSPHRASE` (tests/automation) else interactive prompt.
pub fn obtain_passphrase(confirm: bool) -> Result<SecretString> {
    if let Ok(p) = std::env::var("KEEP_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(SecretString::from(p));
        }
    }
    prompt_passphrase("Passphrase: ", confirm)
}

/// Re-wrap a passphrase into a fresh `SecretString` (age APIs consume by value).
pub(crate) fn clone_secret(s: &SecretString) -> SecretString {
    SecretString::from(s.expose_secret().to_string())
}
