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
        self.encrypt_with(age::Encryptor::with_user_passphrase(clone_secret(passphrase)))
    }

    /// Serialize to JSON then age-encrypt to the keyring's hybrid post-quantum recipients.
    fn encrypt_pq(&self, keyring: &Keyring) -> Result<Vec<u8>> {
        let recipients = keyring.recipients()?;
        let encryptor = age::Encryptor::with_recipients(
            recipients.iter().map(|r| r as &dyn age::Recipient),
        )
        .context("initializing age encryptor")?;
        self.encrypt_with(encryptor)
    }

    fn encrypt_with(&self, encryptor: age::Encryptor) -> Result<Vec<u8>> {
        let json = Zeroizing::new(serde_json::to_vec(self).context("serializing vault")?);
        let mut out = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut out)
            .context("initializing age encryptor")?;
        writer.write_all(&json).context("encrypting vault")?;
        writer.finish().context("finalizing age stream")?;
        Ok(out)
    }

    /// age-decrypt with the passphrase, then parse JSON.
    pub fn decrypt(bytes: &[u8], passphrase: &SecretString) -> Result<Vault> {
        let identity = age::scrypt::Identity::new(clone_secret(passphrase));
        decrypt_json(bytes, &identity)
            .map_err(|e| anyhow::anyhow!("wrong passphrase or corrupt vault: {e:#}"))
    }

    /// Load the vault. A passphrase-encrypted vault is opened with the passphrase directly;
    /// a post-quantum vault is opened with the identity from the passphrase-protected
    /// keyring next to it.
    pub fn load(path: &Path, passphrase: &SecretString) -> Result<Vault> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading vault {}", path.display()))?;
        if is_passphrase_encrypted(&bytes)? {
            return Vault::decrypt(&bytes, passphrase);
        }
        let keyring = Keyring::load(&keyring_file(path), passphrase)?.with_context(|| {
            format!(
                "vault is encrypted to a post-quantum identity but {} is missing",
                keyring_file(path).display()
            )
        })?;
        let identity = keyring.identity()?;
        decrypt_json(&bytes, &identity).context("decrypting vault with the post-quantum identity")
    }

    /// Encrypt and write atomically with 0600 permissions. If a keyring exists the vault
    /// is encrypted to its hybrid post-quantum recipients, otherwise to the passphrase.
    pub fn save(&self, path: &Path, passphrase: &SecretString) -> Result<()> {
        match Keyring::load(&keyring_file(path), passphrase)? {
            Some(keyring) => self.save_pq(path, &keyring),
            None => {
                // Fail closed rather than silently drop the post-quantum recipients if
                // the keyring vanished while the vault on disk still needs it.
                if let Ok(bytes) = std::fs::read(path) {
                    if !is_passphrase_encrypted(&bytes)? {
                        bail!(
                            "vault is encrypted to a post-quantum identity but {} is missing; \
                             refusing to re-encrypt",
                            keyring_file(path).display()
                        );
                    }
                }
                self.save_passphrase(path, passphrase)
            }
        }
    }

    /// Write the vault encrypted to the passphrase, regardless of any keyring.
    pub fn save_passphrase(&self, path: &Path, passphrase: &SecretString) -> Result<()> {
        let bytes = self.encrypt(passphrase)?;
        write_private_atomic(path, &bytes)
    }

    /// Write the vault encrypted to the keyring's recipients.
    pub fn save_pq(&self, path: &Path, keyring: &Keyring) -> Result<()> {
        let bytes = self.encrypt_pq(keyring)?;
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

fn decrypt_json(bytes: &[u8], identity: &dyn age::Identity) -> Result<Vault> {
    let decryptor = age::Decryptor::new(bytes).context("reading age header")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plaintext).context("decrypting vault")?;
    serde_json::from_slice(&plaintext).context("parsing vault JSON")
}

/// True if the age file at `bytes` is encrypted to a passphrase (scrypt) rather than
/// to recipients.
pub fn is_passphrase_encrypted(bytes: &[u8]) -> Result<bool> {
    Ok(age::Decryptor::new(bytes).context("reading age header")?.is_scrypt())
}

/// The keyring lives next to the vault: `vault.age` -> `identity.age`.
pub fn keyring_file(vault_path: &Path) -> std::path::PathBuf {
    vault_path.with_file_name("identity.age")
}

/// The post-quantum keyring (`identity.age`): the vault's hybrid ML-KEM-768 + X25519
/// identity plus any extra recipients the vault is also encrypted to (e.g. an offline
/// recovery key). It is itself age-encrypted with the vault passphrase, so a same-user
/// process without the passphrase can neither read the identity nor slip its own
/// recipient into the list: scrypt-encrypted files can only be produced by someone who
/// knows the passphrase.
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Keyring {
    pub version: u32,
    /// `AGE-SECRET-KEY-PQ-1...`
    identity: String,
    /// Extra `age1pq1...` recipients. The identity's own recipient is implied.
    #[serde(default)]
    pub recipients: Vec<String>,
}

impl Keyring {
    /// A keyring with a freshly generated identity and no extra recipients.
    pub fn generate() -> Self {
        let identity = age::pq::Identity::generate();
        Keyring {
            version: 1,
            identity: identity.to_string().expose_secret().to_string(),
            recipients: Vec::new(),
        }
    }

    fn identity(&self) -> Result<age::pq::Identity> {
        self.identity
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid post-quantum identity in keyring: {e}"))
    }

    /// The identity's own recipient followed by the extra recipients.
    fn recipients(&self) -> Result<Vec<age::pq::Recipient>> {
        let mut out = vec![self.identity()?.to_public()];
        for r in &self.recipients {
            out.push(parse_pq_recipient(r)?);
        }
        Ok(out)
    }

    /// Read and decrypt the keyring, or `None` if there is no keyring file.
    pub fn load(path: &Path, passphrase: &SecretString) -> Result<Option<Keyring>> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let decryptor = age::Decryptor::new(&bytes[..]).context("reading keyring header")?;
        if !decryptor.is_scrypt() {
            bail!("{} is not passphrase-encrypted; refusing to use it", path.display());
        }
        let identity = age::scrypt::Identity::new(clone_secret(passphrase));
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|e| anyhow::anyhow!("wrong passphrase or corrupt keyring: {e}"))?;
        let mut plaintext = Zeroizing::new(Vec::new());
        reader.read_to_end(&mut plaintext).context("decrypting keyring")?;
        let keyring: Keyring = serde_json::from_slice(&plaintext).context("parsing keyring")?;
        Ok(Some(keyring))
    }

    /// Encrypt with the passphrase and write atomically (0600).
    pub fn save(&self, path: &Path, passphrase: &SecretString) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(self).context("serializing keyring")?);
        let encryptor = age::Encryptor::with_user_passphrase(clone_secret(passphrase));
        let mut out = Vec::new();
        let mut writer = encryptor
            .wrap_output(&mut out)
            .context("initializing age encryptor")?;
        writer.write_all(&json).context("encrypting keyring")?;
        writer.finish().context("finalizing age stream")?;
        write_private_atomic(path, &out)
    }
}

/// Parse an `age1pq1...` hybrid post-quantum recipient. Classical (X25519/SSH)
/// recipients are rejected: mixing them in would make the vault quantum-vulnerable.
pub fn parse_pq_recipient(s: &str) -> Result<age::pq::Recipient> {
    s.trim().parse().map_err(|e| {
        anyhow::anyhow!("not a hybrid post-quantum age recipient (age1pq1...): {e}")
    })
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
