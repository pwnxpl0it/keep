//! Subcommand implementations.

use crate::audit::{self, AuditEntry};
use crate::client;
use crate::config::Paths;
use crate::protocol::{Request, Response, SecretMeta};
use crate::resolve::{GetOutcome, Resolver};
use crate::vault::{self, derive_env_name, Keyring, Secret, Vault};
use anyhow::{bail, Context, Result};
use std::io::{IsTerminal, Read, Write};

/// Load secret metadata for the passphrase-free commands (`list`, `agents`, `status`).
///
/// Prefers the cleartext public index — so no passphrase or daemon is needed. If the index
/// is missing (e.g. a vault created before indexing), it falls back to an authoritative
/// source (daemon or a one-time direct unlock), then caches the result as the index so the
/// next call is key-free. The result never contains values or allow-lists by construction.
fn load_metadata(paths: &Paths) -> Result<Vec<SecretMeta>> {
    let index_path = paths.index_file();
    if let Ok(index) = vault::read_public_index(&index_path) {
        return Ok(index.secrets);
    }
    // No usable index: rebuild it once from an authoritative source.
    let secrets = Resolver::new(paths)?.list()?;
    let index = vault::PublicIndex { version: 1, secrets: secrets.clone() };
    let _ = vault::write_public_index(&index_path, &index); // best-effort cache
    Ok(secrets)
}

/// Rewrite the public index from the authoritative vault. Called after every mutation.
fn sync_index(paths: &Paths, vault: &Vault) {
    let _ = vault::write_public_index(&paths.index_file(), &vault.public_index());
}

/// Rebuild the public index from the vault (recovery if it's missing or stale). Needs the
/// passphrase, since it reads the authoritative vault directly.
pub fn reindex(paths: &Paths) -> Result<()> {
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        bail!("no vault found — run `keep init` first");
    }
    let pass = vault::obtain_passphrase(false)?;
    let vault = Vault::load(&vault_path, &pass)?;
    vault::write_public_index(&paths.index_file(), &vault.public_index())?;
    println!("Rebuilt the public index ({} secrets) at {}", vault.secrets.len(), paths.index_file().display());
    Ok(())
}

/// Resolve the effective agent identity for a request.
pub fn agent_name(explicit: Option<String>) -> String {
    explicit
        .or_else(|| std::env::var("KEEP_AGENT").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cli".to_string())
}

pub fn init(paths: &Paths, pq: bool) -> Result<()> {
    paths.ensure_dirs()?;
    let vault_path = paths.vault_file();
    if vault_path.exists() {
        bail!("vault already exists at {}", vault_path.display());
    }
    let pass = vault::obtain_passphrase(true)?;
    let vault = Vault::new();
    if pq {
        let keyring = Keyring::generate();
        keyring.save(&vault::keyring_file(&vault_path), &pass)?;
        vault.save_pq(&vault_path, &keyring)?;
    } else {
        vault.save(&vault_path, &pass)?;
    }
    sync_index(paths, &vault);
    println!("Initialized empty vault at {}", vault_path.display());
    if pq {
        println!("Encrypted to a hybrid post-quantum (ML-KEM-768 + X25519) identity.");
    }
    Ok(())
}

/// Actions for `keep pq`.
#[derive(clap::Subcommand)]
pub enum PqAction {
    /// Re-encrypt an existing passphrase vault to a new hybrid post-quantum identity.
    Enable,
    /// Re-encrypt the vault to the passphrase only and delete the post-quantum keyring.
    Disable,
    /// List the extra recipients the vault is encrypted to.
    List,
    /// Also encrypt the vault to another hybrid post-quantum recipient (age1pq1...),
    /// e.g. an offline recovery key.
    Add { recipient: String },
    /// Stop encrypting the vault to a recipient.
    Rm { recipient: String },
}

/// `keep pq ...`: manage hybrid post-quantum recipient encryption. Every action unlocks
/// the vault with the passphrase and re-encrypts it, so it works the same whether or not
/// a daemon is running (the daemon reloads the vault when the file changes).
pub fn pq(paths: &Paths, action: PqAction) -> Result<()> {
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        bail!("no vault found — run `keep init` first");
    }
    let keyring_path = vault::keyring_file(&vault_path);
    let pass = vault::obtain_passphrase(false)?;
    let vault = Vault::load(&vault_path, &pass)?;
    let existing = Keyring::load(&keyring_path, &pass)?;
    let need = |k: Option<Keyring>| {
        k.ok_or_else(|| anyhow::anyhow!("post-quantum encryption is off — run `keep pq enable`"))
    };

    match action {
        PqAction::Enable => {
            if existing.is_some() {
                bail!("post-quantum encryption is already enabled");
            }
            let keyring = Keyring::generate();
            // Keyring first: if we stop between the two writes, the vault is still
            // passphrase-encrypted and opens fine; the next save switches it over.
            keyring.save(&keyring_path, &pass)?;
            vault.save_pq(&vault_path, &keyring)?;
            println!("Vault re-encrypted to a hybrid post-quantum (ML-KEM-768 + X25519) identity.");
        }
        PqAction::Disable => {
            need(existing)?;
            // Vault first, so it never depends on a keyring that is already gone.
            vault.save_passphrase(&vault_path, &pass)?;
            std::fs::remove_file(&keyring_path)
                .with_context(|| format!("removing {}", keyring_path.display()))?;
            println!("Vault re-encrypted to the passphrase only; post-quantum keyring removed.");
        }
        PqAction::List => {
            let keyring = need(existing)?;
            if keyring.recipients.is_empty() {
                println!("(no extra recipients — only this vault's own identity)");
            }
            for r in &keyring.recipients {
                println!("{r}");
            }
        }
        PqAction::Add { recipient } => {
            let mut keyring = need(existing)?;
            let r = vault::parse_pq_recipient(&recipient)?.to_string();
            if keyring.recipients.contains(&r) {
                bail!("recipient already present");
            }
            keyring.recipients.push(r);
            keyring.save(&keyring_path, &pass)?;
            vault.save_pq(&vault_path, &keyring)?;
            println!("Added recipient; vault re-encrypted.");
        }
        PqAction::Rm { recipient } => {
            let mut keyring = need(existing)?;
            let before = keyring.recipients.len();
            let target = recipient.trim().to_string();
            keyring.recipients.retain(|r| *r != target);
            if keyring.recipients.len() == before {
                bail!("recipient not found");
            }
            // Vault first: dropping the recipient from the keyring before the vault is
            // re-encrypted would leave nothing recording that it can still decrypt.
            vault.save_pq(&vault_path, &keyring)?;
            keyring.save(&keyring_path, &pass)?;
            println!(
                "Removed recipient; vault re-encrypted. Copies of the vault made before now \
                 can still be decrypted by that key."
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn add(
    paths: &Paths,
    name: String,
    env: Option<String>,
    hosts: Vec<String>,
    allow: Vec<String>,
    desc: Option<String>,
) -> Result<()> {
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        bail!("no vault found — run `keep init` first");
    }
    let pass = vault::obtain_passphrase(false)?;
    let mut vault = Vault::load(&vault_path, &pass)?;

    let value = read_secret_value()?;
    if value.is_empty() {
        bail!("empty secret value");
    }

    let now = chrono::Utc::now().to_rfc3339();
    let allowed_agents = if allow.is_empty() {
        vec!["*".to_string()]
    } else {
        allow
    };
    let created = vault.secrets.get(&name).and_then(|s| s.created.clone());
    let existed = vault.secrets.contains_key(&name);
    vault.secrets.insert(
        name.clone(),
        Secret {
            value,
            env,
            allowed_agents,
            hosts,
            description: desc,
            created: Some(created.unwrap_or_else(|| now.clone())),
            updated: Some(now),
        },
    );
    vault.save(&vault_path, &pass)?;
    sync_index(paths, &vault);
    let _ = audit::append(
        &paths.audit_file(),
        &AuditEntry::new("cli", if existed { "update" } else { "add" }, "ok").secret(&name),
    );
    println!("{} secret '{}'", if existed { "Updated" } else { "Added" }, name);
    Ok(())
}

/// Read a secret value from stdin (if piped) or a no-echo prompt.
fn read_secret_value() -> Result<String> {
    if std::io::stdin().is_terminal() {
        let v = rpassword::prompt_password("Secret value: ").context("reading secret value")?;
        Ok(v)
    } else {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).context("reading secret from stdin")?;
        // Trim a single trailing newline but preserve interior content.
        Ok(buf.strip_suffix('\n').map(|s| s.to_string()).unwrap_or(buf))
    }
}

pub fn get(paths: &Paths, name: String, agent: Option<String>) -> Result<()> {
    let agent = agent_name(agent);
    let resolver = Resolver::new(paths)?;
    match resolver.get(&name, &agent)? {
        GetOutcome::Value { value, .. } => {
            if std::io::stdout().is_terminal() {
                eprintln!("keep: warning — printing a secret to a terminal; prefer `keep exec`.");
            }
            let mut out = std::io::stdout();
            out.write_all(value.as_bytes())?;
            // No trailing newline when piped keeps the value exact; add one for TTY.
            if std::io::stdout().is_terminal() {
                out.write_all(b"\n")?;
            }
            out.flush()?;
            Ok(())
        }
        GetOutcome::Denied(reason) => bail!("access denied: {reason}"),
        GetOutcome::NotFound => bail!("secret '{name}' not found"),
    }
}

pub fn list(paths: &Paths) -> Result<()> {
    let secrets = load_metadata(paths)?;
    if secrets.is_empty() {
        println!("(no secrets)");
        return Ok(());
    }
    println!("{:<20} {:<20} {}", "NAME", "ENV", "HOSTS");
    for s in secrets {
        let env = s.env.clone().unwrap_or_else(|| derive_env_name(&s.name));
        let hosts = if s.hosts.is_empty() { "—".to_string() } else { s.hosts.join(",") };
        println!("{:<20} {:<20} {}", s.name, env, hosts);
    }
    println!("\n(allow-lists are policy; view them with `keep acl`)");
    Ok(())
}

/// Show each secret's allow-list. This is **policy the user manages**, not information
/// agents may read — so it always unlocks the vault directly with the passphrase and never
/// goes through the daemon socket. An autonomous agent has no passphrase, so it cannot run
/// this (the prompt fails with no tty), while `keep list` stays passphrase-free.
pub fn acl(paths: &Paths) -> Result<()> {
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        bail!("no vault found — run `keep init` first");
    }
    let pass = vault::obtain_passphrase(false)?;
    let vault = Vault::load(&vault_path, &pass)?;
    if vault.secrets.is_empty() {
        println!("(no secrets)");
        return Ok(());
    }
    let mut names: Vec<&String> = vault.secrets.keys().collect();
    names.sort();
    println!("{:<20} {}", "NAME", "ALLOWED AGENTS");
    for name in names {
        let s = &vault.secrets[name];
        let scope = if s.allowed_agents.is_empty() || s.allowed_agents.iter().any(|a| a == "*") {
            "* (any agent)".to_string()
        } else {
            s.allowed_agents.join(", ")
        };
        println!("{name:<20} {scope}");
    }
    Ok(())
}

pub fn rm(paths: &Paths, name: String) -> Result<()> {
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        bail!("no vault found — run `keep init` first");
    }
    let pass = vault::obtain_passphrase(false)?;
    let mut vault = Vault::load(&vault_path, &pass)?;
    if vault.secrets.remove(&name).is_none() {
        bail!("secret '{name}' not found");
    }
    vault.save(&vault_path, &pass)?;
    sync_index(paths, &vault);
    let _ = audit::append(&paths.audit_file(), &AuditEntry::new("cli", "rm", "ok").secret(&name));
    println!("Removed '{name}'");
    Ok(())
}

pub fn exec(
    paths: &Paths,
    agent: Option<String>,
    scope: Vec<String>,
    cmd: Vec<String>,
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    if cmd.is_empty() {
        bail!("no command given; usage: keep exec --scope NAME -- CMD [ARGS...]");
    }
    if scope.is_empty() {
        bail!("specify which secrets to inject with --scope NAME[,NAME...]");
    }
    let agent = agent_name(agent);
    let resolver = Resolver::new(paths)?;

    let mut command = std::process::Command::new(&cmd[0]);
    command.args(&cmd[1..]);
    for name in &scope {
        let (value, env, _hosts) = resolver.require(name, &agent)?;
        let var = env.unwrap_or_else(|| derive_env_name(name));
        command.env(var, value);
    }
    // execvp: replaces this process image, so no plaintext copies linger here.
    let err = command.exec();
    Err(err).with_context(|| format!("failed to exec '{}'", cmd[0]))
}

pub fn env(paths: &Paths, names: Vec<String>, agent: Option<String>) -> Result<()> {
    if names.is_empty() {
        bail!("specify one or more secret names");
    }
    let agent = agent_name(agent);
    let resolver = Resolver::new(paths)?;
    eprintln!("keep: note — `eval \"$(keep env ...)\"` loads secrets into your whole shell; prefer `keep exec` for agents.");
    let mut out = String::new();
    for name in &names {
        let (value, env, _hosts) = resolver.require(name, &agent)?;
        let var = env.unwrap_or_else(|| derive_env_name(name));
        out.push_str(&format!("export {}='{}'\n", var, shell_single_quote(&value)));
    }
    print!("{out}");
    Ok(())
}

/// Escape a value for safe inclusion inside single quotes in POSIX shells.
fn shell_single_quote(s: &str) -> String {
    s.replace('\'', "'\\''")
}

pub fn git_credential(paths: &Paths, action: String) -> Result<()> {
    match action.as_str() {
        "get" => {}
        "store" | "erase" => return Ok(()), // keep does not accept writes from git
        other => bail!("unknown git-credential action '{other}'"),
    }
    // Parse git's key=value lines from stdin.
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let mut host = None;
    let mut protocol = None;
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "host" => host = Some(v.to_string()),
                "protocol" => protocol = Some(v.to_string()),
                _ => {}
            }
        }
    }
    let Some(host) = host else {
        return Ok(()); // nothing to match; let git try other helpers
    };
    // Only serve credentials for the documented HTTPS transport. Git keys a credential by
    // protocol *and* host; answering an `http://` (or any non-TLS) request with an https
    // token would let a long-lived secret be sent as cleartext HTTP Basic auth. Decline
    // anything that isn't https so git silently falls back to its other helpers.
    if protocol.as_deref() != Some("https") {
        return Ok(());
    }

    let resolver = Resolver::new(paths)?;
    let secrets = resolver.list()?;
    // Match a secret whose hosts list contains the host, else one named == host.
    let name = secrets
        .iter()
        .find(|m| m.hosts.iter().any(|h| h == &host))
        .map(|m| m.name.clone())
        .or_else(|| secrets.iter().find(|m| m.name == host).map(|m| m.name.clone()));
    let Some(name) = name else {
        return Ok(()); // no match; git falls back
    };

    match resolver.get(&name, "git")? {
        GetOutcome::Value { value, .. } => {
            let mut out = std::io::stdout();
            writeln!(out, "username=x-access-token")?;
            writeln!(out, "password={value}")?;
            out.flush()?;
        }
        _ => {} // denied/not found: stay silent, git falls back
    }
    Ok(())
}

/// Render a template file, filling `{{$name}}` / `{{$ENV_NAME}}` placeholders from
/// the vault. Secrets are supplied to spark's in-memory renderer; the clipboard
/// output target is compiled out. Writes to `--out` (0600) or stdout.
pub fn render(
    paths: &Paths,
    template: std::path::PathBuf,
    scope: Vec<String>,
    agent: Option<String>,
    out: Option<std::path::PathBuf>,
    _stdout: bool,
) -> Result<()> {
    if scope.is_empty() {
        bail!("specify which secrets the template needs with --scope NAME[,NAME...]");
    }
    let agent = agent_name(agent);
    let resolver = Resolver::new(paths)?;

    let raw = std::fs::read_to_string(&template)
        .with_context(|| format!("reading template {}", template.display()))?;

    let mut ctx = spark::Context::new()
        .non_interactive()
        .on_missing(spark::MissingPolicy::Error);
    for name in &scope {
        let (value, env, _hosts) = resolver.require(name, &agent)?;
        let var = env.unwrap_or_else(|| derive_env_name(name));
        ctx = ctx.with_var(name, value.clone()).with_var(var, value);
    }

    let tmpl = spark::Template {
        info: None,
        options: None,
        files: Some(vec![spark::File::create("keep-render", raw)]),
    };
    let rendered = tmpl
        .render(&ctx)
        .map_err(|e| anyhow::anyhow!("render failed (unknown placeholder or template error): {e}"))?;
    let content = rendered
        .into_iter()
        .next()
        .map(|f| f.content)
        .unwrap_or_default();

    match out {
        Some(path) => {
            vault::write_private_atomic(&path, content.as_bytes())?;
            let _ = audit::append(
                &paths.audit_file(),
                &AuditEntry::new(&agent, "render", "ok").detail(path.display().to_string()),
            );
            eprintln!("keep: wrote rendered output to {} (0600)", path.display());
        }
        None => {
            print!("{content}");
            std::io::stdout().flush().ok();
        }
    }
    Ok(())
}

const MARK_START: &str = "<!-- keep:managed:start -->";
const MARK_END: &str = "<!-- keep:managed:end -->";

/// Default, embedded spark template for the agent instruction block. Overridable
/// with `--template`. Placeholders: title, secrets, agent. `secrets` holds a pointer to
/// `keep list` unless `--list-secrets` asks for the name table (see [`agents`]).
const DEFAULT_AGENTS_TEMPLATE: &str = r#"## {{$title}}

Credentials live in a local **keep** vault. The values never need to enter your
context — and must not. To run a command that needs a credential, inject it into the
child process instead of reading it:

```sh
keep exec --scope <name> -- <command>
```

For a tool that reads a credential from a config file, render the file from a template:

```sh
keep render <template> --scope <name> --out <path>
```

**Rules**
- Use `keep exec` or `keep render`. Never run `keep get` — it prints the secret into your context.
- Never echo, log, print, or commit a secret, and never paste one into a message or a file.
- For git over HTTPS, auth is handled by keep's credential helper — just run `git` normally.

**Finding credentials**

{{$secrets}}

You are agent `{{$agent}}` (set it via the `KEEP_AGENT` environment variable). You can only
read secrets scoped to you; requests for anything else are denied and recorded in the audit log.
"#;

/// Generate or update the managed instruction block in CLAUDE.md/AGENTS.md.
pub fn agents(
    paths: &Paths,
    out: Option<std::path::PathBuf>,
    stdout: bool,
    template: Option<std::path::PathBuf>,
    agent: Option<String>,
    list_secrets: bool,
) -> Result<()> {
    let agent = agent_name(agent);

    // By default the block names no secrets: it is meant for CLAUDE.md/AGENTS.md, which
    // are usually committed, and the names and hosts are an inventory of the vault. The
    // agent looks them up at runtime with `keep list` instead (passphrase-free, no values).
    let secrets_md = if !list_secrets {
        "Run `keep list` to see the credentials in the vault (names and env vars only, never \
         values), then pass a name from it to `--scope`. Names are not written here, so this \
         file is safe to commit."
            .to_string()
    } else {
        names_table(&load_metadata(paths)?)
    };

    let tmpl_str = match &template {
        Some(p) => std::fs::read_to_string(p)
            .with_context(|| format!("reading template {}", p.display()))?,
        None => DEFAULT_AGENTS_TEMPLATE.to_string(),
    };

    let ctx = spark::Context::new()
        .non_interactive()
        .with_var("title", "Credentials — use `keep`")
        .with_var("agent", agent.clone())
        .with_var("secrets", secrets_md);
    let tmpl = spark::Template {
        info: None,
        options: None,
        files: Some(vec![spark::File::create("agents", tmpl_str)]),
    };
    let rendered = tmpl
        .render(&ctx)
        .map_err(|e| anyhow::anyhow!("rendering agent block failed: {e}"))?
        .into_iter()
        .next()
        .map(|f| f.content)
        .unwrap_or_default();

    let date = chrono::Utc::now().format("%Y-%m-%d");
    let block = format!(
        "{MARK_START}\n<!-- Generated by `keep agents` on {date}. Edit the template, not this block. -->\n{}\n{MARK_END}",
        rendered.trim_end()
    );

    let to_file = out.as_ref().filter(|_| !stdout);
    match to_file {
        Some(path) => {
            let existing = std::fs::read_to_string(path).ok();
            let merged = splice_managed(existing, &block)
                .with_context(|| format!("updating {}", path.display()))?;
            write_atomic(path, merged.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
            eprintln!("keep: updated the managed block in {}", path.display());
            if list_secrets && git_would_commit(path) {
                eprintln!(
                    "keep: warning: {} is not git-ignored, and this block lists your secret \
                     names and hosts. Committing it publishes the vault's inventory. Use a \
                     local-only file such as CLAUDE.local.md, or add it to .gitignore.",
                    path.display()
                );
            }
        }
        None => {
            println!("{block}");
        }
    }
    Ok(())
}

/// The opt-in (`--list-secrets`) table of secret names, env vars and hosts.
fn names_table(metas: &[SecretMeta]) -> String {
    if metas.is_empty() {
        return "_No secrets stored yet. Add one with `keep add <name>`._".to_string();
    }
    // No scope/allow-list column: agents must not learn which `--as` names are
    // permitted, or they could impersonate them. Policy is the user's, via `keep acl`.
    let mut t = String::from(
        "Names and env vars only; values stay encrypted in the vault:\n\n\
         | secret | env var | hosts |\n|---|---|---|\n",
    );
    for m in metas {
        let env = m.env.clone().unwrap_or_else(|| derive_env_name(&m.name));
        let hosts = if m.hosts.is_empty() { "—".to_string() } else { m.hosts.join(", ") };
        t.push_str(&format!("| `{}` | `{}` | {} |\n", m.name, env, hosts));
    }
    t
}

/// True when `path` sits in a git work tree and git would not ignore it (it is tracked,
/// or untracked and not matched by `.gitignore`), i.e. it could be committed. Any failure
/// (no git, not a repo) answers false: this only drives a warning.
fn git_would_commit(path: &std::path::Path) -> bool {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let Some(file) = path.file_name() else { return false };
    // `check-ignore` exits 0 if ignored, 1 if not, 128 outside a repo. Tracked files are
    // never reported as ignored, so they answer 1 too.
    std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["check-ignore", "-q", "--"])
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|st| st.code() == Some(1))
        .unwrap_or(false)
}

/// Insert `block` into `existing` between the managed markers: replace the region if a
/// well-formed marker pair is present, append it when neither marker is present, or create
/// a fresh document when there is no file.
///
/// If the markers are malformed — only one of the pair, more than one start, or the end
/// before the start — this errors instead of appending. Appending in that case would leave
/// a second, unbalanced block in the file, so re-runs would keep piling up blocks; refusing
/// lets the user fix the markers by hand once rather than silently corrupting the region.
fn splice_managed(existing: Option<String>, block: &str) -> Result<String> {
    let text = match existing {
        Some(t) => t,
        None => return Ok(format!("{block}\n")),
    };

    let starts = text.matches(MARK_START).count();
    let ends = text.matches(MARK_END).count();
    match (starts, ends) {
        (0, 0) => {
            let sep = if text.ends_with('\n') { "\n" } else { "\n\n" };
            Ok(format!("{text}{sep}{block}\n"))
        }
        (1, 1) => {
            let s = text.find(MARK_START).unwrap();
            let e = text.find(MARK_END).unwrap();
            if e < s {
                bail!(
                    "managed markers are out of order ({MARK_END} appears before {MARK_START}); \
                     fix them by hand, or remove both to regenerate the block"
                );
            }
            let end = e + MARK_END.len();
            Ok(format!("{}{}{}", &text[..s], block, &text[end..]))
        }
        _ => bail!(
            "found {starts} `{MARK_START}` and {ends} `{MARK_END}` marker(s); expected a single \
             matched pair. Fix the markers by hand, or remove them to regenerate the block"
        ),
    }
}

/// Write `bytes` to `path` atomically: write a sibling temp file, fsync, then rename over
/// the target. A crash or full disk can never leave a half-written (truncated) document —
/// the old file stays intact until the rename swaps the complete one in. Unlike the vault
/// writer this keeps normal (umask) permissions, since these are user-readable docs like
/// `CLAUDE.md`/`AGENTS.md`, often checked into git — and preserves the target's existing
/// mode when it already exists.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(d) = dir {
        std::fs::create_dir_all(d).ok();
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".keep-tmp");
    let tmp = path.with_file_name(name);

    {
        let mut f = std::fs::File::create(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        f.write_all(bytes).context("writing temp file")?;
        f.sync_all().ok();
    }
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(meta.permissions().mode()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming into {}", path.display()));
    }
    Ok(())
}

pub fn audit_view(paths: &Paths, tail: Option<usize>) -> Result<()> {
    let path = paths.audit_file();
    if !path.exists() {
        println!("(no audit log yet)");
        return Ok(());
    }
    let content = std::fs::read_to_string(&path)?;
    let lines: Vec<&str> = content.lines().collect();
    let start = tail.map(|n| lines.len().saturating_sub(n)).unwrap_or(0);
    for line in &lines[start..] {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => {
                let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("-").to_string();
                let pid = v.get("pid").and_then(|x| x.as_i64()).map(|p| p.to_string()).unwrap_or("-".into());
                println!(
                    "{}  {:<10} pid={:<7} {:<8} {:<16} {}",
                    g("ts"),
                    g("agent"),
                    pid,
                    g("action"),
                    g("secret"),
                    g("result"),
                );
            }
            Err(_) => println!("{line}"),
        }
    }
    Ok(())
}

pub fn lock(paths: &Paths) -> Result<()> {
    match client::query(&paths.socket_file(), &Request::Lock).ok().flatten() {
        Some(Response::Ok) => {
            println!("Vault locked (daemon in-memory vault dropped).");
            Ok(())
        }
        None => {
            println!("No daemon running; nothing to lock.");
            Ok(())
        }
        other => bail!("unexpected daemon response: {other:?}"),
    }
}

pub fn unlock(paths: &Paths) -> Result<()> {
    use age::secrecy::ExposeSecret;
    // Require a running daemon — unlock only makes sense against one.
    match client::query(&paths.socket_file(), &Request::Ping).ok().flatten() {
        Some(Response::Pong) => {}
        _ => bail!("no daemon running — start it with `keep daemon`"),
    }
    let pass = vault::obtain_passphrase(false)?;
    let req = Request::Unlock { passphrase: pass.expose_secret().to_string() };
    match client::query(&paths.socket_file(), &req)? {
        Some(Response::Ok) => {
            println!("Vault unlocked.");
            Ok(())
        }
        Some(Response::Error { message }) => bail!("unlock failed: {message}"),
        other => bail!("unexpected daemon response: {other:?}"),
    }
}

/// Report how the vault file is encrypted, from its age header alone (no passphrase).
fn print_encryption(vault_path: &std::path::Path) {
    let mode = match std::fs::read(vault_path).ok().map(|b| vault::is_passphrase_encrypted(&b)) {
        Some(Ok(true)) => "passphrase (scrypt)",
        Some(Ok(false)) => "hybrid post-quantum (ML-KEM-768 + X25519)",
        _ => "unknown",
    };
    println!("encryption: {mode}");
}

pub fn status(paths: &Paths) -> Result<()> {
    match client::query(&paths.socket_file(), &Request::Status).ok().flatten() {
        Some(Response::Status { unlocked, count }) => {
            println!(
                "daemon: running\nstate:  {}\nsecrets: {}",
                if unlocked { "unlocked" } else { "locked" },
                count
            );
            print_encryption(&paths.vault_file());
            Ok(())
        }
        None => {
            let v = paths.vault_file();
            if !v.exists() {
                println!("daemon: not running\nvault:  absent (run `keep init`)");
                return Ok(());
            }
            // Report the count from the public index — no passphrase needed.
            match vault::read_public_index(&paths.index_file()) {
                Ok(index) => println!(
                    "daemon: not running\nvault:  present (locked)\nsecrets: {} (from public index)",
                    index.secrets.len()
                ),
                Err(_) => println!("daemon: not running\nvault:  present (locked)"),
            }
            print_encryption(&v);
            Ok(())
        }
        other => bail!("unexpected daemon response: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: &str = "<!-- keep:managed:start -->\nhi\n<!-- keep:managed:end -->";

    #[test]
    fn no_file_creates_fresh() {
        let out = splice_managed(None, BLOCK).unwrap();
        assert_eq!(out, format!("{BLOCK}\n"));
    }

    #[test]
    fn no_markers_appends_and_keeps_content() {
        let out = splice_managed(Some("# Doc\n".into()), BLOCK).unwrap();
        assert!(out.starts_with("# Doc\n"));
        assert_eq!(out.matches(MARK_START).count(), 1);
    }

    #[test]
    fn matched_pair_replaces_in_place() {
        let existing = format!("before\n{BLOCK}\nafter\n");
        let new = "<!-- keep:managed:start -->\nNEW\n<!-- keep:managed:end -->";
        let out = splice_managed(Some(existing), new).unwrap();
        assert!(out.contains("before\n") && out.contains("\nafter\n"));
        assert!(out.contains("NEW") && !out.contains("hi"));
        assert_eq!(out.matches(MARK_START).count(), 1);
    }

    #[test]
    fn lone_start_marker_errors() {
        let out = splice_managed(Some("x\n<!-- keep:managed:start -->\n".into()), BLOCK);
        assert!(out.is_err(), "unbalanced markers should error, not append");
    }

    #[test]
    fn lone_end_marker_errors() {
        assert!(splice_managed(Some("<!-- keep:managed:end -->\n".into()), BLOCK).is_err());
    }

    #[test]
    fn duplicate_start_markers_error() {
        let existing = format!("{BLOCK}\n{BLOCK}\n");
        assert!(splice_managed(Some(existing), BLOCK).is_err());
    }

    #[test]
    fn reversed_markers_error() {
        let existing = "<!-- keep:managed:end -->\nmiddle\n<!-- keep:managed:start -->\n";
        assert!(splice_managed(Some(existing.into()), BLOCK).is_err());
    }
}
