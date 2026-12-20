//! End-to-end tests driving the compiled `keep` binary in direct (no-daemon) mode.

use std::io::Write;
use std::process::{Command, Stdio};

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_keep"));
        c.env("KEEP_HOME", self.dir.path())
            .env("KEEP_PASSPHRASE", "test-pass-123")
            .env_remove("GITHUB_TOKEN");
        c
    }

    /// Run with optional stdin; return (success, stdout, stderr).
    fn run(&self, args: &[&str], stdin: Option<&str>) -> (bool, String, String) {
        let mut cmd = self.cmd();
        cmd.args(args);
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(s) = stdin {
            child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }
}

/// Kills the daemon child on drop so a panicking test never leaks it.
struct DaemonGuard(std::process::Child);
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run with NO passphrase available and no tty, to prove a command needs neither.
fn run_no_passphrase(env: &Env, args: &[&str]) -> (bool, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keep"));
    cmd.env("KEEP_HOME", env.dir.path())
        .env_remove("KEEP_PASSPHRASE")
        .env_remove("GITHUB_TOKEN")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn init_with_github(env: &Env) {
    assert!(env.run(&["init"], None).0, "init failed");
    let (ok, _, err) = env.run(
        &["add", "github", "--env", "GITHUB_TOKEN", "--host", "github.com", "--allow", "claude,git"],
        Some("ghp_TESTVALUE"),
    );
    assert!(ok, "add failed: {err}");
}

#[test]
fn daemon_lock_unlock_cycle() {
    let env = Env::new();
    init_with_github(&env);

    let child = env
        .cmd()
        .args(["daemon", "--ttl", "300"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = DaemonGuard(child);

    // Wait until the daemon is listening ("daemon: running", not "not running").
    let mut up = false;
    for _ in 0..50 {
        if env.run(&["status"], None).1.contains("daemon: running") {
            up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(up, "daemon did not start");
    assert!(env.run(&["status"], None).1.contains("unlocked"), "should start unlocked");

    // Lock it.
    assert!(env.run(&["lock"], None).0);
    assert!(!env.run(&["status"], None).1.contains("unlocked"), "should be locked");

    // Wrong passphrase is rejected and leaves it locked.
    let bad = Command::new(env!("CARGO_BIN_EXE_keep"))
        .env("KEEP_HOME", env.dir.path())
        .env("KEEP_PASSPHRASE", "WRONG")
        .arg("unlock")
        .output()
        .unwrap();
    assert!(!bad.status.success(), "wrong passphrase must not unlock");
    assert!(!env.run(&["status"], None).1.contains("unlocked"), "still locked after bad attempt");

    // Correct passphrase re-unlocks without a restart.
    let (ok, _, err) = env.run(&["unlock"], None);
    assert!(ok, "unlock failed: {err}");
    assert!(env.run(&["status"], None).1.contains("unlocked"), "should be unlocked again");

    // And reads work again through the same daemon.
    let (gok, gout, _) = env.run(&["get", "github", "--as", "claude"], None);
    assert!(gok);
    assert_eq!(gout, "ghp_TESTVALUE");
}

#[test]
fn init_add_get_roundtrip_exact_value() {
    let env = Env::new();
    init_with_github(&env);
    let (ok, out, _) = env.run(&["get", "github", "--as", "claude"], None);
    assert!(ok);
    // Piped output must be the exact value with no trailing newline.
    assert_eq!(out, "ghp_TESTVALUE");
}

#[test]
fn list_never_prints_value() {
    let env = Env::new();
    init_with_github(&env);
    let (ok, out, _) = env.run(&["list"], None);
    assert!(ok);
    assert!(out.contains("github"));
    assert!(!out.contains("ghp_TESTVALUE"), "list leaked the secret value");
}

/// Add a secret whose allow-list contains a distinctive sentinel, so we can assert the
/// allow-list never appears in agent-facing output but does appear in `keep acl`.
fn add_sentinel(env: &Env) {
    let (ok, _, err) = env.run(
        &["add", "db", "--env", "DB_URL", "--allow", "zz-sentinel-agent"],
        Some("postgres://x"),
    );
    assert!(ok, "add sentinel failed: {err}");
}

#[test]
fn metadata_commands_need_no_passphrase() {
    let env = Env::new();
    init_with_github(&env); // init + add write the public index

    // With no passphrase and no tty, metadata commands still work (index-backed).
    let (ok, out, err) = run_no_passphrase(&env, &["list"]);
    assert!(ok, "list needed the passphrase: {err}");
    assert!(out.contains("github"));

    let (ok, out, err) = run_no_passphrase(&env, &["status"]);
    assert!(ok, "status needed the passphrase: {err}");
    assert!(out.contains("secrets: 1"), "status should report the count from the index: {out}");

    let doc = env.dir.path().join("AGENTS.md");
    let (ok, _, err) =
        run_no_passphrase(
            &env,
            &["agents", "--out", doc.to_str().unwrap(), "--as", "claude", "--list-secrets"],
        );
    assert!(ok, "agents needed the passphrase: {err}");
    assert!(std::fs::read_to_string(&doc).unwrap().contains("GITHUB_TOKEN"));

    // A value-reading command still requires the key.
    let (ok, _, _) = run_no_passphrase(&env, &["get", "github", "--as", "claude"]);
    assert!(!ok, "get must still require the passphrase");
}

#[test]
fn index_excludes_values_and_allow_lists() {
    let env = Env::new();
    init_with_github(&env); // value ghp_TESTVALUE, allow claude,git
    let idx = std::fs::read_to_string(env.dir.path().join("data").join("vault.index.json")).unwrap();
    assert!(idx.contains("github") && idx.contains("GITHUB_TOKEN"), "descriptors missing");
    assert!(!idx.contains("ghp_TESTVALUE"), "index leaked the value");
    // 'claude' is an allowed agent and appears nowhere in the descriptors.
    assert!(!idx.contains("claude"), "index leaked the allow-list");
}

#[test]
fn reindex_rebuilds_a_missing_index() {
    let env = Env::new();
    init_with_github(&env);
    let idx = env.dir.path().join("data").join("vault.index.json");
    std::fs::remove_file(&idx).unwrap();

    // Without the index AND without the key, metadata can't be rebuilt.
    assert!(!run_no_passphrase(&env, &["list"]).0, "list without index or key should fail");

    // reindex (with the passphrase) rebuilds it, and list is key-free again.
    assert!(env.run(&["reindex"], None).0, "reindex failed");
    assert!(idx.exists());
    let (ok, out, _) = run_no_passphrase(&env, &["list"]);
    assert!(ok && out.contains("github"));
}

#[test]
fn list_hides_the_allow_list() {
    let env = Env::new();
    init_with_github(&env);
    add_sentinel(&env);
    let (ok, out, _) = env.run(&["list"], None);
    assert!(ok);
    // Names and env are shown...
    assert!(out.contains("github") && out.contains("db"));
    // ...but the allow-list must never be: it's an impersonation recipe.
    assert!(!out.contains("zz-sentinel-agent"), "list leaked the allow-list");
}

#[test]
fn agents_block_hides_the_allow_list() {
    let env = Env::new();
    init_with_github(&env);
    add_sentinel(&env);
    let doc = env.dir.path().join("AGENTS.md");
    let (ok, _, err) = env.run(
        &["agents", "--out", doc.to_str().unwrap(), "--as", "claude", "--list-secrets"],
        None,
    );
    assert!(ok, "agents failed: {err}");
    let body = std::fs::read_to_string(&doc).unwrap();
    assert!(body.contains("DB_URL"), "metadata should be listed with --list-secrets");
    assert!(!body.contains("zz-sentinel-agent"), "agents block leaked the allow-list");
    assert!(!body.to_lowercase().contains("| scope |"), "scope column should be gone");
}

#[test]
fn acl_shows_the_allow_list_with_the_passphrase() {
    let env = Env::new();
    init_with_github(&env);
    add_sentinel(&env);
    let (ok, out, err) = env.run(&["acl"], None);
    assert!(ok, "acl failed: {err}");
    // The user, who holds the passphrase, sees the policy here and nowhere else.
    assert!(out.contains("zz-sentinel-agent"), "acl should show the allow-list");
    assert!(out.contains("db") && out.contains("github"));
}

#[test]
fn acl_requires_the_key() {
    let env = Env::new();
    init_with_github(&env);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keep"));
    cmd.env("KEEP_HOME", env.dir.path())
        .env("KEEP_PASSPHRASE", "WRONG")
        .args(["acl"]);
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "acl must require the correct passphrase");
}

#[test]
fn scoping_denies_unlisted_agent() {
    let env = Env::new();
    init_with_github(&env);
    let (ok, _, err) = env.run(&["get", "github", "--as", "intruder"], None);
    assert!(!ok);
    assert!(err.contains("denied"), "expected denial, got: {err}");
}

#[test]
fn exec_injects_env_into_child() {
    let env = Env::new();
    init_with_github(&env);
    let (ok, out, err) = env.run(
        &["exec", "--as", "claude", "--scope", "github", "--", "printenv", "GITHUB_TOKEN"],
        None,
    );
    assert!(ok, "exec failed: {err}");
    assert_eq!(out.trim(), "ghp_TESTVALUE");
}

#[test]
fn wrong_passphrase_fails() {
    let env = Env::new();
    init_with_github(&env);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keep"));
    cmd.env("KEEP_HOME", env.dir.path())
        .env("KEEP_PASSPHRASE", "WRONG")
        .args(["get", "github", "--as", "claude"]);
    let out = cmd.output().unwrap();
    assert!(!out.status.success(), "wrong passphrase should fail");
}

#[test]
fn rm_removes_secret() {
    let env = Env::new();
    init_with_github(&env);
    assert!(env.run(&["rm", "github"], None).0);
    let (ok, _, _) = env.run(&["get", "github", "--as", "claude"], None);
    assert!(!ok, "get should fail after rm");
}

#[test]
fn render_fills_from_vault_and_fails_on_missing() {
    let env = Env::new();
    init_with_github(&env);
    let tmpl = env.dir.path().join("t.tmpl");
    std::fs::write(&tmpl, "token={{$github}}\n").unwrap();
    let (ok, out, err) = env.run(
        &["render", tmpl.to_str().unwrap(), "--scope", "github", "--as", "claude"],
        None,
    );
    assert!(ok, "render failed: {err}");
    assert_eq!(out, "token=ghp_TESTVALUE\n");

    std::fs::write(&tmpl, "x={{$nope}}\n").unwrap();
    let (ok2, _, _) = env.run(
        &["render", tmpl.to_str().unwrap(), "--scope", "github", "--as", "claude"],
        None,
    );
    assert!(!ok2, "render should fail on unknown placeholder");
}

#[test]
fn agents_block_is_generated_and_idempotent() {
    let env = Env::new();
    init_with_github(&env);
    let doc = env.dir.path().join("AGENTS.md");
    std::fs::write(&doc, "# My project\n\nSome existing notes.\n").unwrap();

    let (ok, _, err) = env.run(&["agents", "--out", doc.to_str().unwrap(), "--as", "claude"], None);
    assert!(ok, "agents failed: {err}");
    let body = std::fs::read_to_string(&doc).unwrap();

    // Preserves existing content, adds a marked block with usage + metadata, no values.
    assert!(body.contains("# My project"), "existing content lost");
    assert!(body.contains("<!-- keep:managed:start -->"));
    assert!(body.contains("<!-- keep:managed:end -->"));
    assert!(body.contains("keep exec"), "missing the golden-rule guidance");
    assert!(body.contains("keep list"), "missing the runtime-discovery pointer");
    assert!(body.contains("agent `claude`"));
    assert!(!body.contains("ghp_TESTVALUE"), "agents block leaked a secret value");

    // Re-running replaces the region in place (exactly one marker pair).
    env.run(&["agents", "--out", doc.to_str().unwrap(), "--as", "claude"], None);
    let body2 = std::fs::read_to_string(&doc).unwrap();
    assert_eq!(body2.matches("<!-- keep:managed:start -->").count(), 1, "block duplicated on re-run");
    assert!(body2.contains("# My project"));
}

#[test]
fn agents_preserves_file_mode_and_leaves_no_temp() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    init_with_github(&env);
    let doc = env.dir.path().join("AGENTS.md");
    std::fs::write(&doc, "# Doc\n").unwrap();
    std::fs::set_permissions(&doc, std::fs::Permissions::from_mode(0o644)).unwrap();

    let (ok, _, err) = env.run(&["agents", "--out", doc.to_str().unwrap(), "--as", "claude"], None);
    assert!(ok, "agents failed: {err}");

    // The managed write keeps the document's normal (0644) mode — not the vault's 0600.
    let mode = std::fs::metadata(&doc).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "agents changed the document's permissions to {mode:o}");

    // The atomic temp file must not be left behind next to the target.
    assert!(!env.dir.path().join("AGENTS.md.keep-tmp").exists(), "temp file leaked");
    let body = std::fs::read_to_string(&doc).unwrap();
    assert!(body.contains("# Doc") && body.contains("<!-- keep:managed:start -->"));
}

#[test]
fn audit_records_access() {
    let env = Env::new();
    init_with_github(&env);
    env.run(&["get", "github", "--as", "claude"], None);
    env.run(&["get", "github", "--as", "intruder"], None);
    let (ok, out, _) = env.run(&["audit"], None);
    assert!(ok);
    assert!(out.contains("granted"), "audit missing granted entry: {out}");
    assert!(out.contains("denied"), "audit missing denied entry: {out}");
    // Audit must never contain the secret value.
    assert!(!out.contains("ghp_TESTVALUE"), "audit leaked secret value");
}

#[test]
fn git_credential_serves_https_only() {
    let env = Env::new();
    init_with_github(&env);

    // https (the documented transport): the helper returns the token.
    let (ok, out, err) = env.run(&["git-credential", "get"], Some("protocol=https\nhost=github.com\n\n"));
    assert!(ok, "https get failed: {err}");
    assert!(out.contains("username=x-access-token"), "https missing username: {out}");
    assert!(out.contains("password=ghp_TESTVALUE"), "https should serve the token: {out}");

    // http (cleartext): the helper must decline so the token is never sent in the clear.
    let (ok, out, err) = env.run(&["git-credential", "get"], Some("protocol=http\nhost=github.com\n\n"));
    assert!(ok, "http get should still exit 0 (silent fallback): {err}");
    assert!(!out.contains("password"), "http must not receive a credential: {out}");
    assert!(!out.contains("ghp_TESTVALUE"), "http leaked the secret value: {out}");
}

#[test]
fn agents_block_names_no_secrets_by_default() {
    let env = Env::new();
    init_with_github(&env); // github / GITHUB_TOKEN / github.com
    add_sentinel(&env); // db / DB_URL
    let (ok, out, err) = env.run(&["agents", "--as", "claude"], None);
    assert!(ok, "agents failed: {err}");
    assert!(out.contains("keep list"), "block should point agents at `keep list`: {out}");
    for leaked in ["`github`", "GITHUB_TOKEN", "github.com", "`db`", "DB_URL", "| secret |"] {
        assert!(!out.contains(leaked), "default block leaked {leaked}: {out}");
    }

    let (ok, out, _) = env.run(&["agents", "--as", "claude", "--list-secrets"], None);
    assert!(ok);
    assert!(out.contains("GITHUB_TOKEN") && out.contains("github.com") && out.contains("DB_URL"));
}

fn git(dir: &std::path::Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn agents_warns_when_listing_secrets_into_a_committable_file() {
    let env = Env::new();
    init_with_github(&env);
    let repo = env.dir.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    if !git(&repo, &["init", "-q"]) {
        eprintln!("git unavailable; skipping");
        return;
    }
    let doc = repo.join("CLAUDE.md");
    let doc_s = doc.to_str().unwrap();

    // Names into a file git would commit: warn.
    let (ok, _, err) = env.run(&["agents", "--out", doc_s, "--list-secrets"], None);
    assert!(ok, "agents failed: {err}");
    assert!(err.contains("not git-ignored"), "expected a commit warning: {err}");

    // Still warns once the file is tracked.
    assert!(git(&repo, &["add", "CLAUDE.md"]));
    let (_, _, err) = env.run(&["agents", "--out", doc_s, "--list-secrets"], None);
    assert!(err.contains("not git-ignored"), "tracked file should warn: {err}");

    // Instructions-only block: nothing to warn about.
    let (_, _, err) = env.run(&["agents", "--out", doc_s], None);
    assert!(!err.contains("warning"), "default block should not warn: {err}");

    // A git-ignored local file: no warning.
    std::fs::write(repo.join(".gitignore"), "CLAUDE.local.md\n").unwrap();
    let local = repo.join("CLAUDE.local.md");
    let (ok, _, err) =
        env.run(&["agents", "--out", local.to_str().unwrap(), "--list-secrets"], None);
    assert!(ok, "agents failed: {err}");
    assert!(!err.contains("warning"), "ignored file should not warn: {err}");

    // Outside any repo: no warning.
    let outside = env.dir.path().join("AGENTS.md");
    let (_, _, err) =
        env.run(&["agents", "--out", outside.to_str().unwrap(), "--list-secrets"], None);
    assert!(!err.contains("warning"), "non-repo file should not warn: {err}");
}

// ---- hybrid post-quantum recipient encryption (`keep init --pq`, `keep pq ...`) ----

fn data(env: &Env, file: &str) -> std::path::PathBuf {
    env.dir.path().join("data").join(file)
}

/// Decrypt the vault file with an external age identity, as a recovery key holder would.
fn decrypt_vault_with(env: &Env, identity: &dyn age::Identity) -> Option<String> {
    use std::io::Read;
    let bytes = std::fs::read(data(env, "vault.age")).unwrap();
    let decryptor = age::Decryptor::new(&bytes[..]).ok()?;
    let mut reader = decryptor.decrypt(std::iter::once(identity)).ok()?;
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    Some(out)
}

fn is_passphrase_vault(env: &Env) -> bool {
    let bytes = std::fs::read(data(env, "vault.age")).unwrap();
    age::Decryptor::new(&bytes[..]).unwrap().is_scrypt()
}

#[test]
fn pq_init_roundtrip_and_status() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    assert!(!is_passphrase_vault(&env), "vault must be recipient-encrypted, not scrypt");
    assert!(data(&env, "identity.age").exists());
    let (ok, _, err) = env.run(&["add", "tok"], Some("pq-secret-value"));
    assert!(ok, "{err}");
    let (ok, out, _) = env.run(&["get", "tok"], None);
    assert!(ok && out == "pq-secret-value", "got {out:?}");
    let (_, out, _) = run_no_passphrase(&env, &["status"]);
    assert!(out.contains("encryption: hybrid post-quantum"), "{out}");
}

#[test]
fn pq_keyring_is_passphrase_protected() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    let raw = std::fs::read(data(&env, "identity.age")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("AGE-SECRET-KEY"), "identity stored in clear");
    assert!(age::Decryptor::new(&raw[..]).unwrap().is_scrypt());
    let out = env.cmd().args(["get", "x"]).env("KEEP_PASSPHRASE", "wrong").output().unwrap();
    assert!(!out.status.success(), "wrong passphrase must not open a pq vault");
}

#[test]
fn pq_enable_and_disable_keep_secrets() {
    let env = Env::new();
    init_with_github(&env);
    assert!(is_passphrase_vault(&env));

    assert!(env.run(&["pq", "enable"], None).0);
    assert!(!is_passphrase_vault(&env));
    assert!(!env.run(&["pq", "enable"], None).0, "enabling twice must fail");
    assert_eq!(env.run(&["get", "github", "--as", "claude"], None).1, "ghp_TESTVALUE");

    assert!(env.run(&["pq", "disable"], None).0);
    assert!(is_passphrase_vault(&env));
    assert!(!data(&env, "identity.age").exists());
    assert_eq!(env.run(&["get", "github", "--as", "claude"], None).1, "ghp_TESTVALUE");
}

#[test]
fn pq_extra_recipient_can_decrypt_until_removed() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    assert!(env.run(&["add", "tok"], Some("recover-me")).0);

    let backup = age::pq::Identity::generate();
    let backup_pub = backup.to_public().to_string();
    assert!(decrypt_vault_with(&env, &backup).is_none());

    let (ok, _, err) = env.run(&["pq", "add", &backup_pub], None);
    assert!(ok, "{err}");
    assert!(env.run(&["pq", "list"], None).1.contains(&backup_pub));
    assert!(decrypt_vault_with(&env, &backup).unwrap().contains("recover-me"));
    // Later saves keep encrypting to it.
    assert!(env.run(&["add", "tok2"], Some("second")).0);
    assert!(decrypt_vault_with(&env, &backup).unwrap().contains("second"));
    assert!(!env.run(&["pq", "add", &backup_pub], None).0, "duplicate must fail");

    assert!(env.run(&["pq", "rm", &backup_pub], None).0);
    assert!(decrypt_vault_with(&env, &backup).is_none());
    assert_eq!(env.run(&["get", "tok2"], None).1, "second");
}

#[test]
fn pq_rejects_classical_recipients() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    #[allow(deprecated)]
    let classical = age::x25519::Identity::generate().to_public().to_string();
    let (ok, _, err) = env.run(&["pq", "add", &classical], None);
    assert!(!ok && err.contains("post-quantum"), "{err}");
    assert!(!env.run(&["pq", "add", "garbage"], None).0);
}

#[test]
fn pq_missing_keyring_fails_closed() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    assert!(env.run(&["add", "tok"], Some("v")).0);
    let before = std::fs::read(data(&env, "vault.age")).unwrap();
    std::fs::rename(data(&env, "identity.age"), data(&env, "moved")).unwrap();

    let (ok, _, err) = env.run(&["get", "tok"], None);
    assert!(!ok && err.contains("identity.age is missing"), "{err}");
    // No silent downgrade to a passphrase vault: nothing gets rewritten.
    assert!(!env.run(&["add", "tok2"], Some("w")).0);
    assert_eq!(std::fs::read(data(&env, "vault.age")).unwrap(), before);
}

#[test]
fn pq_refuses_a_keyring_not_sealed_with_the_passphrase() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    // A same-user process without the passphrase can only write a recipient-encrypted
    // file; keep must refuse it rather than trust an attacker-chosen recipient list.
    let attacker = age::pq::Identity::generate();
    let enc = age::Encryptor::with_recipients(std::iter::once(
        &attacker.to_public() as &dyn age::Recipient,
    ))
    .unwrap();
    let mut forged = Vec::new();
    let mut w = enc.wrap_output(&mut forged).unwrap();
    w.write_all(b"{}").unwrap();
    w.finish().unwrap();
    std::fs::write(data(&env, "identity.age"), forged).unwrap();
    let (ok, _, err) = env.run(&["add", "tok"], Some("v"));
    assert!(!ok && err.contains("not passphrase-encrypted"), "{err}");
}

fn start_daemon(env: &Env) -> DaemonGuard {
    let child = env
        .cmd()
        .args(["daemon", "--ttl", "300", "--foreground"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = DaemonGuard(child);
    for _ in 0..100 {
        if env.run(&["status"], None).1.contains("daemon: running") {
            return guard;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("daemon did not start");
}

#[test]
fn pq_vault_works_through_the_daemon() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    let _guard = start_daemon(&env);
    assert!(env.run(&["add", "tok"], Some("via-daemon")).0);
    assert!(!is_passphrase_vault(&env), "daemon save must stay post-quantum");
    let (_, out, _) = run_no_passphrase(&env, &["get", "tok"]);
    assert_eq!(out, "via-daemon");
}

#[test]
fn pq_daemon_follows_keyring_changes_and_relocks() {
    let env = Env::new();
    assert!(env.run(&["init", "--pq"], None).0);
    let _guard = start_daemon(&env);
    let backup = age::pq::Identity::generate();
    let backup_pub = backup.to_public().to_string();

    // A recipient added directly while the daemon runs is honored by daemon writes.
    assert!(env.run(&["pq", "add", &backup_pub], None).0);
    assert!(env.run(&["add", "tok"], Some("after-add")).0);
    assert!(decrypt_vault_with(&env, &backup).unwrap().contains("after-add"));

    // Disabling pq while the daemon runs: daemon writes go back to the passphrase.
    assert!(env.run(&["pq", "disable"], None).0);
    assert!(env.run(&["add", "tok2"], Some("after-disable")).0);
    assert!(is_passphrase_vault(&env));
    assert!(decrypt_vault_with(&env, &backup).is_none());
    assert!(env.run(&["pq", "enable"], None).0);

    // Lock, a wrong passphrase is refused, the right one unlocks the pq vault again.
    assert!(env.run(&["lock"], None).0);
    let bad = env.cmd().arg("unlock").env("KEEP_PASSPHRASE", "WRONG").output().unwrap();
    assert!(!bad.status.success(), "wrong passphrase must not unlock a pq vault");
    let (ok, _, err) = env.run(&["unlock"], None);
    assert!(ok, "unlock failed: {err}");
    let (_, out, _) = run_no_passphrase(&env, &["get", "tok2"]);
    assert_eq!(out, "after-disable");
}
