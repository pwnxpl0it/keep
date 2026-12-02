//! The broker daemon: holds the unlocked vault in memory and serves the socket.

use crate::audit::{self, AuditEntry};
use crate::config::Paths;
use crate::policy;
use crate::protocol::{Request, Response, SecretMeta};
use crate::vault::{self, Secret, Vault};
use anyhow::{Context, Result};
use age::secrecy::SecretString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Maximum bytes accepted for a single request line. Requests are small JSON; this is a
/// generous ceiling that still bounds the memory a misbehaving client can force us to
/// allocate per connection.
const MAX_REQUEST_BYTES: u64 = 1 << 20; // 1 MiB

struct State {
    vault: Option<Vault>,
    passphrase: Option<SecretString>,
    loaded_mtime: Option<SystemTime>,
    last_access: Instant,
    ttl: Duration,
    vault_path: PathBuf,
    audit_path: PathBuf,
    /// Last-known secret count. Non-sensitive, so it survives re-lock — lets `status`
    /// report a real count instead of 0 while the vault is locked.
    secret_count: usize,
}

impl State {
    /// Re-lock if idle past the TTL. Returns true if currently unlocked.
    fn enforce_ttl(&mut self) -> bool {
        if self.vault.is_some() && self.last_access.elapsed() > self.ttl {
            self.lock();
            eprintln!("keep: vault re-locked after {}s idle", self.ttl.as_secs());
        }
        self.vault.is_some()
    }

    fn lock(&mut self) {
        self.vault = None;
        self.passphrase = None; // SecretString zeroizes on drop
        self.loaded_mtime = None;
    }

    /// Reload the vault from disk if the file changed (and we still hold the passphrase).
    fn reload_if_changed(&mut self) -> Result<()> {
        let (Some(pass), true) = (self.passphrase.as_ref(), self.vault.is_some()) else {
            return Ok(());
        };
        let mtime = std::fs::metadata(&self.vault_path).and_then(|m| m.modified()).ok();
        if mtime != self.loaded_mtime {
            let v = Vault::load(&self.vault_path, pass)
                .context("reloading changed vault")?;
            self.secret_count = v.secrets.len();
            self.vault = Some(v);
            self.loaded_mtime = mtime;
        }
        Ok(())
    }
}

pub fn run(paths: &Paths, ttl_secs: u64, _foreground: bool) -> Result<()> {
    paths.ensure_dirs()?;
    let vault_path = paths.vault_file();
    if !vault_path.exists() {
        anyhow::bail!("no vault found at {} — run `keep init` first", vault_path.display());
    }
    let passphrase = vault::obtain_passphrase(false)?;
    let vault = Vault::load(&vault_path, &passphrase).context("unlocking vault")?;
    let loaded_mtime = std::fs::metadata(&vault_path).and_then(|m| m.modified()).ok();

    let socket_path = paths.socket_file();
    // Clear a stale socket from a previous run.
    if socket_path.exists() {
        std::fs::remove_file(&socket_path).ok();
    }
    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("binding socket {}", socket_path.display()))?;
    set_socket_private(&socket_path)?;

    let secret_count = vault.secrets.len();
    let state = Arc::new(Mutex::new(State {
        vault: Some(vault),
        passphrase: Some(passphrase),
        loaded_mtime,
        last_access: Instant::now(),
        ttl: Duration::from_secs(ttl_secs),
        vault_path,
        audit_path: paths.audit_file(),
        secret_count,
    }));
    let own_uid = nix::unistd::getuid().as_raw();

    // Proactive re-lock: enforce the idle TTL on a timer, not only when a request arrives.
    // Without this the unlocked vault would linger in memory indefinitely whenever the
    // daemon is idle — the TTL would mean "re-lock on the next request" rather than
    // "re-lock after idle". Wake often enough to honor short TTLs, capped so long TTLs
    // don't spin.
    {
        let state = Arc::clone(&state);
        let tick = Duration::from_secs(ttl_secs.clamp(1, 15));
        std::thread::spawn(move || loop {
            std::thread::sleep(tick);
            // enforce_ttl() re-locks (and logs) if idle past the TTL; a no-op otherwise.
            let _ = state.lock().map(|mut st| st.enforce_ttl());
        });
    }

    eprintln!(
        "keep daemon listening on {} (idle re-lock: {}s)",
        socket_path.display(),
        ttl_secs
    );

    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                eprintln!("keep: accept error: {e}");
                continue;
            }
        };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            if let Err(e) = handle_conn(stream, state, own_uid) {
                eprintln!("keep: connection error: {e}");
            }
        });
    }
    Ok(())
}

fn handle_conn(stream: UnixStream, state: Arc<Mutex<State>>, own_uid: u32) -> Result<()> {
    let (peer_uid, peer_pid) = peer_cred(&stream)?;
    // Reject connections from a different user outright.
    if peer_uid != own_uid {
        let st = state.lock().unwrap();
        let _ = audit::append(
            &st.audit_path,
            &AuditEntry::new("unknown", "connect", "denied")
                .pid(peer_pid)
                .detail(format!("peer uid {peer_uid} != {own_uid}")),
        );
        drop(st);
        write_response(&stream, &Response::Denied { reason: "uid mismatch".into() })?;
        return Ok(());
    }

    // Cap the request line. Requests are small JSON; without a limit a peer that streams
    // bytes and never sends a newline would force an unbounded allocation and OOM the
    // daemon (which serves every agent). Read through a Take so we can never buffer more
    // than the cap, and reject a line that reaches it without terminating.
    let mut reader = BufReader::new(stream.try_clone()?).take(MAX_REQUEST_BYTES);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n as u64 >= MAX_REQUEST_BYTES && !line.ends_with('\n') {
        write_response(&stream, &Response::Error { message: "request too large".into() })?;
        return Ok(());
    }
    if line.trim().is_empty() {
        return Ok(());
    }
    let req: Request = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            write_response(&stream, &Response::Error { message: format!("bad request: {e}") })?;
            return Ok(());
        }
    };

    let resp = dispatch(req, &state, peer_pid);
    write_response(&stream, &resp)?;
    Ok(())
}

fn dispatch(req: Request, state: &Arc<Mutex<State>>, peer_pid: Option<i32>) -> Response {
    let mut st = state.lock().unwrap();

    // Ping/Status/Lock/Unlock are answerable regardless of lock state.
    match &req {
        Request::Ping => return Response::Pong,
        Request::Lock => {
            st.lock();
            return Response::Ok;
        }
        Request::Status => {
            let unlocked = st.enforce_ttl();
            // Report the last-known count even while locked (it's non-sensitive).
            return Response::Status { unlocked, count: st.secret_count };
        }
        Request::Unlock { passphrase } => {
            if st.vault.is_some() {
                return Response::Ok; // already unlocked
            }
            let pass = SecretString::from(passphrase.clone());
            return match Vault::load(&st.vault_path, &pass) {
                Ok(v) => {
                    st.loaded_mtime = std::fs::metadata(&st.vault_path).and_then(|m| m.modified()).ok();
                    st.vault = Some(v);
                    st.passphrase = Some(pass);
                    st.last_access = Instant::now();
                    let _ = audit::append(
                        &st.audit_path,
                        &AuditEntry::new("cli", "unlock", "ok").pid(peer_pid),
                    );
                    Response::Ok
                }
                Err(e) => {
                    let _ = audit::append(
                        &st.audit_path,
                        &AuditEntry::new("cli", "unlock", "denied").pid(peer_pid),
                    );
                    Response::Error { message: e.to_string() }
                }
            };
        }
        _ => {}
    }

    if !st.enforce_ttl() {
        return Response::Locked;
    }
    if let Err(e) = st.reload_if_changed() {
        return Response::Error { message: e.to_string() };
    }
    st.last_access = Instant::now();
    let audit_path = st.audit_path.clone();

    match req {
        Request::Get { name, agent } => {
            let secret = st.vault.as_ref().and_then(|v| v.secrets.get(&name)).cloned();
            match secret {
                None => {
                    let _ = audit::append(
                        &audit_path,
                        &AuditEntry::new(&agent, "get", "not_found").pid(peer_pid).secret(&name),
                    );
                    Response::NotFound
                }
                Some(s) if !policy::is_allowed(&s, &agent) => {
                    let _ = audit::append(
                        &audit_path,
                        &AuditEntry::new(&agent, "get", "denied").pid(peer_pid).secret(&name),
                    );
                    Response::Denied { reason: format!("agent '{agent}' not permitted") }
                }
                Some(s) => {
                    let _ = audit::append(
                        &audit_path,
                        &AuditEntry::new(&agent, "get", "granted").pid(peer_pid).secret(&name),
                    );
                    let env = Some(s.env_name(&name));
                    Response::Secret { value: s.value, env, hosts: s.hosts }
                }
            }
        }
        Request::List => {
            let secrets = st
                .vault
                .as_ref()
                .map(|v| {
                    v.secrets
                        .iter()
                        .map(|(name, s)| SecretMeta {
                            name: name.clone(),
                            env: s.env.clone(),
                            hosts: s.hosts.clone(),
                            description: s.description.clone(),
                            updated: s.updated.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            Response::List { secrets }
        }
        Request::Put { agent, name, value, env, hosts, allow, desc } => {
            let pass = match st.passphrase.as_ref() {
                Some(p) => vault::clone_secret(p),
                None => return Response::Locked,
            };
            let path = st.vault_path.clone();
            let now = chrono::Utc::now().to_rfc3339();
            let vault = st.vault.as_mut().unwrap();
            let created = vault.secrets.get(&name).and_then(|s| s.created.clone());
            let final_value = match value {
                Some(v) => v,
                None => match vault.secrets.get(&name) {
                    Some(s) => s.value.clone(),
                    None => return Response::Error { message: "value required for a new secret".into() },
                },
            };
            // Empty allow keeps the existing policy on an edit (the allow-list is hidden
            // from metadata, so the TUI can't resend it); only a brand-new secret defaults
            // to "*". This prevents an edit from silently widening access to everyone.
            let allowed = if !allow.is_empty() {
                allow
            } else {
                match vault.secrets.get(&name) {
                    Some(s) => s.allowed_agents.clone(),
                    None => vec!["*".to_string()],
                }
            };
            let existed = vault.secrets.contains_key(&name);
            vault.secrets.insert(
                name.clone(),
                Secret {
                    value: final_value,
                    env,
                    allowed_agents: allowed,
                    hosts,
                    description: desc,
                    created: Some(created.unwrap_or_else(|| now.clone())),
                    updated: Some(now),
                },
            );
            if let Err(e) = vault.save(&path, &pass) {
                return Response::Error { message: e.to_string() };
            }
            st.loaded_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
            st.secret_count = st.vault.as_ref().map(|v| v.secrets.len()).unwrap_or(0);
            let _ = audit::append(
                &audit_path,
                &AuditEntry::new(&agent, if existed { "update" } else { "add" }, "ok")
                    .pid(peer_pid)
                    .secret(&name),
            );
            Response::Ok
        }
        Request::Remove { agent, name } => {
            let pass = match st.passphrase.as_ref() {
                Some(p) => vault::clone_secret(p),
                None => return Response::Locked,
            };
            let path = st.vault_path.clone();
            let vault = st.vault.as_mut().unwrap();
            if vault.secrets.remove(&name).is_none() {
                return Response::NotFound;
            }
            if let Err(e) = vault.save(&path, &pass) {
                return Response::Error { message: e.to_string() };
            }
            st.loaded_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
            st.secret_count = st.vault.as_ref().map(|v| v.secrets.len()).unwrap_or(0);
            let _ = audit::append(
                &audit_path,
                &AuditEntry::new(&agent, "rm", "ok").pid(peer_pid).secret(&name),
            );
            Response::Ok
        }
        _ => unreachable!("Ping/Lock/Status handled above"),
    }
}

fn write_response(stream: &UnixStream, resp: &Response) -> Result<()> {
    let mut w = stream.try_clone()?;
    let line = serde_json::to_string(resp)?;
    w.write_all(line.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush().ok();
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_cred(stream: &UnixStream) -> Result<(u32, Option<i32>)> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let cred = getsockopt(stream, PeerCredentials).context("reading SO_PEERCRED")?;
    Ok((cred.uid(), Some(cred.pid())))
}

#[cfg(not(target_os = "linux"))]
fn peer_cred(_stream: &UnixStream) -> Result<(u32, Option<i32>)> {
    // Fallback: assume same user (socket perms still gate cross-user access).
    Ok((nix::unistd::getuid().as_raw(), None))
}

#[cfg(unix)]
fn set_socket_private(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .context("setting 0600 on socket")?;
    Ok(())
}

#[cfg(not(unix))]
fn set_socket_private(_path: &std::path::Path) -> Result<()> {
    Ok(())
}
