//! Unified secret resolution for client commands: use the daemon when it is
//! unlocked, otherwise fall back to direct (passphrase-unlocked) vault access.

use crate::audit::{self, AuditEntry};
use crate::client;
use crate::config::Paths;
use crate::policy;
use crate::protocol::{Request, Response, SecretMeta};
use crate::vault::{self, Secret, Vault};
use age::secrecy::SecretString;
use anyhow::{bail, Result};
use std::path::PathBuf;

pub enum GetOutcome {
    Value { value: String, env: Option<String>, hosts: Vec<String> },
    Denied(String),
    NotFound,
}

/// Fields for inserting/updating a secret. `value: None` keeps the existing value.
pub struct PutSpec {
    pub name: String,
    pub value: Option<String>,
    pub env: Option<String>,
    pub hosts: Vec<String>,
    pub allow: Vec<String>,
    pub desc: Option<String>,
}

enum Backend {
    Daemon,
    Direct { vault: Vault, pass: SecretString, path: PathBuf },
}

pub struct Resolver<'a> {
    paths: &'a Paths,
    backend: Backend,
}

impl<'a> Resolver<'a> {
    /// Probe the daemon; if it is up and unlocked, use it. Otherwise unlock the
    /// vault directly with a passphrase.
    pub fn new(paths: &'a Paths) -> Result<Self> {
        let socket = paths.socket_file();
        // Best-effort probe: any connection problem means "no usable daemon" → direct.
        if let Ok(Some(Response::Status { unlocked: true, .. })) =
            client::query(&socket, &Request::Status)
        {
            return Ok(Self { paths, backend: Backend::Daemon });
        }
        let vault_path = paths.vault_file();
        if !vault_path.exists() {
            bail!("no vault found at {} — run `keep init` first", vault_path.display());
        }
        let pass = vault::obtain_passphrase(false)?;
        let v = Vault::load(&vault_path, &pass)?;
        Ok(Self { paths, backend: Backend::Direct { vault: v, pass, path: vault_path } })
    }

    /// True when backed by a running, unlocked daemon (vs. a direct in-process unlock).
    pub fn is_daemon(&self) -> bool {
        matches!(self.backend, Backend::Daemon)
    }

    pub fn get(&self, name: &str, agent: &str) -> Result<GetOutcome> {
        match &self.backend {
            Backend::Daemon => {
                let req = Request::Get { name: name.to_string(), agent: agent.to_string() };
                match client::query(&self.paths.socket_file(), &req)? {
                    Some(Response::Secret { value, env, hosts }) => {
                        Ok(GetOutcome::Value { value, env, hosts })
                    }
                    Some(Response::Denied { reason }) => Ok(GetOutcome::Denied(reason)),
                    Some(Response::NotFound) => Ok(GetOutcome::NotFound),
                    Some(Response::Locked) => {
                        bail!("daemon re-locked; run `keep daemon` again or `keep lock` then retry")
                    }
                    Some(Response::Error { message }) => bail!("daemon error: {message}"),
                    other => bail!("unexpected daemon response: {other:?}"),
                }
            }
            Backend::Direct { vault: v, .. } => {
                let entry = v.secrets.get(name);
                let result = match entry {
                    None => "not_found",
                    Some(s) if !policy::is_allowed(s, agent) => "denied",
                    Some(_) => "granted",
                };
                let _ = audit::append(
                    &self.paths.audit_file(),
                    &AuditEntry::new(agent, "get", result).secret(name),
                );
                Ok(match entry {
                    None => GetOutcome::NotFound,
                    Some(s) if !policy::is_allowed(s, agent) => {
                        GetOutcome::Denied(format!("agent '{agent}' not permitted"))
                    }
                    Some(s) => GetOutcome::Value {
                        value: s.value.clone(),
                        env: Some(s.env_name(name)),
                        hosts: s.hosts.clone(),
                    },
                })
            }
        }
    }

    pub fn list(&self) -> Result<Vec<SecretMeta>> {
        match &self.backend {
            Backend::Daemon => match client::query(&self.paths.socket_file(), &Request::List)? {
                Some(Response::List { secrets }) => Ok(secrets),
                other => bail!("unexpected daemon response: {other:?}"),
            },
            Backend::Direct { vault: v, .. } => Ok(v
                .secrets
                .iter()
                .map(|(name, s)| SecretMeta {
                    name: name.clone(),
                    env: s.env.clone(),
                    hosts: s.hosts.clone(),
                    description: s.description.clone(),
                    updated: s.updated.clone(),
                })
                .collect()),
        }
    }

    /// Insert or update a secret and persist it. In daemon mode the daemon writes
    /// (it holds the passphrase); in direct mode this process re-encrypts the vault.
    pub fn put(&mut self, agent: &str, spec: PutSpec) -> Result<()> {
        match &mut self.backend {
            Backend::Daemon => {
                let req = Request::Put {
                    agent: agent.to_string(),
                    name: spec.name,
                    value: spec.value,
                    env: spec.env,
                    hosts: spec.hosts,
                    allow: spec.allow,
                    desc: spec.desc,
                };
                match client::query(&self.paths.socket_file(), &req)? {
                    Some(Response::Ok) => Ok(()),
                    Some(Response::Error { message }) => bail!("{message}"),
                    Some(Response::Locked) => bail!("daemon re-locked; restart `keep daemon`"),
                    other => bail!("unexpected daemon response: {other:?}"),
                }
            }
            Backend::Direct { vault, pass, path } => {
                let now = chrono::Utc::now().to_rfc3339();
                let created = vault.secrets.get(&spec.name).and_then(|s| s.created.clone());
                let value = match spec.value {
                    Some(v) => v,
                    None => vault
                        .secrets
                        .get(&spec.name)
                        .map(|s| s.value.clone())
                        .ok_or_else(|| anyhow::anyhow!("value required for a new secret"))?,
                };
                // Empty allow keeps the existing policy on an edit; only a new secret
                // defaults to "*". (The allow-list is hidden from metadata, so an edit
                // can't resend it — don't let that silently widen access.)
                let allowed = if !spec.allow.is_empty() {
                    spec.allow
                } else {
                    vault
                        .secrets
                        .get(&spec.name)
                        .map(|s| s.allowed_agents.clone())
                        .unwrap_or_else(|| vec!["*".to_string()])
                };
                let existed = vault.secrets.contains_key(&spec.name);
                vault.secrets.insert(
                    spec.name.clone(),
                    Secret {
                        value,
                        env: spec.env,
                        allowed_agents: allowed,
                        hosts: spec.hosts,
                        description: spec.desc,
                        created: Some(created.unwrap_or_else(|| now.clone())),
                        updated: Some(now),
                    },
                );
                vault.save(path, pass)?;
                let _ = audit::append(
                    &self.paths.audit_file(),
                    &AuditEntry::new(agent, if existed { "update" } else { "add" }, "ok").secret(&spec.name),
                );
                Ok(())
            }
        }
    }

    /// Remove a secret and persist the change.
    pub fn remove(&mut self, agent: &str, name: &str) -> Result<()> {
        match &mut self.backend {
            Backend::Daemon => {
                let req = Request::Remove { agent: agent.to_string(), name: name.to_string() };
                match client::query(&self.paths.socket_file(), &req)? {
                    Some(Response::Ok) => Ok(()),
                    Some(Response::NotFound) => bail!("secret '{name}' not found"),
                    Some(Response::Error { message }) => bail!("{message}"),
                    Some(Response::Locked) => bail!("daemon re-locked; restart `keep daemon`"),
                    other => bail!("unexpected daemon response: {other:?}"),
                }
            }
            Backend::Direct { vault, pass, path } => {
                if vault.secrets.remove(name).is_none() {
                    bail!("secret '{name}' not found");
                }
                vault.save(path, pass)?;
                let _ = audit::append(
                    &self.paths.audit_file(),
                    &AuditEntry::new(agent, "rm", "ok").secret(name),
                );
                Ok(())
            }
        }
    }

    /// Fetch a value, converting not-found/denied into an error for callers that
    /// just want the string.
    pub fn require(&self, name: &str, agent: &str) -> Result<(String, Option<String>, Vec<String>)> {
        match self.get(name, agent)? {
            GetOutcome::Value { value, env, hosts } => Ok((value, env, hosts)),
            GetOutcome::Denied(reason) => bail!("access denied for '{name}': {reason}"),
            GetOutcome::NotFound => bail!("secret '{name}' not found"),
        }
    }
}
