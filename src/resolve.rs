//! Unified secret resolution for client commands: use the daemon when it is
//! unlocked, otherwise fall back to direct (passphrase-unlocked) vault access.

use crate::audit::{self, AuditEntry};
use crate::client;
use crate::config::Paths;
use crate::policy;
use crate::protocol::{Request, Response, SecretMeta};
use crate::vault::{self, Vault};
use anyhow::{bail, Result};

pub enum GetOutcome {
    Value { value: String, env: Option<String>, hosts: Vec<String> },
    Denied(String),
    NotFound,
}

enum Backend {
    Daemon,
    Direct(Vault),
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
        Ok(Self { paths, backend: Backend::Direct(v) })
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
            Backend::Direct(v) => {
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
            Backend::Direct(v) => Ok(v
                .secrets
                .iter()
                .map(|(name, s)| SecretMeta {
                    name: name.clone(),
                    env: s.env.clone(),
                    allowed_agents: s.allowed_agents.clone(),
                    hosts: s.hosts.clone(),
                    description: s.description.clone(),
                    updated: s.updated.clone(),
                })
                .collect()),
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
