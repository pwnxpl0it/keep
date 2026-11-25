//! Newline-delimited JSON wire protocol between the `keep` client and daemon.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Fetch a secret value on behalf of `agent`.
    Get { name: String, agent: String },
    /// List secret metadata (no values).
    List,
    /// Liveness check.
    Ping,
    /// Drop the in-memory vault (re-lock).
    Lock,
    /// Re-unlock the in-memory vault with the passphrase (reverse of `Lock`).
    Unlock { passphrase: String },
    /// Report unlocked state and secret count.
    Status,
    /// Insert or update a secret (and persist to disk). `value: None` keeps the
    /// existing value (edit without changing the secret).
    Put {
        agent: String,
        name: String,
        value: Option<String>,
        env: Option<String>,
        hosts: Vec<String>,
        allow: Vec<String>,
        desc: Option<String>,
    },
    /// Remove a secret (and persist to disk).
    Remove { agent: String, name: String },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Secret {
        value: String,
        #[serde(default)]
        env: Option<String>,
        #[serde(default)]
        hosts: Vec<String>,
    },
    List { secrets: Vec<SecretMeta> },
    Ok,
    Pong,
    Locked,
    Denied { reason: String },
    NotFound,
    Status { unlocked: bool, count: usize },
    Error { message: String },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SecretMeta {
    pub name: String,
    pub env: Option<String>,
    pub allowed_agents: Vec<String>,
    pub hosts: Vec<String>,
    pub description: Option<String>,
    pub updated: Option<String>,
}
