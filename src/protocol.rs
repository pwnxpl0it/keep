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
    /// Re-unlock a running daemon by loading the vault with this passphrase.
    Unlock { passphrase: String },
    /// Report unlocked state and secret count.
    Status,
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

/// Non-sensitive descriptors returned to any caller (including over the socket).
///
/// The allow-list is deliberately **absent**: since `--as <agent>` is advisory, exposing
/// which agents a secret permits would hand any agent the exact name to impersonate.
/// Policy is viewed only through `keep acl`, which requires a direct passphrase unlock.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SecretMeta {
    pub name: String,
    pub env: Option<String>,
    pub hosts: Vec<String>,
    pub description: Option<String>,
    pub updated: Option<String>,
}
