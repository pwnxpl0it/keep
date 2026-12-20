//! keep — a local credential broker for AI agents.

mod audit;
mod client;
mod commands;
mod config;
mod daemon;
mod policy;
mod protocol;
mod resolve;
mod tui;
mod vault;

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Paths;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "keep",
    version,
    about = "A local credential broker for AI agents (encrypted vault, scoping, audit)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new encrypted vault.
    Init {
        /// Encrypt the vault to a hybrid post-quantum (ML-KEM-768 + X25519) identity,
        /// kept in a passphrase-protected keyring next to the vault.
        #[arg(long)]
        pq: bool,
    },
    /// Manage hybrid post-quantum recipient encryption (requires the passphrase).
    Pq {
        #[command(subcommand)]
        action: commands::PqAction,
    },
    /// Add or update a secret (value read from stdin or a no-echo prompt).
    Add {
        name: String,
        /// Environment variable name used by `exec`/`env` (default: derived from NAME).
        #[arg(long)]
        env: Option<String>,
        /// Host(s) this secret authenticates to (for the git credential helper).
        #[arg(long = "host")]
        host: Vec<String>,
        /// Agents allowed to read it (default: everyone, "*").
        #[arg(long = "allow", value_delimiter = ',')]
        allow: Vec<String>,
        /// Free-text description.
        #[arg(long)]
        desc: Option<String>,
    },
    /// Print a secret value to stdout.
    Get {
        name: String,
        #[arg(long = "as")]
        agent: Option<String>,
    },
    /// List secret names and metadata (never values or allow-lists).
    List,
    /// Show each secret's allow-list (policy). Requires the passphrase; never via the daemon.
    Acl,
    /// Rebuild the public metadata index from the vault (if missing or stale).
    Reindex,
    /// Remove a secret.
    Rm { name: String },
    /// Run a command with secrets injected as env vars into the child only.
    Exec {
        #[arg(long = "as")]
        agent: Option<String>,
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
        /// The command to run, after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Print `export VAR=...` lines for `eval "$(keep env NAME)"` (whole-shell load).
    Env {
        names: Vec<String>,
        #[arg(long = "as")]
        agent: Option<String>,
    },
    /// Render a template file, filling placeholders from the vault (file-based creds).
    Render {
        template: PathBuf,
        #[arg(long, value_delimiter = ',')]
        scope: Vec<String>,
        #[arg(long = "as")]
        agent: Option<String>,
        /// Write rendered output to this file (0600). Default: stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        stdout: bool,
    },
    /// Generate/update the agent instruction block in CLAUDE.md / AGENTS.md.
    Agents {
        /// Write/update the managed block in this file (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print to stdout even when --out is given.
        #[arg(long)]
        stdout: bool,
        /// Custom spark template for the block (overrides the built-in default).
        #[arg(long)]
        template: Option<PathBuf>,
        /// Agent name the block addresses (default: $KEEP_AGENT or "cli").
        #[arg(long = "as")]
        agent: Option<String>,
        /// Embed the secret names/env vars/hosts in the block. Off by default: the block
        /// usually lands in a committed file, so agents run `keep list` instead.
        #[arg(long)]
        list_secrets: bool,
    },
    /// Git credential helper protocol (configure as credential.helper).
    GitCredential { action: String },
    /// Run the broker daemon (holds the unlocked vault in memory).
    Daemon {
        /// Idle seconds before the in-memory vault re-locks.
        #[arg(long, default_value_t = 900)]
        ttl: u64,
        #[arg(long)]
        foreground: bool,
    },
    /// Drop the daemon's in-memory vault.
    Lock,
    /// Re-unlock a running daemon (prompts for the passphrase).
    Unlock,
    /// Show daemon/vault status.
    Status,
    /// Show the audit log.
    Audit {
        #[arg(long)]
        tail: Option<usize>,
    },
    /// Open the terminal dashboard (browse secrets, reveal, lock, watch the audit feed).
    Tui,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("keep: error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let paths = Paths::resolve()?;

    match cli.cmd {
        Cmd::Init { pq } => commands::init(&paths, pq),
        Cmd::Pq { action } => commands::pq(&paths, action),
        Cmd::Add { name, env, host, allow, desc } => {
            commands::add(&paths, name, env, host, allow, desc)
        }
        Cmd::Get { name, agent } => commands::get(&paths, name, agent),
        Cmd::List => commands::list(&paths),
        Cmd::Acl => commands::acl(&paths),
        Cmd::Reindex => commands::reindex(&paths),
        Cmd::Rm { name } => commands::rm(&paths, name),
        Cmd::Exec { agent, scope, cmd } => commands::exec(&paths, agent, scope, cmd),
        Cmd::Env { names, agent } => commands::env(&paths, names, agent),
        Cmd::Render { template, scope, agent, out, stdout } => {
            commands::render(&paths, template, scope, agent, out, stdout)
        }
        Cmd::Agents { out, stdout, template, agent, list_secrets } => {
            commands::agents(&paths, out, stdout, template, agent, list_secrets)
        }
        Cmd::GitCredential { action } => commands::git_credential(&paths, action),
        Cmd::Daemon { ttl, foreground } => daemon::run(&paths, ttl, foreground),
        Cmd::Lock => commands::lock(&paths),
        Cmd::Unlock => commands::unlock(&paths),
        Cmd::Status => commands::status(&paths),
        Cmd::Audit { tail } => commands::audit_view(&paths, tail),
        Cmd::Tui => tui::run(&paths),
    }
}
