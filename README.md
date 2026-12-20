# keep

A local credential broker for AI agents. Store secrets (GitHub tokens, API keys) once
in an **age-encrypted vault**, and let agents request them on demand — with **per-agent
scoping** and an **append-only audit log** of who asked for what.

> *A keep is a stronghold.*

## Threat model — read this first

`keep` is honest about what a local broker can and cannot do.

**What it does NOT protect against.** On a single-user machine, any process running as
your user can ultimately do anything `keep` can do — read the socket, run `keep get`, or
read the daemon's memory. There is **no cryptographic way** to stop a malicious
*same-user* process from requesting a token. Agent identity (`--as <name>`) is therefore
**advisory**, not enforced. `keep` does not promise to defend one of your own agents from
another.

**What it genuinely buys you:**

- **Encryption at rest** — secret *values* and *allow-lists* live in one age-encrypted
  vault, not scattered across plaintext dotfiles, shell rc files, and agent configs. A
  small cleartext index (`vault.index.json`, 0600) holds only non-sensitive descriptors —
  names, env vars, hosts — so metadata commands need no passphrase. At-rest theft of that
  file reveals *which* secrets exist, never their values or who may read them.
- **No plaintext sprawl** — `keep exec` injects a secret into a single child process's
  environment; it never lands in your interactive shell, history, or on disk.
- **Scoping** — each secret declares which agents may read it, bounding the blast radius
  of a *misconfigured* (not malicious) agent. The allow-list is **policy you manage, not
  data agents see**: since `--as <agent>` is advisory, exposing which names are permitted
  would just tell an agent what to impersonate. So `list`/`agents`/the socket never reveal
  it — only `keep acl`, behind the passphrase, does. Agents experience it only as allow/deny.
- **Audit** — every access (granted, denied, not-found) is logged with timestamp, agent,
  pid, secret name, and result. Values are never logged.
- **Cross-user & at-rest-theft defense** — the socket is `0600` and peer UID is checked
  (`SO_PEERCRED`); the vault file is `0600` and useless without the passphrase.

## Install

```sh
cargo install --path .
# or
cargo build --release && cp target/release/keep ~/.local/bin/
```

## Quick start

```sh
keep init                                   # create the vault, set a master passphrase
printf '%s' ghp_xxx | keep add github \
    --env GITHUB_TOKEN --host github.com --allow claude,ci
keep list                                   # names + metadata only, never values or allow-lists
```

## How a secret reaches a process

Environment variables flow **parent → child only** — a child can never set a variable in
its parent shell. So `keep get` can only print; it cannot populate a var in your shell.

| Command | Effect | Notes |
|---|---|---|
| `keep get github` | prints the value to stdout | `export GITHUB_TOKEN=$(keep get github)` puts it in *your* shell |
| `eval "$(keep env github)"` | loads into the **whole current shell** | convenient but leaky — avoid for agents |
| `keep exec -- <cmd>` | injects into **only the spawned child** | **recommended for agents** |

```sh
# Recommended: scoped, ephemeral injection into one process
keep exec --as claude --scope github -- claude
keep exec --as ci --scope github,npm -- ./deploy.sh
```

## File-based credentials (`keep render`)

Many tools read secrets from config *files*, not env vars (`~/.npmrc`, `~/.aws/credentials`,
`~/.netrc`, `~/.pgpass`, kubeconfig …). `keep render` fills a template from the vault using
the [spark](https://github.com/pwnxpl0it/spark) engine — so the secret never sits in a
plaintext `.env`/config source.

```sh
# templates/npmrc.tmpl:  //registry.npmjs.org/:_authToken={{$npm}}
keep render templates/npmrc.tmpl --scope npm --as ci --out ~/.npmrc   # written 0600
keep render templates/npmrc.tmpl --scope npm --stdout                 # or to stdout
```

Placeholders resolve by the secret's name (`{{$npm}}`) or its env name (`{{$NPM_TOKEN}}`).
An unknown placeholder fails loudly. The clipboard output target is compiled out.

## Onboarding agents

Agents should **never read a secret into their context** — that leaks it to the model
provider, the transcript, and logs. The rule is: inject the credential into the child
process with `keep exec` (or a config file with `keep render`); never `keep get`.

`keep agents` generates a managed instruction block (from vault metadata — never values)
for `CLAUDE.md`, `AGENTS.md`, or `.cursor/rules`. It's rendered through a built-in spark
template you can override with `--template`, and written between markers so re-runs update
in place without touching the rest of the file.

```sh
keep agents --as claude --out AGENTS.md    # insert/update the managed block in place
keep agents --stdout                        # print it instead
```

By default the block **names no secrets**: it tells the agent to run `keep list` when it
needs a name. `CLAUDE.md`/`AGENTS.md` are usually committed, and a table of secret names
and hosts is an inventory of your vault, which you don't want in a public repo. To embed
the table anyway, pass `--list-secrets`, ideally into a git-ignored file such as
`CLAUDE.local.md`. `keep agents` warns if you list names into a file git would commit.

Set `KEEP_AGENT=<name>` in each agent's environment so every call is attributed and scoped
automatically; scope secrets to those names with `keep add --allow <name>`.

## Git credential helper

```sh
git config --global credential.https://github.com.helper '!keep git-credential'
```

`git`/`gh` then pull the token transparently, matched by host. The secret must allow the
`git` agent (`--allow git`, or leave `--allow` unset for `*`).

## Daemon (optional)

Run a background daemon so you unlock once; it holds the vault in memory and serves the
socket, re-locking after an idle TTL. Value commands (`get`, `exec`, `render`, the git
helper) auto-detect it; without it they prompt for the passphrase directly. Metadata
commands (`list`, `agents`, `status`) read the cleartext public index and never need the
passphrase or the daemon at all.

```sh
keep daemon --ttl 900        # unlock once; re-lock after 15 min idle
keep status                  # running / unlocked / secret count
keep lock                    # drop the in-memory vault now
keep unlock                  # re-unlock a running daemon (prompts) — no restart
```

### systemd user unit

`~/.config/systemd/user/keep.service`:

```ini
[Unit]
Description=keep credential broker

[Service]
# Passphrase via an askpass helper or a protected environment file you control.
ExecStart=%h/.local/bin/keep daemon --ttl 900
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now keep.service
```

## Terminal dashboard (`keep tui`)

```sh
keep tui
```

A keyboard-driven dashboard: browse secrets, see each one's env var / hosts / scope,
reveal (`⏎`), copy to clipboard (`c`, via OSC52), run a command with the secret injected
(`e`), add (`a`), edit (`E`), delete (`d`), lock (`l`), filter (`/`), and `tab` to switch the
active pane (secrets ↔ audit). The audit feed updates live. If a daemon is running it connects
over the socket; otherwise it unlocks the vault directly (prompting once, before taking over
the screen). Values stay masked until revealed, and reveals, copies and execs are recorded in
the audit log.

`e` (exec) prompts for a command, then suspends the TUI and runs it with the selected
secret in its environment — the value never appears on the TUI's screen. On edit (`E`),
leaving the value blank keeps the existing one. Writes go through the daemon when it's running
(it holds the passphrase, so no re-prompt); in a direct session the TUI re-encrypts the vault
itself.

Keys: `↑↓`/`jk` nav · `⏎` reveal · `c` copy · `e` exec · `a` add · `E` edit · `d` delete ·
`l` lock · `/` filter · `tab` pane · `q` quit.

## Post-quantum recipients (`keep pq`)

By default the vault is age-encrypted to your passphrase (scrypt + ChaCha20-Poly1305).
That is symmetric cryptography, so it is **already safe against quantum computers**; the
weak point is the passphrase's strength.

Turn on recipient encryption when you want the vault encrypted to **public keys**, for
example an offline recovery key or a second machine. The vault is then encrypted to a
**hybrid post-quantum** age identity (ML-KEM-768 + X25519, `age1pq1…`), never to classical
X25519/SSH keys, which a future quantum computer could break ("harvest now, decrypt later").

```sh
keep init --pq                  # new vault, encrypted to a fresh hybrid PQ identity
keep pq enable                  # or: convert an existing passphrase vault
keep pq add age1pq1...          # also encrypt to a recovery key (only age1pq1... accepted)
keep pq list                    # show the extra recipients
keep pq rm age1pq1...           # stop encrypting to it
keep pq disable                 # back to passphrase-only encryption
```

The identity and the recipient list live in `identity.age` next to the vault, encrypted
with your passphrase. Day to day nothing changes: every command still asks for the same
passphrase, and the daemon works as before. Since only someone who knows the passphrase
can write a valid `identity.age`, a same-user process cannot insert its own recipient. If
`identity.age` is missing or not passphrase-sealed, `keep` refuses to open or re-encrypt
the vault rather than fall back silently. Back it up together with `vault.age`. Removing a
recipient only affects future writes: copies of the vault made before can still be
decrypted with that key.

Generate a recovery key with any age tool that supports hybrid post-quantum keys, keep
its secret half offline, and decrypt the vault with it if you lose the passphrase. The
decrypted vault is JSON.

## Commands

| Command | Purpose |
|---|---|
| `keep init [--pq]` | create the encrypted vault (`--pq`: hybrid post-quantum recipient encryption) |
| `keep pq <enable\|disable\|list\|add r\|rm r>` | manage hybrid post-quantum recipients (needs the passphrase) |
| `keep add <name> [--env E] [--host H]... [--allow a,b] [--desc ...]` | add/update a secret (value from stdin or no-echo prompt) |
| `keep get <name> [--as agent]` | print a value to stdout |
| `keep list` | list names + metadata (never values or allow-lists) |
| `keep acl` | show each secret's allow-list — policy; needs the passphrase, never the daemon |
| `keep reindex` | rebuild the public metadata index from the vault (needs the passphrase) |
| `keep rm <name>` | remove a secret |
| `keep exec [--as a] --scope n,m -- <cmd>` | run a command with secrets in the child env only |
| `keep env <names...> [--as a]` | print `export VAR=...` lines (whole-shell load) |
| `keep render <tmpl> --scope n [--as a] [--out f \| --stdout]` | fill a template from the vault |
| `keep agents [--out f] [--as a] [--template t] [--list-secrets]` | generate/update the agent instruction block |
| `keep git-credential <get\|store\|erase>` | git credential helper protocol |
| `keep daemon [--ttl secs]` | run the broker daemon |
| `keep lock` / `keep unlock` | drop / re-load the daemon's in-memory vault |
| `keep status` | show daemon/vault state and how the vault is encrypted |
| `keep audit [--tail N]` | view the audit log |
| `keep tui` | terminal dashboard (browse, reveal, lock, live audit) |

## Paths

| | |
|---|---|
| Vault | `~/.local/share/keep/vault.age` (0600) |
| PQ keyring | `~/.local/share/keep/identity.age` (0600, passphrase-encrypted; only with `--pq`) |
| Public index | `~/.local/share/keep/vault.index.json` (0600, cleartext — names/env/hosts only) |
| Audit log | `~/.local/share/keep/audit.log` (0600, JSONL) |
| Socket | `$XDG_RUNTIME_DIR/keep.sock` (0600) |

Set `KEEP_HOME` to relocate everything (tests/sandboxes). `KEEP_PASSPHRASE` and
`KEEP_AGENT` override the passphrase prompt and default agent name (handy for automation;
mind that env vars are readable by same-user processes).

## Development

```sh
cargo test     # unit (policy) + end-to-end CLI tests
cargo build
```
