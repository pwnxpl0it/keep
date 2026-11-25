//! `keep tui` — a terminal dashboard for the vault: browse, add, edit, delete, reveal,
//! copy, exec, pane switching, watch the live audit feed, and lock/unlock (with a
//! passphrase prompt) the daemon's in-memory vault.

use crate::client;
use crate::config::Paths;
use crate::protocol::{Request, Response, SecretMeta};
use crate::resolve::{GetOutcome, PutSpec, Resolver};
use crate::vault::{self, derive_env_name};
use age::secrecy::ExposeSecret;
use anyhow::Result;
use base64::Engine;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

const FIELD_LABELS: [&str; 5] = ["name", "env", "hosts", "allow", "value"];

/// Which pane the `tab` key / navigation keys act on.
#[derive(Clone, Copy, PartialEq)]
enum Focus {
    Secrets,
    Audit,
}

/// Add/edit form state. `editing` holds the original name when editing.
struct Form {
    editing: Option<String>,
    fields: [String; 5],
    idx: usize,
}

impl Form {
    fn blank() -> Self {
        Form { editing: None, fields: Default::default(), idx: 0 }
    }
    fn from_meta(m: &SecretMeta) -> Self {
        Form {
            editing: Some(m.name.clone()),
            fields: [
                m.name.clone(),
                m.env.clone().unwrap_or_else(|| derive_env_name(&m.name)),
                m.hosts.join(", "),
                // The allow-list is policy, hidden from metadata — can't prefill it. Left
                // blank, the edit keeps the existing policy; type here only to change it.
                String::new(),
                String::new(),
            ],
            idx: 0,
        }
    }
}

// --- palette (matches the mockup: green=trust, red=locked/denied, amber=revealed) ---
const GREEN: Color = Color::Rgb(0x3f, 0xb9, 0x50);
const RED: Color = Color::Rgb(0xf0, 0x54, 0x4a);
const WARN: Color = Color::Rgb(0xe3, 0xb3, 0x41);
const KEY: Color = Color::Rgb(0x5e, 0xc8, 0xd8);
const DIM: Color = Color::Rgb(0x6b, 0x7a, 0x8a);
const BORDER: Color = Color::Rgb(0x2b, 0x3a, 0x49);

struct AuditLine {
    ts: String,
    agent: String,
    action: String,
    secret: String,
    result: String,
}

struct App<'a> {
    paths: &'a Paths,
    resolver: Resolver<'a>,
    agent: String,
    daemon: bool,
    secrets: Vec<SecretMeta>,
    state: ListState,
    filter: String,
    filtering: bool,
    revealed: Option<String>,
    reveal_denied: bool,
    locked: bool,
    message: Option<String>,
    audit: Vec<AuditLine>,
    last_tick: Instant,
    form: Option<Form>,
    confirm_delete: Option<String>,
    exec_input: Option<String>,
    focus: Focus,
    audit_scroll: usize,
    should_quit: bool,
}

impl<'a> App<'a> {
    fn new(paths: &'a Paths) -> Result<Self> {
        let resolver = Resolver::new(paths)?;
        let daemon = resolver.is_daemon();
        let secrets = resolver.list()?;
        let mut state = ListState::default();
        if !secrets.is_empty() {
            state.select(Some(0));
        }
        let agent = std::env::var("KEEP_AGENT").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "tui".into());
        let mut app = App {
            paths,
            resolver,
            agent,
            daemon,
            secrets,
            state,
            filter: String::new(),
            filtering: false,
            revealed: None,
            reveal_denied: false,
            locked: false,
            message: None,
            audit: Vec::new(),
            last_tick: Instant::now(),
            form: None,
            confirm_delete: None,
            exec_input: None,
            focus: Focus::Secrets,
            audit_scroll: 0,
            should_quit: false,
        };
        app.load_audit();
        Ok(app)
    }

    fn filtered(&self) -> Vec<usize> {
        let f = self.filter.to_lowercase();
        self.secrets
            .iter()
            .enumerate()
            .filter(|(_, s)| f.is_empty() || s.name.to_lowercase().contains(&f))
            .map(|(i, _)| i)
            .collect()
    }

    fn current(&self) -> Option<usize> {
        let f = self.filtered();
        self.state.selected().and_then(|s| f.get(s).copied())
    }

    fn move_sel(&mut self, delta: i64) {
        let len = self.filtered().len();
        if len == 0 {
            self.state.select(None);
            return;
        }
        let cur = self.state.selected().unwrap_or(0) as i64;
        let next = (cur + delta).clamp(0, len as i64 - 1) as usize;
        self.state.select(Some(next));
        self.revealed = None;
        self.reveal_denied = false;
    }

    fn clamp_selection(&mut self) {
        let len = self.filtered().len();
        if len == 0 {
            self.state.select(None);
        } else {
            let cur = self.state.selected().unwrap_or(0).min(len - 1);
            self.state.select(Some(cur));
        }
    }

    fn toggle_reveal(&mut self) {
        if self.locked {
            self.message = Some("vault is locked".into());
            return;
        }
        if self.revealed.is_some() {
            self.revealed = None;
            self.reveal_denied = false;
            return;
        }
        let Some(i) = self.current() else { return };
        let name = self.secrets[i].name.clone();
        match self.resolver.get(&name, &self.agent) {
            Ok(GetOutcome::Value { value, .. }) => {
                self.revealed = Some(value);
                self.reveal_denied = false;
            }
            Ok(GetOutcome::Denied(r)) => {
                self.revealed = Some(format!("access denied — {r}"));
                self.reveal_denied = true;
            }
            Ok(GetOutcome::NotFound) => {
                self.revealed = Some("not found".into());
                self.reveal_denied = true;
            }
            Err(e) => self.message = Some(e.to_string()),
        }
        self.load_audit();
    }

    fn lock(&mut self) {
        if self.daemon {
            let _ = client::query(&self.paths.socket_file(), &Request::Lock);
            self.locked = true;
            self.revealed = None;
            self.message = Some("vault locked — in-memory secrets dropped. press l to unlock".into());
            self.load_audit();
        } else {
            self.message = Some("direct session (no daemon) — press q to exit".into());
        }
    }

    fn refresh(&mut self) {
        self.secrets = self.resolver.list().unwrap_or_default();
        self.clamp_selection();
        self.load_audit();
    }

    fn select_by_name(&mut self, name: &str) {
        if let Some(pos) = self.filtered().iter().position(|&i| self.secrets[i].name == name) {
            self.state.select(Some(pos));
        }
    }

    fn open_add(&mut self) {
        if self.locked {
            self.message = Some("unlock first".into());
            return;
        }
        self.form = Some(Form::blank());
    }

    fn open_edit(&mut self) {
        if self.locked {
            self.message = Some("unlock first".into());
            return;
        }
        if let Some(i) = self.current() {
            self.form = Some(Form::from_meta(&self.secrets[i]));
        }
    }

    /// Validate the open form and persist. Returns to browse on success.
    fn submit_form(&mut self) {
        let Some(form) = self.form.as_ref() else { return };
        let name = form.fields[0].trim().to_string();
        if name.is_empty() {
            self.message = Some("name is required".into());
            return;
        }
        let env = nonempty(&form.fields[1]);
        let hosts = split_commas(&form.fields[2]);
        let allow = split_commas(&form.fields[3]);
        let raw_value = form.fields[4].clone();
        let editing = form.editing.clone();
        let value = if raw_value.is_empty() {
            if editing.is_some() {
                None // keep existing
            } else {
                self.message = Some("value is required for a new secret".into());
                return;
            }
        } else {
            Some(raw_value)
        };

        // A rename removes the old entry first.
        if let Some(old) = &editing {
            if old != &name {
                if let Err(e) = self.resolver.remove(&self.agent, old) {
                    self.message = Some(e.to_string());
                    return;
                }
            }
        }
        let spec = PutSpec { name: name.clone(), value, env, hosts, allow, desc: None };
        match self.resolver.put(&self.agent, spec) {
            Ok(()) => {
                self.form = None;
                self.revealed = None;
                self.refresh();
                self.select_by_name(&name);
                self.message = Some(format!("saved '{name}'"));
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    fn do_delete(&mut self, name: &str) {
        match self.resolver.remove(&self.agent, name) {
            Ok(()) => {
                self.revealed = None;
                self.refresh();
                self.message = Some(format!("removed '{name}'"));
            }
            Err(e) => self.message = Some(e.to_string()),
        }
    }

    fn request_delete(&mut self) {
        if self.locked {
            self.message = Some("unlock first".into());
            return;
        }
        if let Some(i) = self.current() {
            self.confirm_delete = Some(self.secrets[i].name.clone());
        }
    }

    /// Copy the selected secret's value to the clipboard via OSC52.
    fn copy_selected(&mut self) {
        if self.locked {
            self.message = Some("vault is locked".into());
            return;
        }
        let Some(i) = self.current() else { return };
        let name = self.secrets[i].name.clone();
        match self.resolver.get(&name, &self.agent) {
            Ok(GetOutcome::Value { value, .. }) => {
                let how = copy_to_clipboard(&value);
                self.message = Some(format!("copied '{name}' to clipboard ({how})"));
            }
            Ok(GetOutcome::Denied(r)) => self.message = Some(format!("access denied — {r}")),
            Ok(GetOutcome::NotFound) => self.message = Some("not found".into()),
            Err(e) => self.message = Some(e.to_string()),
        }
        self.load_audit();
    }

    fn open_filter(&mut self) {
        self.filtering = true;
        self.filter.clear();
        self.state.select(Some(0));
    }

    fn toggle_focus(&mut self) {
        self.focus = match self.focus {
            Focus::Secrets => Focus::Audit,
            Focus::Audit => Focus::Secrets,
        };
    }

    fn scroll_audit(&mut self, delta: i64) {
        let max = self.audit.len().saturating_sub(1);
        let cur = self.audit_scroll as i64;
        self.audit_scroll = (cur + delta).clamp(0, max as i64) as usize;
    }


    fn load_audit(&mut self) {
        let path = self.paths.audit_file();
        let Ok(content) = std::fs::read_to_string(&path) else {
            self.audit.clear();
            return;
        };
        let mut lines: Vec<AuditLine> = content
            .lines()
            .rev()
            .take(200)
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|v| {
                let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("-").to_string();
                AuditLine { ts: g("ts"), agent: g("agent"), action: g("action"), secret: g("secret"), result: g("result") }
            })
            .collect();
        // Show most-recent first.
        lines.truncate(200);
        self.audit = lines;
    }

    fn tick(&mut self) {
        if self.last_tick.elapsed() >= Duration::from_millis(1500) {
            self.load_audit();
            self.last_tick = Instant::now();
        }
    }
}

pub fn run(paths: &Paths) -> Result<()> {
    // Build the resolver (may prompt for a passphrase) BEFORE taking over the screen.
    let mut app = App::new(paths)?;

    let mut terminal = ratatui::init();
    let res = event_loop(&mut terminal, &mut app);
    ratatui::restore();
    res
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> Result<()> {
    loop {
        terminal.draw(|f| draw(f, app))?;
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    break;
                }
                app.message = None;

                // Modes, in priority order.
                if app.exec_input.is_some() {
                    handle_exec_key(terminal, app, key.code);
                } else if app.form.is_some() {
                    handle_form_key(app, key.code);
                } else if app.confirm_delete.is_some() {
                    handle_confirm_key(app, key.code);
                } else if app.filtering {
                    handle_filter_key(app, key.code);
                } else {
                    handle_browse_key(terminal, app, key.code);
                }

                if app.should_quit {
                    break;
                }
            }
        }
        app.tick();
    }
    Ok(())
}

fn handle_browse_key(terminal: &mut ratatui::DefaultTerminal, app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Char('q') | KeyCode::Esc => app.should_quit = true,
        KeyCode::Char('j') | KeyCode::Down => match app.focus {
            Focus::Secrets => app.move_sel(1),
            Focus::Audit => app.scroll_audit(1),
        },
        KeyCode::Char('k') | KeyCode::Up => match app.focus {
            Focus::Secrets => app.move_sel(-1),
            Focus::Audit => app.scroll_audit(-1),
        },
        KeyCode::Char('r') | KeyCode::Enter => app.toggle_reveal(),
        KeyCode::Char('c') => app.copy_selected(),
        KeyCode::Char('e') => app.exec_input = Some(String::new()),
        KeyCode::Char('a') => app.open_add(),
        KeyCode::Char('E') => app.open_edit(),
        KeyCode::Char('d') => app.request_delete(),
        KeyCode::Char('l') => {
            if app.locked {
                unlock(terminal, app);
            } else {
                app.lock();
            }
        }
        KeyCode::Char('/') => app.open_filter(),
        KeyCode::Tab | KeyCode::BackTab => app.toggle_focus(),
        KeyCode::Char('g') => app.refresh(),
        _ => {}
    }
}

fn handle_form_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc => app.form = None,
        KeyCode::Enter => app.submit_form(),
        KeyCode::Tab | KeyCode::Down => {
            if let Some(f) = app.form.as_mut() {
                f.idx = (f.idx + 1) % FIELD_LABELS.len();
            }
        }
        KeyCode::BackTab | KeyCode::Up => {
            if let Some(f) = app.form.as_mut() {
                f.idx = (f.idx + FIELD_LABELS.len() - 1) % FIELD_LABELS.len();
            }
        }
        KeyCode::Backspace => {
            if let Some(f) = app.form.as_mut() {
                f.fields[f.idx].pop();
            }
        }
        KeyCode::Char(c) => {
            if let Some(f) = app.form.as_mut() {
                f.fields[f.idx].push(c);
            }
        }
        _ => {}
    }
}

fn handle_confirm_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
            if let Some(name) = app.confirm_delete.take() {
                app.do_delete(&name);
            }
        }
        _ => app.confirm_delete = None,
    }
}

fn handle_filter_key(app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Enter | KeyCode::Esc => app.filtering = false,
        KeyCode::Backspace => {
            app.filter.pop();
            app.state.select(Some(0));
            app.clamp_selection();
        }
        KeyCode::Char(c) => {
            app.filter.push(c);
            app.state.select(Some(0));
            app.clamp_selection();
        }
        _ => {}
    }
}

fn handle_exec_key(terminal: &mut ratatui::DefaultTerminal, app: &mut App, code: KeyCode) {
    match code {
        KeyCode::Esc => app.exec_input = None,
        KeyCode::Backspace => {
            if let Some(s) = app.exec_input.as_mut() {
                s.pop();
            }
        }
        KeyCode::Char(c) => {
            if let Some(s) = app.exec_input.as_mut() {
                s.push(c);
            }
        }
        KeyCode::Enter => run_exec(terminal, app),
        _ => {}
    }
}

/// Suspend the TUI, run `sh -c <cmd>` with the selected secret injected into its
/// environment, then resume. The value never touches the TUI's own screen.
fn run_exec(terminal: &mut ratatui::DefaultTerminal, app: &mut App) {
    let cmd = app.exec_input.take().unwrap_or_default();
    if cmd.trim().is_empty() {
        return;
    }
    if app.locked {
        app.message = Some("vault is locked".into());
        return;
    }
    let Some(i) = app.current() else { return };
    let name = app.secrets[i].name.clone();
    let (value, env, _) = match app.resolver.require(&name, &app.agent) {
        Ok(t) => t,
        Err(e) => {
            app.message = Some(e.to_string());
            return;
        }
    };
    let var = env.unwrap_or_else(|| derive_env_name(&name));

    ratatui::restore();
    println!("\n\x1b[1m$ keep exec --scope {name} -- {cmd}\x1b[0m  (injected {var})\n");
    let status = std::process::Command::new("sh").arg("-c").arg(&cmd).env(&var, &value).status();
    match status {
        Ok(s) => println!("\n[keep] command exited: {s}"),
        Err(e) => println!("\n[keep] failed to run: {e}"),
    }
    println!("[keep] press Enter to return…");
    let mut _l = String::new();
    let _ = std::io::stdin().read_line(&mut _l);

    *terminal = ratatui::init();
    let _ = terminal.clear();
    app.load_audit();
    app.message = Some(format!("exec: injected {var} into child (not shown here)"));
}

/// Re-unlock the daemon's vault. Suspends the TUI so the no-echo passphrase prompt uses
/// the real terminal, sends the passphrase to the daemon, then resumes and reconnects.
/// The passphrase is never echoed and never drawn on the TUI.
fn unlock(terminal: &mut ratatui::DefaultTerminal, app: &mut App) {
    if !app.locked {
        return;
    }
    if !app.daemon {
        // A direct (no-daemon) session holds its own vault; there's nothing to re-unlock.
        app.message = Some("no daemon to unlock (direct session) — press q to exit".into());
        return;
    }

    ratatui::restore();
    println!("\n\x1b[1m[keep] unlock vault\x1b[0m");
    // obtain_passphrase honors KEEP_PASSPHRASE, else prompts with no echo.
    let pass = vault::obtain_passphrase(false);
    let resp = pass.as_ref().map(|p| {
        let req = Request::Unlock { passphrase: p.expose_secret().to_string() };
        client::query(&app.paths.socket_file(), &req)
    });

    *terminal = ratatui::init();
    let _ = terminal.clear();

    match resp {
        Err(e) => app.message = Some(format!("unlock cancelled: {e}")),
        Ok(Ok(Some(Response::Ok))) => match Resolver::new(app.paths) {
            Ok(r) => {
                app.resolver = r;
                app.daemon = app.resolver.is_daemon();
                app.locked = false;
                app.revealed = None;
                app.refresh();
                app.message = Some("vault unlocked".into());
            }
            Err(e) => app.message = Some(format!("unlocked, but reconnect failed: {e}")),
        },
        Ok(Ok(Some(Response::Error { message }))) => {
            app.message = Some(format!("unlock failed: {message}"));
        }
        Ok(_) => app.message = Some("unlock failed: no daemon response".into()),
    }
}

/// Copy `value` to the clipboard via two independent mechanisms, so it works both locally
/// and over SSH: a native clipboard command (when one is available) and an OSC52 escape
/// (which a terminal, including a remote one, turns into a clipboard write). Returns a short
/// label of what was used, for the status line. No-ops when not attached to a terminal
/// (tests / pipes) so it never emits escapes or spawns tools there.
fn copy_to_clipboard(value: &str) -> &'static str {
    if !std::io::stdout().is_terminal() {
        return "skipped (no tty)";
    }
    let native = native_clipboard_copy(value);
    osc52_copy(value);
    native.unwrap_or("OSC52")
}

/// Pipe `value` into the first available platform clipboard command (via stdin, so it never
/// appears in argv/`ps`). Returns the label to show on success.
fn native_clipboard_copy(value: &str) -> Option<&'static str> {
    let mut candidates: Vec<(&str, Vec<&str>)> = Vec::new();
    if std::env::var_os("WSL_DISTRO_NAME").is_some() || std::env::var_os("WSLENV").is_some() {
        candidates.push(("clip.exe", vec![])); // WSL → Windows clipboard
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        candidates.push(("wl-copy", vec![]));
    }
    if std::env::var_os("DISPLAY").is_some() {
        candidates.push(("xclip", vec!["-selection", "clipboard"]));
        candidates.push(("xsel", vec!["--clipboard", "--input"]));
    }
    if cfg!(target_os = "macos") {
        candidates.push(("pbcopy", vec![]));
    }
    for (prog, args) in candidates {
        if run_with_stdin(prog, &args, value) {
            return Some("clipboard");
        }
    }
    None
}

fn run_with_stdin(prog: &str, args: &[&str], input: &str) -> bool {
    use std::process::{Command, Stdio};
    let Ok(mut child) = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false; // tool not installed
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(input.as_bytes()).is_err() {
            let _ = child.wait();
            return false;
        }
    }
    matches!(child.wait(), Ok(s) if s.success())
}

/// Build the OSC52 clipboard-set escape, wrapped for tmux/screen passthrough when needed —
/// a bare sequence is swallowed inside a multiplexer.
fn osc52_sequence(value: &str, tmux: bool, screen: bool) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(value.as_bytes());
    let osc = format!("\x1b]52;c;{b64}\x07");
    if tmux {
        // tmux passthrough: wrap in DCS and double every ESC in the payload.
        format!("\x1bPtmux;{}\x1b\\", osc.replace('\x1b', "\x1b\x1b"))
    } else if screen {
        format!("\x1bP{}\x1b\\", osc.replace('\x1b', "\x1b\x1b"))
    } else {
        osc
    }
}

fn osc52_copy(value: &str) {
    let tmux = std::env::var_os("TMUX").is_some();
    let screen = std::env::var("TERM").map(|t| t.starts_with("screen")).unwrap_or(false);
    let seq = osc52_sequence(value, tmux, screen);
    let mut out = std::io::stdout();
    let _ = out.write_all(seq.as_bytes());
    let _ = out.flush();
}

fn draw(f: &mut Frame, app: &App) {
    let root = Layout::vertical([Constraint::Length(3), Constraint::Min(0), Constraint::Length(1)])
        .split(f.area());
    draw_title(f, app, root[0]);

    let body = Layout::horizontal([Constraint::Length(32), Constraint::Min(0)]).split(root[1]);
    draw_secrets(f, app, body[0]);

    let right = Layout::vertical([Constraint::Min(0), Constraint::Percentage(42)]).split(body[1]);
    draw_detail(f, app, right[0]);
    draw_audit(f, app, right[1]);

    draw_footer(f, app, root[2]);

    if app.form.is_some() {
        draw_form(f, app);
    } else if let Some(name) = &app.confirm_delete {
        draw_confirm(f, name);
    }
}

fn draw_form(f: &mut Frame, app: &App) {
    let Some(form) = app.form.as_ref() else { return };
    let title = match &form.editing {
        Some(n) => format!(" edit · {n} "),
        None => " add secret ".to_string(),
    };
    let area = centered(60, 15, f.area());
    f.render_widget(Clear, area);

    let mut lines: Vec<Line> = vec![Line::raw("")];
    for (i, label) in FIELD_LABELS.iter().enumerate() {
        let active = i == form.idx;
        let raw = &form.fields[i];
        let shown = if i == 4 {
            // value field: mask what's typed; note "unchanged" on edit when empty
            if raw.is_empty() {
                if form.editing.is_some() { "(unchanged)".to_string() } else { String::new() }
            } else {
                "•".repeat(raw.chars().count())
            }
        } else {
            raw.clone()
        };
        let cursor = if active { "▏" } else { "" };
        let label_style = Style::new().fg(if active { GREEN } else { KEY });
        let val_style = if i == 4 && raw.is_empty() && form.editing.is_some() {
            Style::new().fg(DIM)
        } else {
            Style::new().fg(Color::White)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("  {:<7} ", label), label_style),
            Span::styled(format!("{shown}{cursor}"), val_style),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "  Tab/↑↓ field   Enter save   Esc cancel",
        Style::new().fg(DIM),
    )));

    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::new().fg(GREEN))
            .title(Span::styled(title, Style::new().fg(GREEN).add_modifier(Modifier::BOLD))),
    );
    f.render_widget(p, area);
}

fn draw_confirm(f: &mut Frame, name: &str) {
    let area = centered(44, 7, f.area());
    f.render_widget(Clear, area);
    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("  delete ", Style::new().fg(Color::White)),
            Span::styled(format!("'{name}'"), Style::new().fg(RED).add_modifier(Modifier::BOLD)),
            Span::styled("?", Style::new().fg(Color::White)),
        ]),
        Line::raw(""),
        Line::from(Span::styled("  y confirm   ·   n / esc cancel", Style::new().fg(DIM))),
    ];
    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::new().fg(RED))
            .title(Span::styled(" confirm ", Style::new().fg(RED).add_modifier(Modifier::BOLD))),
    );
    f.render_widget(p, area);
}

/// A centered rectangle `w` columns by `h` rows (clamped to the area).
fn centered(w: u16, h: u16, area: Rect) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect { x, y, width: w, height: h }
}

fn draw_title(f: &mut Frame, app: &App, area: Rect) {
    let (state_txt, state_col) = if app.locked { ("● LOCKED", RED) } else { ("● unlocked", GREEN) };
    let backend = if app.daemon { "daemon" } else { "direct" };
    let line = Line::from(vec![
        Span::styled("▌", Style::new().fg(GREEN)),
        Span::styled("keep", Style::new().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled("  credential broker", Style::new().fg(DIM)),
        Span::raw("    "),
        Span::styled(state_txt, Style::new().fg(state_col).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  ·  {} secrets", app.secrets.len()), Style::new().fg(DIM)),
        Span::styled(format!("  ·  {backend}"), Style::new().fg(DIM)),
    ]);
    let p = Paragraph::new(line).block(block("", false));
    f.render_widget(p, area);
}

fn draw_secrets(f: &mut Frame, app: &App, area: Rect) {
    let title = if app.filtering || !app.filter.is_empty() {
        format!(" secrets  /{} ", app.filter)
    } else {
        " secrets ".to_string()
    };
    let items: Vec<ListItem> = app
        .filtered()
        .iter()
        .map(|&i| {
            let s = &app.secrets[i];
            ListItem::new(Line::from(vec![Span::styled(s.name.clone(), Style::new().fg(Color::Gray))]))
        })
        .collect();
    let list = List::new(items)
        .block(block(&title, app.focus == Focus::Secrets))
        .highlight_style(Style::new().fg(Color::White).bg(Color::Rgb(0x12, 0x1b, 0x24)).add_modifier(Modifier::BOLD))
        .highlight_symbol("▌ ");
    let mut st = app.state.clone();
    f.render_stateful_widget(list, area, &mut st);
}

fn draw_detail(f: &mut Frame, app: &App, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    if app.locked {
        lines.push(Line::from(Span::styled("▓ vault locked", Style::new().fg(RED).add_modifier(Modifier::BOLD))));
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled("The daemon dropped the in-memory vault. Restart it with `keep daemon`.", Style::new().fg(DIM))));
    } else if let Some(i) = app.current() {
        let s = &app.secrets[i];
        let env = s.env.clone().unwrap_or_else(|| derive_env_name(&s.name));
        lines.push(Line::from(Span::styled(s.name.clone(), Style::new().fg(Color::White).add_modifier(Modifier::BOLD))));
        lines.push(Line::raw(""));
        lines.push(kv("env", Span::styled(env, Style::new().fg(Color::Gray))));
        lines.push(kv("hosts", Span::styled(if s.hosts.is_empty() { "—".into() } else { s.hosts.join(", ") }, Style::new().fg(Color::Gray))));
        // The allow-list is policy, not metadata — deliberately not shown here (see `keep acl`).
        if let Some(d) = &s.description {
            lines.push(kv("desc", Span::styled(d.clone(), Style::new().fg(Color::Gray))));
        }
        if let Some(u) = &s.updated {
            lines.push(kv("updated", Span::styled(u.clone(), Style::new().fg(DIM))));
        }
        let value_span = match &app.revealed {
            Some(v) if app.reveal_denied => Span::styled(v.clone(), Style::new().fg(RED)),
            Some(v) => Span::styled(v.clone(), Style::new().fg(WARN).add_modifier(Modifier::BOLD)),
            None => Span::styled("•••••••••••••••   press ⏎ to reveal", Style::new().fg(DIM)),
        };
        lines.push(kv("value", value_span));
    } else {
        lines.push(Line::from(Span::styled("no secret selected", Style::new().fg(DIM))));
    }
    let p = Paragraph::new(lines).block(block(" detail ", false)).wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn draw_audit(f: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .audit
        .iter()
        .skip(app.audit_scroll)
        .map(|a| {
            let res_col = match a.result.as_str() {
                "granted" | "ok" => GREEN,
                "denied" => RED,
                _ => WARN,
            };
            let ts = a.ts.get(11..19).unwrap_or(&a.ts).to_string();
            ListItem::new(Line::from(vec![
                Span::styled(format!("{ts:<9}"), Style::new().fg(DIM)),
                Span::styled(format!("{:<10}", trunc(&a.agent, 10)), Style::new().fg(Color::Gray)),
                Span::styled(format!("{:<7}", trunc(&a.action, 7)), Style::new().fg(KEY)),
                Span::styled(format!("{:<16}", trunc(&a.secret, 16)), Style::new().fg(Color::Gray)),
                Span::styled(a.result.clone(), Style::new().fg(res_col).add_modifier(Modifier::BOLD)),
            ]))
        })
        .collect();
    let list = List::new(items).block(block(" audit log · live ", app.focus == Focus::Audit));
    f.render_widget(list, area);
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let line = if let Some(cmd) = &app.exec_input {
        let i = app.current();
        let name = i.map(|i| app.secrets[i].name.as_str()).unwrap_or("—");
        Line::from(vec![
            Span::styled(format!(" exec [{name}]: "), Style::new().fg(KEY)),
            Span::styled(format!("{cmd}▏"), Style::new().fg(Color::White)),
            Span::styled("   enter run · esc cancel", Style::new().fg(DIM)),
        ])
    } else if let Some(m) = &app.message {
        Line::from(Span::styled(format!(" {m}"), Style::new().fg(WARN)))
    } else if app.filtering {
        Line::from(vec![
            Span::styled(" filter: ", Style::new().fg(KEY)),
            Span::styled(format!("{}▏", app.filter), Style::new().fg(Color::White)),
            Span::styled("   enter/esc done", Style::new().fg(DIM)),
        ])
    } else {
        let mut spans = Vec::new();
        let lock_label = if app.locked { "unlock" } else { "lock" };
        let keys = [
            ("↑↓/jk", "nav"), ("⏎", "reveal"), ("c", "copy"), ("e", "exec"),
            ("a", "add"), ("E", "edit"), ("d", "del"), ("l", lock_label),
            ("/", "filter"), ("tab", "pane"), ("q", "quit"),
        ];
        for (k, label) in keys {
            spans.push(Span::styled(format!(" {k} "), Style::new().fg(KEY)));
            spans.push(Span::styled(label, Style::new().fg(DIM)));
        }
        Line::from(spans)
    };
    f.render_widget(Paragraph::new(line), area);
}

// --- helpers ---
fn block(title: &str, focus: bool) -> Block<'static> {
    let bc = if focus { GREEN } else { BORDER };
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(bc))
        .title(Span::styled(title.to_string(), Style::new().fg(if focus { GREEN } else { DIM }).add_modifier(Modifier::BOLD)))
}

fn kv<'a>(k: &'a str, v: Span<'a>) -> Line<'a> {
    Line::from(vec![Span::styled(format!("{k:<9}"), Style::new().fg(KEY)), v])
}

fn nonempty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn split_commas(s: &str) -> Vec<String> {
    s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n.saturating_sub(1)).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Secret, Vault};
    use ratatui::backend::TestBackend;
    use std::sync::Mutex;

    // These tests mutate process-global env (KEEP_HOME/KEEP_PASSPHRASE); serialize them.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Set KEEP_HOME to a fresh dir, seed a vault with one `github` secret, return paths.
    fn setup(tag: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("keep-tui-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("KEEP_HOME", &dir);
        std::env::set_var("KEEP_PASSPHRASE", "pw");
        let paths = Paths::resolve().unwrap();
        paths.ensure_dirs().unwrap();
        let pass = crate::vault::obtain_passphrase(false).unwrap();
        let mut v = Vault::new();
        v.secrets.insert(
            "github".into(),
            Secret {
                value: "ghp_SECRET".into(),
                env: Some("GITHUB_TOKEN".into()),
                allowed_agents: vec!["*".into()],
                hosts: vec!["github.com".into()],
                description: None,
                created: None,
                updated: None,
            },
        );
        v.save(&paths.vault_file(), &pass).unwrap();
        paths
    }

    #[test]
    fn renders_a_frame_headless() {
        let _g = ENV_LOCK.lock().unwrap();
        let paths = setup("render");

        let app = App::new(&paths).unwrap();
        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw(f, &app)).unwrap();

        let buf = term.backend().buffer();
        let area = *buf.area();
        let mut text = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                text.push_str(buf[(x, y)].symbol());
            }
        }

        if std::env::var("KEEP_TUI_SNAPSHOT").is_ok() {
            for y in 0..area.height {
                let mut row = String::new();
                for x in 0..area.width {
                    row.push_str(buf[(x, y)].symbol());
                }
                eprintln!("{}", row.trim_end());
            }
        }

        assert!(text.contains("keep"), "title missing");
        assert!(text.contains("secrets"), "secrets pane missing");
        assert!(text.contains("github"), "secret name missing");
        assert!(text.contains("audit"), "audit pane missing");
        // Value must stay masked until revealed — the plaintext must not be on screen.
        assert!(!text.contains("ghp_SECRET"), "TUI leaked an unrevealed secret value");

        std::env::remove_var("KEEP_HOME");
        std::env::remove_var("KEEP_PASSPHRASE");
    }

    #[test]
    fn osc52_wraps_for_multiplexers() {
        let plain = osc52_sequence("hi", false, false);
        assert!(plain.starts_with("\x1b]52;c;") && plain.ends_with('\x07'), "plain OSC52 shape");
        assert!(!plain.contains("\x1bPtmux;"));

        let tmuxed = osc52_sequence("hi", true, false);
        assert!(tmuxed.starts_with("\x1bPtmux;"), "tmux DCS prefix");
        assert!(tmuxed.ends_with("\x1b\\"), "tmux DCS terminator");
        assert!(tmuxed.contains("\x1b\x1b]52;c;"), "ESC must be doubled inside tmux passthrough");

        let screened = osc52_sequence("hi", false, true);
        assert!(screened.starts_with("\x1bP") && screened.ends_with("\x1b\\"));
    }

    #[test]
    fn footer_offers_unlock_when_locked() {
        let _g = ENV_LOCK.lock().unwrap();
        let paths = setup("lockedfooter");

        let mut app = App::new(&paths).unwrap();
        app.locked = true;
        app.message = None; // let the keybar render (not a status message)

        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw(f, &app)).unwrap();
        let buf = term.backend().buffer();
        let area = *buf.area();
        let mut text = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                text.push_str(buf[(x, y)].symbol());
            }
        }

        // While locked the status bar reads "LOCKED" (never "unlocked"), so the only source
        // of "unlock" on screen is the footer's `l` label — proving the toggle wiring.
        assert!(text.contains("unlock"), "footer should offer 'unlock' when locked");

        std::env::remove_var("KEEP_HOME");
        std::env::remove_var("KEEP_PASSPHRASE");
    }

    #[test]
    fn add_edit_delete_direct_mode() {
        let _g = ENV_LOCK.lock().unwrap();
        let paths = setup("writes");
        let mut app = App::new(&paths).unwrap();
        assert_eq!(app.secrets.len(), 1);

        // Add a new secret through the form.
        app.open_add();
        {
            let form = app.form.as_mut().unwrap();
            form.fields[0] = "npm".into();
            form.fields[1] = "NPM_TOKEN".into();
            form.fields[4] = "npm_abc".into();
            form.idx = 4;
        }
        if std::env::var("KEEP_TUI_SNAPSHOT").is_ok() {
            let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
            term.draw(|f| draw(f, &app)).unwrap();
            let buf = term.backend().buffer();
            let area = *buf.area();
            for y in 0..area.height {
                let mut row = String::new();
                for x in 0..area.width {
                    row.push_str(buf[(x, y)].symbol());
                }
                eprintln!("{}", row.trim_end());
            }
        }
        app.submit_form();
        assert!(app.form.is_none(), "form should close on success: {:?}", app.message);
        assert!(app.secrets.iter().any(|s| s.name == "npm"), "add failed: {:?}", app.message);

        // Edit it: change the env var, leave the value blank (kept).
        app.select_by_name("npm");
        app.open_edit();
        {
            let form = app.form.as_mut().unwrap();
            form.fields[1] = "NPM_AUTH".into();
        }
        app.submit_form();
        let npm = app.secrets.iter().find(|s| s.name == "npm").expect("npm gone after edit");
        assert_eq!(npm.env.as_deref(), Some("NPM_AUTH"));

        // Value was preserved across the edit (verify via a fresh direct read).
        let r = Resolver::new(&paths).unwrap();
        let (val, _, _) = r.require("npm", "tui").unwrap();
        assert_eq!(val, "npm_abc");

        // Delete it.
        app.do_delete("npm");
        assert!(!app.secrets.iter().any(|s| s.name == "npm"), "delete failed: {:?}", app.message);

        std::env::remove_var("KEEP_HOME");
        std::env::remove_var("KEEP_PASSPHRASE");
    }

    #[test]
    fn copy_edit_key_and_focus() {
        let _g = ENV_LOCK.lock().unwrap();
        let paths = setup("copyfocus");
        let mut app = App::new(&paths).unwrap();

        // Copy pulls the value (scope '*') and reports success without showing it.
        app.copy_selected();
        assert!(app.message.as_deref().unwrap_or("").contains("copied"), "copy message: {:?}", app.message);

        // The edit key opens the edit form for the selection.
        app.open_edit();
        assert!(app.form.as_ref().and_then(|f| f.editing.clone()).is_some(), "edit should open with an original name");
        app.form = None;

        // Tab switches the active pane; j/k then scroll the audit log.
        assert!(matches!(app.focus, Focus::Secrets));
        app.toggle_focus();
        assert!(matches!(app.focus, Focus::Audit));
        app.scroll_audit(1); // must not panic even with a short log

        std::env::remove_var("KEEP_HOME");
        std::env::remove_var("KEEP_PASSPHRASE");
    }
}
