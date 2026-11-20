//! `keep tui` — a terminal dashboard for the vault: browse secrets, reveal values,
//! watch the live audit feed, and lock. Read/ops focused; add/edit/remove stay on the CLI.

use crate::client;
use crate::config::Paths;
use crate::protocol::{Request, SecretMeta};
use crate::resolve::{GetOutcome, Resolver};
use crate::vault::derive_env_name;
use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use std::time::{Duration, Instant};

// --- palette (matches the mockup: green=trust, red=locked/denied, amber=revealed) ---
const GREEN: Color = Color::Rgb(0x3f, 0xb9, 0x50);
const RED: Color = Color::Rgb(0xf0, 0x54, 0x4a);
const WARN: Color = Color::Rgb(0xe3, 0xb3, 0x41);
const KEY: Color = Color::Rgb(0x5e, 0xc8, 0xd8);
const MAG: Color = Color::Rgb(0xb5, 0x7e, 0xdc);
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
            self.message = Some("vault locked — in-memory secrets dropped".into());
            self.load_audit();
        } else {
            self.message = Some("direct session (no daemon) — press q to exit".into());
        }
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

fn event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
) -> Result<()> {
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
                if app.filtering {
                    match key.code {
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
                } else {
                    match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Char('j') | KeyCode::Down => app.move_sel(1),
                        KeyCode::Char('k') | KeyCode::Up => app.move_sel(-1),
                        KeyCode::Char('r') | KeyCode::Enter => app.toggle_reveal(),
                        KeyCode::Char('l') => app.lock(),
                        KeyCode::Char('/') => {
                            app.filtering = true;
                            app.filter.clear();
                            app.state.select(Some(0));
                        }
                        KeyCode::Char('g') => {
                            app.secrets = app.resolver.list().unwrap_or_default();
                            app.clamp_selection();
                            app.load_audit();
                        }
                        _ => {}
                    }
                }
            }
        }
        app.tick();
    }
    Ok(())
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
        .block(block(&title, true))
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
        lines.push(kv("allow", Span::styled(s.allowed_agents.join(", "), Style::new().fg(MAG))));
        if let Some(d) = &s.description {
            lines.push(kv("desc", Span::styled(d.clone(), Style::new().fg(Color::Gray))));
        }
        if let Some(u) = &s.updated {
            lines.push(kv("updated", Span::styled(u.clone(), Style::new().fg(DIM))));
        }
        let value_span = match &app.revealed {
            Some(v) if app.reveal_denied => Span::styled(v.clone(), Style::new().fg(RED)),
            Some(v) => Span::styled(v.clone(), Style::new().fg(WARN).add_modifier(Modifier::BOLD)),
            None => Span::styled("•••••••••••••••   press r to reveal", Style::new().fg(DIM)),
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
    let list = List::new(items).block(block(" audit log · live ", false));
    f.render_widget(list, area);
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let line = if let Some(m) = &app.message {
        Line::from(Span::styled(format!(" {m}"), Style::new().fg(WARN)))
    } else if app.filtering {
        Line::from(vec![
            Span::styled(" filter: ", Style::new().fg(KEY)),
            Span::styled(format!("{}▏", app.filter), Style::new().fg(Color::White)),
            Span::styled("   enter/esc done", Style::new().fg(DIM)),
        ])
    } else {
        let mut spans = Vec::new();
        for (k, label) in [("↑↓/jk", "move"), ("r", "reveal"), ("l", "lock"), ("/", "filter"), ("g", "refresh"), ("q", "quit")] {
            spans.push(Span::styled(format!("  {k} "), Style::new().fg(KEY)));
            spans.push(Span::styled(format!("{label}"), Style::new().fg(DIM)));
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

    #[test]
    fn renders_a_frame_headless() {
        let dir = std::env::temp_dir().join(format!("keep-tui-{}", std::process::id()));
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
