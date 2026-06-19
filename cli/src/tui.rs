//! Interactive terminal UI built on ratatui. Drives the same Python scripts as
//! the CLI through crate::invoke_python, so the two behave identically.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};
use ratatui::{DefaultTerminal, Frame};

// palette, readable on dark terminals
const ACCENT: Color = Color::Rgb(137, 180, 250); // blue
const MAUVE: Color = Color::Rgb(203, 166, 247);
const OK: Color = Color::Rgb(166, 227, 161); // green
const WARN: Color = Color::Rgb(249, 226, 175); // yellow
const ERR: Color = Color::Rgb(243, 139, 168); // red
const DIM: Color = Color::Rgb(127, 132, 156); // gray
const FG: Color = Color::Rgb(205, 214, 244);

// wordmark for the welcome screen
const BANNER: &[&str] = &[
    "███╗   ██╗██╗   ██╗██╗  ██╗ ██████╗  █████╗ ████████╗███████╗",
    "████╗  ██║╚██╗ ██╔╝╚██╗██╔╝██╔════╝ ██╔══██╗╚══██╔══╝██╔════╝",
    "██╔██╗ ██║ ╚████╔╝  ╚███╔╝ ██║  ███╗███████║   ██║   █████╗  ",
    "██║╚██╗██║  ╚██╔╝   ██╔██╗ ██║   ██║██╔══██║   ██║   ██╔══╝  ",
    "██║ ╚████║   ██║   ██╔╝ ██╗╚██████╔╝██║  ██║   ██║   ███████╗",
    "╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝",
];
const BANNER_WIDTH: u16 = 60;

struct EncFile {
    filename: String, // e.g. "secret.txt.enc"
    path: String,     // e.g. "storage/secret.txt.enc" (relative to project root)
    policy: String,
    original: String,
}

#[derive(Clone, Copy)]
enum Action {
    Keygen,
    Encrypt,
    Decrypt,
}

struct Field {
    label: String,
    value: String,
    hint: String,
}

struct Form {
    action: Action,
    title: String,
    fields: Vec<Field>,
    focus: usize,
}

enum Screen {
    Main,
    Help,
}

/// One row of the Access Matrix: a user and whether they can open the file.
struct AccessRow {
    user: String,
    attrs: Vec<String>,
    allowed: bool,
}

struct AccessView {
    original: String,
    policy: String,
    rows: Vec<AccessRow>,
}

struct App {
    root: PathBuf,
    files: Vec<EncFile>,
    list_state: ListState,
    users: Vec<String>,
    log: Vec<Line<'static>>,
    screen: Screen,
    form: Option<Form>,
    access: Option<AccessView>,
    should_quit: bool,
    system_ready: bool,
}

pub fn run(root: PathBuf) -> std::io::Result<()> {
    let mut terminal = ratatui::init();
    let mut app = App::new(root);
    let result = app.run_loop(&mut terminal);
    ratatui::restore();
    result
}

impl App {
    fn new(root: PathBuf) -> Self {
        let mut app = App {
            root,
            files: Vec::new(),
            list_state: ListState::default(),
            users: Vec::new(),
            log: Vec::new(),
            screen: Screen::Main,
            form: None,
            access: None,
            should_quit: false,
            system_ready: false,
        };
        app.push_log(Line::from(Span::styled(
            "Welcome to nyxgate. Press ? for help, q to quit.",
            Style::default().fg(DIM),
        )));
        app.refresh();
        app
    }

    fn run_loop(&mut self, terminal: &mut DefaultTerminal) -> std::io::Result<()> {
        while !self.should_quit {
            terminal.draw(|f| self.draw(f))?;
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    self.on_key(key);
                }
            }
        }
        Ok(())
    }

    fn refresh(&mut self) {
        self.system_ready = self.root.join("keys").join("public.key").is_file();
        self.scan_files();
        self.scan_users();
        if self.files.is_empty() {
            self.list_state.select(None);
        } else {
            let sel = self.list_state.selected().unwrap_or(0).min(self.files.len() - 1);
            self.list_state.select(Some(sel));
        }
    }

    fn scan_files(&mut self) {
        self.files.clear();
        let storage = self.root.join("storage");
        let Ok(entries) = std::fs::read_dir(&storage) else {
            return;
        };
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".enc"))
            .collect();
        names.sort();
        for filename in names {
            let rel = format!("storage/{filename}");
            let (policy, original) = inspect_policy(&self.root, &rel)
                .unwrap_or_else(|| ("<unreadable>".into(), "<unknown>".into()));
            self.files.push(EncFile { filename, path: rel, policy, original });
        }
    }

    fn scan_users(&mut self) {
        self.users.clear();
        let users_dir = self.root.join("keys").join("users");
        if let Ok(entries) = std::fs::read_dir(&users_dir) {
            for e in entries.flatten() {
                if let Ok(name) = e.file_name().into_string() {
                    if let Some(stem) = name.strip_suffix(".key") {
                        self.users.push(stem.to_string());
                    }
                }
            }
            self.users.sort();
        }
    }

    fn selected_file(&self) -> Option<&EncFile> {
        self.list_state.selected().and_then(|i| self.files.get(i))
    }

    fn push_log(&mut self, line: Line<'static>) {
        self.log.push(line);
        if self.log.len() > 300 {
            let excess = self.log.len() - 300;
            self.log.drain(0..excess);
        }
    }

    fn log_header(&mut self, action: &str) {
        self.push_log(Line::from(Span::styled(
            format!("── {action} ──"),
            Style::default().fg(MAUVE).add_modifier(Modifier::BOLD),
        )));
    }

    /// Render a JSON result into colored log lines.
    fn log_result(&mut self, v: &Value) {
        let status = v["status"].as_str().unwrap_or("unknown");
        let message = v["message"].as_str().unwrap_or("(no message)");
        let (mark, color) = match status {
            "success" => ("✓", OK),
            "denied" => ("✗", WARN),
            "error" => ("✗", ERR),
            _ => ("?", FG),
        };
        self.push_log(Line::from(vec![
            Span::styled(format!("{mark} "), Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::styled(message.to_string(), Style::default().fg(color)),
        ]));
        for key in &["output_file", "policy", "attributes", "user_attributes", "required_policy", "key_file", "public_key", "master_key"] {
            if let Some(val) = v.get(*key) {
                if !val.is_null() {
                    let shown = match val.as_str() {
                        Some(s) => s.to_string(),
                        None => val.to_string(),
                    };
                    self.push_log(Line::from(vec![
                        Span::styled(format!("    {key}: "), Style::default().fg(DIM)),
                        Span::styled(shown, Style::default().fg(FG)),
                    ]));
                }
            }
        }
    }

    fn log_error(&mut self, msg: String) {
        self.push_log(Line::from(vec![
            Span::styled("✗ ", Style::default().fg(ERR).add_modifier(Modifier::BOLD)),
            Span::styled(msg, Style::default().fg(ERR)),
        ]));
    }

    fn on_key(&mut self, key: KeyEvent) {
        if self.form.is_some() {
            self.on_key_form(key);
            return;
        }
        if self.access.is_some() {
            // any key closes the access overlay
            self.access = None;
            return;
        }
        if matches!(self.screen, Screen::Help) {
            // these close help
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter) {
                self.screen = Screen::Main;
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Char('?') | KeyCode::Char('h') => self.screen = Screen::Help,
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Char('r') => {
                self.refresh();
                self.push_log(Line::from(Span::styled("Refreshed file list.", Style::default().fg(DIM))));
            }
            KeyCode::Char('s') => self.action_setup(),
            KeyCode::Char('k') => self.open_keygen_form(),
            KeyCode::Char('e') => self.open_encrypt_form(),
            KeyCode::Char('d') => self.open_decrypt_form(),
            KeyCode::Char('p') => self.action_policy(),
            KeyCode::Char('a') => self.action_access(),
            _ => {}
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.files.is_empty() {
            return;
        }
        let len = self.files.len() as isize;
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        let next = ((cur + delta) % len + len) % len;
        self.list_state.select(Some(next as usize));
    }

    fn action_setup(&mut self) {
        self.log_header("setup");
        match crate::invoke_python("authority.py", &[]) {
            Ok(v) => self.log_result(&v),
            Err(e) => self.log_error(e),
        }
        self.refresh();
    }

    fn action_policy(&mut self) {
        let Some(f) = self.selected_file() else {
            self.log_error("No file selected to inspect.".into());
            return;
        };
        let (filename, policy, original) = (f.filename.clone(), f.policy.clone(), f.original.clone());
        self.log_header(&format!("policy · {filename}"));
        self.push_log(Line::from(vec![
            Span::styled("    original: ", Style::default().fg(DIM)),
            Span::styled(original, Style::default().fg(FG)),
        ]));
        self.push_log(Line::from(vec![
            Span::styled("    policy:   ", Style::default().fg(DIM)),
            Span::styled(policy, Style::default().fg(ACCENT)),
        ]));
    }

    /// Ask access.py who satisfies this file's policy (no decryption) and show
    /// it as an overlay.
    fn action_access(&mut self) {
        let Some(f) = self.selected_file() else {
            self.log_error("No file selected to analyze.".into());
            return;
        };
        let path = f.path.clone();
        match crate::invoke_python("access.py", &["--file", &path]) {
            Ok(v) if v["status"] == "success" => {
                let rows = v["users"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .map(|u| AccessRow {
                                user: u["user"].as_str().unwrap_or("?").to_string(),
                                attrs: u["attributes"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                                    .unwrap_or_default(),
                                allowed: u["allowed"].as_bool().unwrap_or(false),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                self.access = Some(AccessView {
                    original: v["original_filename"].as_str().unwrap_or("?").to_string(),
                    policy: v["policy"].as_str().unwrap_or("?").to_string(),
                    rows,
                });
            }
            Ok(v) => self.log_error(v["message"].as_str().unwrap_or("Access analysis failed.").to_string()),
            Err(e) => self.log_error(e),
        }
    }

    fn open_keygen_form(&mut self) {
        self.form = Some(Form {
            action: Action::Keygen,
            title: "Generate user key".into(),
            fields: vec![
                Field { label: "Username".into(), value: String::new(), hint: "e.g. alice".into() },
                Field { label: "Attributes".into(), value: String::new(), hint: "space-separated, alphanumeric: doctor hospitalA".into() },
            ],
            focus: 0,
        });
    }

    fn open_encrypt_form(&mut self) {
        self.form = Some(Form {
            action: Action::Encrypt,
            title: "Encrypt a file".into(),
            fields: vec![
                Field { label: "File path".into(), value: String::new(), hint: "path to the plaintext file".into() },
                Field { label: "Policy".into(), value: String::new(), hint: "e.g. doctor and hospitalA".into() },
                Field { label: "Output name".into(), value: String::new(), hint: "optional; blank = <filename>.enc".into() },
            ],
            focus: 0,
        });
    }

    fn open_decrypt_form(&mut self) {
        // pre-fill from the selection so the common case is one keystroke
        let prefill = self.selected_file().map(|f| f.path.clone()).unwrap_or_default();
        self.form = Some(Form {
            action: Action::Decrypt,
            title: "Decrypt a file".into(),
            fields: vec![
                Field { label: "Encrypted file".into(), value: prefill, hint: "path to a .enc file".into() },
                Field { label: "User".into(), value: String::new(), hint: "username whose attributes will be tried".into() },
                Field { label: "Output dir".into(), value: String::new(), hint: "optional; blank = project root".into() },
            ],
            focus: 0,
        });
    }

    fn on_key_form(&mut self, key: KeyEvent) {
        let Some(form) = self.form.as_mut() else { return };
        match key.code {
            KeyCode::Esc => {
                self.form = None;
            }
            KeyCode::Enter => self.submit_form(),
            KeyCode::Tab | KeyCode::Down => {
                form.focus = (form.focus + 1) % form.fields.len();
            }
            KeyCode::BackTab | KeyCode::Up => {
                form.focus = (form.focus + form.fields.len() - 1) % form.fields.len();
            }
            KeyCode::Backspace => {
                form.fields[form.focus].value.pop();
            }
            KeyCode::Char(c) => {
                form.fields[form.focus].value.push(c);
            }
            _ => {}
        }
    }

    fn submit_form(&mut self) {
        let Some(form) = self.form.take() else { return };
        let vals: Vec<String> = form.fields.iter().map(|f| f.value.trim().to_string()).collect();

        let result = match form.action {
            Action::Keygen => {
                let user = &vals[0];
                let attrs: Vec<&str> = vals[1].split_whitespace().collect();
                if user.is_empty() || attrs.is_empty() {
                    self.log_error("Keygen needs a username and at least one attribute.".into());
                    return;
                }
                self.log_header(&format!("keygen · {user}"));
                let mut args = vec!["--user", user.as_str(), "--attrs"];
                args.extend(attrs);
                crate::invoke_python("keygen.py", &args)
            }
            Action::Encrypt => {
                let (file, policy, out) = (&vals[0], &vals[1], &vals[2]);
                if file.is_empty() || policy.is_empty() {
                    self.log_error("Encrypt needs a file path and a policy.".into());
                    return;
                }
                self.log_header("encrypt");
                let mut args = vec!["--file", file.as_str(), "--policy", policy.as_str()];
                if !out.is_empty() {
                    args.push("--output");
                    args.push(out.as_str());
                }
                crate::invoke_python("encrypt.py", &args)
            }
            Action::Decrypt => {
                let (file, user, dir) = (&vals[0], &vals[1], &vals[2]);
                if file.is_empty() || user.is_empty() {
                    self.log_error("Decrypt needs an encrypted file and a username.".into());
                    return;
                }
                self.log_header(&format!("decrypt · {user}"));
                let mut args = vec!["--file", file.as_str(), "--user", user.as_str()];
                if !dir.is_empty() {
                    args.push("--output-dir");
                    args.push(dir.as_str());
                }
                crate::invoke_python("decrypt.py", &args)
            }
        };

        match result {
            Ok(v) => self.log_result(&v),
            Err(e) => self.log_error(e),
        }
        self.refresh();
    }

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(0), Constraint::Length(1)])
            .split(area);

        self.draw_header(f, chunks[0]);

        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(chunks[1]);

        self.draw_files(f, body[0]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(body[1]);

        self.draw_details(f, right[0]);
        self.draw_log(f, right[1]);

        self.draw_footer(f, chunks[2]);

        if matches!(self.screen, Screen::Help) {
            self.draw_help(f, area);
        }
        if self.access.is_some() {
            self.draw_access(f, area);
        }
        if self.form.is_some() {
            self.draw_form(f, area);
        }
    }

    fn draw_access(&self, f: &mut Frame, area: Rect) {
        let Some(av) = self.access.as_ref() else { return };
        let height = av.rows.len() as u16 + 8;
        let popup = centered_rect(74, height, area);
        f.render_widget(Clear, popup);

        let title = Style::default().fg(MAUVE).add_modifier(Modifier::BOLD);
        let block = Block::default()
            .title(Span::styled(" 🔍 Access Matrix: who can open this file? ", title))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MAUVE));
        f.render_widget(block, popup);

        let inner = popup.inner(ratatui::layout::Margin { horizontal: 2, vertical: 1 });
        let mut lines: Vec<Line> = vec![
            Line::from(vec![
                Span::styled("File:   ", Style::default().fg(DIM)),
                Span::styled(av.original.clone(), Style::default().fg(FG)),
            ]),
            Line::from(vec![
                Span::styled("Policy: ", Style::default().fg(DIM)),
                Span::styled(av.policy.clone(), Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
            ]),
            Line::from(""),
        ];

        if av.rows.is_empty() {
            lines.push(Line::from(Span::styled("  No user keys exist yet. Press [k] to create one.", Style::default().fg(DIM))));
        }
        for row in &av.rows {
            let (mark, color) = if row.allowed { ("✓ CAN OPEN ", OK) } else { ("✗ denied   ", ERR) };
            lines.push(Line::from(vec![
                Span::styled(mark, Style::default().fg(color).add_modifier(Modifier::BOLD)),
                Span::styled(format!("{:<10}", row.user), Style::default().fg(FG).add_modifier(Modifier::BOLD)),
                Span::styled(format!("[{}]", row.attrs.join(", ")), Style::default().fg(DIM)),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Computed from policy metadata only, nothing was decrypted. Press any key.",
            Style::default().fg(DIM).add_modifier(Modifier::ITALIC),
        )));

        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let status = if self.system_ready {
            Span::styled("● system ready", Style::default().fg(OK))
        } else {
            Span::styled("● not initialized, press [s] to set up", Style::default().fg(WARN))
        };
        let line = Line::from(vec![
            Span::styled("🔐 nyxgate", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled("  CP-ABE Secure File Sharing      ", Style::default().fg(DIM)),
            status,
        ]);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MAUVE));
        f.render_widget(Paragraph::new(line).block(block), area);
    }

    fn draw_files(&mut self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .title(Span::styled(" Encrypted files (storage/) ", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));

        if self.files.is_empty() {
            let msg = Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled("  No encrypted files yet.", Style::default().fg(DIM))),
                Line::from(""),
                Line::from(Span::styled("  Press [e] to encrypt one.", Style::default().fg(FG))),
            ])
            .block(block)
            .wrap(Wrap { trim: true });
            f.render_widget(msg, area);
            return;
        }

        let items: Vec<ListItem> = self
            .files
            .iter()
            .map(|file| ListItem::new(Line::from(Span::styled(file.filename.clone(), Style::default().fg(FG)))))
            .collect();

        let list = List::new(items).block(block).highlight_style(
            Style::default().bg(ACCENT).fg(Color::Black).add_modifier(Modifier::BOLD),
        ).highlight_symbol("▶ ");

        f.render_stateful_widget(list, area, &mut self.list_state);
    }

    fn draw_details(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .title(Span::styled(" Details ", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));

        let content = if let Some(file) = self.selected_file() {
            vec![
                Line::from(""),
                Line::from(vec![
                    Span::styled("  Encrypted:  ", Style::default().fg(DIM)),
                    Span::styled(file.filename.clone(), Style::default().fg(FG)),
                ]),
                Line::from(vec![
                    Span::styled("  Original:   ", Style::default().fg(DIM)),
                    Span::styled(file.original.clone(), Style::default().fg(FG)),
                ]),
                Line::from(vec![
                    Span::styled("  Policy:     ", Style::default().fg(DIM)),
                    Span::styled(file.policy.clone(), Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
                ]),
                Line::from(""),
                Line::from(Span::styled("  Press [d] to decrypt this file.", Style::default().fg(DIM))),
            ]
        } else {
            let mut lines: Vec<Line> = Vec::new();
            // only show the wordmark when it fits
            if area.width.saturating_sub(2) >= BANNER_WIDTH {
                lines.push(Line::from(""));
                for (i, row) in BANNER.iter().enumerate() {
                    let color = if i < 3 { ACCENT } else { MAUVE };
                    lines.push(Line::from(Span::styled(*row, Style::default().fg(color))).alignment(Alignment::Center));
                }
                lines.push(Line::from(Span::styled("🔐  attribute-based encryption gateway", Style::default().fg(DIM))).alignment(Alignment::Center));
            } else {
                lines.push(Line::from(Span::styled("  🔐 nyxgate", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))));
            }
            lines.extend([
                Line::from(""),
                Line::from(Span::styled("  Getting started:", Style::default().fg(MAUVE).add_modifier(Modifier::BOLD))),
                Line::from(Span::styled("  1. [s] set up the authority (once)", Style::default().fg(FG))),
                Line::from(Span::styled("  2. [k] generate a user key with attributes", Style::default().fg(FG))),
                Line::from(Span::styled("  3. [e] encrypt a file under a policy", Style::default().fg(FG))),
                Line::from(Span::styled("  4. [d] decrypt it, or [a] see who can", Style::default().fg(FG))),
                Line::from(""),
                Line::from(Span::styled("  Press [?] for full help.", Style::default().fg(DIM))),
            ]);
            lines
        };

        f.render_widget(Paragraph::new(content).block(block).wrap(Wrap { trim: false }), area);
    }

    fn draw_log(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .title(Span::styled(" Activity ", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(DIM));

        // stick to the bottom so the newest line shows
        let visible = area.height.saturating_sub(2) as usize;
        let total = self.log.len();
        let offset = total.saturating_sub(visible) as u16;

        let para = Paragraph::new(self.log.clone())
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((offset, 0));
        f.render_widget(para, area);
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let hint = |k: &'static str, label: &'static str| {
            vec![
                Span::styled(k, Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
                Span::styled(format!(" {label}  "), Style::default().fg(DIM)),
            ]
        };
        let mut spans = vec![Span::raw(" ")];
        for (k, l) in [
            ("[s]", "setup"),
            ("[k]", "keygen"),
            ("[e]", "encrypt"),
            ("[d]", "decrypt"),
            ("[a]", "access"),
            ("[p]", "policy"),
            ("[↑↓]", "select"),
            ("[r]", "refresh"),
            ("[?]", "help"),
            ("[q]", "quit"),
        ] {
            spans.extend(hint(k, l));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_form(&self, f: &mut Frame, area: Rect) {
        let Some(form) = self.form.as_ref() else { return };
        let height = (form.fields.len() as u16) * 3 + 4;
        let popup = centered_rect(70, height, area);

        f.render_widget(Clear, popup);
        let block = Block::default()
            .title(Span::styled(format!(" {} ", form.title), Style::default().fg(MAUVE).add_modifier(Modifier::BOLD)))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MAUVE));
        f.render_widget(block, popup);

        let inner = popup.inner(ratatui::layout::Margin { horizontal: 2, vertical: 1 });
        let mut constraints: Vec<Constraint> =
            form.fields.iter().map(|_| Constraint::Length(2)).collect();
        constraints.push(Constraint::Length(1)); // instructions
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints(constraints)
            .split(inner);

        for (i, field) in form.fields.iter().enumerate() {
            let focused = i == form.focus;
            let label_style = if focused {
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(DIM)
            };
            let value_display = if field.value.is_empty() && !focused {
                Span::styled(field.hint.clone(), Style::default().fg(DIM).add_modifier(Modifier::ITALIC))
            } else {
                let cursor = if focused { "▏" } else { "" };
                Span::styled(format!("{}{}", field.value, cursor), Style::default().fg(FG))
            };
            let line = Line::from(vec![
                Span::styled(format!("{}: ", field.label), label_style),
                value_display,
            ]);
            f.render_widget(Paragraph::new(line).wrap(Wrap { trim: false }), rows[i]);
        }

        let instructions = Line::from(vec![
            Span::styled("Tab", Style::default().fg(ACCENT)),
            Span::styled(" next field   ", Style::default().fg(DIM)),
            Span::styled("Enter", Style::default().fg(OK)),
            Span::styled(" submit   ", Style::default().fg(DIM)),
            Span::styled("Esc", Style::default().fg(ERR)),
            Span::styled(" cancel", Style::default().fg(DIM)),
        ]);
        f.render_widget(Paragraph::new(instructions), rows[form.fields.len()]);
    }

    fn draw_help(&self, f: &mut Frame, area: Rect) {
        let popup = centered_rect(76, 24, area);
        f.render_widget(Clear, popup);

        let title = Style::default().fg(MAUVE).add_modifier(Modifier::BOLD);
        let key = Style::default().fg(ACCENT).add_modifier(Modifier::BOLD);
        let txt = Style::default().fg(FG);
        let dim = Style::default().fg(DIM);

        let lines = vec![
            Line::from(Span::styled("nyxgate Help", title)),
            Line::from(""),
            Line::from(Span::styled("What this is", title)),
            Line::from(Span::styled("  Files are encrypted under an access policy (a boolean", txt)),
            Line::from(Span::styled("  expression over attributes). A user can decrypt only if", txt)),
            Line::from(Span::styled("  the attributes in their key satisfy that policy.", txt)),
            Line::from(""),
            Line::from(Span::styled("Workflow", title)),
            Line::from(vec![Span::styled("  [s] setup    ", key), Span::styled("initialize the authority (run once)", dim)]),
            Line::from(vec![Span::styled("  [k] keygen   ", key), Span::styled("issue a key:  user + attributes", dim)]),
            Line::from(vec![Span::styled("  [e] encrypt  ", key), Span::styled("encrypt a file under a policy", dim)]),
            Line::from(vec![Span::styled("  [d] decrypt  ", key), Span::styled("decrypt the selected file as a user", dim)]),
            Line::from(vec![Span::styled("  [a] access   ", key), Span::styled("show which users can open it (no decrypt)", dim)]),
            Line::from(vec![Span::styled("  [p] policy   ", key), Span::styled("show the selected file's policy", dim)]),
            Line::from(""),
            Line::from(Span::styled("Navigation", title)),
            Line::from(vec![Span::styled("  [↑/↓]        ", key), Span::styled("select a file", dim)]),
            Line::from(vec![Span::styled("  [r]          ", key), Span::styled("refresh the list", dim)]),
            Line::from(vec![Span::styled("  [q / Esc]    ", key), Span::styled("quit", dim)]),
            Line::from(""),
            Line::from(Span::styled("Attribute rule", title)),
            Line::from(Span::styled("  Attributes must be alphanumeric (no spaces/underscores):", txt)),
            Line::from(Span::styled("  use 'hospitalA', not 'hospital_A'. Policies use and/or.", txt)),
            Line::from(""),
            Line::from(Span::styled("  Press any key to close.", dim)),
        ];

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MAUVE))
            .title(Span::styled(" Help ", title));
        f.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), popup);
    }
}

/// Read an .enc package's policy and original filename without decrypting, via a
/// small Python one-liner. None on failure.
fn inspect_policy(root: &Path, rel_path: &str) -> Option<(String, String)> {
    let snippet = "import pickle, json, sys; \
         d = pickle.load(open(sys.argv[1], 'rb')); \
         print(json.dumps({'policy': d.get('policy', '?'), \
         'original_filename': d.get('original_filename', '?')}))";
    let output = Command::new("python3")
        .arg("-c")
        .arg(snippet)
        .arg(rel_path)
        .current_dir(root)
        .output()
        .ok()?;
    let v: Value = serde_json::from_slice(&output.stdout).ok()?;
    Some((
        v["policy"].as_str().unwrap_or("?").to_string(),
        v["original_filename"].as_str().unwrap_or("?").to_string(),
    ))
}

/// A rect of the given width-percentage and fixed height, centered in `area`.
fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let h = height.min(area.height);
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length((area.height.saturating_sub(h)) / 2),
            Constraint::Length(h),
            Constraint::Min(0),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
