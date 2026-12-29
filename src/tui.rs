use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::{DefaultTerminal, Frame};

use crate::etw::EtwSession;
use crate::net::{ReverseDns, enumerate_connections};
use rs_net_radar::{
    Conn, RateMeter, SortMode, filter_conns, format_endpoint, format_rate_cell, sort_conns,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const POLL_TIMEOUT: Duration = Duration::from_millis(100);

struct TerminalGuard {
    terminal: Option<DefaultTerminal>,
}

impl TerminalGuard {
    fn new() -> Self {
        let orig_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            ratatui::restore();
            orig_hook(info);
        }));
        Self {
            terminal: Some(ratatui::init()),
        }
    }

    fn get_mut(&mut self) -> Option<&mut DefaultTerminal> {
        self.terminal.as_mut()
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.terminal.take();
        ratatui::restore();
    }
}

struct App {
    conns: Vec<Conn>,
    sort_mode: SortMode,
    hide_loopback_listen: bool,
    reverse_dns_enabled: bool,
    filter_input_mode: bool,
    filter_query: String,
    selected: usize,
    table_state: TableState,
    etw_hint: Option<String>,
    last_error: Option<String>,
}

impl App {
    fn remote_label(&self, c: &Conn, dns: &ReverseDns) -> String {
        if self.reverse_dns_enabled
            && let Some(host) = dns.get(c.remote_addr)
        {
            return format!("{host}:{}", c.remote_port);
        }
        format_endpoint(c.remote_addr, c.remote_port)
    }

    fn visible_rows(&self) -> Vec<&Conn> {
        let mut rows = filter_conns(&self.conns, self.hide_loopback_listen, &self.filter_query);
        sort_conns(&mut rows, self.sort_mode);
        rows
    }

    fn clamp_selection(&mut self, len: usize) {
        if len == 0 {
            self.selected = 0;
            self.table_state.select(None);
        } else {
            if self.selected >= len {
                self.selected = len - 1;
            }
            self.table_state.select(Some(self.selected));
        }
    }

    fn move_selection(&mut self, delta: isize, len: usize) {
        if len == 0 {
            self.selected = 0;
            self.table_state.select(None);
            return;
        }
        let next = self.selected as isize + delta;
        self.selected = next.clamp(0, (len - 1) as isize) as usize;
        self.table_state.select(Some(self.selected));
    }

    fn draw(&mut self, frame: &mut Frame<'_>, dns: &ReverseDns) {
        let chunks = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(frame.area());

        let visible = self.visible_rows();
        let visible_len = visible.len();
        let etw_status = self
            .etw_hint
            .as_deref()
            .unwrap_or("ETW bandwidth active");
        let header_text = format!(
            "net-radar | {} / {} conns | sort: {} | hide lo+LISTEN: {} | rDNS: {} | {}",
            visible_len,
            self.conns.len(),
            self.sort_mode.label(),
            if self.hide_loopback_listen { "on" } else { "off" },
            if self.reverse_dns_enabled { "on" } else { "off" },
            etw_status
        );
        let header = Paragraph::new(header_text)
            .style(Style::default().fg(Color::Cyan))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        frame.render_widget(header, chunks[0]);

        let header_row = Row::new([
            Cell::from("Proto"),
            Cell::from("Local"),
            Cell::from("Remote"),
            Cell::from("State"),
            Cell::from("PID"),
            Cell::from("Process"),
            Cell::from("↑/s"),
            Cell::from("↓/s"),
        ])
        .style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );

        let rows: Vec<Row<'_>> = visible
            .iter()
            .map(|c| {
                let local = format_endpoint(c.local_addr, c.local_port);
                let remote = self.remote_label(c, dns);
                let state = if c.state.is_empty() { "-" } else { &c.state };
                Row::new([
                    Cell::from(c.proto.as_str()),
                    Cell::from(local),
                    Cell::from(remote),
                    Cell::from(state.to_owned()),
                    Cell::from(c.pid.to_string()),
                    Cell::from(c.process.clone()),
                    Cell::from(format_rate_cell(c.tx_bps)),
                    Cell::from(format_rate_cell(c.rx_bps)),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(5),
                Constraint::Percentage(22),
                Constraint::Percentage(24),
                Constraint::Length(12),
                Constraint::Length(6),
                Constraint::Percentage(18),
                Constraint::Length(11),
                Constraint::Length(11),
            ],
        )
        .header(header_row)
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .block(Block::default().borders(Borders::ALL).title("Connections"));

        self.table_state
            .select((visible_len > 0).then(|| self.selected.min(visible_len - 1)));
        frame.render_stateful_widget(table, chunks[1], &mut self.table_state);

        let footer_text = if self.filter_input_mode {
            format!("Filter process (Enter apply, Esc clear/cancel): {}_", self.filter_query)
        } else if let Some(err) = &self.last_error {
            format!("Error: {err} | q/Ctrl+C quit | s sort | f hide lo+LISTEN | r rDNS | / filter")
        } else {
            let active_filter = if self.filter_query.is_empty() {
                "none".to_owned()
            } else {
                self.filter_query.clone()
            };
            format!(
                "q/Ctrl+C quit | s sort | f hide lo+LISTEN | r rDNS | / filter ({active_filter}) | ↑/↓/PgUp/PgDn scroll"
            )
        };
        let footer = Paragraph::new(footer_text)
            .block(Block::default().borders(Borders::ALL).title("Controls"));
        frame.render_widget(footer, chunks[2]);
    }
}

fn refresh(
    app: &mut App,
    proc_cache: &mut HashMap<u32, String>,
    dns: &mut ReverseDns,
    etw: Option<&EtwSession>,
    meter: &mut RateMeter,
    elapsed_secs: f64,
) {
    dns.drain();
    let rates = etw.map(|session| meter.update(&session.snapshot(), elapsed_secs));

    match enumerate_connections(proc_cache) {
        Ok(mut conns) => {
            let active_pids: HashSet<u32> = conns.iter().map(|c| c.pid).collect();
            proc_cache.retain(|pid, _| active_pids.contains(pid));
            for c in &mut conns {
                if app.reverse_dns_enabled {
                    dns.request(c.remote_addr);
                }
                if let Some(ref map) = rates {
                    let r = map.get(&c.pid).copied().unwrap_or_default();
                    c.tx_bps = Some(r.tx_bps);
                    c.rx_bps = Some(r.rx_bps);
                }
            }
            app.conns = conns;
            app.last_error = None;
        }
        Err(err) => {
            app.last_error = Some(err);
        }
    }

    let len = app.visible_rows().len();
    app.clamp_selection(len);
}

pub fn run_tui() -> Result<(), String> {
    let (etw, etw_hint) = match EtwSession::start() {
        Ok(session) => (Some(session), None),
        Err(reason) => (None, Some(reason)),
    };

    let mut proc_cache = HashMap::new();
    let mut dns = ReverseDns::start();
    let mut meter = RateMeter::new();
    let mut app = App {
        conns: Vec::new(),
        sort_mode: SortMode::Process,
        hide_loopback_listen: false,
        reverse_dns_enabled: true,
        filter_input_mode: false,
        filter_query: String::new(),
        selected: 0,
        table_state: TableState::default(),
        etw_hint,
        last_error: None,
    };

    refresh(&mut app, &mut proc_cache, &mut dns, etw.as_ref(), &mut meter, 1.0);
    let mut last_refresh = Instant::now();
    let mut guard = TerminalGuard::new();
    let mut dirty = true;

    loop {
        if dirty {
            if let Some(terminal) = guard.get_mut() {
                terminal
                    .draw(|frame| app.draw(frame, &dns))
                    .map_err(|e| format!("render failed: {e}"))?;
            }
            dirty = false;
        }

        if event::poll(POLL_TIMEOUT).map_err(|e| format!("event poll failed: {e}"))? {
            match event::read().map_err(|e| format!("event read failed: {e}"))? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        break;
                    }
                    dirty = true;
                    if app.filter_input_mode {
                        match key.code {
                            KeyCode::Enter => {
                                app.filter_input_mode = false;
                                let len = app.visible_rows().len();
                                app.clamp_selection(len);
                            }
                            KeyCode::Esc => {
                                app.filter_query.clear();
                                app.filter_input_mode = false;
                                let len = app.visible_rows().len();
                                app.clamp_selection(len);
                            }
                            KeyCode::Backspace => {
                                app.filter_query.pop();
                                let len = app.visible_rows().len();
                                app.clamp_selection(len);
                            }
                            KeyCode::Char(c) => {
                                app.filter_query.push(c);
                                let len = app.visible_rows().len();
                                app.clamp_selection(len);
                            }
                            _ => {}
                        }
                    } else {
                        let len = app.visible_rows().len();
                        match key.code {
                            KeyCode::Char('q') | KeyCode::Esc => break,
                            KeyCode::Char('s') => app.sort_mode = app.sort_mode.next(),
                            KeyCode::Char('f') => {
                                app.hide_loopback_listen = !app.hide_loopback_listen;
                                let new_len = app.visible_rows().len();
                                app.clamp_selection(new_len);
                            }
                            KeyCode::Char('r') => {
                                app.reverse_dns_enabled = !app.reverse_dns_enabled;
                            }
                            KeyCode::Char('/') => app.filter_input_mode = true,
                            KeyCode::Up => app.move_selection(-1, len),
                            KeyCode::Down => app.move_selection(1, len),
                            KeyCode::PageUp => app.move_selection(-10, len),
                            KeyCode::PageDown => app.move_selection(10, len),
                            _ => {}
                        }
                    }
                }
                Event::Resize(_, _) => {
                    dirty = true;
                }
                _ => {}
            }
        }

        let now = Instant::now();
        if now.duration_since(last_refresh) >= REFRESH_INTERVAL {
            let elapsed = now.duration_since(last_refresh).as_secs_f64();
            last_refresh = now;
            refresh(&mut app, &mut proc_cache, &mut dns, etw.as_ref(), &mut meter, elapsed);
            dirty = true;
        } else if dns.drain() {
            dirty = true;
        }
    }

    Ok(())
}
