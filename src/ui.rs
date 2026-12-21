use crate::app::{App, Tab, TaskKind};
use crate::report::{audit_summary, has_audit_record};
use crate::wordlists::{
    ALL_CANDIDATES, ALL_NAME, TOP_WORDLISTS, all_download_size, all_expanded_size,
};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Gauge, Padding, Paragraph, Row, Table, TableState,
    Tabs, Wrap,
};
use std::f64::consts::TAU;

const BG: Color = Color::Rgb(7, 17, 15);
const PANEL: Color = Color::Rgb(12, 25, 22);
const PANEL_2: Color = Color::Rgb(16, 35, 30);
const LINE: Color = Color::Rgb(36, 73, 62);
const GREEN: Color = Color::Rgb(108, 245, 186);
const AMBER: Color = Color::Rgb(255, 201, 107);
const TEXT: Color = Color::Rgb(215, 238, 230);
const MUTED: Color = Color::Rgb(125, 163, 151);
const RED: Color = Color::Rgb(255, 108, 122);
const CRIMSON: Color = Color::Rgb(220, 38, 58);
const WHITE: Color = Color::Rgb(245, 245, 245);

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(BG)), area);
    let compact = area.height < 32;
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if compact {
            [
                Constraint::Length(4),
                Constraint::Length(1),
                Constraint::Min(14),
                Constraint::Length(3),
                Constraint::Length(1),
            ]
        } else {
            [
                Constraint::Length(6),
                Constraint::Length(3),
                Constraint::Min(13),
                Constraint::Length(9),
                Constraint::Length(2),
            ]
        })
        .split(area);
    render_brand(frame, vertical[0], app);
    render_tabs(frame, vertical[1], app);
    render_main(frame, vertical[2], app);
    render_log(frame, vertical[3], app);
    render_footer(frame, vertical[4], app);
    if let Some(secret) = &app.secret {
        render_secret(frame, area, &secret.0);
    }
}

fn bordered(title: &'static str) -> Block<'static> {
    Block::default()
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(LINE))
        .style(Style::default().bg(PANEL).fg(TEXT))
        .padding(Padding::horizontal(1))
}

fn render_brand(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(30), Constraint::Length(24)])
        .split(area.inner(Margin::new(1, 0)));

    let compact = area.height < 6 || columns[0].width < 72;
    let title_lines = if compact {
        vec![
            Line::from(vec![
                Span::styled(
                    "◢◤ ",
                    Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "WIFI",
                    Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "STRIKER",
                    Style::default().fg(WHITE).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "  ◥◣",
                    Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "   Rust wireless assessment console",
                    Style::default().fg(MUTED),
                ),
            ]),
            Line::from(Span::styled(
                "Authorized passive assessment  ·  capture  ·  audit  ·  report",
                Style::default().fg(MUTED),
            )),
        ]
    } else {
        let wifi = Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD);
        let striker = Style::default().fg(WHITE).add_modifier(Modifier::BOLD);
        let accent = Style::default().fg(CRIMSON);
        let dim = Style::default().fg(MUTED);
        vec![
            Line::from(vec![
                Span::styled(" __      __ ___  ___  ___ ", wifi),
                Span::styled(" ___  _____  ___   ___  _  __ ___  ___ ", striker),
                Span::styled("  ((◉))", accent),
            ]),
            Line::from(vec![
                Span::styled(" \\ \\    / /|_ _|| __||_ _|", wifi),
                Span::styled("/ __||_   _|| _ \\ |_ _|| |/ /| __|| _ \\", striker),
                Span::styled("   ))) ", dim),
            ]),
            Line::from(vec![
                Span::styled("  \\ \\/\\/ /  | | | _|  | | ", wifi),
                Span::styled("\\__ \\  | |  |   /  | | | ' < | _| |   /", striker),
                Span::styled("  (((( ", accent),
            ]),
            Line::from(vec![
                Span::styled("   \\_/\\_/  |___||_|  |___|", wifi),
                Span::styled("|___/  |_|  |_|_\\ |___||_|\\_\\|___||_|_\\", striker),
                Span::styled("   ))) ", dim),
                Span::styled("  passive capture · offline audit", dim),
            ]),
        ]
    };
    let title = Text::from(title_lines);
    frame.render_widget(Paragraph::new(title).block(bordered("CONSOLE")), columns[0]);

    let (badge_text, badge_color) = if let Some(kind) = app.task_kind {
        (format!("●  {}", kind.badge()), AMBER)
    } else if app.monitor_interface().is_some() {
        ("◉  MONITOR MODE".to_owned(), AMBER)
    } else {
        ("◉  SAFE MODE".to_owned(), GREEN)
    };
    let badge_lines = if area.height >= 6 {
        vec![
            Line::from(Span::styled(
                badge_text,
                Style::default()
                    .fg(badge_color)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "authorized use only",
                Style::default().fg(MUTED),
            )),
        ]
    } else {
        vec![Line::from(Span::styled(
            badge_text,
            Style::default()
                .fg(badge_color)
                .add_modifier(Modifier::BOLD),
        ))]
    };
    frame.render_widget(
        Paragraph::new(badge_lines)
            .alignment(Alignment::Center)
            .block(bordered("STATE")),
        columns[1],
    );
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let compact_titles = [
        "1 Auth",
        "2 Adapter",
        "3 Scan",
        "4 Capture",
        "5 Audit",
        "6 Report",
    ];
    let titles = if area.width < 100 {
        compact_titles
            .iter()
            .map(|title| Line::from(*title))
            .collect::<Vec<_>>()
    } else {
        Tab::ALL
            .iter()
            .map(|tab| Line::from(tab.title()))
            .collect::<Vec<_>>()
    };
    frame.render_widget(
        Tabs::new(titles)
            .select(app.tab.index())
            .style(Style::default().fg(MUTED).bg(BG))
            .highlight_style(
                Style::default()
                    .fg(GREEN)
                    .bg(PANEL_2)
                    .add_modifier(Modifier::BOLD),
            )
            .divider(Span::styled(" │ ", Style::default().fg(LINE)))
            .padding(" ", " "),
        area,
    );
}

fn render_main(frame: &mut Frame<'_>, area: Rect, app: &App) {
    match app.tab {
        Tab::Authorize => render_authorize(frame, area, app),
        Tab::Adapter => render_adapter(frame, area, app),
        Tab::Discover => render_discover(frame, area, app),
        Tab::Capture => render_capture(frame, area, app),
        Tab::Audit => render_audit(frame, area, app),
        Tab::Report => render_report(frame, area, app),
    }
}

fn render_authorize(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(3),
        ])
        .split(area.inner(Margin::new(2, 1)));

    frame.render_widget(
        Paragraph::new("Authorized assessment only. 2 fields, one confirmation, then Continue.")
            .style(Style::default().fg(MUTED)),
        rows[0],
    );

    render_input(
        frame,
        rows[1],
        "Operator",
        &app.operator,
        app.authorization_field == 0,
        "Your name or handle",
    );
    render_input(
        frame,
        rows[2],
        "Authorization reference",
        &app.authorization_reference,
        app.authorization_field == 1,
        "SOW / ticket / written approval ID",
    );
    let check = if app.authorization_confirmed {
        "[✓]"
    } else {
        "[ ]"
    };
    frame.render_widget(
        Paragraph::new(format!(
            "{check} I have written authorization for this assessment and accept sole responsibility."
        ))
        .style(
            Style::default()
                .fg(if app.authorization_confirmed {
                    GREEN
                } else {
                    AMBER
                })
                .bg(if app.authorization_field == 2 {
                    PANEL_2
                } else {
                    PANEL
                })
                .add_modifier(if app.authorization_field == 2 {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        )
        .block(bordered("CONFIRM  ·  Space toggle  ·  Enter continue")),
        rows[3],
    );

    let note = "Passive receiver-only workflow. No network name or BSSID is entered in this step. Target details are recorded automatically when a discovered network is selected.";
    frame.render_widget(
        Paragraph::new(note)
            .style(Style::default().fg(MUTED))
            .wrap(Wrap { trim: true })
            .block(bordered("SCOPE GUARDRAIL")),
        rows[4],
    );
}

fn render_input(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &'static str,
    value: &str,
    active: bool,
    hint: &str,
) {
    let block =
        bordered(title).border_style(Style::default().fg(if active { GREEN } else { LINE }));
    let (display, style) = if value.is_empty() {
        (hint, Style::default().fg(MUTED))
    } else {
        (value, Style::default().fg(TEXT))
    };
    frame.render_widget(Paragraph::new(display).style(style).block(block), area);
}

fn render_adapter(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(area);
    frame.render_widget(
        Paragraph::new("R refresh · ↑/↓ select · Enter confirm · X restore managed mode · adapters with a live link are blocked")
            .style(Style::default().fg(MUTED))
            .block(bordered("CONNECTIVITY PROTECTION")),
        chunks[0],
    );
    if app.task_running {
        render_task_panel(frame, chunks[1], app);
        frame.render_widget(status_line(app), chunks[2]);
        return;
    }
    let rows = app.interfaces.iter().map(|interface| {
        Row::new(vec![
            Cell::from(interface.name.clone()),
            Cell::from(interface.phy.clone()),
            Cell::from(interface.mode.clone()),
            Cell::from(
                interface
                    .channel
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            Cell::from(if interface.is_default_route {
                "default route"
            } else if interface.is_active_connection {
                "active link"
            } else {
                "ready"
            }),
        ])
        .style(Style::default().fg(
            if interface.is_default_route || interface.is_active_connection {
                RED
            } else {
                TEXT
            },
        ))
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(10),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(15),
        ],
    )
    .header(
        Row::new(["Interface", "PHY", "Mode", "Channel", "Protection"])
            .style(Style::default().fg(GREEN).add_modifier(Modifier::BOLD)),
    )
    .block(bordered("WIRELESS INTERFACES"))
    .row_highlight_style(Style::default().bg(PANEL_2).fg(GREEN))
    .highlight_symbol("▶ ");
    let mut state = TableState::default();
    if !app.interfaces.is_empty() {
        state.select(Some(app.interface_index));
    }
    frame.render_stateful_widget(table, chunks[1], &mut state);
    frame.render_widget(status_line(app), chunks[2]);
}

fn render_discover(frame: &mut Frame<'_>, area: Rect, app: &App) {
    if app.task_kind == Some(TaskKind::Scan) {
        // The radar screen carries the adapter, the bands and the window.
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(10), Constraint::Length(2)])
            .split(area);
        render_task_panel(frame, chunks[0], app);
        frame.render_widget(status_line(app), chunks[1]);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(2),
        ])
        .split(area);
    frame.render_widget(
        Paragraph::new(format!(
            "S starts a passive {}s sweep · +/- adjusts duration · ↑/↓ selects · Enter sets target",
            app.scan_duration
        ))
        .style(Style::default().fg(MUTED))
        .block(bordered("PASSIVE DISCOVERY")),
        chunks[0],
    );
    if app.task_running {
        render_task_panel(frame, chunks[1], app);
    } else {
        let rows = app.access_points.iter().map(|ap| {
            Row::new(vec![
                ap.power.to_string(),
                ap.channel.to_string(),
                ap.essid.clone(),
                ap.bssid.clone(),
                format!("{} {} {}", ap.privacy, ap.cipher, ap.authentication),
                ap.beacons.to_string(),
            ])
        });
        let table = Table::new(
            rows,
            [
                Constraint::Length(8),
                Constraint::Length(5),
                Constraint::Percentage(25),
                Constraint::Length(19),
                Constraint::Percentage(25),
                Constraint::Length(10),
            ],
        )
        .header(
            Row::new(["Signal", "Ch", "SSID", "BSSID", "Security", "Beacons"])
                .style(Style::default().fg(GREEN).add_modifier(Modifier::BOLD)),
        )
        .block(bordered("OBSERVED ACCESS POINTS"))
        .row_highlight_style(Style::default().bg(PANEL_2).fg(GREEN))
        .highlight_symbol("▶ ");
        let mut state = TableState::default();
        if !app.access_points.is_empty() {
            state.select(Some(app.access_point_index));
        }
        frame.render_stateful_widget(table, chunks[1], &mut state);
    }
    frame.render_widget(status_line(app), chunks[2]);
}

/// The verdict on the selected capture: a label, its colour and the detail.
fn validation_state(app: &App) -> (&'static str, Color, &str) {
    let engagement = app.engagement.as_ref();
    let detail = engagement
        .and_then(|e| e.capture_validation_message.as_deref())
        .unwrap_or("Not validated");
    let (label, color) = match engagement.and_then(|e| e.capture_handshake_validated) {
        Some(true) => ("HANDSHAKE MATERIAL PRESENT", GREEN),
        Some(false) => ("NO HANDSHAKE MATERIAL", AMBER),
        // Not checked yet, or the check could not decide.
        None => ("NOT CONFIRMED", MUTED),
    };
    (label, color, detail)
}

fn capture_meta(app: &App) -> String {
    app.engagement
        .as_ref()
        .map(|e| {
            let size = e
                .capture_bytes
                .map(|b| format!("{b} bytes"))
                .unwrap_or_else(|| "size unknown".into());
            let hash = e
                .capture_sha256
                .as_deref()
                .map(|h| h.get(..12).unwrap_or(h))
                .unwrap_or("no hash");
            format!("{size} · sha256 {hash}")
        })
        .unwrap_or_else(|| "No capture metadata".into())
}

fn render_capture(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let selected = app
        .engagement
        .as_ref()
        .map(|engagement| {
            format!(
                "{} · {} · channel {}",
                engagement.target_essid.as_deref().unwrap_or("No target"),
                engagement.target_bssid.as_deref().unwrap_or("—"),
                engagement
                    .target_channel
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into())
            )
        })
        .unwrap_or_else(|| "No target selected".into());
    let (validation_label, validation_color, validation) = validation_state(app);
    let capture_meta = capture_meta(app);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(2)])
        .split(area);
    let content = vec![
        Line::from(Span::styled("Selected target", Style::default().fg(MUTED))),
        Line::from(Span::styled(
            selected,
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Capture window: up to {} s · ends early on a handshake or PMKID",
            app.capture_duration
        )),
        Line::from("+/- adjusts by 60 seconds · C/Enter starts · V validates capture"),
        Line::from(""),
        Line::from(Span::styled(
            "Receiver-only: waits for a natural WPA handshake. No deauthentication, no injection.",
            Style::default().fg(AMBER),
        )),
        Line::from(""),
        Line::from(format!(
            "Latest capture: {}",
            if app.capture_path.is_empty() {
                "—"
            } else {
                &app.capture_path
            }
        )),
        Line::from(Span::styled(capture_meta, Style::default().fg(MUTED))),
        Line::from(vec![
            Span::styled("Validation: ", Style::default().fg(MUTED)),
            Span::styled(
                validation_label,
                Style::default()
                    .fg(validation_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" — {validation}"), Style::default().fg(TEXT)),
        ]),
    ];
    if app.task_kind == Some(TaskKind::Capture) {
        // The radar screen carries the target and the capture window itself.
        render_task_panel(frame, chunks[0], app);
    } else if app.task_running {
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(11), Constraint::Min(8)])
            .split(chunks[0]);
        frame.render_widget(
            Paragraph::new(content)
                .wrap(Wrap { trim: true })
                .block(bordered("PASSIVE HANDSHAKE CAPTURE")),
            body[0],
        );
        render_task_panel(frame, body[1], app);
    } else {
        frame.render_widget(
            Paragraph::new(content)
                .wrap(Wrap { trim: true })
                .block(bordered("PASSIVE HANDSHAKE CAPTURE")),
            chunks[0],
        );
    }
    frame.render_widget(status_line(app), chunks[1]);
}

fn render_audit(frame: &mut Frame<'_>, area: Rect, app: &App) {
    if app.audit_manual_edit {
        render_manual_audit(frame, area, app);
        return;
    }
    let (validation_label, validation_color, validation) = validation_state(app);
    let capture_meta = capture_meta(app);

    if app.task_running {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4),
                Constraint::Min(8),
                Constraint::Length(2),
            ])
            .split(area.inner(Margin::new(1, 0)));
        let cap_lines = vec![
            Line::from(format!(
                "Capture: {}",
                if app.capture_path.is_empty() {
                    "No capture selected"
                } else {
                    &app.capture_path
                }
            )),
            Line::from(vec![
                Span::styled("Validation: ", Style::default().fg(MUTED)),
                Span::styled(
                    validation_label,
                    Style::default()
                        .fg(validation_color)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" — {validation}"), Style::default().fg(TEXT)),
            ]),
        ];
        frame.render_widget(
            Paragraph::new(cap_lines)
                .wrap(Wrap { trim: false })
                .block(bordered("CAPTURE")),
            chunks[0],
        );
        render_task_panel(frame, chunks[1], app);
        frame.render_widget(status_line(app), chunks[2]);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(9),
            Constraint::Min(4),
        ])
        .split(area.inner(Margin::new(1, 0)));
    let cap_lines = vec![
        Line::from(format!(
            "Capture: {}",
            if app.capture_path.is_empty() {
                "No capture selected"
            } else {
                &app.capture_path
            }
        )),
        Line::from(vec![
            Span::styled(capture_meta, Style::default().fg(MUTED)),
            Span::styled("  ·  ", Style::default().fg(LINE)),
            Span::styled(
                validation_label,
                Style::default()
                    .fg(validation_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(cap_lines)
            .wrap(Wrap { trim: false })
            .block(bordered("CAPTURE")),
        chunks[0],
    );
    let rows = TOP_WORDLISTS
        .iter()
        .zip(app.wordlist_cached)
        .map(|(spec, cached)| {
            Row::new(vec![
                Cell::from(spec.name),
                Cell::from(spec.candidates),
                Cell::from(spec.download_size()),
                Cell::from(spec.expanded_size()),
                Cell::from(spec.license),
                Cell::from(if cached { "cached" } else { "download" }),
            ])
        });
    let cached = app.wordlist_cached.iter().filter(|cached| **cached).count();
    let rows = rows.chain(std::iter::once(Row::new(vec![
        Cell::from(ALL_NAME),
        Cell::from(ALL_CANDIDATES),
        Cell::from(all_download_size()),
        Cell::from(all_expanded_size()),
        Cell::from("as listed"),
        Cell::from(if cached == TOP_WORDLISTS.len() {
            "cached".to_owned()
        } else {
            format!("{cached}/{} cached", TOP_WORDLISTS.len())
        }),
    ])));
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(30),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Percentage(20),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new([
            "Wordlist",
            "Candidates",
            "Download",
            "Expanded",
            "License",
            "State",
        ])
        .style(Style::default().fg(GREEN).add_modifier(Modifier::BOLD)),
    )
    .block(bordered("MANAGED TOP FIVE"))
    .row_highlight_style(Style::default().bg(PANEL_2).fg(GREEN))
    .highlight_symbol("▶ ");
    let mut state = TableState::default();
    state.select(Some(app.wordlist_index));
    frame.render_stateful_widget(table, chunks[1], &mut state);
    let description = TOP_WORDLISTS.get(app.wordlist_index).map_or(
        "Tries all five in order, stopping at the first match. Can take hours.",
        |selected| selected.description,
    );
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(description),
            Line::from(Span::styled(
                "↑/↓ select · D download/verify · Enter audit · V validate capture · L latest capture · M manual path",
                Style::default().fg(GREEN),
            )),
            Line::from(Span::styled(
                "A recovered passphrase is shown on screen and stored in engagement.json and in the reports you generate.",
                Style::default().fg(AMBER),
            )),
        ])
        .style(Style::default().fg(MUTED))
        .wrap(Wrap { trim: true })
        .block(bordered("OFFLINE DICTIONARY AUDIT")),
        chunks[2],
    );
}

fn render_manual_audit(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Min(4),
        ])
        .split(area.inner(Margin::new(2, 1)));
    frame.render_widget(
        Paragraph::new(if app.capture_path.is_empty() {
            "No capture selected"
        } else {
            &app.capture_path
        })
        .wrap(Wrap { trim: false })
        .block(bordered("CAPTURE")),
        chunks[0],
    );
    render_input(
        frame,
        chunks[1],
        "Wordlist path",
        &app.wordlist_path,
        true,
        "Type path · Backspace edit · Enter start · Esc back",
    );
    frame.render_widget(
        Paragraph::new(
            "Supports plain .txt and compressed .gz lists. Compressed candidates are expanded into a private 0600 file and deleted immediately after the audit. A recovered passphrase is shown on screen and stored in engagement.json and in the reports you generate, for authorized remediation.",
        )
        .style(Style::default().fg(MUTED))
        .wrap(Wrap { trim: true })
        .block(bordered("SECRET HANDLING")),
        chunks[2],
    );
}

fn render_report(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let engagement = app.engagement.as_ref();
    let lines = vec![
        Line::from(format!(
            "Engagement  {}",
            engagement
                .map(|item| item.engagement_id.as_str())
                .unwrap_or("—")
        )),
        Line::from(format!(
            "Target      {}",
            engagement
                .and_then(|item| item.target_essid.as_deref())
                .unwrap_or("—")
        )),
        Line::from(format!(
            "Audit       {}",
            engagement.map_or_else(|| "Not run".to_owned(), audit_summary)
        )),
        Line::from(""),
        Line::from(if engagement.is_some_and(has_audit_record) {
            "Create a PDF assessment report? Press P to save, or Q to finish."
        } else {
            "PDF export becomes available after an audit has run."
        }),
        Line::from(
            "Enter or G generates a Markdown evidence report (includes a recovered passphrase when present).",
        ),
        Line::from(match app.monitor_interface() {
            Some(interface) => format!("X restores {interface} to managed mode now."),
            None => "No adapter is in monitor mode.".to_owned(),
        }),
        Line::from("Q exits and automatically restores an adapter left in monitor mode."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().fg(TEXT))
            .wrap(Wrap { trim: false })
            .block(bordered("ASSESSMENT EVIDENCE PACKAGE")),
        area,
    );
}

fn tick(app: &App) -> usize {
    app.task_started_at
        .map(|s| (s.elapsed().as_millis() / 180) as usize)
        .unwrap_or(0)
}

fn spinner(tick: usize) -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    FRAMES[tick % FRAMES.len()]
}

/// One turn of the radar's beam.
const SWEEP_PERIOD_MS: u128 = 4800;
/// How far behind the beam its afterglow reaches, in radians.
const AFTERGLOW: f64 = 1.9;
/// Ordered-dither thresholds: the afterglow thins out as it fades.
const DITHER: [[f64; 4]; 4] = [
    [0.03, 0.53, 0.16, 0.66],
    [0.78, 0.28, 0.91, 0.41],
    [0.22, 0.72, 0.09, 0.59],
    [0.97, 0.47, 0.84, 0.34],
];

fn blend(from: Color, to: Color, share: f64) -> Color {
    let (Color::Rgb(r1, g1, b1), Color::Rgb(r2, g2, b2)) = (from, to) else {
        return to;
    };
    let share = share.clamp(0.0, 1.0);
    let channel =
        |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * share).round() as u8;
    Color::Rgb(channel(r1, r2), channel(g1, g2), channel(b1, b2))
}

/// Where the beam points, clockwise from the top, in radians.
fn sweep_angle(app: &App) -> f64 {
    let elapsed = app
        .task_started_at
        .map(|started| started.elapsed().as_millis())
        .unwrap_or(0);
    (elapsed % SWEEP_PERIOD_MS) as f64 / SWEEP_PERIOD_MS as f64 * TAU
}

/// A signal strength airodump-ng measured; it writes -1 when it has none.
fn measured(power: i16) -> Option<i16> {
    (power < -1).then_some(power)
}

/// How far from the centre a network is drawn, as a share of the radius:
/// the stronger its signal, the nearer.
fn signal_range(power: Option<i16>) -> f64 {
    power.map_or(0.6, |power| {
        ((-f64::from(power) - 25.0) / 70.0).clamp(0.24, 0.86)
    })
}

/// Signal bars for `power` dBm, lit in green.
fn signal_meter(power: i16) -> Vec<Span<'static>> {
    let bars = ((f64::from(power) + 95.0) / 12.0).round().clamp(1.0, 5.0) as usize;
    let meter: Vec<char> = "▂▃▅▆▇".chars().collect();
    vec![
        Span::styled(
            meter[..bars].iter().collect::<String>(),
            Style::default().fg(GREEN),
        ),
        Span::styled(
            meter[bars..].iter().collect::<String>(),
            Style::default().fg(LINE),
        ),
    ]
}

/// Where a network is drawn on the dial, clockwise from the top. It stays
/// the same from one redraw to the next and says nothing about where the
/// network is: the adapter cannot tell.
fn bearing(bssid: &str) -> f64 {
    let mut hash = bssid.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    // One access point often has several addresses that differ only in the
    // last digit: mix every bit into the top ones, which set the bearing.
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;
    (hash >> 11) as f64 / (1_u64 << 53) as f64 * TAU
}

/// One readout line: a label in a column of its own, then the value.
fn readout_row(label: &'static str, value: Vec<Span<'static>>) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{label:<10}"),
        Style::default().fg(MUTED),
    )];
    spans.extend(value);
    Line::from(spans)
}

fn plain(text: impl Into<String>) -> Span<'static> {
    Span::styled(text.into(), Style::default().fg(TEXT))
}

/// The number in "… · 2 client(s) seen · …", the capture's progress note.
fn clients_seen(note: &str) -> usize {
    note.split_once(" client(s) seen")
        .and_then(|(head, _)| head.rsplit(' ').next())
        .and_then(|count| count.parse().ok())
        .unwrap_or(0)
}

/// How bright one dot of the radar screen is: the range rings, the dotted
/// crosshair, the bearing ticks on the rim, and the beam with its afterglow.
/// `dx` and `dy` are counted in dots from the centre.
fn radar_dot(dx: i32, dy: i32, radius: f64, beam: f64) -> Option<f64> {
    let distance = f64::from(dx * dx + dy * dy).sqrt();
    if distance > radius + 0.5 {
        return None;
    }
    let mut level: Option<f64> = None;
    let mut lift = |value: f64| level = Some(level.map_or(value, |seen| seen.max(value)));
    for (ring, glow) in [(1.0, 0.44), (2.0 / 3.0, 0.24), (1.0 / 3.0, 0.24)] {
        if (distance - ring * radius).abs() < 0.55 {
            lift(glow);
        }
    }
    if (dx == 0 || dy == 0) && (dx + dy).rem_euclid(2) == 0 {
        lift(0.2);
    }
    let angle = f64::from(dx).atan2(-f64::from(dy)).rem_euclid(TAU);
    if distance > radius * 0.88 {
        let step = TAU / 12.0;
        let offset = (angle + step / 2.0).rem_euclid(step) - step / 2.0;
        if (offset * distance).abs() < 0.5 {
            lift(0.44);
        }
    }
    if distance < 1.0 {
        lift(1.0);
    } else {
        let age = (beam - angle).rem_euclid(TAU);
        if age * distance < 1.1 {
            lift(1.7);
        } else if age < AFTERGLOW {
            let glow = (1.0 - age / AFTERGLOW).powf(1.7);
            let threshold = DITHER[dy.rem_euclid(4) as usize][dx.rem_euclid(4) as usize];
            if glow > threshold {
                lift(0.25 + 0.75 * glow);
            }
        }
    }
    level
}

/// A contact on the radar screen. Like a phosphor screen, it is brightest
/// just after the beam has passed and fades until the beam comes round.
struct Blip {
    /// Clockwise from the top, in radians.
    angle: f64,
    /// Distance from the centre, as a share of the radius.
    range: f64,
    symbol: &'static str,
    label: &'static str,
    faint: Color,
    bright: Color,
    /// A locked contact does not fade.
    steady: bool,
}

/// Draws the radar screen in braille: two dots across and four down in every
/// cell, which are close to square in a terminal.
fn render_radar(buffer: &mut Buffer, area: Rect, beam: f64, blips: &[Blip]) {
    const DOTS: [[u8; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];
    let (width, height) = (i32::from(area.width) * 2, i32::from(area.height) * 4);
    let (centre_x, centre_y) = (width / 2, height / 2);
    let radius = f64::from(width.min(height) / 2 - 1);
    if radius < 4.0 {
        return;
    }
    for row in 0..area.height {
        for column in 0..area.width {
            let mut pattern = 0_u8;
            let mut peak = 0.0_f64;
            for (y, bits) in DOTS.iter().enumerate() {
                for (x, bit) in bits.iter().enumerate() {
                    let dx = i32::from(column) * 2 + x as i32 - centre_x;
                    let dy = i32::from(row) * 4 + y as i32 - centre_y;
                    if let Some(level) = radar_dot(dx, dy, radius, beam) {
                        pattern |= bit;
                        peak = peak.max(level);
                    }
                }
            }
            if pattern == 0 {
                continue;
            }
            let color = if peak > 1.0 {
                blend(GREEN, WHITE, (peak - 1.0) * 1.1)
            } else {
                blend(PANEL, GREEN, 0.14 + 0.86 * peak)
            };
            let symbol = char::from_u32(0x2800 + u32::from(pattern)).unwrap_or(' ');
            buffer[(area.x + column, area.y + row)]
                .set_char(symbol)
                .set_fg(color);
        }
    }
    for blip in blips {
        let x = f64::from(centre_x) + blip.range * radius * blip.angle.sin();
        let y = f64::from(centre_y) - blip.range * radius * blip.angle.cos();
        let (column, row) = ((x / 2.0).floor(), (y / 4.0).floor());
        if column < 0.0
            || row < 0.0
            || column >= f64::from(area.width)
            || row >= f64::from(area.height)
        {
            continue;
        }
        let (column, row) = (area.x + column as u16, area.y + row as u16);
        let age = (beam - blip.angle).rem_euclid(TAU) / TAU;
        let glow = if blip.steady {
            1.0
        } else {
            (1.0 - age).powi(3)
        };
        let mut style = Style::default().fg(blend(blip.faint, blip.bright, 0.3 + 0.7 * glow));
        if blip.steady || age < 0.14 {
            style = style.add_modifier(Modifier::BOLD);
        }
        buffer[(column, row)]
            .set_symbol(blip.symbol)
            .set_style(style);
        let label = blip.label.chars().map(Some);
        for (index, character) in std::iter::once(None).chain(label).enumerate() {
            if blip.label.is_empty() {
                break;
            }
            let character = character.unwrap_or(' ');
            let column = column + 1 + index as u16;
            if column < area.right() {
                buffer[(column, row)].set_char(character).set_style(style);
            }
        }
    }
}

/// The capture screen: a radar sweep with the target and the clients seen so
/// far as contacts, and the readouts beside it.
fn render_capture_scope(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let note = app.task_live_detail();
    let locked = note.contains("handshake material seen");
    let clients = clients_seen(&note);
    let engagement = app.engagement.as_ref();
    let bssid = engagement.and_then(|item| item.target_bssid.as_deref());
    let signal = bssid
        .and_then(|bssid| app.access_points.iter().find(|ap| ap.bssid == bssid))
        .and_then(|ap| measured(ap.power));
    let beam = sweep_angle(app);
    let range = signal_range(signal);
    let mut blips = Vec::new();
    // Where a client is drawn says nothing about where it is.
    for index in 0..clients.min(8) {
        let turn = index as f64;
        blips.push(Blip {
            angle: (3.3 + turn * 2.399_963).rem_euclid(TAU),
            range: 0.34 + 0.5 * (0.3 + turn * 0.618_034).fract(),
            symbol: "•",
            label: "",
            faint: Color::Rgb(84, 66, 34),
            bright: AMBER,
            steady: false,
        });
    }

    // The target is drawn last, on top of any client.
    blips.push(if locked {
        Blip {
            angle: 0.92,
            range,
            symbol: "◆",
            label: "LOCK",
            faint: GREEN,
            bright: GREEN,
            steady: true,
        }
    } else {
        Blip {
            angle: 0.92,
            range,
            symbol: "◆",
            label: "AP",
            faint: Color::Rgb(96, 22, 34),
            bright: RED,
            steady: false,
        }
    });
    let row = readout_row;
    let mut readout = vec![
        row(
            "TARGET",
            vec![Span::styled(
                engagement
                    .and_then(|item| item.target_essid.clone())
                    .unwrap_or_else(|| "No target".to_owned()),
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            )],
        ),
        row(
            "BSSID",
            vec![plain(format!(
                "{} · channel {}",
                bssid.unwrap_or("—"),
                engagement
                    .and_then(|item| item.target_channel)
                    .map_or_else(|| "—".to_owned(), |channel| channel.to_string())
            ))],
        ),
    ];
    if let Some(power) = signal {
        let mut value = signal_meter(power);
        value.push(plain(format!("  {power} dBm")));
        readout.push(row("SIGNAL", value));
    }
    readout.push(row(
        "CONTACTS",
        vec![
            Span::styled("◆ ", Style::default().fg(if locked { GREEN } else { RED })),
            plain("access point   "),
            Span::styled("• ", Style::default().fg(AMBER)),
            plain(format!("{clients} client(s)")),
        ],
    ));
    readout.push(row(
        "EAPOL",
        if locked {
            vec![Span::styled(
                "◆ HANDSHAKE MATERIAL SEEN",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            )]
        } else {
            vec![
                Span::styled(
                    format!("{} ", spinner(tick(app))),
                    Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "listening",
                    Style::default().fg(WHITE).add_modifier(Modifier::BOLD),
                ),
                plain(" · handshake not seen yet"),
            ]
        },
    ));
    readout.push(row(
        "MODE",
        vec![Span::styled(
            "Receiver-only · no deauthentication, no injection",
            Style::default().fg(AMBER),
        )],
    ));
    readout.push(row(
        "WINDOW",
        vec![plain(format!(
            "up to {} s · ends early on a handshake or PMKID",
            app.capture_duration
        ))],
    ));
    readout.push(sweep_row(beam));
    render_scope(frame, area, beam, &blips, readout);
}

fn sweep_row(beam: f64) -> Line<'static> {
    readout_row(
        "SWEEP",
        vec![
            plain(format!("{:03.0}°", beam.to_degrees().floor())),
            Span::styled("  passive monitor", Style::default().fg(MUTED)),
        ],
    )
}

/// The discovery screen: the same radar, with each network seen so far as a
/// contact, and the readouts beside it.
fn render_scan_scope(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let networks = app.task_networks();
    let beam = sweep_angle(app);
    // The strongest are drawn last, on top of any they overlap.
    let blips: Vec<Blip> = networks
        .iter()
        .rev()
        .map(|network| Blip {
            angle: bearing(&network.bssid),
            range: signal_range(measured(network.power)),
            symbol: "◆",
            label: "",
            faint: Color::Rgb(96, 22, 34),
            bright: RED,
            steady: false,
        })
        .collect();

    let row = readout_row;
    let adapter = match app.monitor_interface() {
        Some(interface) => format!("{interface} · monitor mode"),
        None => format!(
            "{} · switching to monitor mode",
            app.engagement
                .as_ref()
                .and_then(|engagement| engagement.interface.as_deref())
                .unwrap_or("—")
        ),
    };
    let mut readout = vec![
        row(
            "ADAPTER",
            vec![Span::styled(
                adapter,
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            )],
        ),
        row(
            "BANDS",
            vec![plain("2.4 and 5 GHz · hopping across channels")],
        ),
        row(
            "CONTACTS",
            if networks.is_empty() {
                vec![
                    Span::styled(
                        format!("{} ", spinner(tick(app))),
                        Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        "listening",
                        Style::default().fg(WHITE).add_modifier(Modifier::BOLD),
                    ),
                    plain(" · no network seen yet"),
                ]
            } else {
                vec![
                    Span::styled("◆ ", Style::default().fg(RED)),
                    plain(format!("{} network(s) seen so far", networks.len())),
                ]
            },
        ),
    ];
    // As many of the strongest as there is room for, up to three.
    let room = usize::from(area.height).saturating_sub(6).clamp(1, 3);
    let strongest = networks
        .iter()
        .filter_map(|network| measured(network.power).map(|power| (power, network)));
    for (index, (power, network)) in strongest.take(room).enumerate() {
        let mut value = signal_meter(power);
        value.push(plain(format!("  {power:>4} dBm  ")));
        value.push(Span::styled(
            network.essid.clone(),
            Style::default().fg(WHITE).add_modifier(Modifier::BOLD),
        ));
        value.push(Span::styled(
            format!(" · ch {}", network.channel),
            Style::default().fg(MUTED),
        ));
        readout.push(row(if index == 0 { "STRONGEST" } else { "" }, value));
    }
    readout.push(row(
        "MODE",
        vec![Span::styled(
            "Receiver-only · no deauthentication, no injection",
            Style::default().fg(AMBER),
        )],
    ));
    readout.push(row(
        "WINDOW",
        vec![plain(format!(
            "up to {} s · Esc twice stops and keeps the results",
            app.task_total_secs.unwrap_or(app.scan_duration)
        ))],
    ));
    readout.push(sweep_row(beam));
    render_scope(frame, area, beam, &blips, readout);
}

/// Draws the radar screen and, when there is room, its readouts beside it,
/// the two centred together in `area`.
fn render_scope(
    frame: &mut Frame<'_>,
    area: Rect,
    beam: f64,
    blips: &[Blip],
    readout: Vec<Line<'static>>,
) {
    const GAP: u16 = 4;
    const READOUT: u16 = 62;
    let with_readout = area.width >= 60;
    let dial = (area.height * 2).min(if with_readout {
        area.width / 3
    } else {
        area.width
    });
    let beside = if with_readout {
        (area.width - dial - GAP).min(READOUT)
    } else {
        0
    };
    let group = dial + if with_readout { GAP + beside } else { 0 };
    let left = area.x + (area.width - group) / 2;
    render_radar(
        frame.buffer_mut(),
        Rect::new(left, area.y, dial, area.height),
        beam,
        blips,
    );
    if with_readout {
        let lines = (readout.len() as u16).min(area.height);
        frame.render_widget(
            Paragraph::new(readout),
            Rect::new(
                left + dial + GAP,
                area.y + (area.height - lines) / 2,
                beside,
                lines,
            ),
        );
    }
}

fn generic_art(tick: usize) -> Vec<Line<'static>> {
    let pulse = tick % 8;
    let bar = [
        "▰▱▱▱▱▱",
        "▰▰▱▱▱▱",
        "▰▰▰▱▱▱",
        "▰▰▰▰▱▱",
        "▰▰▰▰▰▱",
        "▰▰▰▰▰▰",
        "▱▰▰▰▰▰",
        "▱▱▰▰▰▰",
    ][pulse];
    let sweep = ["◜", "◝", "◞", "◟", "◜", "◝", "◞", "◟"][pulse];
    let frame_style = Style::default().fg(GREEN);
    let accent = Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD);
    let label = Style::default().fg(WHITE).add_modifier(Modifier::BOLD);
    vec![
        Line::from(Span::styled(
            "          ╭──────────────────────────────────────────╮          ".to_owned(),
            frame_style,
        )),
        Line::from(vec![
            Span::styled("          │    ".to_owned(), frame_style),
            Span::styled(sweep.to_owned(), accent),
            Span::styled("  ".to_owned(), frame_style),
            Span::styled("OPERATION IN PROGRESS".to_owned(), label),
            Span::styled("    ".to_owned(), frame_style),
            Span::styled(bar.to_owned(), Style::default().fg(GREEN)),
            Span::styled("    │          ".to_owned(), frame_style),
        ]),
        Line::from(Span::styled(
            "          ╰──────────────────────────────────────────╯          ".to_owned(),
            frame_style,
        )),
    ]
}

fn render_task_panel(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let title = app
        .task_kind
        .map_or("OPERATION IN PROGRESS", TaskKind::title);
    let stop_hint = if app.task_kind.is_some_and(TaskKind::stoppable) {
        " · Esc twice stops"
    } else {
        ""
    };
    let block = Block::default()
        .title(Span::styled(
            format!(" {title}{stop_hint} "),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(AMBER))
        .style(Style::default().bg(PANEL).fg(TEXT))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 6 || inner.width < 20 {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    format!("{} ", spinner(tick(app))),
                    Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
                ),
                Span::styled(app.task_live_detail(), Style::default().fg(AMBER)),
            ]))
            .wrap(Wrap { trim: true }),
            inner,
        );
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(6),
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .split(inner);

    match app.task_kind {
        Some(TaskKind::Capture) => render_capture_scope(frame, chunks[0], app),
        Some(TaskKind::Scan) => render_scan_scope(frame, chunks[0], app),
        _ => frame.render_widget(
            Paragraph::new(generic_art(tick(app))).alignment(Alignment::Center),
            chunks[0],
        ),
    }

    let elapsed = app.task_elapsed_secs();
    let stage = app.task_phase().to_ascii_uppercase();
    let mut stage_line = vec![
        Span::styled(
            format!("{}  ", spinner(tick(app))),
            Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            stage,
            Style::default().fg(WHITE).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ·  ".to_owned(), Style::default().fg(CRIMSON)),
        Span::styled(format!("elapsed {elapsed}s"), Style::default().fg(MUTED)),
    ];
    let time_left = app.task_time_left();
    if !time_left.is_empty() {
        stage_line.push(Span::styled(
            "  ·  ".to_owned(),
            Style::default().fg(CRIMSON),
        ));
        stage_line.push(Span::styled(time_left, Style::default().fg(MUTED)));
    }
    frame.render_widget(
        Paragraph::new(Line::from(stage_line)).alignment(Alignment::Center),
        chunks[1],
    );

    let detail = app.task_live_detail();
    frame.render_widget(
        Paragraph::new(detail)
            .style(Style::default().fg(TEXT))
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true }),
        chunks[2],
    );

    let label = Span::styled(app.task_progress_label(), Style::default().fg(WHITE));
    if let Some(ratio) = app.task_progress_ratio() {
        frame.render_widget(
            Gauge::default()
                .gauge_style(Style::default().fg(CRIMSON).bg(PANEL_2))
                .label(label)
                .ratio(ratio.clamp(0.0, 1.0)),
            chunks[3],
        );
    } else {
        // Nothing measures this task's progress: show that it is alive.
        let pulse = ((tick(app) % 24) as f64) / 24.0;
        frame.render_widget(
            Gauge::default()
                .gauge_style(Style::default().fg(AMBER).bg(PANEL_2))
                .label(label)
                .ratio(pulse),
            chunks[3],
        );
    }
}

fn status_line(app: &App) -> Paragraph<'_> {
    let color = if app.status.starts_with("ERROR") {
        RED
    } else if app.task_running {
        AMBER
    } else {
        GREEN
    };
    let status = if app.task_running {
        let elapsed = app.task_elapsed_secs();
        let time_left = app.task_time_left();
        let separator = if time_left.is_empty() { "" } else { " · " };
        format!(
            "{} {}  ·  elapsed {elapsed}s{separator}{time_left}",
            spinner(tick(app)),
            app.status
        )
    } else {
        app.status.clone()
    };
    Paragraph::new(status)
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true })
        .style(Style::default().fg(color).add_modifier(Modifier::BOLD))
}

fn render_log(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let block = bordered("LIVE ACTIVITY · handle output as sensitive");
    let inner = block.inner(area);
    let height = usize::from(inner.height);
    let width = usize::from(inner.width).max(1);
    // The entries are wrapped here, newest first, so that the rows kept are
    // the newest ones. Left to the paragraph, a long entry such as an
    // aircrack-ng call pushed the latest entries below the panel.
    let mut rows = Vec::new();
    for entry in app.logs.iter().rev() {
        if rows.len() >= height {
            break;
        }
        for row in textwrap::wrap(entry, width).into_iter().rev() {
            rows.push(Line::from(Span::styled(
                row.into_owned(),
                Style::default().fg(MUTED),
            )));
        }
    }
    rows.truncate(height);
    rows.reverse();
    frame.render_widget(Paragraph::new(rows).block(block), area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let help = match (app.task_kind, app.tab) {
        (Some(kind), _) if kind.stoppable() => "Esc twice stops the running task",
        (Some(_), _) => "This step ends on its own in a moment",
        (None, Tab::Authorize) => {
            "Type to fill  Tab/↓ next  Space confirm  Enter continue (use ←/→/1–6 after leaving field)"
        }
        (None, Tab::Adapter) => "R refresh  ↑↓ select  Enter confirm  X restore",
        (None, Tab::Discover) => "S scan  +/- duration  ↑↓ select  Enter target",
        (None, Tab::Capture) => "C/Enter capture  V validate  +/- duration",
        (None, Tab::Audit) => "V validate  L latest  ↑↓ select  D download  Enter audit  M manual",
        (None, Tab::Report) => "P PDF  G Markdown  X restore",
    };
    let content = match (area.width < 100, app.task_running) {
        (true, false) => format!("  {help}  │  1–6  Q quit"),
        (true, true) => format!("  {help}  │  1–6  Q twice: stop + quit"),
        (false, false) => format!("  {help}    │    1–6 steps  ←/→ tabs  Q quit safely"),
        (false, true) => {
            format!("  {help}    │    1–6 steps  ←/→ tabs  Q twice stops the task and quits")
        }
    };
    frame.render_widget(
        Paragraph::new(content).style(Style::default().fg(MUTED).bg(PANEL_2)),
        area,
    );
}

fn render_secret(frame: &mut Frame<'_>, area: Rect, secret: &str) {
    let popup = centered_rect(68, 11, area);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled(
            "PASSPHRASE RECOVERED",
            Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            secret,
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Stored in engagement.json and in the reports you generate",
            Style::default().fg(MUTED),
        )),
        Line::from("Y copies to clipboard · Enter/Esc hides it from the screen"),
    ];
    frame.render_widget(
        Paragraph::new(lines).alignment(Alignment::Center).block(
            Block::default()
                .title(" SECRET RESULT ")
                .borders(Borders::ALL)
                .border_type(BorderType::Double)
                .border_style(Style::default().fg(GREEN))
                .style(Style::default().bg(PANEL_2).fg(TEXT))
                .padding(Padding::uniform(1)),
        ),
        popup,
    );
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let height = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RecoveredSecret;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::time::{Duration, Instant};

    fn rendered(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn every_step_renders_while_a_task_runs() {
        let temporary = tempfile::tempdir().unwrap();
        let system = crate::workflow::stubs::install(temporary.path());
        std::fs::write(temporary.path().join("state/wait"), "").unwrap();
        let mut app = App::with_system(Some(temporary.path().join("data")), system).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        engagement.interface = Some("wlan-test".to_owned());
        app.engagement = Some(engagement);
        app.tab = Tab::Discover;
        app.handle_key(key(KeyCode::Char('s')));
        assert!(app.task_running);

        for tab in Tab::ALL {
            app.tab = tab;
            for (width, height) in [(80, 24), (120, 40)] {
                let screen = rendered(&app, width, height);
                assert!(
                    screen.contains("PASSIVE DISCOVERY"),
                    "{tab:?} at {width}x{height}"
                );
                assert!(
                    screen.contains("Esc twice stops"),
                    "{tab:?} at {width}x{height}"
                );
            }
        }
        app.tab = Tab::Discover;
        let screen = rendered(&app, 120, 40);
        assert!(screen.contains("PASSIVE DISCOVERY — IN PROGRESS · Esc twice stops"));
        assert!(screen.contains("Q twice stops the task and quits"));

        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Esc));
        let deadline = Instant::now() + Duration::from_secs(60);
        while app.task_running {
            app.poll_tasks();
            assert!(Instant::now() < deadline, "the scan did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
        let screen = rendered(&app, 120, 40);
        assert!(!screen.contains("IN PROGRESS"));
        assert!(app.shutdown(|_| {}).is_empty());
    }

    #[test]
    fn the_passphrase_popup_says_what_dismissing_does() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.secret = Some(RecoveredSecret("biscotte".to_owned()));
        for (width, height) in [(80, 24), (120, 40)] {
            let screen = rendered(&app, width, height);
            assert!(screen.contains("biscotte"));
            assert!(screen.contains("hides it from the screen"));
            assert!(screen.contains("Stored in engagement.json"));
            assert!(!screen.contains("clears it from memory"));
        }
    }

    #[test]
    fn the_capture_verdict_has_three_states() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        for tab in [Tab::Capture, Tab::Audit] {
            app.tab = tab;
            engagement.capture_handshake_validated = None;
            engagement.capture_validation_message = None;
            app.engagement = Some(engagement.clone());
            let screen = rendered(&app, 120, 40);
            assert!(screen.contains("NOT CONFIRMED"), "{tab:?}");
            assert!(!screen.contains("NO HANDSHAKE"), "{tab:?}");

            engagement.capture_handshake_validated = Some(true);
            app.engagement = Some(engagement.clone());
            assert!(
                rendered(&app, 120, 40).contains("HANDSHAKE MATERIAL PRESENT"),
                "{tab:?}"
            );

            engagement.capture_handshake_validated = Some(false);
            app.engagement = Some(engagement.clone());
            assert!(
                rendered(&app, 120, 40).contains("NO HANDSHAKE MATERIAL"),
                "{tab:?}"
            );
        }
    }

    #[test]
    fn the_activity_panel_keeps_the_newest_entry_in_view() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        for number in 0..12 {
            app.logs.push(format!("older entry {number}"));
        }
        // A command line long enough to wrap onto several rows of the panel,
        // as an aircrack-ng call with its paths does.
        app.logs.push(format!(
            "$ /usr/bin/aircrack-ng -w {}/wordlist.txt -b 02:00:00:00:00:01 capture.cap",
            "/home/operator/.local/share/wifistriker".repeat(6)
        ));
        app.logs.push("newest entry".to_owned());

        // Seven rows: the newest entry, below the end of the wrapped one.
        let screen = rendered(&app, 120, 40);
        assert!(screen.contains("newest entry"), "{screen}");
        assert!(screen.contains("02:00:00:00:00:01 capture.cap"), "{screen}");
        assert!(!screen.contains("older entry 0"), "{screen}");

        // One row: the newest entry still.
        let screen = rendered(&app, 100, 30);
        assert!(screen.contains("newest entry"), "{screen}");
    }

    #[test]
    fn the_report_step_offers_the_pdf_once_an_audit_is_on_record() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        app.tab = Tab::Report;
        app.engagement = Some(engagement.clone());
        let screen = rendered(&app, 120, 40);
        assert!(screen.contains("PDF export becomes available after an audit has run."));
        assert!(screen.contains("Audit       Not run"));
        assert!(screen.contains("No adapter is in monitor mode."));

        // An audit that was stopped is on record too, and says so.
        engagement.audit_outcome =
            Some("Audit stopped by the operator after 12 candidates.".to_owned());
        app.engagement = Some(engagement);
        let screen = rendered(&app, 120, 40);
        assert!(screen.contains("Press P to save"));
        assert!(screen.contains("Audit       Audit stopped by the operator after 12 candidates."));
    }

    /// The box is centred line by line, so its lines stay aligned only when
    /// they are equally wide.
    #[test]
    fn the_progress_box_stays_aligned_in_every_frame() {
        for tick in 0..8 {
            for line in generic_art(tick) {
                assert_eq!(line.width(), 64, "progress box, tick {tick}: {line}");
            }
        }
    }

    #[test]
    fn a_running_capture_shows_the_radar_and_its_readouts() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        engagement.target_essid = Some("LAB".to_owned());
        engagement.target_bssid = Some("02:00:00:00:00:01".to_owned());
        engagement.target_channel = Some(6);
        app.engagement = Some(engagement);
        app.tab = Tab::Capture;
        app.task_running = true;
        app.task_kind = Some(TaskKind::Capture);
        app.task_started_at = Some(Instant::now());
        app.task_total_secs = Some(1800);
        app.task_detail = "capture 1.0 KiB · 3 client(s) seen · handshake not seen yet".to_owned();

        let screen = rendered(&app, 120, 40);
        assert!(
            screen
                .chars()
                .any(|c| ('\u{2801}'..='\u{28ff}').contains(&c))
        );
        assert!(screen.contains("TARGET    LAB"));
        assert!(screen.contains("02:00:00:00:00:01 · channel 6"));
        assert!(screen.contains("3 client(s)"));
        assert!(screen.contains("Receiver-only · no deauthentication, no injection"));
        assert_eq!(
            screen.matches('•').count() - screen.matches("• 3 client").count(),
            3
        );
        assert!(screen.contains("◆ AP"));

        app.task_detail =
            "capture 2.0 KiB · handshake material seen; saving the capture".to_owned();
        let screen = rendered(&app, 120, 40);
        assert!(screen.contains("◆ LOCK"));
        assert!(screen.contains("HANDSHAKE MATERIAL SEEN"));

        // No size makes the radar draw outside its panel.
        for (width, height) in [(80, 24), (60, 20), (40, 12), (20, 8), (200, 70)] {
            rendered(&app, width, height);
        }
        assert_eq!(clients_seen("no count here"), 0);
    }

    #[test]
    fn a_running_scan_shows_the_radar_with_each_network_seen() {
        let temporary = tempfile::tempdir().unwrap();
        let system = crate::workflow::stubs::install(temporary.path());
        std::fs::write(temporary.path().join("state/wait"), "").unwrap();
        let mut app = App::with_system(Some(temporary.path().join("data")), system).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        engagement.interface = Some("wlan-test".to_owned());
        app.engagement = Some(engagement);
        app.tab = Tab::Discover;
        app.handle_key(key(KeyCode::Char('s')));
        let deadline = Instant::now() + Duration::from_secs(60);
        while app.task_networks().is_empty() {
            app.poll_tasks();
            assert!(Instant::now() < deadline, "the scan saw nothing");
            std::thread::sleep(Duration::from_millis(20));
        }

        let screen = rendered(&app, 120, 40);
        assert!(
            screen
                .chars()
                .any(|c| ('\u{2801}'..='\u{28ff}').contains(&c))
        );
        assert!(screen.contains("ADAPTER   wlan-test · monitor mode"));
        assert!(screen.contains("◆ 1 network(s) seen so far"));
        assert!(screen.contains("STRONGEST ▂▃▅▆▇   -42 dBm  test · ch 6"));
        assert!(screen.contains("Receiver-only · no deauthentication, no injection"));
        assert!(screen.contains("up to 60 s · Esc twice stops and keeps the results"));
        // One contact on the dial, besides the one in the readout.
        assert_eq!(screen.matches('◆').count(), 2);
        // The radar has the panel to itself.
        assert!(!screen.contains("S starts a passive"));

        // No size makes the radar draw outside its panel.
        for (width, height) in [(80, 24), (60, 20), (40, 12), (20, 8), (200, 70)] {
            rendered(&app, width, height);
        }
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Esc));
        while app.task_running {
            app.poll_tasks();
            assert!(Instant::now() < deadline, "the scan did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(rendered(&app, 120, 40).contains("S starts a passive"));
        assert!(app.shutdown(|_| {}).is_empty());
    }

    #[test]
    fn a_network_keeps_its_place_and_nears_the_centre_as_it_strengthens() {
        assert_eq!(bearing("02:1A:7D:4C:9E:11"), bearing("02:1A:7D:4C:9E:11"));
        // Neighbouring addresses of one access point are drawn apart.
        let apart = (bearing("02:1A:7D:4C:9E:11") - bearing("02:1A:7D:4C:9E:12")).abs();
        assert!(apart > 0.5 && apart < TAU - 0.5, "{apart}");
        assert!((0.0..TAU).contains(&bearing("02:1A:7D:4C:9E:11")));
        assert!(signal_range(measured(-40)) < signal_range(measured(-70)));
        // No reading is not a strong signal.
        assert_eq!(measured(-1), None);
        assert_eq!(signal_range(measured(-1)), 0.6);
    }

    #[test]
    fn the_audit_step_offers_all_dictionaries_together() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.tab = Tab::Audit;
        for _ in 0..TOP_WORDLISTS.len() + 3 {
            app.handle_key(key(KeyCode::Down));
        }
        assert_eq!(app.wordlist_index, TOP_WORDLISTS.len());
        assert!(app.all_wordlists_selected());
        for (width, height) in [(80, 24), (120, 40)] {
            let screen = rendered(&app, width, height);
            assert!(screen.contains("▶ All five in turn"), "{width}");
            assert!(screen.contains("0/5 cached"), "{width}");
            assert!(screen.contains("stopping at the first match"), "{width}");
        }
        app.handle_key(key(KeyCode::Up));
        assert!(!app.all_wordlists_selected());
        // Without a capture, Enter on the last row explains what is missing.
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.task_running);
        assert!(app.status.contains("first"), "{}", app.status);
    }

    #[test]
    fn renders_standard_and_large_terminals() {
        let temporary = tempfile::tempdir().unwrap();
        let app = App::new(Some(temporary.path().to_owned())).unwrap();
        for (width, height) in [(80, 24), (120, 40)] {
            let backend = TestBackend::new(width, height);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|frame| draw(frame, &app)).unwrap();
        }
    }

    #[test]
    fn authorize_step_has_no_network_input() {
        let temporary = tempfile::tempdir().unwrap();
        let app = App::new(Some(temporary.path().to_owned())).unwrap();
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();

        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(rendered.contains("Operator"));
        assert!(rendered.contains("Authorization reference"));
        assert!(!rendered.contains("Authorized Wi-Fi names"));
        assert!(!rendered.contains("SSID names"));
    }
}
