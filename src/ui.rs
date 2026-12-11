use crate::app::{App, Tab};
use crate::wordlists::TOP_WORDLISTS;
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Gauge, List, ListItem, Padding, Paragraph, Row, Table,
    TableState, Tabs, Wrap,
};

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
                "Passive capture  ·  offline audit  ·  operator evidence",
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

    let (badge_text, badge_color) = if app.task_running {
        (format!("●  {}", app.task_label.to_ascii_uppercase()), AMBER)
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
    let compact = area.height < 28;
    let h = if compact { 1 } else { 3 };
    let constraints = vec![
        Constraint::Length(h), // 0 operator
        Constraint::Length(h), // 1 contact
        Constraint::Length(h), // 2 reference
        Constraint::Length(h), // 3 scope
        Constraint::Length(h), // 4 window
        Constraint::Length(h), // 5 in-scope targets
        Constraint::Length(h), // 6 rules
        Constraint::Length(h), // 7 phrase
        Constraint::Length(h), // 8 assertion
        Constraint::Min(1),    // guardrail / hint
    ];
    if !compact {
        // keep total sane; last Min absorbs
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area.inner(Margin::new(1, 0)));

    let fields: [(&str, &str, usize); 8] = [
        ("Operator name", &app.operator, 0),
        ("Operator contact (email/phone)", &app.operator_contact, 1),
        (
            "Authorization reference (SOW/ticket)",
            &app.authorization_reference,
            2,
        ),
        ("Authorized scope / owner", &app.scope_note, 3),
        (
            "Authorized test window (UTC/local)",
            &app.authorized_window,
            4,
        ),
        ("In-scope targets (SSIDs/BSSIDs)", &app.in_scope_targets, 5),
        (
            "Rules of engagement (passive-only, stop conditions)",
            &app.rules_of_engagement,
            6,
        ),
        (
            "Confirmation — type AUTHORIZED",
            &app.authorization_phrase,
            7,
        ),
    ];

    if compact {
        for (i, (label, value, idx)) in fields.iter().enumerate() {
            let active = app.authorization_field == *idx;
            let style = if active {
                Style::default()
                    .fg(GREEN)
                    .bg(PANEL_2)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT)
            };
            let shown = if value.is_empty() { "…" } else { *value };
            let line = Line::from(vec![
                Span::styled(
                    format!("{label}: "),
                    Style::default().fg(if active { GREEN } else { MUTED }),
                ),
                Span::styled(
                    shown.to_owned(),
                    if value.is_empty() {
                        Style::default().fg(MUTED)
                    } else {
                        Style::default().fg(TEXT)
                    },
                ),
            ]);
            frame.render_widget(Paragraph::new(line).style(style), rows[i]);
        }
    } else {
        for (i, (label, value, idx)) in fields.iter().enumerate() {
            render_input(
                frame,
                rows[i],
                label,
                value,
                app.authorization_field == *idx,
            );
        }
    }

    let check = if app.authorization_confirmed {
        "[✓]"
    } else {
        "[ ]"
    };
    let assertion = if compact {
        format!("{check} Authorized/scope confirmed; sole responsibility accepted. Space/Enter")
    } else {
        format!(
            "{check} Written authorization confirmed; targets in scope; I accept sole legal responsibility.  Space · Enter"
        )
    };
    let assertion_style = Style::default()
        .fg(if app.authorization_confirmed {
            GREEN
        } else {
            AMBER
        })
        .bg(if app.authorization_field == 8 {
            PANEL_2
        } else {
            PANEL
        });
    if compact {
        frame.render_widget(Paragraph::new(assertion).style(assertion_style), rows[8]);
    } else {
        frame.render_widget(
            Paragraph::new(assertion)
                .style(assertion_style)
                .block(bordered("AUTHORIZATION ASSERTION")),
            rows[8],
        );
    }
    if rows[9].height > 0 {
        render_guardrail(frame, rows[9]);
    }
}

fn render_input(frame: &mut Frame<'_>, area: Rect, title: &'static str, value: &str, active: bool) {
    let block =
        bordered(title).border_style(Style::default().fg(if active { GREEN } else { LINE }));
    let display = if value.is_empty() { "…" } else { value };
    frame.render_widget(
        Paragraph::new(display)
            .style(Style::default().fg(if value.is_empty() { MUTED } else { TEXT }))
            .block(block),
        area,
    );
}

fn render_guardrail(frame: &mut Frame<'_>, area: Rect) {
    let text = if area.width < 90 {
        "AUTHORIZED ONLY  /  USER SOLELY RESPONSIBLE  /  AUTHOR DISCLAIMS LIABILITY"
    } else {
        "AUTHORIZED TARGETS ONLY  /  USER ASSUMES SOLE RESPONSIBILITY  /  AUTHOR DISCLAIMS LIABILITY TO MAXIMUM EXTENT"
    };
    frame.render_widget(
        Paragraph::new(text)
            .alignment(Alignment::Center)
            .style(Style::default().fg(AMBER).add_modifier(Modifier::BOLD)),
        area,
    );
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
        Paragraph::new("R refreshes adapters · ↑/↓ selects · Enter confirms. Active/default-route interfaces are blocked.")
            .style(Style::default().fg(MUTED))
            .block(bordered("CONNECTIVITY PROTECTION")),
        chunks[0],
    );
    if app.task_running {
        render_task_panel(frame, chunks[1], app, "ADAPTER OPERATION — IN PROGRESS");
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
        let title = if app.task_label.to_ascii_lowercase().contains("discover")
            || app.task_label.to_ascii_lowercase().contains("scan")
        {
            "PASSIVE DISCOVERY — IN PROGRESS"
        } else {
            "OPERATION IN PROGRESS"
        };
        render_task_panel(frame, chunks[1], app, title);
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
    let validation = app
        .engagement
        .as_ref()
        .and_then(|e| e.capture_validation_message.as_deref())
        .unwrap_or("Not validated");
    let validation_state = match app
        .engagement
        .as_ref()
        .and_then(|e| e.capture_handshake_validated)
    {
        Some(true) => ("HANDSHAKE DETECTED", GREEN),
        Some(false) => ("NO HANDSHAKE DETECTED", AMBER),
        None => ("NOT VALIDATED", MUTED),
    };
    let capture_meta = app
        .engagement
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
        .unwrap_or_else(|| "No capture metadata".into());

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
        Line::from(format!("Capture window: {} seconds", app.capture_duration)),
        Line::from("+/- adjusts by 60 seconds · C/Enter starts · V validates capture"),
        Line::from(""),
        Line::from(Span::styled(
            "Receiver-only: waits for a natural WPA handshake/EAPOL. No deauthentication, no injection.",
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
                validation_state.0,
                Style::default()
                    .fg(validation_state.1)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" — {validation}"), Style::default().fg(TEXT)),
        ]),
    ];
    if app.task_running {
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
        render_task_panel(frame, body[1], app, "HANDSHAKE CAPTURE — IN PROGRESS");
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
    let validation = app
        .engagement
        .as_ref()
        .and_then(|e| e.capture_validation_message.as_deref())
        .unwrap_or("Not validated");
    let validation_state = match app
        .engagement
        .as_ref()
        .and_then(|e| e.capture_handshake_validated)
    {
        Some(true) => ("HANDSHAKE DETECTED", GREEN),
        Some(false) => ("NO HANDSHAKE DETECTED", AMBER),
        None => ("NOT VALIDATED", MUTED),
    };
    let capture_meta = app
        .engagement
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
        .unwrap_or_else(|| "No capture metadata".into());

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
                    validation_state.0,
                    Style::default()
                        .fg(validation_state.1)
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
        render_task_panel(frame, chunks[1], app, "AUDIT — IN PROGRESS");
        frame.render_widget(status_line(app), chunks[2]);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(8),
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
                validation_state.0,
                Style::default()
                    .fg(validation_state.1)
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
    let rows = TOP_WORDLISTS.iter().map(|spec| {
        Row::new(vec![
            Cell::from(spec.name),
            Cell::from(spec.candidates),
            Cell::from(spec.download_size()),
            Cell::from(spec.expanded_size()),
            Cell::from(spec.license),
            Cell::from(if spec.local_path(&app.store).is_file() {
                "cached"
            } else {
                "download"
            }),
        ])
    });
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
    let selected = TOP_WORDLISTS[app.wordlist_index];
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(selected.description),
            Line::from(Span::styled(
                "↑/↓ select · D download/verify · Enter audit · V validate capture · L latest capture · M manual path",
                Style::default().fg(GREEN),
            )),
            Line::from(Span::styled(
                "Recovered passphrase is shown to the operator and included in the engagement evidence/report.",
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
        "WORDLIST PATH — type, Backspace edits, Enter starts, Esc returns",
        &app.wordlist_path,
        true,
    );
    frame.render_widget(
        Paragraph::new(
            "Supports plain .txt and compressed .gz lists. Compressed candidates are expanded into a private 0600 file and deleted immediately after the audit. Recovered credentials are shown to the operator and recorded in the engagement evidence/report for authorized remediation.",
        )
        .style(Style::default().fg(MUTED))
        .wrap(Wrap { trim: true })
        .block(bordered("SECRET HANDLING")),
        chunks[2],
    );
}

fn render_report(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let engagement = app.engagement.as_ref();
    let items = vec![
        ListItem::new(format!(
            "Engagement  {}",
            engagement
                .map(|item| item.engagement_id.as_str())
                .unwrap_or("—")
        )),
        ListItem::new(format!(
            "Target      {}",
            engagement
                .and_then(|item| item.target_essid.as_deref())
                .unwrap_or("—")
        )),
        ListItem::new(format!(
            "Audit       {}",
            match engagement.and_then(|item| item.audit_recovered) {
                Some(true) => "Recovered · credential recorded for operator",
                Some(false) => "Not recovered with supplied dictionary",
                None => "Not run",
            }
        )),
        ListItem::new(""),
        ListItem::new(if engagement.is_some_and(|e| e.audit_recovered.is_some()) {
            "Create a PDF assessment report? Press P to save, or Q to finish."
        } else {
            "PDF export becomes available after the audit."
        }),
        ListItem::new(
            "Enter or G generates a Markdown evidence report (includes recovered credential when present).",
        ),
        ListItem::new("X restores the adapter to managed mode now."),
        ListItem::new("Q exits and automatically restores an active monitor adapter."),
    ];
    frame.render_widget(
        List::new(items)
            .style(Style::default().fg(TEXT))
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

fn scan_art(tick: usize) -> Vec<Line<'static>> {
    let pulse = tick % 8;
    let sweep = ["◜", "◝", "◞", "◟", "◜", "◝", "◞", "◟"][pulse];
    let beam = match pulse {
        0 | 4 => "·",
        1 | 3 | 5 | 7 => "•",
        _ => "●",
    };
    let (ring_top, r1, r2, r3, r4, r5, ring_bottom) = match pulse % 4 {
        0 => (
            "               .    ·    .               ",
            "            ·      ╭─────╮      ·            ",
            "         ·     ╭─┤  )))))  ├─╮     ·         ",
            "        ·    ╭┤   ((  ◉  ))   ├╮    ·        ",
            "         ·     ╰─┤  (((((  ├─╯     ·         ",
            "            ·      ╰─────╯      ·            ",
            "               '    ·    '               ",
        ),
        1 => (
            "            .    ·  ·  ·    .            ",
            "          ·      ╭─────────╮      ·          ",
            "        ·    ╭──┤ ))))))))) ├──╮    ·        ",
            "       ·   ╭─┤  (((  ◉  )))  ├─╮   ·       ",
            "        ·    ╰──┤ ((((((((( ├──╯    ·        ",
            "          ·      ╰─────────╯      ·          ",
            "            '    ·  ·  ·    '            ",
        ),
        2 => (
            "         .    ·   · · ·   ·    .         ",
            "        ·      ╭─────────────╮      ·        ",
            "       ·   ╭───┤)))))))))))))├───╮   ·       ",
            "      ·  ╭──┤ ((((   ◉   )))) ├──╮  ·      ",
            "       ·   ╰───┤(((((((((((((├───╯   ·       ",
            "        ·      ╰─────────────╯      ·        ",
            "         '    ·   · · ·   ·    '         ",
        ),
        _ => (
            "            .    ·  ·  ·    .            ",
            "          ·      ╭─────────╮      ·          ",
            "        ·    ╭──┤ ))))))))) ├──╮    ·        ",
            "       ·   ╭─┤  (((  ◉  )))  ├─╮   ·       ",
            "        ·    ╰──┤ ((((((((( ├──╯    ·        ",
            "          ·      ╰─────────╯      ·          ",
            "            '    ·  ·  ·    '            ",
        ),
    };
    let meters = [
        "▁▂▃▄▅▆▇█▇▆▅▄▃▂▁",
        "▂▃▄▅▆▇█▇▆▅▄▃▂▁▂",
        "▃▄▅▆▇█▇▆▅▄▃▂▁▂▃",
        "▄▅▆▇█▇▆▅▄▃▂▁▂▃▄",
    ];
    let meter = meters[pulse % meters.len()];
    let dim = Style::default().fg(MUTED);
    let frame_style = Style::default().fg(GREEN);
    let core = Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD);
    let accent = Style::default().fg(WHITE).add_modifier(Modifier::BOLD);

    let core_line = |line: &'static str| -> Line<'static> {
        let mut spans = Vec::new();
        let mut buf = String::new();
        let mut buf_is_core = false;
        let mut buf_set = false;
        for ch in line.chars() {
            let is_core = ch == '◉';
            if !buf_set {
                buf_is_core = is_core;
                buf_set = true;
            }
            if is_core != buf_is_core {
                let style = if buf_is_core { core } else { frame_style };
                spans.push(Span::styled(std::mem::take(&mut buf), style));
                buf_is_core = is_core;
            }
            buf.push(ch);
        }
        if !buf.is_empty() {
            let style = if buf_is_core { core } else { frame_style };
            spans.push(Span::styled(buf, style));
        }
        Line::from(spans)
    };

    vec![
        Line::from(Span::styled(format!("  {ring_top}"), dim)),
        core_line(r1),
        core_line(r2),
        {
            let mut line = core_line(r3);
            line.spans.push(Span::raw("  "));
            line.spans.push(Span::styled(sweep.to_owned(), core));
            line.spans.push(Span::styled(" sweep", dim));
            line
        },
        core_line(r4),
        core_line(r5),
        Line::from(Span::styled(format!("  {ring_bottom}"), dim)),
        Line::from(vec![
            Span::raw("             "),
            Span::styled(beam.to_owned(), Style::default().fg(CRIMSON)),
            Span::raw("  "),
            Span::styled(meter.to_owned(), frame_style),
            Span::raw("  "),
            Span::styled(beam.to_owned(), Style::default().fg(CRIMSON)),
            Span::raw("             "),
        ]),
        Line::from(vec![
            Span::styled("             passive spectrum sweep", dim),
            Span::styled("  •  ", Style::default().fg(CRIMSON)),
            Span::styled("live", accent),
        ]),
    ]
}

fn capture_art(tick: usize) -> Vec<Line<'static>> {
    let phase = tick % 8;
    let left = match phase {
        0 => " ))      ",
        1 => " )))     ",
        2 => "))))     ",
        3 => " ))))    ",
        4 => "  )))    ",
        5 => " )))) )  ",
        6 => "  )))    ",
        _ => " ))      ",
    };
    let mid = match phase {
        0 => "  ·  ·  ",
        1 => " ·  · · ",
        2 => "·  ·  · ",
        3 => " · ·  · ",
        4 => "·  · ·  ",
        5 => " ·  · · ",
        6 => "  · ·  ·",
        _ => " ·  ·  ·",
    };
    let right = match phase {
        0 => "      (( ",
        1 => "     ((( ",
        2 => "     ))))",
        3 => "    (((( ",
        4 => "    (((  ",
        5 => "  ( (((( ",
        6 => "    (((  ",
        _ => "      (( ",
    };
    let lock = match phase {
        0 | 4 => "  [ listening… ]  ",
        1 | 5 => "  [ eapol wait ]  ",
        2 | 6 => "  [ handshake? ]  ",
        _ => "  [  verifying ]  ",
    };
    let trace = match phase % 4 {
        0 => "▁▂▃▄▅▄▃▂▁▂▃▄▅▆▅▄▃▂",
        1 => "▂▃▄▅▆▅▄▃▂▁▂▃▄▅▆▇▆▅▄",
        2 => "▃▄▅▆▇▆▅▄▃▂▁▂▃▄▅▆▅▄▃",
        _ => "▄▅▆▅▄▃▂▁▂▃▄▅▆▇▆▅▄▃▂",
    };
    let frame_style = Style::default().fg(GREEN);
    let dim = Style::default().fg(MUTED);
    let core = Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD);
    let signal = Style::default().fg(AMBER);
    let label = Style::default().fg(WHITE).add_modifier(Modifier::BOLD);

    vec![
        Line::from(Span::styled(
            "      ╭────────────╮                         ╭────────────╮      ".to_owned(),
            frame_style,
        )),
        Line::from(vec![
            Span::styled("      │    AP ".to_owned(), frame_style),
            Span::styled("◉".to_owned(), core),
            Span::styled("    │".to_owned(), frame_style),
            Span::styled(left.to_owned(), signal),
            Span::styled(mid.to_owned(), dim),
            Span::styled(right.to_owned(), signal),
            Span::styled("│    ".to_owned(), frame_style),
            Span::styled("◉".to_owned(), core),
            Span::styled(" STA   │      ".to_owned(), frame_style),
        ]),
        Line::from(vec![
            Span::styled("      │  ".to_owned(), frame_style),
            Span::styled("target AP".to_owned(), Style::default().fg(WHITE)),
            Span::styled(" │                         │   ".to_owned(), frame_style),
            Span::styled("client".to_owned(), Style::default().fg(WHITE)),
            Span::styled("   │      ".to_owned(), frame_style),
        ]),
        Line::from(vec![
            Span::styled("      ╰─────┬──────╯".to_owned(), frame_style),
            Span::styled("~~~~~~~~".to_owned(), dim),
            Span::styled(lock.to_owned(), label),
            Span::styled("~~~~~~~~".to_owned(), dim),
            Span::styled("╰──────┬─────╯      ".to_owned(), frame_style),
        ]),
        Line::from(vec![
            Span::styled("            │                ".to_owned(), frame_style),
            Span::styled("802.11 / EAPOL".to_owned(), Style::default().fg(CRIMSON)),
            Span::styled("                │            ".to_owned(), frame_style),
        ]),
        Line::from(vec![
            Span::styled("            ╰──────────────  ".to_owned(), frame_style),
            Span::styled(trace.to_owned(), signal),
            Span::styled("  ──────────────╯            ".to_owned(), frame_style),
        ]),
        Line::from(vec![
            Span::styled("                passive monitor ".to_owned(), dim),
            Span::styled("·".to_owned(), Style::default().fg(CRIMSON)),
            Span::styled(" no deauth ".to_owned(), dim),
            Span::styled("·".to_owned(), Style::default().fg(CRIMSON)),
            Span::styled(" receiver only            ".to_owned(), dim),
        ]),
    ]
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
            Span::styled("          │   ".to_owned(), frame_style),
            Span::styled(sweep.to_owned(), accent),
            Span::styled("  ".to_owned(), frame_style),
            Span::styled("OPERATION IN PROGRESS".to_owned(), label),
            Span::styled("   ".to_owned(), frame_style),
            Span::styled(bar.to_owned(), Style::default().fg(GREEN)),
            Span::styled("   │          ".to_owned(), frame_style),
        ]),
        Line::from(Span::styled(
            "          ╰──────────────────────────────────────────╯          ".to_owned(),
            frame_style,
        )),
    ]
}

fn task_art(app: &App) -> Vec<Line<'static>> {
    let t = tick(app);
    let label = app.task_label.to_ascii_lowercase();
    if label.contains("scan") || label.contains("discover") {
        scan_art(t)
    } else if label.contains("capture") || label.contains("handshake") {
        capture_art(t)
    } else {
        generic_art(t)
    }
}

fn render_task_panel(frame: &mut Frame<'_>, area: Rect, app: &App, title: &'static str) {
    let block = Block::default()
        .title(Span::styled(
            format!(" {title} "),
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
                Span::styled(app.task_detail.clone(), Style::default().fg(AMBER)),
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

    let art_lines = task_art(app);
    frame.render_widget(
        Paragraph::new(art_lines).alignment(Alignment::Center),
        chunks[0],
    );

    let elapsed = app.task_elapsed_secs();
    let stage = app.task_phase().to_ascii_uppercase();
    let eta = app
        .task_eta_secs()
        .map(|s| format!("ETA ~{s}s"))
        .unwrap_or_else(|| "ETA calculating".to_owned());
    frame.render_widget(
        Paragraph::new(Line::from(vec![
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
            Span::styled("  ·  ".to_owned(), Style::default().fg(CRIMSON)),
            Span::styled(eta, Style::default().fg(MUTED)),
        ]))
        .alignment(Alignment::Center),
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

    if let Some(ratio) = app.task_progress_ratio() {
        let label = format!("{:.0}% of planned window", ratio * 100.0);
        frame.render_widget(
            Gauge::default()
                .gauge_style(Style::default().fg(CRIMSON).bg(PANEL_2))
                .label(Span::styled(label, Style::default().fg(WHITE)))
                .ratio(ratio.clamp(0.0, 1.0)),
            chunks[3],
        );
    } else {
        let pulse = ((tick(app) % 24) as f64) / 24.0;
        frame.render_widget(
            Gauge::default()
                .gauge_style(Style::default().fg(AMBER).bg(PANEL_2))
                .label(Span::styled("working…", Style::default().fg(WHITE)))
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
        let eta = app
            .task_eta_secs()
            .map(|s| format!(" · ETA ~{s}s"))
            .unwrap_or_default();
        format!(
            "{} {}  ·  elapsed {elapsed}s{eta}",
            spinner(tick(app)),
            app.status
        )
    } else {
        app.status.clone()
    };
    Paragraph::new(status)
        .alignment(Alignment::Center)
        .style(Style::default().fg(color).add_modifier(Modifier::BOLD))
}

fn render_log(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let inner_height = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(inner_height);
    let lines = app.logs[start..]
        .iter()
        .map(|line| Line::from(Span::styled(line.as_str(), Style::default().fg(MUTED))))
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(bordered("LIVE ACTIVITY · handle output as sensitive")),
        area,
    );
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let help = match app.tab {
        Tab::Authorize => "Tab fields  Space confirm  Enter continue",
        Tab::Adapter => "R refresh  ↑↓ select  Enter confirm",
        Tab::Discover => "S scan  +/- duration  ↑↓ select  Enter target",
        Tab::Capture => "C/Enter capture  V validate  +/- duration",
        Tab::Audit => "V validate  L latest  ↑↓ select  D download  Enter audit  M manual",
        Tab::Report => "P PDF  G Markdown  X restore",
    };
    let content = if area.width < 100 {
        format!("  {help}  │  1–6  Q quit")
    } else {
        format!("  {help}    │    1–6 steps  ←/→ tabs  Q quit safely")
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
            "Visible to authorized operator · recorded in engagement evidence for remediation",
            Style::default().fg(MUTED),
        )),
        Line::from("Y copies to clipboard · Enter/Esc clears it from memory"),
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
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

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
}
