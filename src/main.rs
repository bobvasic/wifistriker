mod app;
mod command;
mod model;
mod parser;
mod pdf;
mod report;
mod store;
mod ui;
mod wordlists;
mod workflow;

use anyhow::{Context, Result, bail};
use app::{App, cleanup_on_exit};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::Duration;

const LEGAL_NOTICE: &str = include_str!("../DISCLAIMER.md");

fn main() -> Result<()> {
    let data_dir = parse_args()?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("WiFiStriker requires an interactive terminal");
    }
    let mut app = App::new(data_dir)?;
    let result = run_terminal(&mut app);
    if let Err(error) = cleanup_on_exit(&mut app) {
        eprintln!("warning: automatic adapter restoration failed: {error:#}");
    }
    result
}

fn parse_args() -> Result<Option<PathBuf>> {
    let mut arguments = std::env::args().skip(1);
    let mut data_dir = None;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--data-dir" => {
                data_dir = Some(
                    arguments
                        .next()
                        .map(PathBuf::from)
                        .context("--data-dir requires a path")?,
                );
            }
            "--version" | "-V" => {
                println!("wifistriker {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--legal" => {
                println!("{LEGAL_NOTICE}");
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!(
                    "WiFiStriker {}\n\nAUTHORIZED USE ONLY\n    Use only on Wi-Fi networks and devices you own or have explicit written\n    authorization to assess. You assume sole legal responsibility for all use.\n    The author and contributors disclaim liability to the maximum extent\n    permitted by applicable law.\n\nUSAGE:\n    wifistriker [--data-dir PATH]\n\nOPTIONS:\n    --data-dir PATH  Private engagement storage directory\n    --legal          Print the complete legal disclaimer\n    -V, --version    Print version\n    -h, --help       Print help",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            unknown => bail!("unknown argument: {unknown}"),
        }
    }
    Ok(data_dir)
}

fn run_terminal(app: &mut App) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let loop_result = (|| -> Result<()> {
        while !app.should_quit {
            app.poll_tasks();
            terminal.draw(|frame| ui::draw(frame, app))?;
            if event::poll(Duration::from_millis(100))?
                && let Event::Key(key) = event::read()?
                && key.kind == event::KeyEventKind::Press
            {
                app.handle_key(key);
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    loop_result
}
