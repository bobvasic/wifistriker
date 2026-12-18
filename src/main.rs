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
use app::App;
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::io::{self, IsTerminal, Write};
use std::mem::ManuallyDrop;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const LEGAL_NOTICE: &str = include_str!("../DISCLAIMER.md");
/// How often the interface looks at its background task and redraws.
const TICK: Duration = Duration::from_millis(100);
/// How long the input reader waits for a key before it looks again.
const INPUT_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};
/// For asking about the terminal without waiting.
const NO_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};
/// Signals this soon after the first one belong to the same request. A
/// closing terminal alone delivers SIGHUP more than once: from the shell, and
/// again from the kernel when the shell exits.
const SIGNAL_BURST: Duration = Duration::from_secs(2);

fn main() -> Result<()> {
    let data_dir = parse_args()?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("WiFiStriker requires an interactive terminal");
    }
    let mut app = App::new(data_dir)?;
    let interruption = Arc::new(AtomicI32::new(0));
    watch_signals(Arc::clone(&interruption))?;
    keep_the_terminal_usable_after_a_panic();

    // However the interface ends (quit, error, signal or panic), background
    // work is stopped and the adapter returns to managed mode before leaving.
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| run_terminal(&mut app, &interruption)));
    for warning in app.shutdown(report) {
        report(&format!("warning: {warning}"));
    }

    let result = match outcome {
        Ok(result) => result,
        Err(panic) => panic::resume_unwind(panic),
    };
    match interruption.load(Ordering::SeqCst) {
        0 => result,
        // A signal ended the session: say so in the exit status, as a
        // program that the signal had killed would.
        signal => std::process::exit(128 + signal),
    }
}

/// Writes to the terminal that started the program, which may be gone.
fn report(message: &str) {
    let _ = writeln!(io::stderr(), "wifistriker: {message}");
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

/// Turns the first SIGHUP, SIGINT or SIGTERM into an orderly shutdown: the
/// interface closes, the running task is stopped and the adapter restored.
/// An operator who will not wait for that interrupts again, and the program
/// leaves at once.
fn watch_signals(interruption: Arc<AtomicI32>) -> Result<()> {
    let mut signals =
        Signals::new([SIGHUP, SIGINT, SIGTERM]).context("could not install signal handlers")?;
    thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            let mut first_at: Option<Instant> = None;
            for signal in signals.forever() {
                match first_at {
                    None => {
                        first_at = Some(Instant::now());
                        note_interruption(&interruption, signal);
                    }
                    Some(first_at) if abandons_cleanup(signal, first_at.elapsed()) => {
                        restore_terminal();
                        report(
                            "interrupted again; leaving without waiting. A wireless adapter may still be in monitor mode: start wifistriker again and press X on the adapter list to restore it.",
                        );
                        std::process::exit(128 + signal);
                    }
                    Some(_) => {}
                }
            }
        })
        .context("could not start the signal watcher")?;
    Ok(())
}

/// Records what ends the session. The first cause is kept: it decides the
/// exit status.
fn note_interruption(interruption: &AtomicI32, signal: i32) {
    let _ = interruption.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
}

/// Whether a signal that follows the first one means "leave now". A repeated
/// SIGHUP never does: nobody is watching a terminal that has gone away, so
/// the cleanup runs to its end.
fn abandons_cleanup(signal: i32, since_first: Duration) -> bool {
    matches!(signal, SIGINT | SIGTERM) && since_first >= SIGNAL_BURST
}

/// A panic of the interface must not leave the terminal in raw mode on the
/// alternate screen, where the message could not be read.
fn keep_the_terminal_usable_after_a_panic() {
    let default_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        // A background task that panics does not end the program: the
        // interface notices and reports it, so nothing is printed over it.
        if thread::current().name() == Some("main") {
            restore_terminal();
            default_hook(info);
        }
    }));
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
}

enum TerminalInput {
    Ready,
    Idle,
    Gone,
}

/// Waits that long for input on the terminal, or for the terminal to go away.
fn wait_for_input(wait: &Timespec) -> TerminalInput {
    let stdin = io::stdin();
    let mut descriptors = [PollFd::new(&stdin, PollFlags::IN)];
    match poll(&mut descriptors, Some(wait)) {
        Ok(_) => {
            let events = descriptors[0].revents();
            if events.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL) {
                TerminalInput::Gone
            } else if events.contains(PollFlags::IN) {
                TerminalInput::Ready
            } else {
                TerminalInput::Idle
            }
        }
        // A signal arrived while waiting.
        Err(rustix::io::Errno::INTR) => TerminalInput::Idle,
        Err(_) => TerminalInput::Gone,
    }
}

/// Key presses, read on a thread of their own.
///
/// The terminal library does not return from a read once the terminal has
/// gone away (its window was closed): it retries forever. The main thread
/// therefore never reads the terminal, so it stays free to shut down in
/// order, and the reader stops asking as soon as it sees the terminal gone.
/// The receiver reports that as a disconnection.
struct KeyReader {
    keys: Receiver<KeyEvent>,
    closed: Arc<AtomicBool>,
}

impl Drop for KeyReader {
    fn drop(&mut self) {
        // What is typed after the interface has closed belongs to the shell.
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn read_keys() -> Result<KeyReader> {
    let (sender, keys) = mpsc::channel();
    let closed = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::clone(&closed);
    thread::Builder::new()
        .name("input".to_owned())
        .spawn(move || {
            loop {
                let state = wait_for_input(&INPUT_WAIT);
                if matches!(state, TerminalInput::Gone) || reader_closed.load(Ordering::SeqCst) {
                    return;
                }
                // Also when idle: an earlier read can have left a key queued.
                let mut delivered = false;
                loop {
                    match event::poll(Duration::ZERO) {
                        Ok(true) => match event::read() {
                            Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                                if sender.send(key).is_err() {
                                    return;
                                }
                                delivered = true;
                            }
                            Ok(_) => {}
                            Err(_) => return,
                        },
                        Ok(false) => break,
                        Err(_) => return,
                    }
                }
                // The library takes at most 1024 bytes of a burst and comes
                // back for the rest only when more input arrives. Until then
                // the terminal reports input that cannot be had: wait, so
                // that asking again does not become a busy loop.
                if matches!(state, TerminalInput::Ready) && !delivered {
                    thread::sleep(TICK);
                }
            }
        })
        .context("could not start the input reader")?;
    Ok(KeyReader { keys, closed })
}

fn run_terminal(app: &mut App, interruption: &AtomicI32) -> Result<()> {
    let result = (|| -> Result<()> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen, Clear(ClearType::All))?;
        // Never dropped: the library's own clean-up prints a complaint when
        // the terminal has gone away, and printing to a terminal that is gone
        // panics. `restore_terminal` does what that clean-up would do.
        let mut terminal = ManuallyDrop::new(Terminal::new(CrosstermBackend::new(io::stdout()))?);
        let reader = read_keys()?;

        loop {
            app.poll_tasks();
            // A signal asks the program to end. The interface closes at once;
            // the caller stops the running task and restores the adapter.
            if app.should_quit || interruption.load(Ordering::SeqCst) != 0 {
                return Ok(());
            }
            terminal.draw(|frame| ui::draw(frame, app))?;
            match reader.keys.recv_timeout(TICK) {
                Ok(key) => {
                    app.handle_key(key);
                    while let Ok(key) = reader.keys.try_recv() {
                        app.handle_key(key);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    bail!("the terminal is no longer available")
                }
            }
        }
    })();
    restore_terminal();
    // A terminal that has gone away is a hangup. The interface can notice
    // that before the SIGHUP that goes with it has been recorded, and the
    // session must end the same way whichever comes first.
    if result.is_err() && matches!(wait_for_input(&NO_WAIT), TerminalInput::Gone) {
        note_interruption(interruption, SIGHUP);
        return Ok(());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closing_terminal_does_not_cut_the_cleanup_short() {
        // The shell and the kernel each send SIGHUP when a terminal closes.
        assert!(!abandons_cleanup(SIGHUP, Duration::ZERO));
        assert!(!abandons_cleanup(SIGHUP, Duration::from_secs(60)));
        // A session that ends sends several signals at once.
        assert!(!abandons_cleanup(SIGTERM, Duration::from_millis(50)));
        assert!(!abandons_cleanup(SIGINT, Duration::from_millis(1999)));
    }

    #[test]
    fn the_first_cause_of_an_interruption_decides_the_exit_status() {
        let interruption = AtomicI32::new(0);
        note_interruption(&interruption, SIGHUP);
        note_interruption(&interruption, SIGTERM);
        assert_eq!(interruption.load(Ordering::SeqCst), SIGHUP);
    }

    #[test]
    fn interrupting_again_later_leaves_at_once() {
        assert!(abandons_cleanup(SIGINT, SIGNAL_BURST));
        assert!(abandons_cleanup(SIGTERM, Duration::from_secs(30)));
    }
}
