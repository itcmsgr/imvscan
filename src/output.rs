// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: CLI output sink: the only writer of stdout and stderr; escapes human text, records closed-pipe and write failures
// Implements: ADR-043, ADR-011, ADR-036
//
// meta:type="cli"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="output"
//
// Assisted-by: Claude Code (Anthropic) — output sink and closed-pipe handling implementation
// =============================================================================
//! The only writer of stdout and stderr (architecture rule OUT-001).
//!
//! - Human text ([`text`], `outln!`) passes through `reporting::escape::escape_text`, and
//!   stderr messages ([`err_line`], `errln!`) through `escape_field`, so no control
//!   character, ANSI sequence or bidi override from a path, rule id or other untrusted value
//!   reaches the terminal raw. Untrusted fields inside human text are escaped with
//!   `reporting::escape::field` where the text is built.
//! - The first human text of a process begins with the product line (`reporting::product_line`), so no
//!   command can forget it. Stderr has none.
//! - Machine formats ([`json`], [`raw`]: JSON, Prometheus/OpenMetrics, completions, man
//!   pages, generated docs) are written exactly.
//!
//! A write never panics. A closed stdout pipe (EPIPE: the reader exited, as in `| head`) is
//! recorded once and later stdout writes are skipped; the command finishes its own work and
//! returns its own exit code (`main` keeps it). Any other stdout failure is recorded and
//! `main` reports it as an operational failure. SIGPIPE stays ignored (the Rust default), so
//! a closed pipe is an error return, never a signal that kills the process mid-update.
//! Stderr failures are ignored: there is nowhere left to report them.

use std::io::{ErrorKind, Write};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use imvscan::reporting::escape::{escape_field, escape_text};
use imvscan::reporting::{product_line, started_text};

/// Why stdout output was not (fully) delivered.
#[derive(Debug)]
pub(crate) enum StdoutLoss {
    /// The reader closed the pipe (EPIPE). Not an error of this program.
    Closed,
    /// Any other write failure (for example ENOSPC or EIO on a redirected file).
    Failed(String),
}

static STDOUT_LOSS: OnceLock<StdoutLoss> = OnceLock::new();

/// The first stdout delivery failure of this process, if any.
pub(crate) fn stdout_loss() -> Option<&'static StdoutLoss> {
    STDOUT_LOSS.get()
}

/// Standard output is an interactive terminal.
pub(crate) fn stdout_is_terminal() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdout())
}

/// Anything went to stdout.
static USED: AtomicBool = AtomicBool::new(false);

fn stdout_used() -> bool {
    USED.load(Ordering::Relaxed)
}

fn write_stdout(bytes: &[u8]) {
    USED.store(true, Ordering::Relaxed);
    if STDOUT_LOSS.get().is_some() {
        return;
    }
    let mut so = std::io::stdout().lock();
    if let Err(e) = so.write_all(bytes).and_then(|_| so.flush()) {
        lost(&e);
    }
}

/// A scan report as JSON, written piece by piece: it can be large.
pub(crate) fn report(r: &imvscan::reporting::ScanReport) {
    if STDOUT_LOSS.get().is_some() {
        return;
    }
    let mut so = std::io::BufWriter::with_capacity(1 << 16, std::io::stdout().lock());
    if let Err(e) = imvscan::reporting::write_json(r, &mut so).and_then(|_| so.flush()) {
        lost(&e);
    }
}

fn lost(e: &std::io::Error) {
    let _ = STDOUT_LOSS.set(if e.kind() == ErrorKind::BrokenPipe { StdoutLoss::Closed } else { StdoutLoss::Failed(e.to_string()) });
}

/// Machine-readable text, written exactly.
pub(crate) fn raw(s: &str) {
    write_stdout(s.as_bytes());
}

/// Pretty JSON plus a newline, exact (serde_json escapes controls inside strings).
pub(crate) fn json(v: &serde_json::Value) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => raw(&(s + "\n")),
        Err(e) => {
            let _ = STDOUT_LOSS.set(StdoutLoss::Failed(format!("cannot serialize JSON output: {e}")));
        }
    }
}

/// The product line was shown to the reader of stdout.
static NAMED: AtomicBool = AtomicBool::new(false);

/// Human-readable text on stdout, terminal-safe. The first one of a process starts with the product line. No line is
/// broken here, also on a terminal: a path or a command stays whole when it is copied.
pub(crate) fn text(s: &str) {
    if !NAMED.swap(true, Ordering::Relaxed) {
        write_stdout(format!("{}\n\n", product_line()).as_bytes());
    }
    TEXT.store(true, Ordering::Relaxed);
    write_stdout(escape_text(s).as_bytes());
}

/// Human-readable text went to stdout.
static TEXT: AtomicBool = AtomicBool::new(false);

/// The end of a process that was started with `--root`: how the commands in its texts have to be typed. After text on stdout there; after
/// a command that was refused (`code`) on stderr; never in output for programs.
pub(crate) fn end(code: i32) {
    let Some((program, root)) = crate::started_as() else { return };
    let s = started_text(&program, &root);
    if TEXT.load(Ordering::Relaxed) {
        text(&s);
    } else if code == imvscan::reporting::EXIT_CONFIG && !stdout_used() {
        err_text(&s);
    }
}

/// The width of a terminal, 80 if it does not say.
fn columns(t: impl std::os::fd::AsFd) -> usize {
    match rustix::termios::tcgetwinsize(t) {
        Ok(w) if w.ws_col >= 40 => w.ws_col.into(),
        _ => 80,
    }
}

/// Standard error is an interactive terminal: somebody watches.
pub(crate) fn stderr_is_terminal() -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stderr())
}

/// The first lines of a command that takes a while, on stderr and only for somebody who watches. Where stdout is the same
/// terminal, the product line has been shown with this.
pub(crate) fn begin(what: &str) {
    if stderr_is_terminal() {
        err_text(&format!("{}\n\n{what}\n", product_line()));
        if stdout_is_terminal() {
            NAMED.store(true, Ordering::Relaxed);
        }
    }
}

/// One line on stderr for somebody who watches, after output for programs.
pub(crate) fn told(s: &str) {
    if stderr_is_terminal() {
        err_line(s);
    }
}

/// The width of the line of [`progress`].
const PROGRESS: usize = 70;

/// The line that shows how far a scan is. The next call replaces it. An empty text removes it.
pub(crate) fn progress(s: &str) {
    static SHOWN: AtomicBool = AtomicBool::new(false);
    if !SHOWN.swap(!s.is_empty(), Ordering::Relaxed) && s.is_empty() {
        return;
    }
    // Never into the last column: the terminal would begin a new line.
    let width = PROGRESS.min(columns(std::io::stderr()) - 1);
    let s: String = escape_field(s).chars().take(width).collect();
    let _ = std::io::stderr().lock().write_all(format!("\r{}\r{s}", " ".repeat(width)).as_bytes());
}

/// One stderr message line, fully escaped (a newline inside it is shown as `\x0a`).
pub(crate) fn err_line(s: &str) {
    let mut m = escape_field(s).into_owned();
    m.push('\n');
    let _ = std::io::stderr().lock().write_all(m.as_bytes());
}

/// Multi-line stderr text (clap usage errors), terminal-safe, line structure kept.
pub(crate) fn err_text(s: &str) {
    let _ = std::io::stderr().lock().write_all(escape_text(s).as_bytes());
}

/// `outln!(...)`: one human-readable stdout line through [`text`].
macro_rules! outln {
    ($($t:tt)*) => {
        $crate::output::text(&format!("{}\n", format_args!($($t)*)))
    };
}
pub(crate) use outln;

/// `errln!(...)`: one stderr message line through [`err_line`].
macro_rules! errln {
    ($($t:tt)*) => {
        $crate::output::err_line(&format!($($t)*))
    };
}
pub(crate) use errln;
