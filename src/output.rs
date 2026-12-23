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

use imvscan::reporting::escape::{escape_field, escape_text};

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

fn write_stdout(bytes: &[u8]) {
    if STDOUT_LOSS.get().is_some() {
        return;
    }
    let mut so = std::io::stdout().lock();
    if let Err(e) = so.write_all(bytes).and_then(|_| so.flush()) {
        let _ = STDOUT_LOSS.set(if e.kind() == ErrorKind::BrokenPipe { StdoutLoss::Closed } else { StdoutLoss::Failed(e.to_string()) });
    }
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

/// Human-readable text on stdout, terminal-safe.
pub(crate) fn text(s: &str) {
    write_stdout(escape_text(s).as_bytes());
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
