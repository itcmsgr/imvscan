// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: The only place that writes to the terminal
// Implements: ADR-036
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — output of the updater
// =============================================================================
//! Names of files and texts of the system are shown with their control characters escaped, never raw.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use imvscan::reporting::escape::{escape_field, escape_text};
pub use imvscan::reporting::plain;
use imvscan::reporting::product_line;

/// The product line of iMVScan stands before the first text for people.
fn name(o: &mut impl Write) {
    static NAMED: AtomicBool = AtomicBool::new(false);
    if !NAMED.swap(true, Ordering::Relaxed) {
        let _ = writeln!(o, "{}\n", product_line());
    }
}

pub fn say(s: &str) {
    let mut o = std::io::stdout().lock();
    name(&mut o);
    let _ = o.write_all(escape_text(s).as_bytes()).and_then(|()| o.write_all(b"\n"));
}

/// Text for programs, without the product line: the version and the manual pages.
pub fn raw(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(s.as_bytes()).and_then(|()| o.write_all(b"\n"));
}

pub fn complain(s: &str) {
    let mut s = plain(s);
    if denied(&s) && !s.contains("sudo ") && !root() {
        s.truncate(s.trim_end_matches('.').len());
        s += ". Run the same command with sudo.";
    }
    let _ = writeln!(std::io::stderr().lock(), "imvscan-update: {}", escape_field(&s));
}

pub fn root() -> bool {
    rustix::process::geteuid().is_root()
}

/// The text of an error says that a right is missing.
pub fn denied(s: &str) -> bool {
    s.to_ascii_lowercase().contains("permission denied")
}

/// A usage error: several lines on standard error.
pub fn usage(s: &str) {
    let _ = std::io::stderr().lock().write_all(escape_text(s).as_bytes());
}

/// Text of our own without an end of line, while a key is typed. On a terminal the product line stands before it.
pub fn prompt(s: &str) {
    if std::io::stdout().is_terminal() {
        name(&mut std::io::stdout().lock());
    }
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(s.as_bytes()).and_then(|()| e.flush());
}

/// One line of the administrator; `None`: the end of the input.
pub fn ask(question: &str) -> Option<String> {
    let mut o = std::io::stdout().lock();
    name(&mut o);
    let _ = write!(o, "{} ", escape_text(question)).and_then(|()| o.flush());
    let mut s = String::new();
    match std::io::stdin().lock().read_line(&mut s) {
        Ok(n) if n > 0 => Some(s.trim().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_right_is_told_from_a_refused_login() {
        assert!(denied("/v: permission denied") && !denied("HTTP 403 - Access denied"));
    }
}
