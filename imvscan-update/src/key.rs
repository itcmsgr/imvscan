// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Keys of providers: entry without echo, storage for root only, erasing after use
// Implements: ADR-034
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — key handling of the updater
// =============================================================================
//! A key is never an argument, never in the environment, and never in a text of this program. It has no
//! `Debug`, so it cannot get into one by accident. The memory that we hold is overwritten when it is dropped.

use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use imvscan::feeds::ProviderStatus;
use imvscan::feeds::ways::{FILE, KEY};
use imvscan::platform::paths::Paths;
use imvscan::reporting::command;
use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

const MIN: usize = 8;
const MAX: usize = 256;

pub struct Key(Zeroizing<String>);

impl Key {
    /// Only characters that cannot change an address.
    fn parse(b: &[u8]) -> Result<Key, String> {
        let s = std::str::from_utf8(b).map_err(|_| "this is not a key: it is not text".to_string())?.trim_matches([' ', '\t', '\r', '\n']);
        if s.contains('/') {
            return Err("this looks like an address; only the key itself is needed".into());
        }
        if !(MIN..=MAX).contains(&s.len()) {
            return Err(format!("this is not a key: a key has {MIN} to {MAX} characters"));
        }
        if !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
            return Err("this is not a key: it may have only letters, digits, - and _".into());
        }
        Ok(Key(Zeroizing::new(s.to_string())))
    }

    /// Whether `s` contains the key or a piece of it that is as long as the shortest key.
    pub fn is_in(&self, s: &str) -> bool {
        let key = self.0.as_bytes();
        s.as_bytes().windows(MIN).any(|w| key.windows(MIN).any(|k| k.eq_ignore_ascii_case(w)))
    }
}

/// The address of `file`. It contains the key.
pub fn address(template: &str, key: Option<&Key>, file: &str) -> Zeroizing<String> {
    let k = key.map_or("", |k| k.0.as_str());
    // Enough from the start: growing would leave a copy behind.
    let mut s = Zeroizing::new(String::with_capacity(template.len() + k.len() + file.len()));
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        s.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(r) = rest.strip_prefix(KEY) {
            s.push_str(k);
            rest = r;
        } else if let Some(r) = rest.strip_prefix(FILE) {
            s.push_str(file);
            rest = r;
        } else {
            s.push('{');
            rest = &rest[1..];
        }
    }
    s.push_str(rest);
    s
}

/// The key file of a provider; `None`: it needs no key.
pub fn file(paths: &Paths, st: &ProviderStatus) -> Option<PathBuf> {
    st.credential_ref.as_ref().map(|r| paths.secrets.join(r))
}

fn read(mut f: impl Read) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(vec![0u8; MAX + 64]);
    let mut n = 0;
    while n < b.len() {
        match f.read(&mut b[n..])? {
            0 => break,
            k => n += k,
        }
    }
    b.truncate(n);
    Ok(b)
}

/// The stored key.
pub fn load(paths: &Paths, st: &ProviderStatus) -> Result<Option<Key>, String> {
    let Some(p) = file(paths, st) else { return Ok(None) };
    match st.credential.as_str() {
        "present" => {}
        "missing" => return Err(format!("there is no key; to enter it: {}", command("imvscan-update key set", &st.id, "PROVIDER"))),
        other => return Err(format!("the key cannot be used: {other}")),
    }
    from_file(&p).map(Some)
}

/// A key in a file that the administrator names. The file is only read.
pub fn from_file(p: &Path) -> Result<Key, String> {
    let f = imvscan::platform::open_regular(p, false).map_err(|e| format!("the key file cannot be read: {e}"))?;
    let b = read(f).map_err(|e| format!("the key file cannot be read: {}", e.kind()))?;
    Key::parse(&b)
}

pub fn from_stdin() -> Result<Key, String> {
    // Not through the buffer of the standard library, which would keep the key.
    let mut b = Zeroizing::new(Vec::with_capacity(MAX + 64));
    let mut c = Zeroizing::new([0u8; 1]);
    while b.len() < MAX + 64 && byte(&std::io::stdin(), &mut c)? {
        b.push(c[0]);
    }
    Key::parse(&b)
}

/// The next byte; false: the end.
fn byte(from: &std::io::Stdin, c: &mut Zeroizing<[u8; 1]>) -> Result<bool, String> {
    loop {
        match rustix::io::read(from, &mut c[..]) {
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(format!("the key cannot be read: {e}")),
            Ok(n) => return Ok(n > 0),
        }
    }
}

/// Ask on the terminal. Nothing that is typed is shown; Ctrl-C ends it like any other wrong answer, so
/// the terminal is always set back.
pub fn ask() -> Result<Key, String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err("there is no terminal; give the key with --key-stdin or --key-file".into());
    }
    let term = |e: rustix::io::Errno| format!("the terminal cannot be set: {e}");
    let before = tcgetattr(&stdin).map_err(term)?;
    let mut quiet = before.clone();
    quiet.local_modes.remove(LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG);
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(&stdin, OptionalActions::Flush, &quiet).map_err(term)?;
    crate::output::prompt("Key (not shown): ");
    let line = typed(&stdin);
    let restored = tcsetattr(&stdin, OptionalActions::Flush, &before).map_err(term);
    crate::output::prompt("\n");
    restored?;
    Key::parse(&line?)
}

fn typed(stdin: &std::io::Stdin) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX + 1));
    let mut c = Zeroizing::new([0u8; 1]);
    while byte(stdin, &mut c)? {
        match c[0] {
            b'\r' | b'\n' => return Ok(line),
            3 | 4 => break,
            8 | 127 => drop(line.pop()),
            b if line.len() <= MAX => line.push(b),
            _ => {}
        }
    }
    Err("stopped".into())
}

/// Delete `NAME.new-PROCESS`, which a killed [`store`] leaves behind and which holds a key. The name of a key
/// file has no dot, so this is never the file of another key. True: there was one.
fn clean(paths: &Paths, key_file: &Path) -> std::io::Result<bool> {
    let mut any = false;
    let entries = match std::fs::read_dir(&paths.secrets) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        r => r?,
    };
    for e in entries {
        let e = e?;
        let name = e.file_name();
        let pid = name.to_str().zip(key_file.file_name().and_then(|n| n.to_str()));
        let pid = pid.and_then(|(n, key)| n.strip_prefix(key)?.strip_prefix(".new-"));
        if pid.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) && e.file_type()?.is_file() {
            std::fs::remove_file(e.path())?;
            any = true;
        }
    }
    Ok(any)
}

/// Store the key: a new file for its owner only, then renamed over the old one.
pub fn store(paths: &Paths, st: &ProviderStatus, key: &Key) -> Result<(), String> {
    let p = file(paths, st).ok_or_else(|| format!("{} needs no key", st.name))?;
    let policy = imvscan::platform::paths::TrustPolicy::for_process();
    imvscan::platform::ensure_app_dir(&paths.secrets, 0o700, &policy).map_err(|e| e.to_string())?;
    let tmp = p.with_extension(format!("new-{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        clean(paths, &p)?;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(key.0.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        imvscan::platform::failure::fault_point("key_before_publish");
        std::fs::rename(&tmp, &p)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("the key cannot be stored in {}: {}", paths.secrets.display(), e.kind())
    })
}

/// Remove the stored key and what a killed [`store`] left; false: there was none.
pub fn remove(paths: &Paths, st: &ProviderStatus) -> Result<bool, String> {
    let p = file(paths, st).ok_or_else(|| format!("{} needs no key", st.name))?;
    let failed = |e: std::io::Error| format!("the key cannot be removed: {}", e.kind());
    let was = match std::fs::remove_file(&p) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(failed(e)),
    };
    Ok(clean(paths, &p).map_err(failed)? || was)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_of_the_key_is_found() {
        let key = Key::parse(b"INVENTED-key_0001").ok().unwrap();
        for with in ["INVENTED-key_0001", "W/\"x-inventedkey-INVENTED\"", "/get/key_0001/a.ndb", "D-KEY_00"] {
            assert!(key.is_in(with), "{with}");
        }
        for without in ["", "INVENTE", "\"5f3-61a2b7c8d9e00\"", "Thu, 24 Dec 2026 01:17:25 GMT"] {
            assert!(!key.is_in(without), "{without}");
        }
    }

    #[test]
    fn a_key_cannot_change_the_address() {
        let key = Key::parse(b" INVENTED-key_0001\r\n").ok().unwrap();
        assert_eq!(address("https://h/{key}/{file}", Some(&key), "a.ndb").as_str(), "https://h/INVENTED-key_0001/a.ndb");
        assert_eq!(address("https://h/x/{file}", None, "a.ndb").as_str(), "https://h/x/a.ndb");
        for bad in ["", "short", "INVENTED/key/0001", "INVENTED key 0001", "INVENTED?key=0001", "INVENTED{file}01", "INVENTEDκλειδί"]
        {
            let e = Key::parse(bad.as_bytes()).err().expect(bad);
            assert!(!e.contains("INVENTED"), "the text shows the key: {e}");
        }
        assert!(Key::parse(&[b'a'; MAX + 1]).is_err());
    }
}
