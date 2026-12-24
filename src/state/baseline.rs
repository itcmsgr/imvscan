// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Integrity baselines: one sealed SQLite file each, written once and then only read
// Implements: ADR-079
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — file format, seal and tests
// =============================================================================
//! The files of integrity baselines (`imvscan baseline`). What is compared and what it means is in
//! [`crate::intel::baseline`].
//!
//! A baseline is one SQLite file, `NAME.<sha256>.baseline`, in a directory that only its owner can enter. The
//! checksum in the name is the seal: it is checked before every use. It shows damage and accidental changes. It is
//! no protection against root, who can write a new file with a new seal; for that the seal is printed when the
//! baseline is made and can be kept elsewhere.
//!
//! A baseline is never changed after it was made: it is written under a hidden name, synced, sealed and
//! renamed. No name is ever used twice at the same time. A later format does not migrate old files; a newer one than
//! this program knows is refused.
//!
//! `state.sqlite` has no part in this, so its schema does not know baselines.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{StateError, ensure_state_dir, sqlite_uri};
use crate::filesystem::{Kind, Meta};
use crate::platform::failure::{fault_error, fault_point};
use crate::platform::{TryLock, sync_dir, try_lock_exclusive};

/// Version of the file format (`PRAGMA user_version`).
pub const FORMAT: i64 = 1;
/// `PRAGMA application_id`: "iMVB".
const APPLICATION: i64 = 0x694d_5642;
const SUFFIX: &str = ".baseline";
const UNFINISHED: &str = ".new";
pub const NAME_MAX: usize = 64;
/// Page cache of a connection, in KiB.
const CACHE_KIB: i64 = 4096;

const SCHEMA: &str = "
CREATE TABLE header (json TEXT NOT NULL);
-- path: below the directory of the baseline, '' for itself. n: 0, 1, 2 ... in the order of writing.
-- kind and the columns after it are NULL for an object that could not be looked at.
-- content: SHA-256 of a file, the target of a link.
CREATE TABLE entries (
  path BLOB PRIMARY KEY, n INTEGER NOT NULL, kind INTEGER, mode INTEGER, uid INTEGER, gid INTEGER, size INTEGER,
  mtime_s INTEGER, mtime_ns INTEGER, content BLOB, flags INTEGER NOT NULL, detection INTEGER NOT NULL
) WITHOUT ROWID;";

/// What is said about the whole baseline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub name: String,
    /// The directory as text, for people.
    pub directory: String,
    /// The exact bytes of its path.
    pub directory_hex: String,
    pub created_at: String,
    pub engine_version: String,
    pub generation: Option<String>,
    pub scan_id: String,
    /// The result of the scan that made the baseline.
    pub result: String,
    pub files: u64,
    pub directories: u64,
    pub links: u64,
    /// Pipes, sockets and devices.
    pub other: u64,
    /// Objects without everything that a later comparison needs.
    pub incomplete: u64,
    pub files_detected: u64,
    pub files_suspicious: u64,
}

impl Header {
    pub fn entries(&self) -> u64 {
        self.files + self.directories + self.links + self.other
    }

    /// The exact path of the directory.
    pub fn directory_bytes(&self) -> Option<Vec<u8>> {
        let h = self.directory_hex.as_bytes();
        let nibble = |b: u8| char::from(b).to_digit(16).and_then(|d| u8::try_from(d).ok());
        h.chunks(2).map(|p| Some(nibble(*p.first()?)? << 4 | nibble(*p.get(1)?)?)).collect()
    }
}

/// Bits of [`Entry::flags`], for directories.
pub const LISTED: u8 = 1;
/// The object is on another mount than the directory above it.
pub const MOUNT: u8 = 2;

/// Values of [`Entry::detection`]: what the scan that made the baseline said about the file.
pub const NOTHING: u8 = 0;
pub const DETECTED: u8 = 1;
pub const SUSPICIOUS: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: Vec<u8>,
    /// Position; the writer sets it.
    pub n: u32,
    pub meta: Option<Meta>,
    pub content: Option<Vec<u8>>,
    pub flags: u8,
    pub detection: u8,
}

/// A name is used in a file name and on the command line.
pub fn check_name(name: &str) -> Result<(), String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    if name.len() <= NAME_MAX && name.bytes().all(plain) && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) {
        return Ok(());
    }
    Err(format!("a baseline name has 1 to {NAME_MAX} letters, digits, dots, hyphens or underscores and starts with a letter or digit"))
}

/// Name and seal from a file name.
fn parse(file: &str) -> Option<(&str, &str)> {
    let (name, seal) = file.strip_suffix(SUFFIX)?.rsplit_once('.')?;
    let hex = seal.len() == 64 && seal.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (hex && check_name(name).is_ok()).then_some((name, seal))
}

/// A file with the name of a baseline. Its content was not looked at.
#[derive(Debug, Clone)]
pub struct Found {
    pub name: String,
    pub seal: String,
    pub path: PathBuf,
}

/// The baselines in `dir`, by name. None yet is an empty list.
pub fn list(dir: &Path) -> Result<Vec<Found>, StateError> {
    let files = match crate::platform::regular_entries(dir) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(dir, e)),
    };
    let found = |path: PathBuf| {
        let (name, seal) = parse(path.file_name()?.to_str()?).map(|(n, s)| (n.to_string(), s.to_string()))?;
        Some(Found { name, seal, path })
    };
    Ok(files.into_iter().filter_map(found).collect())
}

/// The one baseline with this name.
pub fn find(dir: &Path, name: &str) -> Result<Found, StateError> {
    check_name(name).map_err(StateError::prerequisite)?;
    let mut v: Vec<Found> = list(dir)?.into_iter().filter(|f| f.name == name).collect();
    match (v.pop(), v.is_empty()) {
        (Some(f), true) => Ok(f),
        (None, _) => Err(StateError::prerequisite(format!("there is no baseline {name}. Next: imvscan baseline list"))),
        (Some(_), false) => Err(StateError::prerequisite(format!(
            "there is more than one file for the baseline {name} in {}; iMVScan never makes a second one. Move the wrong one away",
            dir.display()
        ))),
    }
}

/// Remove the file of a baseline, also of a damaged one.
pub fn delete(dir: &Path, name: &str) -> Result<Found, StateError> {
    let f = find(dir, name)?;
    std::fs::remove_file(&f.path).and_then(|()| sync_dir(dir)).map_err(|e| io(&f.path, e))?;
    Ok(f)
}

fn io(path: &Path, e: std::io::Error) -> StateError {
    StateError::io(format!("{}: {e}", path.display()))
}

/// An error of SQLite in the file of a baseline.
fn sql(e: rusqlite::Error) -> StateError {
    StateError::io(format!("baseline file: {e}"))
}

fn seal_of(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = crate::platform::open_regular(path, true)?;
    let (mut h, mut n, mut buf) = (Sha256::new(), 0, vec![0; 1 << 16]);
    loop {
        match f.read(&mut buf)? {
            0 => return Ok((crate::model::hex(&h.finalize()), n)),
            k => {
                h.update(&buf[..k]);
                n += k as u64;
            }
        }
    }
}

/// A new baseline while the scan runs. Dropped without [`Writer::finish`] it leaves nothing behind.
pub struct Writer {
    /// None after the first error, or when it is finished.
    conn: Option<Connection>,
    dir: PathBuf,
    name: String,
    unfinished: PathBuf,
    /// One baseline is made at a time.
    _lock: std::fs::File,
    next: u32,
}

impl Writer {
    pub fn new(dir: &Path, name: &str) -> Result<Self, StateError> {
        check_name(name).map_err(StateError::prerequisite)?;
        ensure_state_dir(dir)?;
        let lock = match try_lock_exclusive(&dir.join(".lock")).map_err(|e| io(dir, e))? {
            TryLock::Held(f) => f,
            TryLock::Busy(_) => {
                return Err(StateError::prerequisite("another baseline is being made; try again when it is finished".into()));
            }
        };
        if list(dir)?.iter().any(|f| f.name == name) {
            return Err(StateError::prerequisite(format!(
                "the baseline {name} exists and is never replaced. Choose another name, or delete it first: {}",
                crate::reporting::command("imvscan baseline delete", name, "NAME")
            )));
        }
        // What a killed process left behind; the lock says that nobody writes it.
        for f in crate::platform::regular_entries(dir).map_err(|e| io(dir, e))? {
            if f.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.') && n.ends_with(UNFINISHED)) {
                std::fs::remove_file(&f).map_err(|e| io(&f, e))?;
            }
        }
        let unfinished = dir.join(format!(".{name}{UNFINISHED}"));
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&unfinished).map_err(|e| io(&unfinished, e))?;
        let mut w = Writer { conn: None, dir: dir.into(), name: name.into(), unfinished, _lock: lock, next: 0 };
        w.conn = Some(Self::start(&w.unfinished).map_err(sql)?);
        Ok(w)
    }

    fn start(path: &Path) -> rusqlite::Result<Connection> {
        let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        // The file counts only when it is complete and synced: no journal, no sync on the way.
        c.pragma_update(None, "journal_mode", "OFF")?;
        c.pragma_update(None, "synchronous", "OFF")?;
        c.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        c.pragma_update(None, "cache_size", -CACHE_KIB)?;
        c.pragma_update(None, "application_id", APPLICATION)?;
        c.pragma_update(None, "user_version", FORMAT)?;
        c.execute_batch(SCHEMA)?;
        c.execute_batch("BEGIN")?;
        Ok(c)
    }

    fn conn(&self) -> Result<&Connection, StateError> {
        self.conn.as_ref().ok_or_else(|| StateError::io("the baseline was given up after an earlier error".into()))
    }

    pub fn add(&mut self, e: &Entry) -> Result<(), StateError> {
        if fault_error("baseline_write") {
            return Err(StateError::io("injected fault".into()));
        }
        fault_point("baseline_write");
        let m = e.meta.as_ref();
        let values = params![
            e.path,
            self.next,
            m.map(|m| kind_number(m.kind)),
            m.map(|m| m.mode),
            m.map(|m| m.uid),
            m.map(|m| m.gid),
            m.map(|m| i64::try_from(m.size).unwrap_or(i64::MAX)),
            m.map(|m| m.mtime.0),
            m.map(|m| m.mtime.1),
            e.content,
            e.flags,
            e.detection
        ];
        let insert = "INSERT INTO entries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)";
        self.conn()?.prepare_cached(insert).and_then(|mut s| s.execute(values)).map_err(sql)?;
        self.next = self.next.checked_add(1).ok_or_else(|| StateError::io("more than 2^32 objects".into()))?;
        Ok(())
    }

    /// The directory `path`, added before, was not or not completely listed. False: that was already known.
    pub fn not_listed(&mut self, path: &[u8]) -> Result<bool, StateError> {
        let update = "UPDATE entries SET flags = flags & ~?2 WHERE path = ?1 AND flags & ?2";
        let n = self.conn()?.prepare_cached(update).and_then(|mut s| s.execute(params![path, LISTED])).map_err(sql)?;
        Ok(n > 0)
    }

    /// Complete, sync, seal and publish the file.
    pub fn finish(mut self, header: &Header) -> Result<Found, StateError> {
        let c = self.conn.take().ok_or_else(|| StateError::io("the baseline was given up after an earlier error".into()))?;
        let json = serde_json::to_string(header).map_err(|e| StateError::io(e.to_string()))?;
        c.execute("INSERT INTO header VALUES (?1)", [json]).map_err(sql)?;
        c.execute_batch("COMMIT").map_err(sql)?;
        c.close().map_err(|(_, e)| sql(e))?;
        fault_point("baseline_finish");
        let err = |e| io(&self.unfinished, e);
        crate::platform::open_regular(&self.unfinished, true).map_err(std::io::Error::from).and_then(|f| f.sync_all()).map_err(err)?;
        let (seal, _) = seal_of(&self.unfinished).map_err(err)?;
        let path = self.dir.join(format!("{}.{seal}{SUFFIX}", self.name));
        std::fs::rename(&self.unfinished, &path).map_err(err)?;
        sync_dir(&self.dir).map_err(|e| io(&self.dir, e))?;
        Ok(Found { name: self.name.clone(), seal, path })
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.conn = None;
        let _ = std::fs::remove_file(&self.unfinished);
    }
}

/// A sealed baseline, read only.
pub struct Baseline {
    conn: Connection,
    pub header: Header,
    pub seal: String,
}

impl Baseline {
    /// The baseline `name` after a check of its seal.
    pub fn open(dir: &Path, name: &str) -> Result<Self, StateError> {
        let f = find(dir, name)?;
        let (seal, _) = seal_of(&f.path).map_err(|e| io(&f.path, e))?;
        if seal != f.seal {
            return Err(StateError::prerequisite(format!(
                "{}: the seal does not match, the file was changed or is damaged. It is not used; restore it from a backup, or delete it and make a new baseline",
                f.path.display()
            )));
        }
        let b = Self::open_unchecked(&f)?;
        if b.header.name != f.name {
            return Err(StateError::prerequisite(format!(
                "{}: this is the baseline {}, the file was renamed",
                f.path.display(),
                b.header.name
            )));
        }
        Ok(b)
    }

    /// Without the check of the seal, for a list that uses only the header.
    pub fn open_unchecked(f: &Found) -> Result<Self, StateError> {
        let bad = |why: String| StateError::prerequisite(format!("{}: {why}", f.path.display()));
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(sqlite_uri(&f.path, "mode=ro&immutable=1"), flags).map_err(sql)?;
        let number = |p: &str| conn.pragma_query_value(None, p, |r| r.get::<_, i64>(0)).map_err(|e| bad(format!("no baseline: {e}")));
        if number("application_id")? != APPLICATION {
            return Err(bad("this file is no baseline of iMVScan".into()));
        }
        match number("user_version")? {
            FORMAT => {}
            v if v > FORMAT => return Err(bad(format!("format {v} is newer than this program knows ({FORMAT}); use a newer iMVScan"))),
            v => return Err(bad(format!("unknown format {v}"))),
        }
        conn.pragma_update(None, "cache_size", -CACHE_KIB).map_err(sql)?;
        let json: String = conn.query_row("SELECT json FROM header", [], |r| r.get(0)).map_err(|e| bad(format!("no header: {e}")))?;
        let header: Header = serde_json::from_str(&json).map_err(|e| bad(format!("the header cannot be read: {e}")))?;
        Ok(Baseline { conn, header, seal: f.seal.clone() })
    }

    pub fn get(&self, path: &[u8]) -> Result<Option<Entry>, StateError> {
        if fault_error("baseline_read") {
            return Err(StateError::io("injected fault".into()));
        }
        let select = "SELECT * FROM entries WHERE path = ?1";
        self.conn.prepare_cached(select).and_then(|mut s| s.query_row([path], entry).optional()).map_err(sql)
    }

    /// Every entry in path order: a directory before everything in it.
    pub fn each(&self, mut f: impl FnMut(Entry) -> Result<(), StateError>) -> Result<(), StateError> {
        let mut s = self.conn.prepare("SELECT * FROM entries ORDER BY path").map_err(sql)?;
        let mut rows = s.query([]).map_err(sql)?;
        while let Some(r) = rows.next().map_err(sql)? {
            f(entry(r).map_err(sql)?)?;
        }
        Ok(())
    }
}

fn kind_number(k: Kind) -> i64 {
    match k {
        Kind::File => 1,
        Kind::Directory => 2,
        Kind::Link => 3,
        Kind::Other => 4,
    }
}

fn entry(r: &Row<'_>) -> rusqlite::Result<Entry> {
    let kind = match r.get::<_, Option<i64>>("kind")? {
        None => None,
        Some(1) => Some(Kind::File),
        Some(2) => Some(Kind::Directory),
        Some(3) => Some(Kind::Link),
        Some(4) => Some(Kind::Other),
        Some(k) => return Err(rusqlite::Error::IntegralValueOutOfRange(2, k)),
    };
    let meta = match kind {
        None => None,
        Some(kind) => Some(Meta {
            kind,
            mode: r.get("mode")?,
            uid: r.get("uid")?,
            gid: r.get("gid")?,
            size: u64::try_from(r.get::<_, i64>("size")?).unwrap_or(0),
            mtime: (r.get("mtime_s")?, r.get("mtime_ns")?),
        }),
    };
    Ok(Entry {
        path: r.get("path")?,
        n: r.get("n")?,
        meta,
        content: r.get("content")?,
        flags: r.get("flags")?,
        detection: r.get("detection")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_dir::PrivateDir;

    fn file(path: &[u8], content: u8) -> Entry {
        let meta = Meta { kind: Kind::File, mode: 0o644, uid: 1, gid: 2, size: 3, mtime: (-5, 6) };
        Entry { path: path.into(), n: 0, meta: Some(meta), content: Some(vec![content; 32]), flags: 0, detection: NOTHING }
    }

    fn header(name: &str) -> Header {
        Header { name: name.into(), directory: "/s/\u{fffd}".into(), directory_hex: "2f732fff".into(), files: 2, ..Default::default() }
    }

    fn make(dir: &Path, name: &str) -> Found {
        let mut w = Writer::new(dir, name).unwrap();
        for e in [file(b"b", 1), file(b"a/\xff", 2)] {
            w.add(&e).unwrap();
        }
        w.add(&Entry { meta: None, content: None, ..file(b"a", 0) }).unwrap();
        w.finish(&header(name)).unwrap()
    }

    fn message<T>(r: Result<T, StateError>) -> String {
        match r {
            Ok(_) => panic!("accepted"),
            Err(e) => {
                assert!(e.prerequisite, "{}", e.message);
                e.message
            }
        }
    }

    #[test]
    fn what_was_written_is_read_back_and_the_file_is_private() {
        use std::os::unix::fs::MetadataExt;
        let d = PrivateDir::new("baseline-file");
        let dir = d.join("baselines");
        let f = make(&dir, "site-1.x");
        assert_eq!(parse(f.path.file_name().unwrap().to_str().unwrap()), Some(("site-1.x", f.seal.as_str())));
        assert_eq!(std::fs::metadata(&f.path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let b = Baseline::open(&dir, "site-1.x").unwrap();
        assert_eq!((&b.header, b.header.directory_bytes()), (&header("site-1.x"), Some(b"/s/\xff".to_vec())));
        let mut all = Vec::new();
        b.each(|e| {
            all.push(e);
            Ok(())
        })
        .unwrap();
        let want = [Entry { n: 2, meta: None, content: None, ..file(b"a", 0) }, Entry { n: 1, ..file(b"a/\xff", 2) }, file(b"b", 1)];
        assert_eq!(all, want);
        assert_eq!(b.get(b"b").unwrap(), Some(file(b"b", 1)));
        assert_eq!(b.get(b"c").unwrap(), None);
        assert_eq!(list(&dir).unwrap().len(), 1, "nothing else is left");
    }

    #[test]
    fn a_name_is_used_once_and_an_unfinished_baseline_leaves_nothing() {
        let d = PrivateDir::new("baseline-once");
        make(&d, "a");
        assert!(message(Writer::new(&d, "a")).contains("never replaced"));
        let w = Writer::new(&d, "b").unwrap();
        assert!(message(Writer::new(&d, "c")).contains("another baseline is being made"));
        drop(w);
        assert!(!d.join(".b.new").exists());
        // Left behind by a killed process.
        std::fs::write(d.join(".x.new"), "part").unwrap();
        make(&d, "c");
        assert!(!d.join(".x.new").exists());
        assert_eq!(list(&d).unwrap().iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a", "c"]);
        delete(&d, "a").unwrap();
        make(&d, "a");
        for bad in ["", ".a", "-a", "a/b", "../a", "a b", "a\n", "\u{e9}", &"a".repeat(65)] {
            assert!(check_name(bad).is_err() && Writer::new(&d, bad).is_err() && find(&d, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_changed_foreign_or_newer_file_is_refused() {
        let d = PrivateDir::new("baseline-seal");
        let f = make(&d, "a");
        let content = std::fs::read(&f.path).unwrap();
        for at in [100, content.len() - 1] {
            let mut c = content.clone();
            c[at] ^= 1;
            std::fs::write(&f.path, &c).unwrap();
            assert!(message(Baseline::open(&d, "a")).contains("the seal does not match"));
        }
        std::fs::write(&f.path, &content[..content.len() / 2]).unwrap();
        assert!(message(Baseline::open(&d, "a")).contains("the seal does not match"));
        // With the right seal, but not what this program can read.
        let sealed = |name: &str, change: &dyn Fn(&Connection)| {
            let p = d.join("work");
            std::fs::write(&p, &content).unwrap();
            change(&Connection::open(&p).unwrap());
            std::fs::rename(&p, d.join(format!("{name}.{}{SUFFIX}", seal_of(&p).unwrap().0))).unwrap();
            message(Baseline::open(&d, name))
        };
        assert!(sealed("newer", &|c| c.pragma_update(None, "user_version", FORMAT + 1).unwrap()).contains("newer"));
        assert!(sealed("foreign", &|c| c.pragma_update(None, "application_id", 1).unwrap()).contains("no baseline of iMVScan"));
        assert!(sealed("empty", &|c| c.execute_batch("DELETE FROM header").unwrap()).contains("no header"));
        // Two files for one name: neither is chosen.
        std::fs::copy(&f.path, d.join(format!("a.{}{SUFFIX}", "0".repeat(64)))).unwrap();
        assert!(message(Baseline::open(&d, "a")).contains("more than one"));
    }
}
