// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Download of provider files into a private directory: requests, waiting time and results, without the connection itself
// Implements: ADR-034, ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="app-state"
//
// Assisted-by: Claude Code (Anthropic) — download step of the updater
// =============================================================================
//! What the updater does around its connection. There is no network code here: the connection is a
//! [`Fetch`] of the program `imvscan-update`. The scanner never calls this.
//!
//! * One request for each file, with a condition if the last good file came from the same place. A file
//!   that was refused later is not the last good one, so it is asked for again without a condition.
//! * A file that did not come is replaced by the last good one, so that nothing gets lost.
//! * Results are codes and HTTP numbers. The address contains the key: no address and no text of a library is
//!   kept. The only texts of a server that are kept are its two [`Validators`], and the [`Fetch`] leaves out one
//!   that contains the key.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;

use serde::{Deserialize, Serialize};

use super::*;

/// The largest file that is accepted, and what all files of a run may have together.
pub const MAX_FILE: u64 = 1 << 30;
const MAX_TOTAL: u64 = 2 << 30;

/// Shortest time between two downloads of one provider. Our own value, not a rule of a provider.
pub const MIN_INTERVAL_S: i64 = 3600;
/// A server cannot switch the updates off for longer than this.
const MAX_PAUSE_S: i64 = 30 * 86_400;

/// What the server said about a file, to ask later whether it has changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validators {
    pub etag: Option<String>,
    /// Sent back as it came. [`ServerDates`] reads it as a time to show the age of the file, for nothing else.
    pub last_modified: Option<String>,
}

pub enum Reply {
    NotModified,
    New(Validators),
}

/// Why a file did not come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub http: Option<u16>,
    /// Seconds that the server asks to wait.
    pub retry_after: Option<u64>,
}

impl Failure {
    pub fn new(code: &'static str) -> Self {
        Failure { code, http: None, retry_after: None }
    }
    /// The same would happen for every other file.
    fn ends_the_run(&self) -> bool {
        !matches!(self.code, "not_found" | "too_large" | "server_error" | "cut_off")
    }
}

/// The connection to one provider.
pub trait Fetch {
    /// Write at most `max` bytes of `file` to `out`.
    fn get(&mut self, file: &str, known: &Validators, out: &mut dyn Write, max: u64) -> Result<Reply, Failure>;
}

/// Result of one file, as it is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResult {
    pub file: String,
    /// `new`, `not_modified`, `not_tried` or why it did not come.
    pub result: String,
    pub http: Option<u16>,
    pub retry_after: Option<u64>,
}

impl FileResult {
    pub fn arrived(&self) -> bool {
        matches!(self.result.as_str(), "new" | "not_modified")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Known {
    sha256: String,
    #[serde(flatten)]
    validators: Validators,
}

/// Where the files of a run are until they are applied.
pub fn incoming(paths: &Paths, provider: &str) -> PathBuf {
    paths.feeds_state.join(provider).join("incoming")
}

fn known_file(paths: &Paths, provider: &str) -> PathBuf {
    paths.feeds_state.join(provider).join("validators.json")
}

fn read_known(paths: &Paths, provider: &str) -> BTreeMap<String, Known> {
    let b = crate::platform::read_regular(&known_file(paths, provider), true, 1 << 20).ok();
    b.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The dates that the server of a provider gave for its files. What is not recorded there is not known: the time stamp of
/// a file that was imported by hand can be that of a copy, so it is not used.
pub struct ServerDates(BTreeMap<String, Known>);

impl ServerDates {
    pub fn read(paths: &Paths, provider: &str) -> Self {
        ServerDates(read_known(paths, provider))
    }

    /// Seconds since 1970, for the content that came with the date. One in the future is no date of a file.
    pub fn of(&self, file: &str, sha256: &str) -> Option<i64> {
        let k = self.0.get(file).filter(|k| k.sha256 == sha256)?;
        let t = i64::try_from(validity::http_date(k.validators.last_modified.as_deref()?)?).ok()?;
        (t <= crate::state::jobs::unix_now()).then_some(t)
    }
}

pub(super) fn date_text(unix: i64) -> String {
    let t = std::time::Duration::from_secs(u64::try_from(unix).unwrap_or_default());
    crate::platform::rfc3339_utc(std::time::UNIX_EPOCH + t)
}

/// The files to ask for: those that are chosen, else the defaults of the catalogue. Only what iMVScan can
/// use is downloaded.
pub fn wanted(st: &ProviderStatus) -> Vec<String> {
    match st.selection.chosen() {
        Some(files) => files.iter().filter(|f| usable(f)).cloned().collect(),
        None => st.selection.files().filter(|(f, d)| usable(f) && d.is_some_and(|d| d.default)).map(|(f, _)| f.to_string()).collect(),
    }
}

/// Seconds that must pass between the start of a run and the next one, judged by what the server said. `None`:
/// the server gave nothing and refused nothing, so another attempt is no burden. No option changes this.
pub fn pause(files: &[FileResult]) -> Option<i64> {
    let asked = files.iter().filter_map(|f| f.retry_after).max().map(|s| i64::try_from(s).unwrap_or(MAX_PAUSE_S).min(MAX_PAUSE_S));
    let counts = |f: &FileResult| f.arrived() || matches!(f.result.as_str(), "denied" | "rate_limited" | "web_page");
    match (files.iter().any(counts), asked) {
        (false, None) => None,
        (_, asked) => Some(asked.unwrap_or(0).max(MIN_INTERVAL_S)),
    }
}

/// Whether the provider may be asked over the network at all; if not, why.
pub fn permitted(st: &ProviderStatus) -> Result<(), String> {
    ways::allowed(&st.ways, ways::NATIVE_HTTPS).map_err(|why| format!("{} may not be downloaded by iMVScan: {why}", st.name))?;
    st.importable()?;
    if wanted(st).is_empty() {
        return Err("no file is selected that iMVScan can use".into());
    }
    Ok(())
}

/// One run at a time for each provider; held until the files are applied or discarded.
pub fn lock(paths: &Paths, provider: &str) -> Result<std::os::fd::OwnedFd, FeedError> {
    let base = paths.feeds_state.join(provider);
    app_dir(&base)?;
    let fd = crate::platform::open_dir_nofollow(&base).map_err(|e| FeedError(e.to_string()))?;
    rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| FeedError(format!("another update of {provider} is running")))?;
    Ok(fd)
}

/// The right to download: one download at a time on this server, over all providers and the free rules, until the file is dropped.
/// `None`: another one runs.
pub fn turn(paths: &Paths) -> Result<Option<std::fs::File>, FeedError> {
    app_dir(&paths.locks)?;
    let at = paths.locks.join("download.lock");
    let io = |e: std::io::Error| FeedError(format!("{}: {e}", at.display()));
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o640)
        .custom_flags(crate::platform::NOFOLLOW_FLAG)
        .open(&at)
        .map_err(io)?;
    match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(f)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(io(e.into())),
    }
}

/// Ask for each file once. The caller holds [`lock`] and has asked [`permitted`].
pub fn run(paths: &Paths, st: &ProviderStatus, fetch: &mut dyn Fetch) -> Result<Vec<FileResult>, FeedError> {
    let io = |e: std::io::Error| FeedError(format!("the downloaded files cannot be stored: {}", e.kind()));
    let base = paths.feeds_state.join(&st.id);
    app_dir(&base)?;
    let dir = incoming(paths, &st.id);
    discard(paths, &st.id)?;
    std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(io)?;
    let good = latest_snapshot(paths, st)?;
    let good_file = |name: &str| good.as_ref().and_then(|(d, m)| Some((d.join(name), m.files.iter().find(|f| f.name == name)?)));
    let mut known = read_known(paths, &st.id);
    let (mut files, mut total, mut stopped) = (Vec::new(), 0, false);
    for name in wanted(st) {
        if name.contains('/') || name.starts_with('.') {
            return err(format!("{name}: not a file name"));
        }
        let mut done = |result: &str, f: Option<&Failure>| {
            let (http, retry_after) = f.map(|f| (f.http, f.retry_after)).unwrap_or_default();
            files.push(FileResult { file: name.clone(), result: result.into(), http, retry_after });
        };
        let last = good_file(&name);
        let same = |k: &&Known| last.as_ref().is_some_and(|(_, f)| f.sha256 == k.sha256);
        let ask = known.get(&name).filter(same).map(|k| k.validators.clone()).unwrap_or_default();
        let dst = dir.join(&name);
        let keep_last = || -> Result<(), FeedError> {
            let Some((src, _)) = &last else { return Ok(()) };
            let mut inp = crate::platform::open_regular(src, true).map_err(|e| FeedError(e.to_string()))?;
            std::io::copy(&mut inp, &mut create(&dst).map_err(io)?).map_err(io)?;
            Ok(())
        };
        if stopped {
            done("not_tried", None);
            keep_last()?;
            continue;
        }
        let mut out = Hashed { file: create(&dst).map_err(io)?, hash: Sha256::new(), size: 0, head: Vec::new() };
        let reply = fetch.get(&name, &ask, &mut out, MAX_FILE.min(MAX_TOTAL - total));
        let failure = match reply {
            Ok(Reply::New(v)) => {
                out.file.sync_all().map_err(io)?;
                total += out.size;
                if is_web_page(&out.head) {
                    Some(Failure { http: Some(200), ..Failure::new("web_page") })
                } else {
                    known.insert(name.clone(), Known { sha256: hex_digest(out.hash), validators: v });
                    done("new", None);
                    None
                }
            }
            Ok(Reply::NotModified) if ask != Validators::default() => {
                std::fs::remove_file(&dst).map_err(io)?;
                keep_last()?;
                done("not_modified", None);
                None
            }
            Ok(Reply::NotModified) => Some(Failure { http: Some(304), ..Failure::new("unexpected_answer") }),
            Err(f) => Some(f),
        };
        if let Some(f) = failure {
            std::fs::remove_file(&dst).map_err(io)?;
            keep_last()?;
            stopped = f.ends_the_run();
            done(f.code, Some(&f));
        }
    }
    let text = serde_json::to_string_pretty(&known).map_err(|e| FeedError(e.to_string()))?;
    crate::platform::write_atomic(&known_file(paths, &st.id), text.as_bytes()).map_err(io)?;
    Ok(files)
}

/// Whether iMVScan can use a file of this name.
pub fn usable(name: &str) -> bool {
    Format::detect(Path::new(name)).is_some_and(|x| executable(x.name()))
}

/// What a result means, and what can be done.
pub fn explain(result: &str, http: Option<u16>) -> (String, Option<&'static str>) {
    let (text, action) = match result {
        "new" => ("new", None),
        "not_modified" => ("not changed", None),
        "not_tried" => ("not requested, because an earlier file failed", None),
        "denied" => ("Access denied", Some("Check subscription or credentials")),
        "not_found" => ("The provider does not have this file", Some("Check the selected files and the subscription")),
        "rate_limited" => ("Too many requests", Some("Wait; check whether other servers use the same key")),
        "server_error" => ("Error of the provider", Some("Try again later")),
        "web_page" => ("A web page came instead of signatures", Some("Check subscription or credentials")),
        "redirect_to_http" => {
            ("The provider sent us to an address without encryption; it was not used", Some("Replace the key and tell the provider"))
        }
        "redirect_refused" | "too_many_redirects" => ("The provider sent us to another address; it was not used", Some("Ask the provider")),
        "too_large" => ("The file is larger than permitted", Some("Leave the file out")),
        "timeout" => ("No answer in time", Some("Check the network")),
        "cut_off" => ("The connection was cut before the end", Some("Try again later")),
        "host_not_found" => ("The host name is not known", Some("Check DNS and the network")),
        "no_connection" => ("No connection", Some("Check the network, the firewall and the proxy setting")),
        "certificate" => ("The certificate is not valid; nothing was sent", Some("Check the clock and the certificates of this system")),
        "tls" => ("No secure connection", Some("Check for a device that intercepts connections")),
        "no_certificate_store" => ("This system has no certificates", Some("Install the package ca-certificates")),
        "proxy" | "proxy_setting" => ("The proxy cannot be used", Some("Check update.proxy in imvscan.toml")),
        "not_stored" => ("The file cannot be stored", Some("Check the free space")),
        "unexpected_answer" => ("An answer that is not permitted", Some("Ask the provider")),
        _ => ("unknown", None),
    };
    (http.filter(|h| *h != 200 && *h != 304).map_or(text.to_string(), |h| format!("HTTP {h} - {text}")), action)
}

/// Remove the files of a run.
pub fn discard(paths: &Paths, provider: &str) -> Result<(), FeedError> {
    match std::fs::remove_dir_all(incoming(paths, provider)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => err(format!("the downloaded files cannot be removed: {}", e.kind())),
        _ => Ok(()),
    }
}

fn create(p: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)
}

/// As much of the beginning is looked at.
pub const HEAD: usize = 512;

struct Hashed {
    file: std::fs::File,
    hash: Sha256,
    size: u64,
    /// The first bytes.
    head: Vec<u8>,
}

impl Write for Hashed {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(b)?;
        self.hash.update(&b[..n]);
        self.size += n as u64;
        let more = HEAD.saturating_sub(self.head.len()).min(n);
        self.head.extend(&b[..more]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// No signature format begins like a web page; servers answer with one instead of an error.
pub fn is_web_page(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    let text = text.trim_start_matches('\u{feff}').trim_start();
    ["<!doctype", "<html", "<head", "<?xml"].iter().any(|t| text.starts_with(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(result: &str, retry_after: Option<u64>) -> FileResult {
        FileResult { file: "a.ndb".into(), result: result.into(), http: None, retry_after }
    }

    #[test]
    fn the_pause_follows_what_the_server_said() {
        for (files, want) in [
            (vec![file("new", None)], Some(3600)),
            (vec![file("not_modified", None), file("server_error", None)], Some(3600)),
            (vec![file("denied", None), file("not_tried", None)], Some(3600)),
            (vec![file("rate_limited", Some(60))], Some(3600)),
            (vec![file("rate_limited", Some(86_400))], Some(86_400)),
            (vec![file("rate_limited", Some(u64::MAX))], Some(MAX_PAUSE_S)),
            (vec![file("server_error", Some(7200))], Some(7200)),
            (vec![file("timeout", None)], None),
            (vec![file("certificate", None)], None),
        ] {
            assert_eq!(pause(&files), want, "{files:?}");
        }
    }
}
