// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: One request that shows whether the provider accepts a new key, before the key is stored
// Implements: ADR-037
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — test of a key
// =============================================================================
//! The key is not stored for it, and nothing is recorded. Only the beginning of the answer is read, and it is not kept.
//! That a file comes says nothing about how long a subscription runs.

use std::io::Write;

use imvscan::feeds::ProviderStatus;
use imvscan::feeds::download::{self, Failure, FileResult, HEAD, Reply, Validators};
use imvscan::generation::update;
use imvscan::platform::paths::Paths;
use imvscan::state::Db;

use super::https::{Https, Redirects};
use super::line::Line;
use super::{clock, config, key, say, unix};

pub enum Tested {
    /// The provider answered with a file.
    Accepted,
    /// Nothing was sent, and why.
    Not(String),
    Failed(Failure),
}

/// The first bytes; the first write after them ends the request.
struct Beginning(Vec<u8>);

impl Write for Beginning {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.0.len() >= HEAD {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        let n = b.len().min(HEAD - self.0.len());
        self.0.extend(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// When the last run began, if the provider refused its key and asked for no waiting time. A new key need not wait then.
fn refused_at(p: &Paths, st: &ProviderStatus) -> Option<i64> {
    let (began, files) = Db::open_read(&p.db_file()).ok()?.last_request(&st.id).ok()??;
    let files: Vec<FileResult> = serde_json::from_value(files?).ok()?;
    let refused = files.iter().any(|f| f.result == "denied") && files.iter().all(|f| matches!(f.result.as_str(), "denied" | "not_tried"));
    (refused && files.iter().all(|f| f.retry_after.is_none())).then_some(began)
}

/// The stored key is newer than the run that the provider refused: it has not been tried yet.
pub fn untried(p: &Paths, st: &ProviderStatus) -> bool {
    use std::os::unix::fs::MetadataExt;
    let stored = key::file(p, st).and_then(|f| f.symlink_metadata().ok()).map(|m| m.mtime());
    stored.zip(refused_at(p, st)).is_some_and(|(stored, began)| stored > began)
}

/// Ask for the file that the definition names for this, once.
pub fn test(p: &Paths, st: &ProviderStatus, k: &key::Key) -> Result<Tested, String> {
    let Some(file) = &st.test_file else {
        return Ok(Tested::Not(format!("the definition of {} has no file for a test. The first download will show it", st.name)));
    };
    let wait = update::next_download(p, st).map_err(|e| e.to_string())?.filter(|at| *at > unix());
    if let Some(at) = wait.filter(|_| refused_at(p, st).is_none()) {
        return Ok(Tested::Not(format!("no request is made before {}", clock(at))));
    }
    let cfg = config(p)?.config;
    let turn = Line::new(p, &cfg).turn(|| Some("it is one small request".into()))?;
    let https = match Https::new(&cfg.update) {
        Ok(h) => h.holding(turn),
        Err(f) => return Ok(Tested::Failed(f)),
    };
    say(&format!("Testing the key with one request for {file}. The file is not kept."));
    let mut head = Beginning(Vec::with_capacity(HEAD));
    let address = key::address(st.address.as_deref().unwrap_or_default(), Some(k), file);
    let r = https.get(address, Redirects::Never, &Validators::default(), &mut head, u64::MAX);
    let ok = |code| Tested::Failed(Failure { http: Some(200), ..Failure::new(code) });
    Ok(match r {
        Err(f) if head.0.len() < HEAD => Tested::Failed(f),
        Ok(Reply::NotModified) => ok("unexpected_answer"),
        _ if head.0.is_empty() => ok("unexpected_answer"),
        _ if download::is_web_page(&head.0) => ok("web_page"),
        _ => Tested::Accepted,
    })
}
