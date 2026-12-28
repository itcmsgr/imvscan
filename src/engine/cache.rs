// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Incremental-scan cache eligibility from file identity and generation component fingerprints
// Implements: R39, ADR-051
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — cache eligibility implementation and regression tests
// =============================================================================
//! Incremental-scan cache eligibility (conservative; R39).
//!
//! A stored result is reused only if **all** hold:
//! * the file identity is unchanged: device, inode, size, mtime **and ctime**
//!   (ctime cannot be set by unprivileged users, so `touch -d` cannot fake it);
//! * the file was at rest when it was read, see below;
//! * the stored result was COMPLETE, or NOT_UNPACKED (a container whose outer bytes were
//!   fully scanned; the container format is stored with it); incomplete, error and
//!   PARTIAL results are never stored;
//! * the generation's body and YARA component fingerprints are unchanged
//!   (they include the exclusion lists, the exclusion policy, the engine version
//!   and the body-size limit);
//! * if the scan analyses PHP code, the stored result has an analysis of the same version
//!   ([`crate::intel::php::ANALYSIS_VERSION`]). A record from before the analysis, or from a scan
//!   without it, does not say "nothing suspicious"; the file is read again.
//!
//! **Metadata is a heuristic, not a proof**: soon after a change the content can change again without new times. So a result is
//! stored only for a file that was at rest for [`AT_REST_NS`] before the read ([`CacheCtx::at_rest`]), and never for a file in memory.
//! Not covered: file systems whose times come from another machine or a program (network, FUSE). `--full` reads every file.
//!
//! If only the hash component changed, hash rules are re-evaluated from the stored
//! digests, provided the digests the new rules need for that file size were computed
//! when the file was last read; otherwise the file is rescanned.
//! Any database or decoding problem is a cache miss (rescan), never a clean result.

use std::path::PathBuf;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

use crate::filesystem::Identity;
use crate::filesystem::reader::Digests;
use crate::intel::php::{Php, Stored};
use crate::model::{CacheRecord, Engine, Finding};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprints {
    pub hash: String,
    pub body: String,
    pub yara: String,
}

#[derive(Debug, Clone)]
pub struct CacheCtx {
    pub db: PathBuf,
    pub fps: Fingerprints,
    /// `--full`: never reuse, but still store fresh results.
    pub reuse: bool,
    /// One moment by two clocks: [`crate::platform::wall_ns`], and the time since the start of the job, which nobody can set.
    pub began: (i128, Duration),
}

/// The times of a file are sure to follow its content only after the kernel has written it to the disk: 30 to 35 s with the usual
/// vm.dirty_expire_centisecs and vm.dirty_writeback_centisecs. The rest is a reserve; it also covers file systems with times in whole seconds.
const AT_REST_NS: i128 = 60 * 1_000_000_000;
/// The two clocks may differ by this much during a job; more means that somebody set the clock.
const CLOCK_SET_NS: i128 = 2 * 1_000_000_000;

impl Fingerprints {
    /// Whether a record with these fingerprints was made by a program with the present rules for storing: each of the three contains the
    /// identity of the engine. Only then may its digests stand for the content, also when the file itself is read again.
    pub fn same_engine(&self, now: &Fingerprints) -> bool {
        self.hash == now.hash || self.body == now.body || self.yara == now.yara
    }
}

impl CacheCtx {
    /// Whether a result of this file may be stored: its content and its metadata are older than [`AT_REST_NS`] at `now`, a moment before
    /// the read starts, given by the two clocks of [`CacheCtx::began`]. A time in the future is not old, and after a change of
    /// the clock during the job nothing is.
    pub fn at_rest(&self, ident: &Identity, now: (i128, Duration)) -> bool {
        let ran = now.1.as_nanos() as i128 - self.began.1.as_nanos() as i128;
        let old = |(s, ns): (i64, u32)| now.0 - (i128::from(s) * 1_000_000_000 + i128::from(ns)) >= AT_REST_NS;
        (now.0 - self.began.0 - ran).abs() <= CLOCK_SET_NS && old(ident.mtime) && old(ident.ctime)
    }
}

pub struct Entry {
    pub ident: Identity,
    pub fps: Fingerprints,
    pub digests: Digests,
    pub findings: Vec<Finding>,
    /// Container format of a NOT_UNPACKED result.
    pub not_unpacked: Option<String>,
    /// Result of the PHP analysis, as stored.
    pub php: Option<Stored>,
}

/// What is reused of a stored result.
pub struct Reused {
    pub findings: Vec<Finding>,
    /// Container format of a NOT_UNPACKED result.
    pub not_unpacked: Option<String>,
    /// `NotExamined` if this scan does not analyse PHP code.
    pub php: Php,
    /// The stored analysis, to be kept when the record is written again.
    pub stored_php: Option<Stored>,
}

pub enum Decision {
    Miss,
    Hit(Reused),
    /// Body/YARA findings to keep + stored digests for hash re-evaluation.
    HashReeval(Reused, Digests),
}

/// Stored result payload (the `findings` column). Two encodings are read: a JSON array of
/// findings (a COMPLETE result without PHP analysis, the original encoding), and an object with
/// `findings` and, each only if there is one, `not_unpacked` (the container format) and `php`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Payload<F> {
    findings: F,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_unpacked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    php: Option<Stored>,
}

pub fn encode_payload(r: &CacheRecord) -> Result<String, serde_json::Error> {
    if r.not_unpacked.is_none() && r.php.is_none() {
        return serde_json::to_string(&r.findings);
    }
    serde_json::to_string(&Payload { findings: &r.findings, not_unpacked: r.not_unpacked.clone(), php: r.php.clone() })
}

fn decode_payload(s: &str) -> Option<Payload<Vec<Finding>>> {
    if let Ok(findings) = serde_json::from_str::<Vec<Finding>>(s) {
        return Some(Payload { findings, not_unpacked: None, php: None });
    }
    serde_json::from_str(s).ok()
}

fn arr<const N: usize>(v: Option<Vec<u8>>) -> Result<Option<[u8; N]>, ()> {
    match v {
        None => Ok(None),
        Some(b) => b.try_into().map(Some).map_err(|_| ()),
    }
}

pub fn lookup(conn: &Connection, path: &[u8]) -> Option<Entry> {
    let row = conn
        .query_row(
            "SELECT dev_major, dev_minor, ino, size, mtime_s, mtime_ns, ctime_s, ctime_ns, hash_fp, body_fp, yara_fp, md5, sha1, sha256, findings \
             FROM cache WHERE path = ?1",
            params![path],
            |r| {
                Ok((
                    (r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?),
                    (r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?, r.get::<_, i64>(7)?),
                    (r.get::<_, String>(8)?, r.get::<_, String>(9)?, r.get::<_, String>(10)?),
                    (r.get::<_, Option<Vec<u8>>>(11)?, r.get::<_, Option<Vec<u8>>>(12)?, r.get::<_, Option<Vec<u8>>>(13)?),
                    r.get::<_, String>(14)?,
                ))
            },
        )
        .optional()
        .ok()??;
    let ((dma, dmi, ino, size), (ms, mns, cs, cns), (h, b, y), (md5, sha1, sha256), f) = row;
    let Payload { findings, not_unpacked, php } = decode_payload(&f)?;
    Some(Entry {
        ident: Identity {
            dev_major: dma as u32,
            dev_minor: dmi as u32,
            ino: ino as u64,
            size: size as u64,
            mtime: (ms, mns as u32),
            ctime: (cs, cns as u32),
        },
        fps: Fingerprints { hash: h, body: b, yara: y },
        digests: Digests { md5: arr(md5).ok()?, sha1: arr(sha1).ok()?, sha256: arr(sha256).ok()? },
        findings,
        not_unpacked,
        php,
    })
}

/// Decide reuse for a discovered file. `want` = digests the current hash rules need at this size;
/// `analyse` = this scan analyses PHP code.
pub fn decide(e: Entry, ident: &Identity, cur: &Fingerprints, want: (bool, bool, bool), analyse: bool) -> Decision {
    if e.ident != *ident || e.fps.body != cur.body || e.fps.yara != cur.yara {
        return Decision::Miss;
    }
    let php = match (analyse, e.php.as_ref().and_then(Stored::restore)) {
        (false, _) => Php::NotExamined,
        (true, Some(p)) => p,
        (true, None) => return Decision::Miss,
    };
    let reused = |findings| Reused { findings, not_unpacked: e.not_unpacked, php, stored_php: e.php };
    if e.fps.hash == cur.hash {
        return Decision::Hit(reused(e.findings));
    }
    let (m, s1, s2) = want;
    if (m && e.digests.md5.is_none()) || (s1 && e.digests.sha1.is_none()) || (s2 && e.digests.sha256.is_none()) {
        return Decision::Miss;
    }
    let keep = e.findings.into_iter().filter(|f| f.engine != Engine::Hash).collect();
    Decision::HashReeval(reused(keep), e.digests)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a file that was at rest for a minute, by a clock that nobody has set, gives a result to keep.
    #[test]
    fn a_result_is_kept_only_for_a_file_at_rest() {
        const S: i128 = 1_000_000_000;
        let fps = Fingerprints { hash: String::new(), body: String::new(), yara: String::new() };
        // The job began at 1000 s, 5 s after its own start.
        let ctx = CacheCtx { db: PathBuf::new(), fps, reuse: true, began: (1000 * S, Duration::from_secs(5)) };
        let file = |mtime, ctime| Identity { dev_major: 8, dev_minor: 1, ino: 1, size: 1, mtime, ctime };
        // 100 s later by both clocks.
        let now = (1100 * S, Duration::from_secs(105));
        for (mtime, ctime, kept, what) in [
            ((1040, 0), (1040, 0), true, "exactly 60 s"),
            ((1040, 1), (1040, 1), false, "one nanosecond less"),
            ((900, 0), (1099, 0), false, "an old mtime, a young ctime"),
            ((1099, 0), (900, 0), false, "a young mtime, an old ctime"),
            ((900, 0), (5000, 0), false, "a ctime in the future"),
            ((5000, 0), (900, 0), false, "an mtime in the future"),
            ((-7, 0), (-7, 0), true, "before 1970"),
        ] {
            assert_eq!(ctx.at_rest(&file(mtime, ctime), now), kept, "{what}");
        }
        let old = file((-90_000, 0), (-90_000, 0));
        for (wall, kept, what) in [
            (1100, true, "the clock goes on"),
            (1102, true, "a small difference"),
            (1103, false, "the clock was set ahead"),
            (1097, false, "the clock was set back"),
        ] {
            assert_eq!(ctx.at_rest(&old, (wall * S, now.1)), kept, "{what}");
        }
    }
}
