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
//! * the stored result was COMPLETE, or NOT_UNPACKED (a container whose outer bytes were
//!   fully scanned; the container format is stored with it); incomplete, error and
//!   PARTIAL results are never stored;
//! * the generation's body and YARA component fingerprints are unchanged
//!   (they include the exclusion lists, the exclusion policy, the engine version
//!   and the body-size limit).
//!
//! If only the hash component changed, hash rules are re-evaluated from the stored
//! digests, provided the digests the new rules need for that file size were computed
//! when the file was last read; otherwise the file is rescanned.
//! Any database or decoding problem is a cache miss (rescan), never a clean result.

use std::path::PathBuf;

use rusqlite::{Connection, OptionalExtension, params};

use crate::filesystem::Identity;
use crate::filesystem::reader::Digests;
use crate::model::{Engine, Finding};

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
}

pub struct Entry {
    pub ident: Identity,
    pub fps: Fingerprints,
    pub digests: Digests,
    pub findings: Vec<Finding>,
    /// Container format of a NOT_UNPACKED result.
    pub not_unpacked: Option<String>,
}

pub enum Decision {
    Miss,
    /// Stored findings and, for a not-unpacked container, its format.
    Hit(Vec<Finding>, Option<String>),
    /// Body/YARA findings to keep + stored digests for hash re-evaluation (+ container format).
    HashReeval(Vec<Finding>, Digests, Option<String>),
}

/// Stored result payload (the `findings` column). A COMPLETE result keeps the original
/// encoding, a JSON array of findings; a NOT_UNPACKED result is an object
/// `{"findings": [...], "not_unpacked": "<format>"}`, which an older binary cannot decode
/// and therefore treats as a miss (rescan), never as COMPLETE.
#[derive(serde::Serialize, serde::Deserialize)]
struct NotUnpackedPayload {
    findings: Vec<Finding>,
    not_unpacked: String,
}

pub fn encode_payload(findings: &[Finding], not_unpacked: Option<&str>) -> Result<String, serde_json::Error> {
    match not_unpacked {
        None => serde_json::to_string(findings),
        Some(f) => serde_json::to_string(&NotUnpackedPayload { findings: findings.to_vec(), not_unpacked: f.to_string() }),
    }
}

fn decode_payload(s: &str) -> Option<(Vec<Finding>, Option<String>)> {
    if let Ok(f) = serde_json::from_str::<Vec<Finding>>(s) {
        return Some((f, None));
    }
    let p: NotUnpackedPayload = serde_json::from_str(s).ok()?;
    Some((p.findings, Some(p.not_unpacked)))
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
    let (findings, not_unpacked) = decode_payload(&f)?;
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
    })
}

/// Decide reuse for a discovered file. `want` = digests the current hash rules need at this size.
pub fn decide(e: Entry, ident: &Identity, cur: &Fingerprints, want: (bool, bool, bool)) -> Decision {
    if e.ident != *ident || e.fps.body != cur.body || e.fps.yara != cur.yara {
        return Decision::Miss;
    }
    if e.fps.hash == cur.hash {
        return Decision::Hit(e.findings, e.not_unpacked);
    }
    let (m, s1, s2) = want;
    if (m && e.digests.md5.is_none()) || (s1 && e.digests.sha1.is_none()) || (s2 && e.digests.sha256.is_none()) {
        return Decision::Miss;
    }
    let keep = e.findings.into_iter().filter(|f| f.engine != Engine::Hash).collect();
    Decision::HashReeval(keep, e.digests, e.not_unpacked)
}
