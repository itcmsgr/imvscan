// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Filesystem access authority: file identity tuple shared by the walker and the reader
// Implements: SEC-006
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — identity implementation
// =============================================================================
//! Filesystem access: the single discovery mechanism (walker) and the single
//! content-access mechanism (reader). Descriptor-based; never follows symlinks
//! met during traversal (explicit roots are resolved once by the scan job);
//! never writes.

pub mod reader;
pub mod walker;

use rustix::fs::Statx;

/// Identity tuple used to detect replacement/mutation (SEC-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub dev_major: u32,
    pub dev_minor: u32,
    pub ino: u64,
    pub size: u64,
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
}

/// Physical storage facts of the same `statx` as the identity. Not part of the identity:
/// the scan never decides on them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Storage {
    /// Allocated 512-byte blocks.
    pub blocks: u64,
    pub nlink: u32,
}

impl Storage {
    pub fn from_statx(s: &Statx) -> Self {
        Storage { blocks: s.stx_blocks, nlink: s.stx_nlink }
    }
}

impl Identity {
    pub fn from_statx(s: &Statx) -> Self {
        Identity {
            dev_major: s.stx_dev_major,
            dev_minor: s.stx_dev_minor,
            ino: s.stx_ino,
            size: s.stx_size,
            mtime: (s.stx_mtime.tv_sec, s.stx_mtime.tv_nsec),
            ctime: (s.stx_ctime.tv_sec, s.stx_ctime.tv_nsec),
        }
    }
}
