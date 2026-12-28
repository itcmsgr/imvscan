// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: Private temporary directories for tests and the self-test: random name, mode 0700, never an existing name, removed at the end
// Implements: ADR-008
//
// meta:type="test"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="EXPERIMENTAL"
// meta:privilege="unprivileged"
// meta:mutates="tmp"
//
// Assisted-by: Claude Code (Anthropic) — private test directory helper
// =============================================================================
//! Private temporary directories for the tests and for `imvscan selftest`.
//!
//! A name below the shared temporary directory that others can guess can be taken first by another
//! local user. A `PrivateDir` has a random name, is created by this call or not at all (an existing
//! name, also a symlink, is an error and is never reused or removed), has mode 0700, and is removed
//! with its content when it is dropped. Files with fixed names are safe inside it.
//!
//! One file for integration tests, unit tests, the fuzz crate and `src/selftest.rs`, which only uses `try_new`.

use std::ffi::OsStr;
use std::io::{self, Read};
use std::ops::Deref;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The variable that chooses the temporary directory: for a test that gives a child process a private one.
#[allow(dead_code)] // most tests do not need it
pub const TMPDIR: &str = "TMPDIR";

#[derive(Debug)]
pub struct PrivateDir(PathBuf);

impl PrivateDir {
    /// A new directory below the temporary directory (`TMPDIR`). The path has no symlink in it.
    pub fn new(tag: &str) -> Self {
        Self::try_new(tag).unwrap_or_else(|e| panic!("private test directory: {e}"))
    }

    /// The same, with an error instead of a panic.
    pub fn try_new(tag: &str) -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), tag)
    }

    /// The same below `base`, for a test that needs a certain filesystem.
    pub fn new_in(base: &Path, tag: &str) -> io::Result<Self> {
        let mut random = [0u8; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        Self::create(base.canonicalize()?.join(format!("imvscan-{tag}-{:016x}", u64::from_ne_bytes(random))))
    }

    /// Creates exactly `path`; an existing name is an error.
    pub fn create(path: PathBuf) -> io::Result<Self> {
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Deref for PrivateDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl AsRef<Path> for PrivateDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
impl AsRef<OsStr> for PrivateDir {
    fn as_ref(&self) -> &OsStr {
        self.0.as_os_str()
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        // Signature generations are read-only, and tests take permissions away.
        make_removable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Gives the owner access to every directory of the tree. Never follows a symlink.
fn make_removable(dir: &Path) {
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            make_removable(&e.path());
        }
    }
}
