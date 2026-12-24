// SPDX-License-Identifier: MPL-2.0
// =============================================================================
// iMVScan — Intelligent Malware & Virus Scanner
// =============================================================================
// SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
//
// Purpose: File intelligence analyses that consume the evidence of the scan (report-only)
// Implements: none
//
// meta:type="module"
// meta:owner="Antonios Voulvoulis / ITCMS"
// meta:stability="DRAFT"
// meta:privilege="unprivileged"
// meta:mutates="none"
//
// Assisted-by: Claude Code (Anthropic) — module structure
// =============================================================================
//! File intelligence: analyses that reuse the scan's traversal, reader and worker pool.
//! They only report. Nothing here opens files by itself, starts threads or changes the
//! malware verdict of a file.

pub mod baseline;
pub mod cms;
pub mod context;
pub mod duplicates;
pub mod php;
pub mod sites;
