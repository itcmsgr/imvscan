<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- GENERATED FILE: do not edit. Source: owner-approved public titles; regenerate and check with make ids-check. -->
# iMVScan — Requirement and decision identifiers

Source files name the requirements and decisions they implement in their `Implements:` header line.
This index gives each identifier cited that way a one-line public title. It lists only cited identifiers.

| ID | Kind | Title |
|---|---|---|
| ADR-002 | Decision | Implementation language and packaging: Rust, one package, one native CLI |
| ADR-005 | Decision | Detection engines: file hashes, bounded body matching and a YARA-X subset |
| ADR-008 | Decision | Continuous integration: three required aggregate checks |
| ADR-011 | Decision | Exit-code precedence between detections and incomplete scans |
| ADR-012 | Decision | Bounded whole-file buffer shared by the matching engines |
| ADR-014 | Decision | Verdict, coverage and disposition combinations |
| ADR-015 | Decision | Worker pool for parallel scanning |
| ADR-018 | Decision | Installed filesystem layout |
| ADR-019 | Decision | Single path resolver: system, user and portable modes |
| ADR-020 | Decision | Versioned configuration schema and precedence |
| ADR-021 | Decision | Single canonical scan result |
| ADR-025 | Decision | Make targets as the single engineering interface |
| ADR-026 | Decision | C library compatibility floor for release builds |
| ADR-027 | Decision | YARA-X execution mode of shipped builds |
| ADR-028 | Decision | Released artifacts are exactly the artifacts that passed acceptance |
| ADR-034 | Decision | Separation of acquisition, compilation and scanning |
| ADR-036 | Decision | Failure classification and exit codes |
| ADR-036a | Decision | Exit status for internal failures |
| ADR-037 | Decision | Single feed registry: packaged definitions, administrator enablement |
| ADR-038 | Decision | Supported signature formats |
| ADR-039 | Decision | Performance reporting method |
| ADR-040 | Decision | Acquisition of feed data through the tool designated by the provider |
| ADR-041 | Decision | Exclusion lists are part of detection correctness |
| ADR-042 | Decision | Immutable signature generations |
| ADR-043 | Decision | Single CLI authority for help, completions and manual pages |
| ADR-044 | Decision | Reports and metrics are projections of stored records |
| ADR-045 | Decision | Single metrics authority |
| ADR-046 | Decision | Cumulative counters independent of data retention |
| ADR-047 | Decision | Platform support levels and generated compatibility matrix |
| ADR-048 | Decision | Bring-your-own-licence model for signature feeds |
| ADR-051 | Decision | Evaluation of unchanged files against changed rules only |
| ADR-052 | Decision | AI-assisted development attribution and release governance |
| ADR-053 | Decision | Architecture and runtime transparency reports |
| ADR-054 | Decision | Per-file source headers |
| ADR-055 | Decision | Developer Certificate of Origin sign-off on published commits |
| ADR-058 | Decision | Exit-code contract |
| ADR-059 | Decision | Migration of the state database |
| ADR-060 | Decision | Minimal dependencies and standalone operation |
| ADR-062 | Decision | Failure observation independent of the failed scan |
| ADR-072 | Decision | Adaptive resource governor with intent presets and administrator ceilings |
| ADR-079 | Decision | Local integrity baselines; a change is evidence, never a verdict |
| AC-02 | Acceptance criterion | Deterministic results on signature fixtures, with exact accounting of unsupported formats |
| AC-03 | Acceptance criterion | Signature generation activation, rollback and pinning |
| AC-10 | Acceptance criterion | Fuzz smoke testing of signature parsers and bundle inputs |
| SEC-001 | Security invariant | Scanned files and directories are never modified |
| SEC-002 | Security invariant | Scanning works without a network |
| SEC-003 | Security invariant | Every input rule has an accounted disposition |
| SEC-004 | Security invariant | An invalid bundle cannot activate; the last good generation is kept |
| SEC-005 | Security invariant | Symlink, special-file and mount traversal policies |
| SEC-006 | Security invariant | A file whose size, times or rules changed is read again; the limits are in the hosting guide, Repeated scans |
| SEC-009 | Security invariant | Malformed rules fail safely and within bounds |
| SEC-012 | Security invariant | Atomic generation activation and crash recovery |
| SEC-013 | Security invariant | Sequential and parallel runs give equivalent findings |
| SEC-017 | Security invariant | Rule provenance is kept through deduplication and reporting |
| D-01 | Review item | Exit-code precedence |
| D-04 | Review item | YARA-X input and buffer model |
| R30 | Risk record | Internal record |
| R34 | Risk record | Matcher resource evaluation |
| R36 | Risk record | Signature policy consistency |
| R38 | Risk record | Signature resource management |
| R39 | Risk record | Feed updates and the incremental cache |
| R40 | Risk record | Compilation performance |
| R44 | Risk record | Runtime backend review |
