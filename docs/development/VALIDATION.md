<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# Validation before a push

Mandatory for every contributor and every AI-assisted session, for every kind of change. GitHub CI is the second, independent check, not the first.

## The one command

```sh
make hooks                 # once per clone: installs the commit-msg and pre-push hooks
make check                 # every gate that can run locally
make check RANGE=main..HEAD   # the same, commit attribution limited to the new commits
```

`make check` runs every gate even after a failure and prints PASS, FAIL or NOT_EXECUTED for each. It passes only if all passed. A missing tool is NOT_EXECUTED and is never counted as passed. The list is in `scripts/ci/verify.py`; `make workflow-check` proves that CI and this list name the same gates.

`make check-code` (format, clippy, tests) is for quick runs while working. It is not a validation.

| Change | While working | Before a push |
|---|---|---|
| Rust code | `make check-code` | `make check` |
| Shell, Python, workflow, packaging scripts | `make lint-scripts shellcheck packaging-check` | `make check` |
| Documentation | `make docs-check headers-check` | `make check` |
| Release | - | `make release-check NOTES=...`, then the package tests |
| Published release | - | After publication: `make published-check VERSION=... DIGEST=...` (read-only, needs the network) |

`make docs-check` compares the documents with the program and the repository: commands and options, internal links, download names, versions, generated pages and the sample reports. When `docs/ROADMAP.md` marks a new version as published, it fails until the user pages name that version and `docs/samples` has reports of it. `make docs-links-report` lists links to other sites that do not answer; it needs the network and is not a gate.

Checked only on GitHub: RPM build, package lifecycle on fifteen distribution versions with a real root, full disk, lintian. The run prints them by name.

## Evidence

A run on a clean checkout writes a record to `<git dir>/imvscan-verify/<tree id>.json`: repository, branch, commit, tree, clean state before and after, host, tool versions, the path and SHA-256 of the binaries that were built and tested, and the result of each gate. Tests always run the binary built from this tree, never an installed one.

The record belongs to the tree. A sign-off changes the commit id but not the tree, so the record stays valid. Any other change makes it invalid. If the validation ran on another machine, copy the record into the same directory of the clone that pushes.

The pre-push hook refuses a commit without a valid record, without correct attribution or without the author's sign-off. A hook can be bypassed by hand; doing so breaks this policy, and CI still reports the failure.

Tests remove what they create: `make test` gives them a private temporary directory (`scripts/ci/no-leftovers.sh`) and fails when something is left there.

## Temporary directories in tests

Other local users can write to `/tmp`. A name that they can guess (a fixed text, a process id, a counter) can be created first by one of them, and the test then uses their directory or follows their symlink.

- Rust tests, unit tests and fuzz targets use `PrivateDir` from `tests/support/private_dir.rs`: random name, mode 0700, an error if the name exists, removed at the end. No other code calls `std::env::temp_dir`.
- Python uses `tempfile.TemporaryDirectory` or `mkdtemp`. Shell scripts follow the rule below.
- `make lint-scripts` refuses anything else (`check-temp-names.py`, `check-shell-rules.py`), without a list of exceptions.

## Shell rules

Checked by ShellCheck at its strictest level, by `sh -n` or `bash -n`, and by `scripts/ci/check-shell-rules.py`. They apply to every script: with or without a `.sh` suffix, hooks, package maintainer scripts and the scripts generated from them.

- First line `#!/bin/sh` or `#!/usr/bin/env bash`. No bash syntax in a sh script.
- `set -eu`; in bash also `pipefail` where a pipeline result matters. No `|| true` without a visible reason.
- Under `pipefail`, no pipeline ends in `grep -q`: use a here-string or a file. grep stops early, the writer is killed, and the result is wrong at random.
- Quote every variable. Paths go after `--`. File lists are NUL separated.
- Temporary files only from `mktemp`, removed by a `trap`. No fixed name and no process id in a name under `/tmp`, `/var/tmp`, `/dev/shm` or `TMPDIR`. Where two scripts must share a fixed name, `mkdir` without `-p` creates it.
- A script that uses `cd` runs `unset CDPATH` first. With a `CDPATH` of the caller, `$(cd DIR && pwd)` can give another directory, in two lines.
- No `eval` of data. No secret in an argument, in output or in a log.
- Files get their final mode when they are created.
- A ShellCheck suppression names one rule, stands above one command and states the reason on the same line. No blanket suppression, no `.shellcheckrc`.
- PHP, YARA or awk text in single quotes needs a suppression of SC2016 with the reason.

## A new gate

1. A `make` target, listed in `scripts/ci/verify.py` and called by a workflow step that contains nothing else.
2. It fails on an empty file list and on a missing tool.
3. A negative test in the gate's own self-test or in `scripts/ci/gates-selftest.sh`: accepted before the mutation, refused after it, for the stated reason.
