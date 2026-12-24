#!/bin/sh
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Package lifecycle functions shared by the DEB maintainer scripts and RPM scriptlets
# Implements: ADR-018, ADR-036
#
# meta:type="module"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="root"
# meta:mutates="app-state"
#
# Assisted-by: Claude Code (Anthropic) — install, upgrade, remove and purge semantics
# Assisted-by: Claude Code (Anthropic) — automatic state migration in postinst and %posttrans
# =============================================================================
# shell-rules: no errexit, a failed step must not leave the package half configured; each step reports its own error
# Package lifecycle functions shared by the DEB maintainer scripts and the RPM scriptlets.
# Not executed directly: packaging/pkgtool.py prepends the generated IMV_* variables (from
# packaging/manifest.toml) and appends one `imv_main <format>-<script> <args>` call.
#
# Contract, for a daemonless CLI:
#   * nothing is started or scheduled; no network access; no prompt; the detection rules of the
#     package are compiled locally;
#   * the timer belongs to the administrator: an upgrade or a reinstallation leaves it on or off as it
#     is; when its unit file is gone (removal, or an older version without it) it is stopped and its
#     link is removed, because systemd keeps a running timer in memory after the file is deleted.
#     systemctl is only used to stop, to ask and to reread, and only where systemd runs;
#   * a message names only commands and paths that exist after the step that prints it;
#   * pre-checks run before anything is unpacked: platform floors, schema guard
#     (a database newer than the incoming version refuses the install), active imvscan
#     processes refuse an upgrade or removal (jobs are never killed);
#   * persistent directories are created when missing, never re-moded, never removed;
#   * an older state database is migrated automatically after the new files are in place (DEB
#     postinst configure, RPM %posttrans) by `imvscan db migrate --if-needed` (backup, one
#     transaction, validation). A refused or failed migration
#     never fails the package transaction: it is printed here, and the older schema stays
#     visible (pending or failed) in status, doctor, report health and metrics;
#   * no package ships a file below /etc: imvscan.toml belongs to the administrator. Version 0.1.0
#     shipped it; an upgrade leaves it as it is, edited or not (dpkg keeps an obsolete conffile;
#     for rpm see imv_keep_config);
#   * remove keeps /etc/imvscan and /var/lib/imvscan; a DEB purge removes the empty
#     administrator directories and keeps operational data (explicit purge-data helper).
# DPKG_ROOT (dpkg --root with --force-script-chrootless) prefixes every path.
# shellcheck disable=SC2154  # IMV_* variables are generated in front of this file

# Patterns such as [0-9] and the texts of tools must not depend on the language of the administrator.
LC_ALL=C
export LC_ALL

R=${DPKG_ROOT:-}
# A root for the portable archive in the caller's environment must not redirect the package's own calls.
unset IMVSCAN_ROOT

imv_say() { printf 'imvscan: %s\n' "$*"; }
imv_err() { printf 'imvscan: %s\n' "$*" >&2; }

# First two numeric components of a version string ("5.14.0-427.el9" -> "5 14").
imv_mm() {
    printf '%s\n' "$1" | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p'
}

# imv_ge HAVE FLOOR: true when HAVE >= FLOOR (major.minor); 2 when HAVE cannot be parsed.
imv_ge() {
    h=$(imv_mm "$1")
    f=$(imv_mm "$2")
    [ -n "$h" ] && [ -n "$f" ] || return 2
    # shellcheck disable=SC2086  # intentional split into four numbers
    set -- $h $f
    [ "$1" -gt "$3" ] && return 0
    [ "$1" -eq "$3" ] && [ "$2" -ge "$4" ] && return 0
    return 1
}

# Platform floors. Fails with a clear message; nothing has been unpacked yet.
imv_check_floors() {
    if [ -n "$IMV_KERNEL_FLOOR" ]; then
        k=$(uname -r)
        rc=0; imv_ge "$k" "$IMV_KERNEL_FLOOR" || rc=$?
        if [ "$rc" -eq 1 ]; then
            imv_err "prerequisite not met: Linux kernel $k is older than the supported floor $IMV_KERNEL_FLOOR. Nothing was installed."
            return 1
        elif [ "$rc" -ne 0 ]; then
            imv_err "prerequisite not met: cannot parse the kernel release '$k'. Nothing was installed."
            return 1
        fi
    fi
    if [ -n "$IMV_GLIBC_FLOOR" ]; then
        g=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
        if [ -z "$g" ]; then
            imv_err "warning: cannot determine the C library version (getconf GNU_LIBC_VERSION); this build needs glibc $IMV_GLIBC_FLOOR or newer"
        else
            rc=0; imv_ge "${g#glibc }" "$IMV_GLIBC_FLOOR" || rc=$?
            if [ "$rc" -ne 0 ]; then
                imv_err "prerequisite not met: $g is older than the supported floor glibc $IMV_GLIBC_FLOOR. Nothing was installed."
                return 1
            fi
        fi
    fi
    return 0
}

# Schema version stored in the database header (PRAGMA user_version: 4 bytes, big-endian, at
# offset 60). Prints nothing when there is no database. Read-only; no SQLite tool needed.
imv_db_schema() {
    f="$R$IMV_DB_FILE"
    [ -f "$f" ] || return 0
    b=$(od -An -j60 -N4 -tu1 "$f" 2>/dev/null || true)
    # shellcheck disable=SC2086  # intentional split into four bytes
    set -- $b
    [ $# -eq 4 ] || { printf 'unreadable\n'; return 0; }
    printf '%s\n' $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}

# Upgrade step 1, schema guard: a database newer than this version supports refuses the
# install, so an older package never sits on a newer database. A non-empty write-ahead log means
# a job is running or was interrupted; the header may then be stale, so the step refuses too.
imv_schema_guard() {
    if [ -s "$R$IMV_DB_FILE-wal" ]; then
        imv_err "refusing to install $IMV_PKG_VERSION: $IMV_DB_FILE-wal is not empty (a job is running or was interrupted). Run 'imvscan db check' after the job ends, then retry. Nothing was changed."
        return 1
    fi
    v=$(imv_db_schema)
    [ -n "$v" ] || return 0
    if [ "$v" = unreadable ]; then
        imv_err "refusing to install $IMV_PKG_VERSION: cannot read the schema version of $IMV_DB_FILE. Run 'imvscan db check'. Nothing was changed."
        return 1
    fi
    if [ "$v" -gt "$IMV_DB_SCHEMA" ]; then
        b=
        for x in "$R$IMV_DB_FILE.v$IMV_DB_SCHEMA"-*.bak; do if [ -f "$x" ]; then b=${x#"$R"}; fi; done
        imv_err "refusing to install $IMV_PKG_VERSION: the state database schema version $v is newer than this version supports ($IMV_DB_SCHEMA). Nothing was changed. To go back to this version, first put the matching backup back as $IMV_DB_FILE (${b:-no backup of schema $IMV_DB_SCHEMA found there}), then install this version. The steps: man imvscan-db-migrate"
        return 1
    fi
    return 0
}

# Running imvscan processes of this installation (pids), by executable identity.
imv_active_pids() {
    for p in /proc/[0-9]*; do
        e=$(readlink "$p/exe" 2>/dev/null || true)
        case $e in
            "$R$IMV_BIN" | "$R$IMV_BIN (deleted)" | "$R$IMV_BIN_UPDATE" | "$R$IMV_BIN_UPDATE (deleted)") printf '%s ' "${p#/proc/}" ;;
        esac
    done
}

# Steps 2-3 for a daemonless CLI: no daemon to quiesce, but a running job, also one that the timer
# started, is never killed and never has its binary replaced underneath it.
imv_jobs_guard() {
    pids=$(imv_active_pids)
    if [ -n "$pids" ]; then
        imv_err "refusing to $1: imvscan is running (pid ${pids% }). Jobs are never killed; retry when they have finished. Nothing was changed."
        return 1
    fi
    return 0
}

# Persistent directories: created with the manifest mode when missing (root-owned, the
# scripts run as root). An existing directory is never re-moded or re-owned: a difference is
# reported for the administrator (`imvscan doctor`) and left alone.
imv_create_dirs() {
    printf '%s\n' "$IMV_CREATE_DIRS" | while read -r mode path; do
        [ -n "$path" ] || continue
        t="$R$path"
        if [ -L "$t" ] || { [ -e "$t" ] && [ ! -d "$t" ]; }; then
            imv_err "$path exists and is not a directory; left unchanged (fix it, then run 'imvscan doctor')"
            continue
        fi
        if [ ! -d "$t" ]; then
            mkdir -m "$mode" "$t"
        else
            have=$(stat -c '%a' "$t" 2>/dev/null || true)
            [ "0$have" = "$mode" ] || [ "$have" = "$mode" ] ||
                imv_err "note: $path has mode $have (manifest: $mode); left unchanged"
        fi
    done
}

# Upgrade step 6: automatic migration of an older state database. Never fails the transaction,
# and never conceals an unsuccessful migration. What is printed follows the binary's own result
# (JSON "migrated", exit 3 = refused, exit 4 = rolled back); any other outcome is reported as
# not confirmed, never as migrated or unchanged.
imv_auto_migrate() {
    v=$(imv_db_schema)
    [ -n "$v" ] || return 0
    case $v in *[!0-9]*) imv_err "warning: cannot read the schema version of $IMV_DB_FILE; run 'imvscan db check'"; return 0 ;; esac
    [ "$v" -lt "$IMV_DB_SCHEMA" ] || return 0
    if [ -n "$R" ]; then set -- "$R$IMV_BIN" --root "$R"; else set -- "$IMV_BIN"; fi
    rc=0
    out=$("$@" db migrate --if-needed --lock-timeout 30 2>&1) || rc=$?
    case "$rc:$out" in
        0:*'"migrated": true'*)
            # The JSON is for programs; its messages on stderr have the prefix of the program.
            b=$(printf '%s\n' "$out" | sed -n 's/^ *"backup": "\(.*\)",\{0,1\}$/\1/p')
            imv_say "state database migrated from schema $v to $IMV_DB_SCHEMA; backup of the previous database: ${b:-not named, see $IMV_DB_FILE.migration.json}"
            printf '%s\n' "$out" | sed -n '/^imvscan: /p' >&2
            return 0 ;;
        0:*'"migrated": false'*)
            imv_say "the state database needed no migration"
            return 0 ;;
    esac
    w="WARNING: automatic migration of the state database from schema $v to $IMV_DB_SCHEMA did not complete (exit $rc). The package is installed"
    case $rc in
        3) imv_err "$w; the migration was refused and the database is unchanged:" ;;
        4) imv_err "$w; the database keeps schema $v, unchanged:" ;;
        *) imv_err "$w; the state of the database is not confirmed (run 'imvscan db check'):" ;;
    esac
    printf '%s\n' "$out" | sed 's/^/imvscan:   /' >&2
    [ "$rc" -ne 4 ] || imv_err "the failure is recorded in $IMV_DB_FILE.migration.json"
    imv_err "state: 'imvscan report health'. Retry with 'imvscan db migrate' once the cause is fixed; the next scan also retries."
    return 0
}

# Step 7, read-only: configuration validity. Reported, never fatal, never rewritten.
imv_check_config() {
    if [ -n "$R" ]; then
        set -- "$R$IMV_BIN" --root "$R" config validate
    else
        set -- "$IMV_BIN" config validate
    fi
    rc=0
    "$@" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        imv_err "warning: the configuration could not be validated (exit $rc); run 'imvscan config validate' (nothing was changed)"
    fi
}

# Rules that are part of the package: compiled and activated when no generation is active or the
# package brings another revision. Local and offline. A failure never fails the installation; scans
# then refuse to run (exit 3) or keep the previous generation.
imv_provision_rules() {
    if [ -n "$R" ]; then
        set -- "$R$IMV_BIN" --root "$R" signatures compile --if-needed
    else
        set -- "$IMV_BIN" signatures compile --if-needed
    fi
    if out=$("$@" 2>&1); then
        case $out in *'"activated": true'*) imv_say "detection rules compiled and activated" ;; esac
        case $out in *'"own_rules_not_compiled": true'*) imv_say "/etc/imvscan/rules.d has changes that are not compiled; your own rules stay as last compiled. To use the changes: imvscan signatures compile" ;; esac
        printf '%s\n' "$out" | sed -n -e 's/^imvscan: \(warning: .*\)/\1/p' -e 's/^imvscan: notice: \(the included rules .*\)/\1/p' | while IFS= read -r line; do imv_err "$line"; done
    else
        imv_err "warning: the bundled detection rules were not activated: $(printf '%s' "$out" | tail -n 1)"
        imv_err "run 'imvscan signatures compile' to retry; the installation itself is complete"
    fi
}

# RPM upgrade from a version that shipped imvscan.toml as %config: rpm deletes the file with the old
# package, or renames it to imvscan.toml.rpmsave when it was edited. A second name for the same
# file, made before the transaction, brings it back afterwards: the same bytes, owner, mode and
# label. The name stays only after an interrupted transaction, and the next one then uses it.
# A copy gets that name only when it is complete: imv_restore_config trusts what has it.
imv_keep_config() {
    c=$R$IMV_CONFIG_FILE k=$R$IMV_CONFIG_KEEP
    if [ ! -e "$c" ] && [ ! -L "$c" ]; then return 0; fi
    rm -f -- "$k" "$k.part"
    # -P: a symbolic link stays a link. Not every file system has hard links.
    if ln -P -- "$c" "$k" 2>/dev/null; then return 0; fi
    if cp -pP -- "$c" "$k.part" && mv -- "$k.part" "$k"; then return 0; fi
    rm -f -- "$k" "$k.part"
    imv_err "refusing to upgrade: cannot keep a second name of $IMV_CONFIG_FILE in its directory. Nothing was changed."
    return 1
}
imv_restore_config() {
    c=$R$IMV_CONFIG_FILE k=$R$IMV_CONFIG_KEEP s=$R$IMV_CONFIG_FILE.rpmsave
    rm -f -- "$k.part"
    if [ ! -e "$k" ] && [ ! -L "$k" ]; then return 0; fi
    if [ -e "$c" ] || [ -L "$c" ]; then rm -f -- "$k"; return 0; fi
    if ! mv -- "$k" "$c"; then
        imv_err "WARNING: your configuration is in $IMV_CONFIG_KEEP; rename it to $IMV_CONFIG_FILE"
        return 0
    fi
    # The copy that rpm renamed is the same file. An older one with other content is left alone.
    # rpm has announced that copy ("warning: ... saved as ...rpmsave"); the message is in librpm and comes while the
    # old package is erased, so no scriptlet can prevent it: say what became of the file.
    if [ -f "$s" ] && [ "$(sha256sum < "$s")" = "$(sha256sum < "$c")" ]; then
        rm -f -- "$s"
        imv_say "your configuration $IMV_CONFIG_FILE was kept unchanged; the .rpmsave warning of rpm needs no action"
    fi
    return 0
}

# True where systemd runs and these scripts act on it. Not in a container without it, not below DPKG_ROOT.
imv_systemd() { [ -z "$R" ] && [ -d "$IMV_SYSTEMD_RUNNING" ] && command -v systemctl >/dev/null 2>&1; }

# Units that changed or are gone: systemd rereads its files. Starts and restarts nothing.
imv_reread_units() {
    imv_systemd || return 0
    systemctl daemon-reload >/dev/null 2>&1 || imv_err "warning: systemd did not reread its unit files; run 'systemctl daemon-reload'"
    return 0
}

# True when the administrator switched a timer on.
imv_timer_on() {
    for l in $IMV_TIMER_LINKS; do
        if [ -L "$R$l" ]; then return 0; fi
    done
    return 1
}

# Every timer whose unit file is no longer there: stopped, link removed. After an upgrade or a
# reinstallation the file is there and nothing happens. A job that is running is left to finish.
# "all": also when the file is still there, because dpkg deletes it after this step.
imv_drop_timers() {
    gone=0
    for l in $IMV_TIMER_LINKS; do
        u=${l##*/}
        if [ "${1:-}" != all ] && [ -e "$R$IMV_UNIT_DIR/$u" ]; then continue; fi
        gone=1
        if imv_systemd; then
            systemctl stop "$u" >/dev/null 2>&1 || true
            if systemctl is-active --quiet "$u" >/dev/null 2>&1; then
                imv_err "warning: $u is still running; stop it with 'systemctl stop $u'"
            fi
        fi
        if [ -L "$R$l" ]; then rm -f -- "$R$l"; fi
    done
    if [ "$gone" -eq 1 ] && imv_systemd; then
        # A failed last run would stay in the list of failed units.
        for u in $IMV_UNITS; do systemctl reset-failed "$u" >/dev/null 2>&1 || true; done
        imv_reread_units
    fi
    return 0
}

imv_remove_runtime() {
    for d in $IMV_RUNTIME_DIRS; do
        if [ -d "$R$d" ] && [ ! -L "$R$d" ]; then rm -rf -- "$R$d"; fi
    done
    return 0
}

# After a removal the purge helper is gone too, so the message names the directories themselves, and
# only those that are there.
imv_notice_kept() {
    kept=
    for d in $IMV_PURGE_CONFIG $IMV_PURGE_DATA; do
        if [ -d "$R$d" ]; then kept="$kept $d"; fi
    done
    if [ -z "$kept" ]; then imv_say "$1; no settings and no data are left"
    else imv_say "$1; your settings and data are kept in:$kept. To delete them for good: rm -rf$kept"; fi
    imv_say "scans that you scheduled yourself, for example with cron, are not removed: delete these entries by hand"
}

# DEB purge: dpkg has already deleted imvscan.toml if version 0.1.0 put it on record, whoever wrote the file since.
# Remove the administrator directories only when empty; operational data is never deleted here.
imv_purge_config() {
    for d in $IMV_PURGE_RMDIRS; do
        if [ -d "$R$d" ]; then rmdir -- "$R$d" 2>/dev/null || true; fi
    done
    for d in $IMV_PURGE_RMDIRS; do
        if [ -d "$R$d" ]; then imv_say "kept $d (it holds administrator files)"; fi
    done
    imv_notice_kept "purged"
}

imv_notice_installed() {
    t="nothing is started or scheduled"
    if imv_timer_on; then t="the timer for signature updates stays switched on"; fi
    imv_say "$IMV_PKG_VERSION installed: PREVIEW, experimental, not for production use; report-only; $t. Next: imvscan doctor, then imvscan scan --format human <directory>"
}

imv_test_injection() {
    if [ -n "${IMV_TEST_FAIL:-}" ] && [ "$IMV_TEST_FAIL" = "$1" ]; then
        imv_err "TEST BUILD: injected failure in $1 (this package is a lifecycle-test artifact)"
        exit 1
    fi
}

# Phases, normalised from the DEB arguments and the RPM $1 counter.
imv_main() {
    script=$1
    shift
    case $script in
        deb-preinst)
            imv_test_injection preinst
            case ${1:-} in
                install) imv_check_floors; imv_schema_guard ;;
                upgrade) imv_check_floors; imv_schema_guard; imv_jobs_guard "upgrade" ;;
                abort-upgrade) : ;;
            esac ;;
        deb-postinst)
            imv_test_injection postinst
            case ${1:-} in
                configure)
                    imv_create_dirs
                    imv_auto_migrate
                    imv_check_config
                    imv_provision_rules
                    imv_reread_units
                    imv_notice_installed ;;
                abort-upgrade | abort-remove | abort-deconfigure) : ;;
            esac ;;
        deb-prerm)
            case ${1:-} in
                remove | upgrade) imv_jobs_guard "${1}" ;;
            esac ;;
        deb-postrm)
            case ${1:-} in
                upgrade)
                    # Back to a version without the timer: only this script still knows it.
                    if dpkg --compare-versions "${2:-}" lt-nl "$IMV_TIMER_SINCE"; then imv_drop_timers all; fi ;;
                remove) imv_drop_timers; imv_remove_runtime; imv_notice_kept "removed" ;;
                purge) imv_drop_timers; imv_remove_runtime; imv_purge_config ;;
            esac ;;
        rpm-pre)
            imv_test_injection preinst
            imv_check_floors
            imv_schema_guard
            if [ "${1:-1}" -ge 2 ]; then
                imv_jobs_guard "upgrade"
                imv_keep_config
            fi
            ;;
        rpm-post)
            imv_test_injection postinst
            imv_create_dirs
            imv_check_config
            imv_notice_installed ;;
        rpm-posttrans)
            # After the whole transaction (the old package's files and scriptlets are gone): the
            # administrator's file first, because the next two steps read it.
            imv_restore_config
            imv_auto_migrate
            imv_provision_rules
            imv_reread_units ;;
        rpm-preun)
            if [ "${1:-0}" -eq 0 ]; then imv_jobs_guard "remove"; fi
            ;;
        rpm-postun)
            # Also after a change to an older version without a timer: only the package that brought it knows it.
            imv_drop_timers
            if [ "${1:-0}" -eq 0 ]; then
                imv_remove_runtime
                imv_notice_kept "removed"
            fi ;;
        *) imv_err "internal: unknown phase $script"; exit 1 ;;
    esac
    return 0
}
