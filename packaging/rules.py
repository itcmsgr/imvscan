#!/usr/bin/env python3
# =============================================================================
# iMVScan — Intelligent Malware & Virus Scanner
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Package imvscan-rules: list of the rule set, DEB, RPM input and archive around the signed list, release files
# Implements: ADR-018, ADR-048
#
# meta:type="release-tool"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="output"
#
# Assisted-by: Claude Code (Anthropic) — rule set list, package generator and negative tests
# =============================================================================
"""The free rules as a versioned set (data/rule-set) and as the package imvscan-rules.

  rules.py set VERSION [--tree DIR]     write data/rule-set/rule-set.json; VERSION is YYYYMMDD.N, at most 3 days from
                                        today. A signature of an older list is removed. The days on which the sources
                                        were checked, and withdrawn sources, come from data/rule-set/sources.toml
  rules.py check                        the list describes data/signatures, changed rules have a higher version
  rules.py show [--tree DIR]            what the owner signs: version, number of files, changes since the last rules-* tag.
                                        Refused if the date of the version is more than 3 days from today: the program
                                        accepts no set that was signed so far from it
  rules.py build --out DIR [--tree DIR] DEB, archive and RPM input around the list and its signature. Refused without
                                        a good signature. The RPM comes from packaging/rpm-build.sh DIR/rpm-input DIR
  rules.py collect IN OUT               the release files with MANIFEST.json and SHA256SUMS, from a clean commit
  rules.py check-release DIR            names, digests and signature; every package holds exactly the signed set
  rules.py check-signed DIR             after publication: the same, SHA256SUMS.asc is there, and the tag is signed
  rules.py self-test                    each fault is refused (needs gpg and dpkg-deb; throwaway keys)

--tree: another tree with data/signatures, data/rule-set and data/release-key (tests with a throwaway key).
Python 3.11+, standard library, gpg. Deterministic: SOURCE_DATE_EPOCH, sorted. Only the checks of a version use the clock.
Exit: 0 correct, 1 refused, 2 usage or could not run.
"""
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import confidential  # noqa: E402
import pkgtool  # noqa: E402
import signature  # noqa: E402
from signature import Refused, read  # noqa: E402

NAME = "imvscan-rules"
SCHEMA = "imvscan-rule-set-1"
MIN_PROGRAM = "0.3.0"  # first program that checks signed rule sets
MAX_DAYS_APART = 3  # as in src/ruleset/mod.rs
VALID_DAYS = 90  # how long a check of a source counts as recent; chosen, not measured
SOURCES = "sources.toml"  # next to the list
LIST, SIG, KEY = "rule-set.json", "rule-set.json.asc", "release-key.asc"
SETDIR = "data/rule-set"
SHARE = "usr/share/imvscan-rules"
DOC = "usr/share/doc/imvscan-rules"
SUMMARY = "Newer free detection rules for iMVScan - PREVIEW, experimental"
DESCRIPTION = """PREVIEW VERSION, experimental - not for production use.
Selections of free YARA rules (signature-base, ReversingLabs, Stratosphere,
ESET and bartblaze), each under its own licence. The package imvscan has its own
copy of these rules; the newer of the two sets is used, never a mix.
The list of the files is signed. imvscan checks the signature and every file
before it uses the set. Removing this package brings back the rules of imvscan."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def content(path):
    with open(path, "rb") as fh:
        return fh.read()


def version_key(v):
    """(date, counter), or Refused."""
    m = re.fullmatch(r"([1-9]\d{7})\.([1-9]\d{0,3})", str(v))
    try:
        datetime.datetime.strptime(m.group(1), "%Y%m%d")
    except (AttributeError, ValueError):
        raise Refused(f"{v!r} is not a version YYYYMMDD.N") from None
    return int(m.group(1)), int(m.group(2))


def near(version, day, what):
    """The date of the version is at most MAX_DAYS_APART days from `day`: a signature with another date is refused by the
    program, and a set from a far future would be newer than every later one."""
    date = datetime.datetime.strptime(str(version_key(version)[0]), "%Y%m%d").date()
    if abs((date - day).days) > MAX_DAYS_APART:
        raise Refused(f"the date of version {version} and {what}, {day}, are more than {MAX_DAYS_APART} days apart")


def today():
    return datetime.datetime.now(datetime.timezone.utc).date()


def verify_list(tree, path, sig):
    with signature.KeyRing(tree) as k:
        sub, day = k.verify_dated(path, sig)
    near(json.loads(read(path))["version"], datetime.date.fromisoformat(day), "the day of the signature")
    return sub


# --- the list -----------------------------------------------------------------------------------
def rule_files(tree):
    """Path in the set -> content, for every file below data/signatures."""
    out, base = {}, os.path.join(tree, "data/signatures")
    for dp, dns, fns in os.walk(base):
        dns.sort()
        for f in fns:
            p = os.path.join(dp, f)
            if os.path.islink(p):
                raise Refused(f"{os.path.relpath(p, tree)} is a link")
            out["signatures/" + os.path.relpath(p, base)] = content(p)
    if not out:
        raise Refused("no rules in data/signatures")
    return dict(sorted(out.items()))


def rules_of(lst, source):
    """What a scan uses of one source: its files without the texts about them."""
    top = f"signatures/{source}/"
    return [(f["path"], f["sha256"]) for f in lst["files"] if f["path"].startswith(top) and f["path"][len(top):] not in ("bundle.toml", "LICENSE")]


def as_day(v, what):
    try:
        return datetime.date.fromisoformat(str(v))
    except ValueError:
        raise Refused(f"{SETDIR}/{SOURCES}: {what} is not a day YYYY-MM-DD") from None


def source_entries(tree, version, files, old):
    """The entry of each source. old: the list before this one, or None; it says since when a content is in the set."""
    known = tomllib.loads(read(os.path.join(tree, SETDIR, SOURCES)))
    have, out = sorted({f["path"].split("/")[1] for f in files}), []
    before = {s["id"]: s for s in (old or {}).get("sources", [])}
    for i in sorted(set(have) | set(known)):
        k = known.get(i)
        if k is None or not set(k) <= {"checked", "withdrawn"}:
            raise Refused(f"{SETDIR}/{SOURCES}: {i} needs 'checked', and 'withdrawn' if it is not used any more")
        checked = as_day(k.get("checked"), f"checked of {i}")
        if checked > today():
            raise Refused(f"{SETDIR}/{SOURCES}: {i} was checked in the future")
        days = {"checked_at": str(checked), "valid_until": str(checked + datetime.timedelta(days=VALID_DAYS))}
        if "withdrawn" in k:
            if i in have:
                raise Refused(f"{i} is withdrawn, but data/signatures/{i} is there")
            if i not in before:
                raise Refused(f"{i} is withdrawn, but the list before has no entry of it")
            if not str(k["withdrawn"]).strip():
                raise Refused(f"{SETDIR}/{SOURCES}: withdrawn of {i} names no reason")
            out.append({**before[i], "rules": 0, **days, "withdrawn": k["withdrawn"]})
            continue
        if i not in have:
            raise Refused(f"{SETDIR}/{SOURCES} names {i}, but there is no data/signatures/{i}")
        b = tomllib.loads(read(os.path.join(tree, "data/signatures", i, "bundle.toml")))
        since = version
        if old and rules_of(old, i) == rules_of({"files": files}, i):
            since = before[i]["since"] if i in before else old["version"]
        out.append({"id": i, "revision": b["revision"], "revision_date": b["revision_date"][:10], "licence": b["licence"],
                    "rules": b["rule_count"], "since": since, **days})
    return out


def make_list(tree, version, old=None):
    """old: the list before this one; without it, the list that is there."""
    version_key(version)
    files = [{"path": p, "size": len(d), "sha256": digest(d)} for p, d in rule_files(tree).items()]
    if old is None and os.path.exists(os.path.join(tree, SETDIR, LIST)):
        old = current(tree)
    return json.dumps({"schema": SCHEMA, "version": version, "min_program": MIN_PROGRAM,
                       "sources": source_entries(tree, version, files, old), "files": files}, indent=1) + "\n"


def current(tree):
    return json.loads(read(os.path.join(tree, SETDIR, LIST)))


def write_set(tree, version):
    near(version, today(), "today")
    d = os.path.join(tree, SETDIR)
    os.makedirs(d, exist_ok=True)
    text, path, sig = make_list(tree, version), os.path.join(d, LIST), os.path.join(d, SIG)
    if os.path.exists(path):
        if read(path) == text:
            return "unchanged"
        old = json.loads(read(path))
        if version_key(version) <= version_key(old["version"]):
            raise Refused(f"version {version} is not higher than {old['version']}")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    if os.path.exists(sig):
        os.remove(sig)
        return "written; the old signature is removed"
    return "written"


def growth_problems(new, olds):
    """The rule for one step in the history: another content needs a higher version, and no version goes back."""
    out = []
    for old in olds:
        a, b = version_key(old["version"]), version_key(new["version"])
        if b < a:
            out.append(f"version {new['version']} is lower than {old['version']}")
        elif b == a and (new["files"] != old["files"] or new.get("sources") != old.get("sources")):
            out.append(f"the rules changed, but the version is still {new['version']}: run packaging/rules.py set VERSION")
        now = {s["id"]: s for s in new.get("sources", [])}
        for s in old.get("sources", []):
            i = s["id"]
            if i not in now:
                out.append(f"{i} is gone without a word: record it as withdrawn in {SETDIR}/{SOURCES}")
            elif "withdrawn" not in now[i] and b > a:
                want = s["since"] if rules_of(new, i) == rules_of(old, i) and "withdrawn" not in s else new["version"]
                if now[i]["since"] != want:
                    out.append(f"{i} says that its content came with {now[i]['since']}; it was {want}")
    return out


def git(tree, *args):
    return subprocess.run(["git", "-C", tree, *args], check=True, capture_output=True, text=True).stdout


def at(tree, commit):
    r = subprocess.run(["git", "-C", tree, "show", f"{commit}:{SETDIR}/{LIST}"], capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 else None


def check_set(tree):
    """Problems of the list against the rules and against the history of the repository."""
    try:
        have = read(os.path.join(tree, SETDIR, LIST))
        now = json.loads(have)
        if have != make_list(tree, now["version"]):
            return [f"{SETDIR}/{LIST} does not describe data/signatures: run packaging/rules.py set VERSION"]
    except FileNotFoundError:
        return [f"{SETDIR}/{LIST} is missing"]
    bad = growth_problems(now, [x for x in [at(tree, "HEAD")] if x])
    # Signed or not: the program compares the version of its own rules with every later set.
    if version_key(now["version"])[0] > int((today() + datetime.timedelta(MAX_DAYS_APART)).strftime("%Y%m%d")):
        bad.append(f"version {now['version']} is from the future")
    if git(tree, "rev-parse", "--is-shallow-repository").strip() == "true":
        print("rules: history NOT CHECKED: this is a shallow clone")
        return bad
    for line in git(tree, "log", "--full-history", "--format=%H %P", "--", f"{SETDIR}/{LIST}").splitlines():
        commit, *parents = line.split()
        new = at(tree, commit)
        if new:
            bad += [f"{commit[:12]}: {x}" for x in growth_problems(new, [o for o in (at(tree, p) for p in parents) if o])]
    if os.path.exists(os.path.join(tree, SETDIR, SIG)):
        try:
            verify_set(tree)
        except Refused as e:
            bad.append(f"{SETDIR}/{SIG}: {e}")
    return bad


def verify_set(tree):
    return verify_list(tree, os.path.join(tree, SETDIR, LIST), os.path.join(tree, SETDIR, SIG))


def show(tree):
    s = current(tree)
    if read(os.path.join(tree, SETDIR, LIST)) != make_list(tree, s["version"]):
        raise Refused(f"{SETDIR}/{LIST} does not describe data/signatures")
    near(s["version"], today(), "today")
    tags = git(tree, "tag", "--list", "rules-*", "--sort=-v:refname").split()
    old = at(tree, tags[0]) if tags else None
    print(f"Rule set       {s['version']}")
    print(f"SHA-256        {digest(content(os.path.join(tree, SETDIR, LIST)))}")
    print(f"Files          {len(s['files'])} from {len({f['path'].split('/')[1] for f in s['files']})} sources")
    for x in s["sources"]:
        print(f"  {x['id']:20} " + (f"WITHDRAWN: {x['withdrawn']}" if "withdrawn" in x else
                                    f"{x['rules']} rules of {x['revision_date']}, checked {x['checked_at']}, in the set since {x['since']}"))
    if old is None:
        print("Changes        no earlier release of the rules")
        return
    a, b = ({f["path"]: f["sha256"] for f in x["files"]} for x in (old, s))
    print(f"Changes since  {old['version']}")
    for word, names in (("new", b.keys() - a.keys()), ("removed", a.keys() - b.keys()), ("changed", {p for p in a.keys() & b.keys() if a[p] != b[p]})):
        print(f"  {word:8} {len(names)}")
        for n in sorted(names):
            print(f"           {n}")


# --- packages -----------------------------------------------------------------------------------
@contextlib.contextmanager
def tree_of_pkgtool(tree):
    """The licence functions of pkgtool read the rules of this tree."""
    old, pkgtool.REPO = pkgtool.REPO, tree
    try:
        yield
    finally:
        pkgtool.REPO = old


def licences(tree):
    """(copyright file of the DEB, licence expression of the RPM), from the records beside the rules."""
    names = sorted({p.split("/")[1] for p in rule_files(tree)})
    m = {"target": {"deb": {}}, "path": [{"path": f"/{SHARE}/signatures/{n}", "source": f"{pkgtool.SIGNATURES}{n}/*", "targets": ["deb"]} for n in names]}
    own = "2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>"
    with tree_of_pkgtool(tree):
        for n in names:
            if not os.path.isfile(os.path.join(REPO, "data/feeds", n + ".toml")):
                raise Refused(f"{n}: the program has no provider definition for this source")
            os.makedirs(os.path.join(tree, "data/feeds"), exist_ok=True)
            here = os.path.join(tree, "data/feeds", n + ".toml")
            if not os.path.exists(here):
                shutil.copyfile(os.path.join(REPO, "data/feeds", n + ".toml"), here)
        text = ("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
                "Upstream-Name: imvscan-rules\nSource: https://github.com/itcmsgr/imvscan\n\n"
                f"Files: *\nCopyright: {own}\nLicense: MPL-2.0\n\n"
                f"{pkgtool.deb_rules_copyright(m)}Copyright: {own}\nLicense: MPL-2.0\n\n"
                "License: MPL-2.0\n The full text is on https://www.mozilla.org/MPL/2.0/ and, on Debian systems, in\n /usr/share/common-licenses/MPL-2.0.\n")
        rules = {x for s in pkgtool.rule_sources(m, "deb") for x in [s["licence"], *(f[1] for f in s["files"])]}
        expression = " AND ".join(["MPL-2.0", *sorted(rules)])
        bad = pkgtool.licence_problems(m, "deb", text, expression)
    if bad:
        raise Refused("; ".join(bad))
    return text, expression


# The program decides which set is used. A failure never fails the package operation: the rules that
# are active stay active.
SCRIPT = r"""#!/bin/sh
# Generated by packaging/rules.py; do not edit.
imv_rules() {
    bin=${DPKG_ROOT:-}/usr/bin/imvscan
    [ -x "$bin" ] || return 0
    unset IMVSCAN_ROOT
    if [ -n "${DPKG_ROOT:-}" ]; then set -- "$bin" --root "$DPKG_ROOT"; else set -- "$bin"; fi
    if out=$("$@" signatures compile --if-needed 2>&1); then
        case $out in *'"activated": true'*) echo "imvscan-rules: detection rules compiled and activated" ;; esac
        printf '%s\n' "$out" | sed -n -e 's/^imvscan: warning: /imvscan-rules: warning: /p' -e 's/^imvscan: notice: /imvscan-rules: /p' >&2
    else
        echo "imvscan-rules: warning: the rules were not changed: $(printf '%s' "$out" | tail -n 1)" >&2
        echo "imvscan-rules: the active rules stay active; see 'imvscan signatures status'" >&2
    fi
    return 0
}
imv_removed() {
    [ -x "${DPKG_ROOT:-}/usr/bin/imvscan" ] || return 0
    imv_rules
    echo "imvscan-rules: rules that are in use stay in use. To go back to the rules of the program: imvscan signatures compile"
}
"""
DEB_SCRIPTS = {"postinst": SCRIPT + 'if [ "${1:-}" = configure ]; then imv_rules; fi\nexit 0\n',
               "postrm": SCRIPT + 'if [ "${1:-}" = remove ]; then imv_removed; fi\nexit 0\n'}
RPM_SCRIPTS = {"posttrans": SCRIPT + "imv_rules\nexit 0\n", "postun": SCRIPT + 'if [ "${1:-0}" -eq 0 ]; then imv_removed; fi\nexit 0\n'}


def payload(tree, target, epoch):
    """Path in the package -> content."""
    text, _ = licences(tree)
    out = {f"{SHARE}/{p}": d for p, d in rule_files(tree).items()}
    out[f"{SHARE}/{LIST}"] = content(os.path.join(tree, SETDIR, LIST))
    out[f"{SHARE}/{SIG}"] = content(os.path.join(tree, SETDIR, SIG))
    out[f"{SHARE}/{KEY}"] = content(os.path.join(tree, "data/release-key/release-key.asc"))
    out[f"usr/share/licenses/{NAME}/copyright" if target == "rpm" else f"{DOC}/copyright"] = text.encode()
    if target == "deb":
        import email.utils
        date = email.utils.formatdate(epoch, usegmt=True).replace("GMT", "+0000")
        v = current(tree)["version"]
        log = f"{NAME} ({v}) unstable; urgency=medium\n\n  * Rule set {v}.\n\n -- Antonios Voulvoulis / ITCMS <contact@itcms.gr>  {date}\n"
        out[f"{DOC}/changelog.gz"] = pkgtool.gz(log.encode())
    return out


def lay_out(root, files, epoch):
    for p, d in files.items():
        dst = os.path.join(root, p)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(d)
    for dp, dns, fns in os.walk(root):
        for n in dns:
            # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(os.path.join(dp, n), 0o755)
        for n in fns:
            os.chmod(os.path.join(dp, n), 0o644)
    # The package root becomes /, which is 0755.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(root, 0o755)
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            os.utime(os.path.join(dp, n), (epoch, epoch))
    os.utime(root, (epoch, epoch))


def tar_of(root, top, epoch):
    """ustar with sorted names and root owners; the program reads exactly this format."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for dp, dns, fns in os.walk(root):
            dns.sort()
            for p in [dp, *(os.path.join(dp, f) for f in sorted(fns))]:
                rel = os.path.relpath(p, root)
                info = tarfile.TarInfo(top if rel == "." else f"{top}/{rel}")
                info.mtime, info.uname, info.gname = epoch, "root", "root"
                if os.path.isdir(p):
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(info)
                else:
                    d = content(p)
                    info.size, info.mode = len(d), 0o644
                    tar.addfile(info, io.BytesIO(d))
    return buf.getvalue()


def spec(tree, version, files):
    _, licence = licences(tree)
    dirs = sorted({d for p in files for d in parents(p) if NAME in d.split("/")})
    rows = [f"%dir %attr(0755,root,root) /{d}" for d in dirs]
    rows += [("%license " if "/licenses/" in p else "") + f"%attr(0644,root,root) /{p}" for p in sorted(files)]
    return f"""# Generated by packaging/rules.py; do not edit.
%global __os_install_post %{{nil}}
%global _binary_payload w9.gzdio
%global source_date_epoch_from_changelog 0
%global use_source_date_epoch_as_buildtime 1
%global clamp_mtime_to_source_date_epoch 1
%global _buildhost reproducible

Name:           {NAME}
Version:        {version}
Release:        1
Summary:        {SUMMARY}
License:        {licence}
URL:            https://github.com/itcmsgr/imvscan
Vendor:         ITCMS
Group:          Applications/System
BuildArch:      noarch
AutoReqProv:    no
Requires:       imvscan >= {MIN_PROGRAM}~
Requires:       /bin/sh coreutils
Requires(posttrans): /bin/sh coreutils
Requires(postun): /bin/sh coreutils

%description
{DESCRIPTION}

%prep
%build

%install
rm -rf %{{buildroot}}
mkdir -p %{{buildroot}}
cp -a %{{stage_root}}/. %{{buildroot}}/

%posttrans
{RPM_SCRIPTS['posttrans'].replace('%', '%%')}
%postun
{RPM_SCRIPTS['postun'].replace('%', '%%')}
%files
{chr(10).join(rows)}
"""


def parents(p):
    while "/" in p:
        p = p.rsplit("/", 1)[0]
        yield p


def build_deb(root, version, out, epoch):
    size = sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fns in os.walk(root) for f in fns)
    sums = sorted((os.path.relpath(os.path.join(dp, f), root), os.path.join(dp, f)) for dp, _, fns in os.walk(root) for f in fns)
    md5 = "".join(f"{hashlib.md5(content(p), usedforsecurity=False).hexdigest()}  {n}\n" for n, p in sums)
    long = "".join(f" {line}\n" for line in DESCRIPTION.split("\n"))
    control = (f"Package: {NAME}\nVersion: {version}\nArchitecture: all\nMaintainer: Antonios Voulvoulis / ITCMS <contact@itcms.gr>\n"
               f"Installed-Size: {(size + 1023) // 1024}\nDepends: imvscan (>= {MIN_PROGRAM}~)\nSection: admin\nPriority: optional\n"
               f"Homepage: https://github.com/itcmsgr/imvscan\nDescription: {SUMMARY}\n{long}")
    ctl = os.path.join(root, "DEBIAN")
    os.mkdir(ctl)
    for name, text in {"control": control, "md5sums": md5, **DEB_SCRIPTS}.items():
        p = os.path.join(ctl, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        # Maintainer scripts must be executable.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(p, 0o755 if name in DEB_SCRIPTS else 0o644)
        os.utime(p, (epoch, epoch))
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(ctl, 0o755)
    os.utime(ctl, (epoch, epoch))
    os.utime(root, (epoch, epoch))
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "-z9", "--build", root, out], check=True, stdout=subprocess.DEVNULL)


def names(version):
    return [f"{NAME}_{version}_all.deb", f"{NAME}-{version}-1.noarch.rpm", f"{NAME}-{version}.tar.gz"]


def build(tree, out):
    epoch = os.environ.get("SOURCE_DATE_EPOCH") or git(tree, "log", "-1", "--format=%ct").strip()
    epoch = int(epoch)
    s = current(tree)
    if read(os.path.join(tree, SETDIR, LIST)) != make_list(tree, s["version"]):
        raise Refused(f"{SETDIR}/{LIST} does not describe data/signatures")
    by = verify_set(tree)
    v = s["version"]
    os.makedirs(out, exist_ok=True)
    deb, _, archive = (os.path.join(out, n) for n in names(v))
    with tempfile.TemporaryDirectory(prefix="imvscan-rules.") as tmp:
        root = os.path.join(tmp, "deb")
        lay_out(root, payload(tree, "deb", epoch), epoch)
        build_deb(root, v, deb, epoch)
        root = os.path.join(tmp, "portable")
        lay_out(root, payload(tree, "portable", epoch), epoch)
        with open(archive, "wb") as fh:
            fh.write(pkgtool.gz(tar_of(root, f"{NAME}-{v}", epoch)))
        # Input of packaging/rpm-build.sh, as for the program.
        files, root, rin = payload(tree, "rpm", epoch), os.path.join(tmp, "rpm"), os.path.join(out, "rpm-input")
        lay_out(root, files, epoch)
        shutil.rmtree(rin, ignore_errors=True)
        os.mkdir(rin)
        for name, d in (("stage.tar", tar_of(root, "root", epoch)), ("imvscan.spec", spec(tree, v, files).encode()),
                        ("VERSION", f"{v}\n".encode()), ("SOURCE_DATE_EPOCH", f"{epoch}\n".encode())):
            with open(os.path.join(rin, name), "wb") as fh:
                fh.write(d)
    print(f"rules: {NAME} {v} in {out}, set signed by {by}; the RPM needs packaging/rpm-build.sh")


# --- release files ------------------------------------------------------------------------------
def set_in(path):
    """The files of the set inside a package, by path in the set."""
    out = {}
    for name, d in confidential.leaves(os.path.basename(path), content(path)):
        at_ = name.find(SHARE + "/")
        if at_ >= 0:
            out[name[at_ + len(SHARE) + 1:]] = d
    return out


def check_release(d, tree=REPO):
    m = json.loads(read(os.path.join(d, "MANIFEST.json")))
    v = m["version"]
    version_key(v)
    want = {*names(v), "MANIFEST.json", "SHA256SUMS"}
    have = set(os.listdir(d)) - {"SHA256SUMS.asc"}
    if have != want or m["product"] != NAME or m["tag"] != f"rules-{v}" or not re.fullmatch(r"[0-9a-f]{40}", m["commit"]):
        raise Refused(f"not the files of a release of {NAME}: {sorted(have ^ want)}")
    rows = [re.fullmatch(r"([0-9a-f]{64})  ([^/\s]+)", x) for x in read(os.path.join(d, "SHA256SUMS")).split("\n")[:-1]]
    if not all(rows) or len(rows) != len(want) - 1:
        raise Refused("SHA256SUMS: a line is not correct")
    listed = {r[2]: r[1] for r in rows}
    real = {n: digest(content(os.path.join(d, n))) for n in want - {"SHA256SUMS"}}
    if listed != real:
        raise Refused(f"SHA256SUMS does not match: {sorted(n for n in listed.keys() | real.keys() if listed.get(n) != real.get(n))}")
    if m["artifacts"] != [{"name": n, "size": os.path.getsize(os.path.join(d, n)), "sha256": real[n]} for n in names(v)]:
        raise Refused("MANIFEST.json does not describe these files")
    sets = [set_in(os.path.join(d, n)) for n in names(v)]
    if not sets[0] or any(s != sets[0] for s in sets[1:]):
        raise Refused("the packages do not hold the same rule set")
    with tempfile.TemporaryDirectory(prefix="imvscan-rules.") as tmp:
        for n in (LIST, SIG):
            with open(os.path.join(tmp, n), "wb") as fh:
                fh.write(sets[0].pop(n, b""))
        verify_list(tree, os.path.join(tmp, LIST), os.path.join(tmp, SIG))
        s = json.loads(read(os.path.join(tmp, LIST)))
    if sets[0].pop(KEY, None) != content(os.path.join(tree, "data/release-key/release-key.asc")):
        raise Refused(f"{KEY} in the packages is not the one of the repository")
    if s["version"] != v or {f["path"]: f["sha256"] for f in s["files"]} != {p: digest(x) for p, x in sets[0].items()}:
        raise Refused("the packages do not hold the signed files")
    if os.path.exists(os.path.join(d, "SHA256SUMS.asc")):
        signature.verify(tree, os.path.join(d, "SHA256SUMS"), os.path.join(d, "SHA256SUMS.asc"))
    return m


def collect(source, out, tree=REPO):
    if git(tree, "status", "--porcelain").strip():
        raise Refused("the working tree is not clean")
    v, commit = current(tree)["version"], git(tree, "rev-parse", "HEAD").strip()
    for n in names(v):
        if not os.path.isfile(os.path.join(source, n)):
            raise Refused(f"{n} is missing")
    os.makedirs(out)  # an existing directory is refused
    for n in names(v):
        shutil.copyfile(os.path.join(source, n), os.path.join(out, n))
    record = [{"name": n, "size": os.path.getsize(os.path.join(out, n)), "sha256": digest(content(os.path.join(out, n)))} for n in names(v)]
    m = {"product": NAME, "version": v, "tag": f"rules-{v}", "stage": "preview", "commit": commit,
         "git_tree": git(tree, "rev-parse", "HEAD^{tree}").strip(), "artifacts": record}
    with open(os.path.join(out, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(m, indent=2) + "\n")
    with open(os.path.join(out, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        for n in sorted([*names(v), "MANIFEST.json"]):
            fh.write(f"{digest(content(os.path.join(out, n)))}  {n}\n")
    return check_release(out, tree)


# --- self-test ----------------------------------------------------------------------------------
def fake_rpm(files):
    """A file that the archive reader takes for an RPM: rpmbuild is not on every host."""
    def head(n):
        return b"\x8e\xad\xe8\x01" + bytes(4) + (0).to_bytes(4, "big") + n.to_bytes(4, "big") + bytes(n)
    out = b""
    entries = [*(("./" + p, 0o040755, b"") for p in sorted({p for n in files for p in parents(n)})),
               *(("./" + p, 0o100644, d) for p, d in files.items()), ("TRAILER!!!", 0, b"")]
    for name, mode, d in entries:
        raw = name.encode() + b"\0"
        h = b"070701" + b"".join(b"%08x" % x for x in (1, mode, 0, 0, 1, 0, len(d), 0, 0, 0, 0, len(raw), 0)) + raw
        out += h + bytes(-len(h) % 4) + d + bytes(-len(d) % 4)
    return b"\xed\xab\xee\xdb" + bytes(92) + head(0) + head(0) + pkgtool.gz(out)


def self_test():
    failed = done = 0

    def case(name, fn, why=None):
        nonlocal failed, done
        done += 1
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            got = None
        except (Refused, pkgtool.ManifestError) as e:
            got = str(e)
        if (got is None) != (why is None) or (why and why not in got):
            failed += 1
            print(f"rules self-test: FAIL, {name}: {got}")

    os.environ["SOURCE_DATE_EPOCH"] = "1800000000"

    def date(days):
        return (today() + datetime.timedelta(days)).strftime("%Y%m%d")
    day, before = date(0), date(-1)
    with tempfile.TemporaryDirectory(prefix="imvscan-rules-test.") as tmp:
        keys = [signature.TestKey(tmp, "a"), signature.TestKey(tmp, "b")]
        try:
            tree = os.path.join(tmp, "tree")
            for d in ("data/signatures", "data/feeds"):
                shutil.copytree(os.path.join(REPO, d), os.path.join(tree, d))
            os.makedirs(os.path.join(tree, SETDIR))
            noted = os.path.join(tree, SETDIR, SOURCES)
            shutil.copyfile(os.path.join(REPO, SETDIR, SOURCES), noted)
            keys[0].install(tree)
            env = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")
            git(tree, "init", "-q")

            def commit():
                git(tree, "add", "-A")
                git(tree, *env, "commit", "-q", "--allow-empty", "-m", "x")

            def check():
                bad = check_set(tree)
                if bad:
                    raise Refused("; ".join(bad))
            rule = os.path.join(tree, "data/signatures/bartblaze-yara/Webshell_in_image.yar")
            lst = os.path.join(tree, SETDIR, LIST)
            sig = os.path.join(tree, SETDIR, SIG)

            def edit():
                with open(rule, "a", encoding="utf-8") as fh:
                    fh.write("// changed\n")
            for v in ("2027115.1", "20270230.1", "20270115", "20270115.0", "20270115.01", "x"):
                case(f"version {v}", lambda v=v: write_set(tree, v), "is not a version")
            for v in ("99991231.1", f"{date(-5)}.1", f"{date(5)}.1"):
                case(f"set {v}", lambda v=v: write_set(tree, v), "days apart")
            commit()
            case("no list", check, "is missing")
            write_set(tree, f"{day}.1")
            case("good list", check)
            commit()
            edit()
            case("rules changed, list old", check, "does not describe")
            case("same version for other rules", lambda: write_set(tree, f"{day}.1"), "not higher")

            def by_hand(version):
                text = make_list(tree, version)
                with open(lst, "w", encoding="utf-8") as fh:
                    fh.write(text)
            by_hand(f"{day}.1")
            case("list changed by hand, version not", check, f"still {day}.1")
            commit()
            case("the same, already committed", check, f"still {day}.1")
            git(tree, "reset", "-q", "--hard", "HEAD~1")
            edit()
            write_set(tree, f"{day}.2")
            case("higher version", check)
            commit()

            def since(source):
                return next(s["since"] for s in current(tree)["sources"] if s["id"] == source)
            done += 1
            if (since("bartblaze-yara"), since("signature-base")) != (f"{day}.2", f"{day}.1"):
                failed += 1
                print("rules self-test: FAIL, only the changed source has content of the new version")

            def note(change):
                """Another record of the sources, and a list made from it. The tree is put back afterwards."""
                def run():
                    text = read(noted)
                    try:
                        with open(noted, "w", encoding="utf-8") as fh:
                            fh.write(change(text))
                        write_set(tree, f"{day}.3")
                        check()
                    finally:
                        git(tree, "checkout", "-q", "--", ".")
                return run

            def without(text, more=""):
                shutil.rmtree(os.path.join(tree, "data/signatures/bartblaze-yara"))
                return text.split("[bartblaze-yara]")[0] + more + "\n[" + text.split("[bartblaze-yara]")[1].split("[", 1)[1]
            gone = f'[bartblaze-yara]\nchecked = "{today()}"\nwithdrawn = '
            case("source without a day of its check", note(lambda t: t.replace("checked", "# checked", 1)), "not a day")
            case("source that was checked in the future", note(lambda t: re.sub('checked = "[^"]*"', 'checked = "2999-01-01"', t, count=1)), "in the future")
            case("source that has no files", note(lambda t: t + '[other]\nchecked = "2026-12-26"\n'), "no data/signatures/other")
            case("source without a record", note(lambda t: t.replace("[bartblaze-yara]", "[other]")), "needs 'checked'")
            case("withdrawn, but the files are there", note(lambda t: t.replace("[bartblaze-yara]\n", '[bartblaze-yara]\nwithdrawn = "x"\n')), "is there")
            case("withdrawn without a reason", note(lambda t: without(t, gone + '" "\n')), "no reason")
            case("withdrawn", note(lambda t: without(t, gone + '"The source has ended"\n')))
            case("source that is gone without a word", note(without), "gone without a word")
            case("day of the check changed", note(lambda t: re.sub('checked = "[^"]*"', 'checked = "2026-01-01"', t, count=1)))

            def lie():
                write_set(tree, f"{day}.3")
                text = read(lst).replace(f'"since": "{day}.1"', f'"since": "{day}.2"', 1)
                try:
                    bad = growth_problems(json.loads(text), [at(tree, "HEAD")])
                    if bad:
                        raise Refused("; ".join(bad))
                finally:
                    git(tree, "checkout", "-q", "--", ".")
            case("wrong word about the age of a content", lie, "came with")
            by_hand(f"{before}.9")
            case("version goes back", check, "is lower")
            git(tree, "checkout", "-q", "--", ".")

            out = os.path.join(tmp, "out")
            case("build without a signature", lambda: build(tree, out), "is missing")
            keys[1].sign(lst)
            case("build with the signature of another key", lambda: build(tree, out), "another key")
            case("check with the signature of another key", check, "another key")
            keys[0].sign(lst)
            case("check with a good signature", check)

            def dated(version):
                """The same rules with a version that was written by hand, signed today."""
                by_hand(version)
                keys[0].sign(lst)
            for v in ("99991231.1", f"{date(-5)}.1"):
                dated(v)
                case(f"signed today, version {v}", lambda: verify_set(tree), "the day of the signature")
                case(f"before the signature, version {v}", lambda: show(tree), "today")
            case("check, version from an old day", check, "the day of the signature")
            dated("99991231.1")
            os.remove(sig)
            case("check, not signed, version from the future", check, "from the future")
            dated(f"{date(-2)}.1")
            case("signed two days after the date of the version", lambda: verify_set(tree))
            dated(f"{day}.2")
            case("build", lambda: build(tree, out))
            first = {n: content(os.path.join(out, n)) for n in names(f"{day}.2") if not n.endswith(".rpm")}
            case("build again", lambda: build(tree, out))
            done += 1
            if any(content(os.path.join(out, n)) != d for n, d in first.items()):
                failed += 1
                print("rules self-test: FAIL, two builds differ")
            edit()
            case("build after a change of a rule", lambda: build(tree, out), "does not describe")
            git(tree, "checkout", "-q", "--", "data/signatures")
            commit()

            rpm = os.path.join(out, names(f"{day}.2")[1])

            def put_rpm(change=lambda f: None):
                files = payload(tree, "rpm", 1)
                change(files)
                with open(rpm, "wb") as fh:
                    fh.write(fake_rpm(files))
            rel = os.path.join(tmp, "rel")

            def collected():
                shutil.rmtree(rel, ignore_errors=True)
                collect(out, rel, tree)

            def again(change):
                def run():
                    collected()
                    change()
                    check_release(rel, tree)
                return run

            def write(name, d):
                with open(os.path.join(rel, name), "wb") as fh:
                    fh.write(d)
            case("no RPM", collected, "is missing")
            put_rpm()
            case("release files", collected)
            case("signed release files", again(lambda: keys[0].sign(os.path.join(rel, "SHA256SUMS"))))
            case("release files signed by another key", again(lambda: keys[1].sign(os.path.join(rel, "SHA256SUMS"))), "another key")
            case("a file too many", again(lambda: write("x", b"")), "not the files of a release")
            case("changed package", again(lambda: write(names(f"{day}.2")[2], b"x")), "does not match")
            first_rule = f"{SHARE}/signatures/bartblaze-yara/LICENSE"
            put_rpm(lambda f: f.update({first_rule: b"x"}))
            case("an RPM with other rules", collected, "do not hold the same")
            put_rpm(lambda f: f.pop(first_rule))
            case("an RPM without a rule file", collected, "do not hold the same")
            put_rpm()
            edit()
            case("not a clean tree", collected, "not clean")
            git(tree, "checkout", "-q", "--", ".")
            os.remove(os.path.join(tree, "data/signatures/bartblaze-yara/LICENSE"))
            case("source without a licence text", lambda: licences(tree), "no complete licence record")
            git(tree, "checkout", "-q", "--", ".")
            os.makedirs(os.path.join(tree, "data/signatures/unknown-source"))
            with open(os.path.join(tree, "data/signatures/unknown-source/a.yar"), "w", encoding="utf-8") as fh:
                fh.write("x")
            case("source that the program does not know", lambda: licences(tree), "no provider definition")
            for scripts in (DEB_SCRIPTS, RPM_SCRIPTS):
                for n, text in scripts.items():
                    case(f"syntax of {n}", lambda text=text: subprocess.run(["sh", "-n"], input=text, text=True, check=True))
                    case(f"internal reference in {n}", lambda text=text: None if not pkgtool.internal_refs(text) else 1 / 0)
        finally:
            for k in keys:
                k.close()
    print(f"rules self-test: {'OK' if not failed else 'FAIL'} ({done} cases)")
    return 1 if failed else 0


def main(argv):
    cmd, rest = (argv[0] if argv else ""), argv[1:]
    o = {}
    while len(rest) >= 2 and rest[-2] in ("--tree", "--out") and rest[-2] not in o:
        o[rest[-2]] = os.path.abspath(rest[-1])
        rest = rest[:-2]
    tree = o.get("--tree", REPO)
    try:
        if cmd == "self-test" and not rest and not o:
            return self_test()
        if cmd == "set" and len(rest) == 1 and "--out" not in o:
            print(f"rules: {SETDIR}/{LIST} {rest[0]}: {write_set(tree, rest[0])}")
            return 0
        if cmd == "check" and not rest and not o:
            bad = check_set(REPO)
            for b in bad:
                print(f"rules: {b}")
            if not bad:
                s = current(REPO)
                signed = "signed" if os.path.exists(os.path.join(REPO, SETDIR, SIG)) else "not signed"
                print(f"rules: OK, set {s['version']}, {len(s['files'])} files, {signed}")
            return 1 if bad else 0
        if cmd == "show" and not rest and "--out" not in o:
            show(tree)
            return 0
        if cmd == "build" and not rest and "--out" in o:
            build(tree, o["--out"])
            return 0
        if cmd == "collect" and len(rest) == 2 and not o or cmd in ("check-release", "check-signed") and len(rest) == 1 and not o:
            m = collect(*rest) if cmd == "collect" else check_release(rest[0])
            if cmd == "check-signed":
                if not os.path.exists(os.path.join(rest[0], "SHA256SUMS.asc")):
                    raise Refused("SHA256SUMS.asc is missing")
                with signature.KeyRing(REPO) as k:
                    k.tag(REPO, m["tag"], m["commit"])
            print(f"rules: OK, {NAME} {m['version']} from {m['commit']}: {len(m['artifacts'])} packages with the same signed set")
            return 0
    except (Refused, pkgtool.ManifestError) as e:
        print(f"rules: REFUSED: {e}", file=sys.stderr)
        return 1
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError, confidential.Unreadable) as e:
        print(f"rules: ERROR, could not run: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
