<!-- SPDX-License-Identifier: MPL-2.0 -->
# Packages

**Status:** PREVIEW, experimental. Builds are release candidates named `<version>~rc<N>`, except the final build
below, and their descriptions say that they are not for production use. Nothing here publishes, signs or tags.

## One manifest

`packaging/manifest.toml` is the single source of truth: every installed path with its kind,
class, mode, owner, targets and purge rule. `packaging/pkgtool.py` generates
from it, for each target:

| Output | How |
|---|---|
| DEB | staged tree + `DEBIAN/{control,md5sums,preinst,postinst,prerm,postrm}`, `dpkg-deb --root-owner-group` |
| RPM | generated spec (`%attr`, `%dir`, `%license`, scriptlets) built by the distribution `rpmbuild` from the same staged tree (`packaging/rpm-build.sh`, EL container or EL lab VM) |
| Portable | `imvscan-<version>-x86_64-linux-musl.tar.gz`: the static musl binary in the same layout below one directory, `README.portable.md` |
| Scripts | maintainer scripts and RPM scriptlets from one function library (`scripts/pkg-lifecycle.sh`) plus generated variables: no path or mode literal of their own |
| Updater | `/usr/bin/imvscan-update`, the only program with network code, and `imvscan-update.timer` with two one-time services (DEB, RPM). The timer is not enabled; who switches it on decides (see the rules below) |
| Maintenance | `imvscan-maintenance.timer` with one one-time service that runs `imvscan maintenance run` every hour (DEB, RPM). Not enabled, the same rules |
| Helper | `/usr/libexec/imvscan/imvscan-purge-data` (`scripts/purge-data.sh`) |
| Inventory | `inventory-<target>.tsv`: the expected payload and created directories, which the tests compare with `dpkg -L`, `rpm -ql` and `tar -t` |

`make packaging-check` validates the manifest (no world-writable or set-uid entry, restrictive
`secrets.d`, state never deleted by a package operation, unique absolute paths, sources present)
and proves each rule rejects a mutated manifest. It also requires (rule M18) that every bundled rule source has its licence
in the DEB copyright file and in the RPM License tag. Both are generated from the records of the source: `bundle.toml`, `LICENSE` and
its provider definition in `data/feeds`.

## Build

```sh
make packaging                      # = packaging/build.sh --build --out target/packages --exp 1 --test-variants
packaging/rpm-build.sh target/packages/rpm-input target/packages     # in an EL9 container or VM
```

Binaries: glibc 2.34 floor (`cargo zigbuild`, as `make build-glibc234`) for DEB and RPM; static
musl for the portable archive. Debug sections are stripped (symbols kept for backtraces). Build
paths are remapped. Each artifact carries `/usr/share/doc/imvscan/BUILD-PROVENANCE`: product,
version, package version, commit, tree identity (`scripts/ci/tree-id.sh`), build state
(CLEAN, DIRTY or UNKNOWN; never guessed), target, compiler, profile, binary SHA256, source date.
`build.sh` gives the first eight to the compiler, and the file gets them from `imvscan version --verbose` of the finished program,
so that the two are always the same; `static.sh` compares them again in every package. A program that was built in another way, for
example with `cargo build`, says UNKNOWN. `release-files.py` refuses a build that is not CLEAN.
`SHA256SUMS` lists the release artifacts only. Reproducibility: `SOURCE_DATE_EPOCH` (HEAD commit
time), sorted archives, numeric root owners, `gzip -n`; `packaging/tests/repro.sh` builds one
commit twice in different directories, each with an own empty compiler cache, and compares every artifact
byte for byte. Local symbols that zig names after its compiler thread (`__anon_NUMBER`) are removed;
`static.sh` refuses a binary that has one.

## Final build

The packaging workflow builds candidates, unless it is started by hand with `final=true`:

```sh
gh workflow run packaging.yml --ref main -f final=true
gh run list --workflow packaging.yml --event workflow_dispatch --limit 1    # the run number
gh run watch RUN --exit-status
gh run download RUN --name release-files --dir release-files
packaging/release-files.py check release-files
```

It builds `<version>` with `build.sh --final`, builds the RPM from the same input, and runs every test of the workflow on
these files. Only when all jobs passed does the last job run `release-files.py collect`: it takes exactly the release files
from the tested artifact, compares each with the list that the tests used, refuses a candidate, an unclean tree or another
commit, and writes `MANIFEST.json` and `SHA256SUMS` over all of them. The artifact `release-files` stays for 30 days. The
workflow cannot write to the repository: it creates no tag and no release. The owner publishes the files of this artifact, unchanged.

The last step of that job asks GitHub to attest that this workflow built the files in `SHA256SUMS`. It uses no key of ours and does
not replace the signature of the owner. If it fails, the release files stay as they are. This step has not run yet: NOT VERIFIED. After
the first run: `gh attestation verify FILE --repo itcmsgr/imvscan`.

## The same files from build to release

| Check | What it proves |
|---|---|
| `artifacts.sh` | Each job lists every file that it hands on. The SHA-256 of the list goes to the next job as a job output, outside the artifact. The next job checks the list and every file before it does anything else. The RPM job may only add files. `make workflow-check` (W8) refuses a download without this check |
| `confidential.py scan DIR` | Opens every package and archive and searches for credentials, private addresses, confidentiality marks, internal planning references, signature data that is not one of the bundled free files, and programs with the test hooks of a debug build. Refused files are deleted, so they are not uploaded |

The names of our own hosts and users are not in the repository, so CI cannot search for them and says NOT CHECKED. Before a
release, on the machine that has `.git/info/internal-patterns`, also for the logs of the run:

```sh
packaging/confidential.py scan --site release-files
gh api repos/itcmsgr/imvscan/actions/runs/RUN/logs > logs.zip && unzip -q logs.zip -d logs
packaging/confidential.py scan --site logs
```

After the acceptance tests with these files, and again before they are uploaded, the acceptance record is compared: it must be
the approved one, say `Result: ACCEPTED`, and list the files of `SHA256SUMS` and no others. Files that were built again need a
new acceptance:

```sh
packaging/release-files.py check release-files --accepted RECORD SHA256-OF-THE-APPROVED-RECORD
```

The page of a final run shows the SHA-256 of `SHA256SUMS`. The owner compares it with the downloaded file before signing.

## Signatures

There is no release key yet, and 0.3.0 is not signed. Planned is one release key: OpenPGP, Ed25519, a main key that only
certifies, and a signing key below it. Only the owner will have the private part; it will never be in the repository, in CI or on a
server. `data/release-key` holds placeholders until then. Public key and fingerprint are compiled into the program; with the
placeholders it accepts no signed set.

| Signed | By | Checked by |
|---|---|---|
| `data/rule-set/rule-set.json`: version, size and SHA-256 of every rule file | `owner-sign.sh set`, before the packages are built | The program before it uses a set (`src/ruleset`), `rules.py`, `make packaging-check` |
| `SHA256SUMS` and the tag of a release | `owner-sign.sh release DIR DIGEST` | `signature.py`, `release-files.py check`, `make published-check`, the user with gpg |

Version 0.3.0 is an exception: an unsigned Preview, without `SHA256SUMS.asc` and without `imvscan-rules`. `owner-sign.sh`
is not used for it, and `make published-check` refuses a signature there. For every other version from 0.3.0 on,
`make published-check` requires the signature.

The owner's part of a release of the rules. Each command shows what is signed and asks once:

```sh
packaging/owner-sign.sh set                          # then commit data/rule-set/rule-set.json.asc
packaging/owner-sign.sh release DIR DIGEST           # DIR: files from CI; DIGEST: from the page of the run
```

`make packaging-check` compares key file, fingerprint and documents (`signature.py key`). As long as there is no release key it
says so, the program accepts no signed set, and nothing can be signed. Tests make throwaway keys and delete them.

Another signing key below the same main key reaches users with the next rule set, because the set brings the public key file.
A revocation comes the same way: a system that accepted such a set refuses the old key from then on, also after a new version of
the program. Systems that do not get the set need a new version of the program with the revocation in it. So does another main key.

The date of the version and the day of the signature may be at most 3 days apart. `rules.py set` refuses such a version,
`owner-sign.sh set` signs no such list, and the program accepts no such set.

## Package imvscan-rules

Newer free rules between two versions of the program. `rules.py` makes a DEB, an archive and the input of `rpm-build.sh` (the
RPM is `noarch`). All three hold the same signed set below `/usr/share/imvscan-rules`. The program package has its own rules
and only suggests this package. The scripts of the package run `imvscan signatures compile --if-needed`; the program checks the
signature and decides (`src/generation/included.rs`). After a removal or a downgrade the active rules stay; the script says how to go back.

```sh
packaging/rules.py set "$(date -u +%Y%m%d).1"         # after every change below data/signatures; a gate asks for it
packaging/rules.py build --out DIR                   # refused without a good signature
packaging/rpm-build.sh DIR/rpm-input DIR             # in an EL container
packaging/rules.py collect DIR RELEASE               # adds MANIFEST.json and SHA256SUMS, compares the three packages
```

For a release, the packaging workflow does these steps from `build` on, and tests the program of the same commit:

```sh
gh workflow run packaging.yml --ref main -f rules=true
gh run download RUN --name rules-files --dir rules-files          # then owner-sign.sh release rules-files DIGEST
gh release download rules-VERSION --dir published && git fetch --tags    # after publication
packaging/rules.py check-signed published
```

`make release-rehearsal` runs all steps on this host with a throwaway key, except those on GitHub.

A release of the rules must not be marked as the latest release: the download links of the program would break.

## Download names

A release carries each package twice: under its versioned name and, byte for byte the same, under a fixed name.
The path `releases/latest/download/` of the repository, followed by such a name, therefore always gives the package of the
latest release, and no user has to search for a file. `downloads.tsv` is the one list of these names.

| Step | What it does |
|---|---|
| `sums.sh DIR` | Copies the built files to their fixed names, writes `SHA256SUMS` over both names and checks the result. Nothing is built again |
| `downloads.sh check --complete DIR` | Fails when a copy is missing, differs from its versioned file or is not in `SHA256SUMS`. Part of `static.sh` and of the RPM job |
| `make docs-check` | Every download link in the documents is a name from this list, and the rows of the README marked as tested equal the lifecycle matrix |
| `make published-check VERSION=X.Y.Z DIGEST=SHA256` | After publication, by hand: downloads the fixed names without credentials and compares them with the `SHA256SUMS` that the owner approved |

The digest of `SHA256SUMS` stands for every file of the release, so the owner approves one value. Upload all files that it
lists, `SHA256SUMS` itself, and nothing that was built later. The links work only for a release that is not marked as a
pre-release. Release 0.1.0 had a second list, `SHA256SUMS-latest`, because its `SHA256SUMS` was written before the
fixed names existed. Later releases do not need it.

## Installer

`install.sh` is copied unchanged into every release directory and listed in SHA256SUMS. It checks the system and
the package, installs the packages recorded for the role `installer` in `prereqs.tsv` that are missing, installs
the DEB or RPM with apt-get, dnf or zypper, and tests the installed program. `--check` changes nothing. It works
from local files, adds no repository or key and enables nothing. Operator guide:
`docs/operations/INSTALLATION.md`. The rows in the script and in `prereqs.tsv` must be equal
(`make packaging-check`). RPM packages are not signed, so zypper runs with `--allow-unsigned-rpm`, after the
checksum of the package was verified.

## Install semantics

* Pre-install: kernel 5.14 and glibc 2.34 floors (portable: kernel only); schema guard (a
  database newer than the incoming version refuses the install, so a downgrade never strands
  data); a running `imvscan` refuses an upgrade or removal (jobs are never killed).
* Post-install: persistent directories created when missing with the manifest mode, never
  re-moded; configuration validated read-only; an older state database is migrated
  automatically (DEB postinst, RPM %posttrans: `imvscan db migrate --if-needed --lock-timeout 30`,
  with a backup next to the database). A refused or failed migration does not fail the package
  transaction: the message is printed, the database stays at its old schema, and
  `report health`, `doctor`, `status` and the metrics show it as pending (refused) or failed. A failed
  migration is also recorded in `state.sqlite.migration.json`; a refusal is not.
* Nothing is enabled, started or scheduled; no cron files or provider data ship. The timer of the updater
  belongs to the administrator: an upgrade and a reinstallation leave it on or off as it is. Removal,
  purge and a return to a version without the timer stop it and remove its link, because systemd keeps a
  running timer after its file is deleted. The scripts call `systemctl` only to stop, to ask and to
  reread, and only where systemd runs; without it only the link is removed. `tests/static.sh` refuses
  every other use.
* A message names only commands and paths that exist after the step that prints it. The JSON of a command
  is for programs: the scripts print one sentence.
* No package ships a file below `/etc` (manifest rule M11), so there is no dpkg conffile and no
  RPM `%config` file. The template is `/usr/share/imvscan/examples/imvscan.toml`; `imvscan.toml` and
  `conf.d/*.toml` belong to the administrator.
* Upgrade from 0.1.0, which shipped `imvscan.toml`: the file stays as it is, edited or not, and
  nothing asks. dpkg keeps it as an obsolete conffile. rpm would delete it or rename it to
  `.rpmsave` together with the old package, so `%pre` gives the file a second name (hard link) and
  `%posttrans` puts it back. A transaction killed between the two leaves only the second name: the program
  then warns in every command that reads the configuration, `doctor` shows a warning, and `install.sh` or a
  reinstallation puts the file back. `%ghost` is not used: rpm deletes a ghost file when the package is
  removed.
* Remove keeps `/etc/imvscan` and `/var/lib/imvscan`.
* Purge: `dpkg --purge` removes `imvscan.toml` if dpkg still has it on record from version 0.1.0 (also one that the
  administrator wrote later at that path) and empty administrator directories, and **keeps
  operational data** (approved rule: a package purge keeps data). Data is deleted only by the
  explicit two-step helper, run before removing the package (also the documented RPM purge):

  ```sh
  /usr/libexec/imvscan/imvscan-purge-data --plan [--config]
  /usr/libexec/imvscan/imvscan-purge-data --apply --confirm <plan digest> [--config]
  ```
* Owners are root:root in this slice; the service identities follow with the identity guard.

## SBOM

Every build writes one CycloneDX 1.5 JSON SBOM per binary next to the artifacts
(`imvscan-<version>-x86_64-linux-{gnu,musl}.cdx.json`, listed in SHA256SUMS). It is generated by
`pkgtool.py sbom` from `cargo metadata --locked --filter-platform <target>`: the graph cargo
actually resolves for that target with the default features the build uses, dev-dependencies
excluded. Crates in the binary have scope `required`; build scripts' dependencies and proc-macros
have scope `excluded` with the reason. Each crate carries its Cargo.lock SHA-256; the SQLite
amalgamation that libsqlite3-sys compiles in (feature `bundled`) is listed with the version and
hash read from its source. The timestamp is SOURCE_DATE_EPOCH and the serial number is derived from
the content, so two builds of one commit give the same bytes. `static.sh` checks rules S1-S6
(`pkgtool.py sbom-check`); `pkgtool.py sbom-self-test` proves each rule rejects a mutation.

## Toolchain (CI-ZIG-01)

`packaging/toolchain.toml` pins zig (PyPI wheel and its SHA-256) and cargo-zigbuild (version and
crates.io checksum). `ci-setup.sh build` installs with `pip --require-hashes` and `cargo install
--locked`; `build.sh --build` refuses another zig version. `packaging/tests/toolchain.py verify`
(scheduled and manual packaging runs) proves the pins against independent published sources: the
PyPI published hash, the minisign-signed ziglang.org release (pinned Zig key) whose files equal the
wheel's zig tree byte for byte, and the crates.io checksum. Its offline self-test runs in
`make packaging-check`.

## Prerequisites (recorded, installed automatically)

Every tool a CI role needs is recorded once, per package-manager family, in
`packaging/prereqs.tsv`, and installed automatically: `packaging/tests/ci-setup.sh ROLE` installs
exactly its row, and every container job starts with a checkout-prerequisite step (tar, gzip for
`actions/checkout` on minimal images) that `make workflow-check` compares with the record (W5, W6).
A role without a record for its package manager fails closed; `-` records that the base image is
enough. The package's own runtime dependencies are never listed or preinstalled: they come from the
package metadata (Depends/Requires).
Minimized images (`ubuntu:24.04`) are restored to normal dpkg behaviour by `ci-setup.sh lifecycle`;
`lifecycle.sh` refuses to run (PRECONDITION) while a dpkg `path-exclude` is active.

## Tests

See `packaging/tests/README.md`. Known limit of the build-host `--root` mode (fakeroot,
not root): signature generation directories are created 0550, and fakeroot does not grant real
write permission, so the purge-data apply cases are NOT_EXECUTED there; they run as real root (CI containers,
lab VMs). Owner decision 2026-12-20: documented, the shipped helper is not changed. Every case is an automated regression test with counted
verdicts; a run that executed nothing, or only skipped, never passes.

## lintian suppressions (CI)

`unstripped-binary-or-object` (symbols kept for backtraces in preview builds), `embedded-library`
(SQLite is bundled by design), `non-standard-dir-perm` and `non-standard-file-perm`
(`/etc/imvscan` 0750 and its configuration 0640 are deliberate).
