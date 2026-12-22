<!-- SPDX-License-Identifier: MPL-2.0 -->
# iMVScan portable build (PREVIEW, experimental)

**Preview version, not for production use.** This archive holds the statically linked
(musl) `imvscan` binary in the same file-system layout as the DEB and RPM packages, below one
directory. It installs nothing, runs nothing and enables nothing.

## Verify, extract, run

```sh
sha256sum -c SHA256SUMS --ignore-missing          # next to the archive
tar -xzf imvscan-<version>-x86_64-linux-musl.tar.gz
cd imvscan-<version>-x86_64-linux-musl
./usr/bin/imvscan --root "$PWD" doctor            # or: export IMVSCAN_ROOT="$PWD"
./usr/bin/imvscan --root "$PWD" version --json
./usr/bin/imvscan --root "$PWD" scan --format human /path/to/scan
```

Every application path resolves below the directory given with `--root` (or `IMVSCAN_ROOT`):
the program writes nothing outside it. Root may not use `/`, `/etc`, `/usr` or `/var/lib` as a
portable root.

## Layout

| Path (below the root) | Content |
|---|---|
| `usr/bin/imvscan` | the program (static, x86_64 musl) |
| `usr/share/imvscan/feeds/` | provider definitions; only the bundled free rules are on |
| `usr/share/imvscan/signatures/signature-base/` | bundled detection rules (Detection Rule License 1.1); the first scan compiles them |
| `usr/share/imvscan/examples/imvscan.toml` | pristine configuration template |
| `usr/share/man/man1/`, `usr/share/{bash-completion,zsh,fish}/` | manual pages and completions |
| `usr/share/doc/imvscan/` | README, licence, third-party notices and licence texts, `BUILD-PROVENANCE`, reference |
| `etc/imvscan/imvscan.toml` | administrator configuration (yours to edit) |
| `etc/imvscan/{conf.d,feeds.d,rules.d}/` | administrator fragments, feed settings, local rules |
| `etc/imvscan/secrets.d/` | credential files (mode 0700) |
| `var/lib/imvscan/{db,reports,metrics,signatures,feeds}/` | operational state |

## Upgrade, removal

Upgrade: extract the new archive elsewhere and copy `etc/imvscan` and `var/lib/imvscan` across,
or replace only `usr/` in place. An older database is migrated by the next
scan or by `imvscan db migrate`, with a backup beside it; a newer database is refused by an older
binary. Removal: delete the directory (this deletes its configuration and data).

Platform floor: Linux kernel 5.14 or newer. No glibc requirement.
