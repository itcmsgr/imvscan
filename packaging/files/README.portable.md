<!-- SPDX-License-Identifier: MPL-2.0 -->
# iMVScan portable build (PREVIEW, experimental)

**Preview version, not for production use.** This archive holds the statically linked
(musl) `imvscan` binary in the same file-system layout as the DEB and RPM packages, below one
directory. It installs nothing, runs nothing and enables nothing.

## Verify, extract, run

```sh
sha256sum -c SHA256SUMS --ignore-missing          # next to the archive
tar -xzf imvscan-linux-x86_64.tar.gz              # the same file also has a name with the version
cd imvscan-<version>-x86_64-linux-musl
./usr/bin/imvscan --root "$PWD" version --json
./usr/bin/imvscan --root "$PWD" scan --format human /path/to/scan
./usr/bin/imvscan --root "$PWD" doctor
```

Every application path resolves below the directory given with `--root` (or `IMVSCAN_ROOT`):
the program writes nothing outside it. Root may not use `/`, `/etc`, `/usr` or `/var/lib` as a
portable root.

## Layout

| Path (below the root) | Content |
|---|---|
| `usr/bin/imvscan` | the program (static, x86_64 musl) |
| `usr/bin/imvscan-update` | puts the signature files of providers that you set up into use |
| `usr/share/imvscan/feeds/` | provider definitions; only the bundled free rules are on |
| `usr/share/imvscan/signatures/` | bundled detection rules, one directory per source with its licence; the first scan compiles them |
| `usr/share/imvscan/examples/imvscan.toml` | configuration template; the program works without a configuration file |
| `usr/share/man/man1/`, `usr/share/{bash-completion,zsh,fish}/` | manual pages and completions |
| `usr/share/doc/imvscan/` | README, licence, third-party notices and licence texts, `BUILD-PROVENANCE`, reference |
| `etc/imvscan/imvscan.toml` | your configuration: not in the archive, create it from the template when you need it |
| `etc/imvscan/{conf.d,feeds.d,rules.d}/` | administrator fragments, feed settings, local rules |
| `etc/imvscan/secrets.d/` | credential files (mode 0700) |
| `var/lib/imvscan/{db,reports,metrics,baselines,signatures,feeds,rule-sets}/` | operational state |

## Signature files of a provider

`imvscan-update` prints commands without the path of the program and without `--root`. Add both, for both programs:

```sh
./usr/bin/imvscan-update --root "$PWD" update PROVIDER
./usr/bin/imvscan --root "$PWD" feeds status PROVIDER
```

The timer for daily updates (`imvscan-update.timer`) comes only with the DEB and RPM packages.

## Upgrade, removal

Upgrade: extract the new archive elsewhere and copy `etc/imvscan` and `var/lib/imvscan` across,
or replace only `usr/` in place. Then run `./usr/bin/imvscan --root "$PWD" signatures compile`. An older database is migrated by the next
scan or by `imvscan db migrate`, with a backup beside it; a newer database is refused by an older
binary. Removal: delete the directory (this deletes its configuration and data).

Platform floor: Linux kernel 5.14 or newer. No glibc requirement.
