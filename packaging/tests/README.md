<!-- SPDX-License-Identifier: MPL-2.0 -->
# Packaging and installation-lifecycle tests

Every case asserts real results and prints one verdict per assertion: PASS, FAIL, SKIP (not
applicable), NOT_EXECUTED (capability missing), PRECONDITION, TIMEOUT, GAP (a recorded product
gap that still reproduces; if it stops reproducing the test FAILs so it gets updated). Exit 0
needs at least one PASS, no FAIL and nothing inconclusive (`lib.sh`, self-tested by
`make packaging-check`).

| Suite | Needs | Where it runs |
|---|---|---|
| `static.sh --artifacts DIR` | nothing (dpkg-deb; rpm for the RPM part) | build host, CI build and rpm jobs |
| `portable.sh --artifacts DIR` | nothing | build host, CI build job |
| `lifecycle.sh --artifacts DIR` | root on a disposable system | CI containers: the fifteen images in `images.txt`; lab VMs |
| `upgrade-release.sh run --published DIR --artifacts DIR` | root on a disposable system | CI containers, the same fifteen images. The older package is the published 0.1.0 (`fetch DIR` downloads it; the digests are fixed in `published.tsv`), with an unedited and with an edited `imvscan.toml` |
| `fakeroot upgrade-release.sh run ... --root R` | fakeroot, dpkg (DEB only) | build host |
| `installer.sh` | nothing | `make packaging-check` (build host, CI): apt, dnf and zypper as stub programs |
| `fakeroot installer.sh --artifacts DIR --root R` | fakeroot, dpkg (DEB only) | build host |
| `installer.sh --artifacts DIR --system` | root on a disposable system | CI containers: Rocky 9, Alma 10, Debian 12, Ubuntu 24.04, openSUSE Leap 15.6 |
| `fakeroot lifecycle.sh --artifacts DIR --root R` | fakeroot, dpkg (DEB only) | build host (dpkg --root, chroot-less scripts; ownership NOT_EXECUTED) |
| `diskfull.sh --artifacts DIR` | root + small `/var/lib/imvscan` file system | CI (docker `--tmpfs`), lab VMs (mounts its own tmpfs) |
| `repro.sh` | cargo-zigbuild, zig | build host, CI weekly / on demand |
| `lab/lab.sh run el9\|el10\|u24 DIR` | KVM lab host, lab key | operator machine (below) |

`lifecycle.sh` cases: prerequisites (kernel floor refusal via `setarch --uname-2.6`), fresh
install (inventory = manifest, modes, owners, nothing enabled, truthful not-ready health), empty
environment (`env -i`), signature lifecycle with synthetic rules (compile, activate, verify,
failed update, SIGKILL-interrupted update, rollback), reinstall (configuration, secrets, data,
generations and history byte-identical; deleted package file restored), downgrade with the same
schema, upgrade from the previous experimental build (its `imvscan.toml` kept, no question, nothing beside it,
history unchanged), automatic migration (backup, refusal while the database is in use, failure visible, retry), downgrade over a newer
schema (refused by the package and by the binary), failed upgrade in preinst and in postinst
with recovery, active-job guard, remove, reinstall after remove, purge, explicit purge-data; the transition of `imvscan.toml` from a package
that registers it to one that does not (edited, unedited and own file; upgrade, downgrade, remove, purge); a
file shipped by the previous build and dropped by the release is removed on upgrade; the
distribution front-end (apt-get, dnf, zypper; repositories disabled, dependencies resolved from
the installed system) installs, upgrades unattended with an edited `imvscan.toml` and no --force-conf*
option, keeps an immutable administrator file (PRECONDITION where chattr +i is not permitted),
and removes.

## Lab VMs (SELinux Enforcing on EL9 and EL10, AppArmor on Ubuntu 24.04, reboot)

Run from the operator machine that holds the lab key; the KVM host is reached by SSH and the VMs
through it. VMs are disposable `imv-*` copy-on-write overlays over read-only base images, 2 vCPU
and 2 GiB, at most two running, destroyed after each run. A pre-start gate (`lab/gate.sh`:
no quiet marker from another project, MemAvailable > 8 GiB, load < 16, free swap >= 512 MiB)
runs before every start and retries every 10 minutes for up to 2 hours; a closed gate is
NOT_EXECUTED, never PASS. SELinux and AppArmor are never switched off.

```sh
export LAB_HOST=<kvm-host> LAB_KEY=<path to the lab private key>
packaging/tests/lab/lab.sh build-rpm target/packages      # RPMs in a throwaway imv-el9 (if CI did not)
packaging/tests/lab/lab.sh run el9  target/packages       # Rocky 9, SELinux Enforcing
packaging/tests/lab/lab.sh run el10 target/packages       # Alma 10 (q35, UEFI), SELinux Enforcing
packaging/tests/lab/lab.sh run u24  target/packages       # Ubuntu 24.04, AppArmor
```

Inside each VM (`lab/inside.sh`): the full lifecycle and disk-full suites under enforcing MAC;
denials counted from the raw audit log since the test start (not `ausearch -ts boot`); file
contexts checked by effect (`restorecon -n`) and owners/modes after every install and update; the
real domain of `imvscan` from an admin shell and through a systemd unit; one pass with dontaudit
rules disabled (`semodule -DB`, then `semodule -B`); then a reboot and a re-test of persistence,
labels, owners, health and denials. Logs go to `LAB_OUT` (default `./lab-results`).

Notes from the first lab runs, encoded in the checks: a denial counts against imvscan only when
the denied process is imvscan (not because a path contains the name); output of a transient unit
goes through a pipe, never a file descriptor on a user file (which the unit's domain may not
write); system parent directories are checked for presence only (EL ships `/usr/bin` 0555); on
RPM a failing `%post` is a warning and the transaction completes, so the test asserts the
warning, not the exit status; the guest needs the host CPU (EL9 x86-64-v2, EL10 x86-64-v3) and a
display device to boot.
