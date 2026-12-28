<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Files of an existing FreshClam

If ClamAV or FreshClam is installed, iMVScan can use the signature files that are already there. Nothing is downloaded twice.

- iMVScan never starts, stops or configures FreshClam. ClamAV works as before.
- `imvscan-update setup PROVIDER` looks in `/var/lib/clamav` and in the `DatabaseDirectory` that `freshclam.conf` names. Only
  that line of the file is used. The file can also contain addresses with keys; they are neither stored nor shown.
- It lists the files of the provider that it finds, with their age, and asks before it uses them. All other files there are listed with the reason why
  they are not used. Symbolic links are not followed; their number is shown.
- The files are copied into a directory of iMVScan and checked there. The originals are only read. Permissions are not changed.
- An update waits until no file has changed for 60 seconds. If FreshClam is still writing, the update is postponed.
- Freshness depends on FreshClam. iMVScan shows when it last took files, and warns after 7 days without a successful update.

```sh
sudo imvscan-update setup securiteinfo
sudo systemctl enable --now imvscan-update.timer
```

If the directory cannot be read, the message names it. Run the command as root; do not open the directory for everybody.

The ClamAV databases `main`, `daily` and `bytecode` (`.cvd`, `.cld`) cannot be used by iMVScan.

If you remove FreshClam later, the last files stay in use and get older. `imvscan feeds status` shows that.
