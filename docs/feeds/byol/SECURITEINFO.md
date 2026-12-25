<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# SecuriteInfo

Provider id: `securiteinfo`. You need an account of [SecuriteInfo](https://www.securiteinfo.com).

**How the files come.** The provider permits only FreshClam for downloads, so iMVScan does not download them. Set up FreshClam as
the provider describes. iMVScan then reads the files from the directory of FreshClam and changes nothing there:

```sh
sudo imvscan-update setup securiteinfo
```

No key is entered in iMVScan for this.

**Which files.** The setup shows the files with a line of explanation. Suggested are the files for malware and
`securiteinfo-pua-app-and-vulnerabilities.ndb`: possibly unwanted programs and vulnerable versions. Its matches are not malware; reports
list them under [other findings](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/REPORTS.md#other-findings), and they do not change the exit code. Not suggested:

| File | Why |
|---|---|
| `securiteinfoold.hdb` | old malware; a very large file that needs much memory |
| `spam_marketing.ndb` | spam in e-mail; if you select it, its rules count only in mail, as other findings |
| `.pdb`, `.wdb`, `.mdb` files | iMVScan cannot use these formats |

Without a choice of yours, an import by hand leaves out the same files. A single rule in a file for malware whose name has the part
`Vulnerable` is for a vulnerable version of ordinary software: its match is listed under other findings too, see
[how the class is decided](../PROVIDERS.md#choose-the-files). Update the software that it names.

`securiteinfo.ign2` is the provider's list of its own withdrawn rules. Keep it selected.

**After the end of a subscription** the terms of the provider apply. To remove the local copies:
`imvscan-update disable securiteinfo --delete-data`. The files of FreshClam are not touched; remove them there.
