<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Roadmap

The Preview focuses on offline scanning. The next milestone makes reports easier to interpret and installation easier to verify. Planned features may change.

| Version | State | Theme |
|---|---|---|
| 0.1.0 | published | First Preview: offline scan with included rules, packages for DEB and RPM systems, basic report |
| 0.2.0 | in development | Readable report on the terminal, comparison of two scans, duplicate files, guided installation, detection in normalised text, additional free rule sources |
| 0.3.0 | in development | Logical signatures, limits for the resources that a scan uses, file context and relations between files |
| 0.3.0 | planned | Experimental static analysis of PHP, offline integrity check for WordPress, Joomla and Drupal |

"in development" means that code exists and is being tested; it is not part of a published package. Package tests are
being extended to Ubuntu 22.04 and 26.04, Debian 13, Red Hat Enterprise Linux 9 and 10, Rocky Linux 10, AlmaLinux 9,
SUSE Linux Enterprise Server 15 SP7 and 16.0, and openSUSE Leap 16.0.

Not planned: a permanent background service, automatic deletion of files, or uploading files to a third party.
