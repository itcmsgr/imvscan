<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Lifecycle-test fixtures

`state-v3.sqlite`: a state database at schema 3, written by the schema-3 release binary (main
cf17ea7 lineage) in a throw-away root: one synthetic rule compiled (generation 000001), two scans
of synthetic files. No provider data, no host data. `lifecycle.sh` (case automatic-migration)
puts it in place of the state database to test the real upgrade migration to a newer schema.
