# pqcheck for Unraid

pqcheck's web UI as a page in the Unraid webGui. No container, port or access
code: your Unraid login covers it.

- **Tools > Post-Quantum Check**: scan, results, what to fix, history, export.
- **Settings > User Utilities > Post-Quantum Check**: history folder, scheduled
  scans, notifications.
- **Dashboard tile** (Unraid 7.2+): the last score.
- **`pqcheck`** command in the terminal, same as the [main README](../README.md).

History goes to `/mnt/user/appdata/pqcheck` by default and is only written when
the array provides it. Settings live in `/boot/config/plugins/pqcheck`. Subnet
sweeps are limited to private ranges. Only x86_64 is built.

## Development

```bash
go test ./...
php unraid/tests/lib_test.php
node unraid/tests/js_test.js
```

`pqcheck.js` is a copy of the script in `internal/web/index.html`; the JS test
fails when that file changes so the copy is updated on purpose.

- Test a pushed commit on a box with `unraid/dev-install.sh`.
- Release: set the version in `pqcheck.plg` on `dev`, push the matching date tag
  (`2026.12.08`), put the md5 from the release notes into `pqcheck.plg`, and only
  then merge to `main`, which is where installed plugins look for updates.
