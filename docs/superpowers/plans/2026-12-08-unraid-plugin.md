# pqcheck Unraid plugin: plan

Spec: `../specs/2026-12-08-unraid-plugin-design.md`. Branch `dev`, never `main`,
never push to `upstream`. New files only. Test first; show each check failing.

`P` = `unraid/source/usr/local/emhttp/plugins/pqcheck`

| # | Commit | Files | Check |
| --- | --- | --- | --- |
| 1 | helper binary | `internal/web/stdio.go`, `stdio_test.go`, `cmd/pqcheck-unraid/main.go` | `go test ./...` |
| 2 | scan, history, state, notify, cron logic | `P/lib.php`, `unraid/tests/lib_test.php` | `php unraid/tests/lib_test.php` |
| 3 | page + endpoint | `P/api.php`, `P/PostQuantumCheck.page`, `P/pqcheck.js`, `P/pqcheck.css`, `unraid/tests/js_test.js` | hostile strings escaped; upstream hash pin; local browser run |
| 4 | settings + schedule | `P/PostQuantumCheckSettings.page`, `P/scheduled.php` | lib tests; local browser run |
| 5 | Dashboard tile | `P/PostQuantumCheckDashboard.page`, `P/tile.php` | `lib_test.php` |
| 6 | package, CLI, CA | `P/scripts/{install,remove}.sh`, `pqcheck.plg`, `unraid/build.sh`, `unraid/dev-install.sh`, workflow, CA files, icon, `.gitattributes` | build runs; XML parses; `bash -n` |
| 7 | review | opus `reviewer` on `main..dev` | findings fixed or rejected |
| 8 | push, box | push `origin dev` | one command block at a time |

Box order: install, binary scans, page renders, no-login request refused, results
stream live, Stop leaves no process, history, settings + cron, scheduled run +
notification, tile.
