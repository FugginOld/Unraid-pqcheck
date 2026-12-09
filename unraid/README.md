# Developing the Unraid plugin

How to use the plugin is in the [main README](../README.md).

## Layout

| Path | What it is |
| --- | --- |
| `source/` | Everything installed under `/usr/local/emhttp/plugins/pqcheck` |
| `../cmd/pqcheck-unraid`, `../internal/web/stdio.go` | The backend: the web API on stdin and stdout |
| `../pqcheck.plg` | The plugin file Unraid installs |
| `build.sh` | Builds the release package |
| `dev-install.sh` | Installs a pushed commit on a box, without a release |

## Checks

```bash
go test ./...
php unraid/tests/lib_test.php
node unraid/tests/js_test.js
bash unraid/tests/release_test.sh
```

`pqcheck.js` is a copy of the script in `internal/web/index.html`; the JS test
fails when that file changes so the copy is updated on purpose.

## Releasing

Work happens on `dev`.

1. Add a `###YYYY.MM.DD###` block to `<CHANGES>` in `pqcheck.plg`.
2. Merge `dev` into `main` and push.
3. `git tag YYYY.MM.DD && git push origin YYYY.MM.DD` on that commit.

The workflow tests, builds the package, checks the binaries were built from a clean checkout
of the tag, writes the version and sha256 into
`pqcheck.plg` on `main` and publishes the release. Installed plugins read that
file, so its commit is what ships. Date tags keep the `v*`
binary-release workflow from running.

If the job publishes the release but cannot push `pqcheck.plg` (for example
`main` moved meanwhile), delete that release and re-run the job.

For Community Apps, the template lives in
[unraid-templates](https://github.com/FugginOld/unraid-templates).
