# pqcheck as an Unraid plugin: design

Status: built and tested on an Unraid server. Approved 2026-12-08, with history, scheduled scans, settings, a Dashboard
tile, the `pqcheck` command and a Community Apps listing added to the first test build.

## Intent

Replace the throwaway `pqcheck serve` web page with a page inside the Unraid
webGui: same layout and behavior, styled by Unraid's theme. Install it as a
normal plugin, with no container, port or access code.

## Goals

- A **Tools → Post-Quantum Check** page matching the approved design, correct in
  the white, black, gray and azure themes.
- Everything the web UI does today: sweep, extra targets (including pasted
  `tailscale status` / `netbird status -d`), live results, Stop, filter, search,
  sort, row details, hostname retry, score, what to fix, CSV/JSON export.
- The plugin is added in new files, leaving the scanner code as it was. At release
  time the documents were rewritten for Unraid and the Go module path renamed.

## Non-goals

Public-range sweeps, non-x86_64 builds, submitting the Community Apps listing
(the files are prepared, the user submits). `pqcheck serve`, the CLI and Docker
stay as is.

## Anti-goals

The plugin fails, even if it scans, when any of these happens:

- a scanned server can run script in the webGui;
- the page can be used without an Unraid login;
- a stopped or abandoned scan keeps running;
- the rest of the webGui stalls while a scan runs.

## Approaches

| Approach | Trade-off |
| --- | --- |
| **PHP runs a binary per scan (chosen)** | No service or port. Needs a small command-line entry to the scan code. |
| `pqcheck serve` in the background, PHP forwards | Reuses the server as is, but adds a service and its access code. |
| Frame the existing page | Least work, but not native and ignores the theme. |

Chosen by the user: the first.

## How it works

```
page (Unraid login) -> api.php -> pqcheck-unraid <info|scan|fixes>  (JSON on stdin)
                    <- same JSON / NDJSON the web UI already reads
```

**Helper binary.** `cmd/pqcheck-unraid` plus one new file, `internal/web/stdio.go`,
which runs the existing `info`, `scan` and `fixes` handlers against stdin and
stdout. Parsing, the private-range guard, error messages and the event format
stay in one place. Output is the HTTP status on the first line, then the body.
Scan settings equal the `serve` defaults: 5 s timeout, 2 s sweep timeout, 32 at
once, DNS lookups on.

**`api.php`.**

- User input reaches the binary on stdin only, never in the command line.
- POSTs are form-encoded with `csrf_token`, which Unraid checks before PHP runs.
- One scan at a time, by file lock; a second gets "a scan is already running".
- While scanning it writes a blank line each second (the page already ignores
  them). That is how it notices Stop or a closed tab, and kills the binary.
- It releases the PHP session lock and disables response buffering.

**Page.** A `.page` file with its own CSS and JS, all CSS scoped to one wrapper
and colored from Unraid theme variables. The CSS follows the design
the user approved, with secondary text made brighter for gray and azure. The JS is a copy of the script in `internal/web/index.html`, changed
only where it talks to the server and where the throwaway-session controls were.

**Untrusted text.** Banners, certificate names and hostnames come from scanned
machines and now render in a root-level admin UI. Every such value stays escaped,
and a test feeds hostile strings through the rendering.

## Added features

- **History.** Each finished sweep is saved as one JSON file, default
  `/mnt/user/appdata/pqcheck`, newest 30 kept. The folder is only created when its
  parent already exists, so a stopped array is never written into. The page shows
  the newest saved scan on load and lists older ones. Stopped scans and single
  hostname retries are not saved.
- **Settings** (Settings > User Utilities): history on/off, folder, how many to
  keep; schedule off/daily/weekly/monthly and hour; the subnets and targets a
  scheduled scan checks; notifications on/off. Stored as JSON on the flash drive.
- **Scheduled scans.** A cron entry that exists only while a schedule is set.
  Same scan lock as the page.
- **Notifications.** Unraid notification when a scheduled scan finds a service
  that is newly non-post-quantum compared with earlier scheduled scans. Hosts that
  are offline or erroring keep their last known state.
- **Dashboard tile** (Unraid 7.2+): score and counts from a small summary file on
  flash. It never starts a scan.
- **`pqcheck` command** linked into `/usr/local/bin`.
- **Community Apps files**: `ca_profile.xml`, `plugins/pqcheck.xml`, icon.

## Getting a test build onto the box

Push to `origin/dev`; one command block downloads that commit by full SHA, builds
both binaries in a temporary Go container, installs and runs the plugin's install
script. No release, no side-loaded package. The `.plg` path can only be tested
once a release exists.

## Packaging and release

- `pqcheck.plg` at the repo root, installing a `.txz` of
  `/usr/local/emhttp/plugins/pqcheck/` with a static linux/amd64 binary.
- Date versions and tags (`2026.12.08`). They don't match the `v*`
  release workflow, which would publish binaries and a container.
- A new workflow builds the package for date tags.
- `.gitattributes` keeps Unraid files LF.
- Work stays on `dev`; `main` only receives releases.

## Testing

- Go and PHP tests run here. Each new check is shown to fail before it passes.
- A test fails when `internal/web/index.html` changes, so the copied script is
  re-synced on purpose rather than drifting.
- On the Unraid box, one step at a time: the binary scans; the page renders;
  a request without a login is refused; results arrive live, not all at the end;
  Stop leaves no `pqcheck-unraid` process; the webGui stays responsive mid-scan.

## Known risk

A scan holds one PHP worker until it ends. A /24 takes minutes at worst, a /20
far longer. One-scan-at-a-time limits this to one worker; leaving the page ends
the scan.

## Left to the builder

File names inside the plugin folder, the icon, the lock path, the build script,
and how `dev` builds get onto the box.
