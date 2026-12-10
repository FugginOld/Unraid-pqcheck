<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/Unraid-pqcheck-mark-dark-bg.svg">
  <img src="docs/logo/Unraid-pqcheck-mark-light-bg.svg" alt="Unraid-pqcheck logo: pq in quantum ket notation" width="96">
</picture>

# Unraid-pqcheck

[![Plugin](https://github.com/FugginOld/Unraid-pqcheck/actions/workflows/plugin.yml/badge.svg)](https://github.com/FugginOld/Unraid-pqcheck/actions/workflows/plugin.yml)
[![Release](https://img.shields.io/github/v/release/FugginOld/Unraid-pqcheck)](https://github.com/FugginOld/Unraid-pqcheck/releases/latest)
[![License: MIT](https://img.shields.io/github/license/FugginOld/Unraid-pqcheck)](LICENSE)

**Is your homelab post-quantum yet?** This Unraid plugin checks the SSH servers and TLS services on your network (web UIs, reverse proxies, self-hosted apps, devices on your Tailscale or NetBird mesh) and tells you whether they use post-quantum key exchange.

It runs inside the Unraid webGui. No container, no extra port and no access code: your Unraid login covers it.

- **Needs no credentials and changes nothing** on the machines it checks. It reads what each server offers before any login.
- **Scan history**, **scheduled scans** with Unraid notifications, and a **Dashboard tile**.
- **The `pqcheck` command** in the Unraid terminal as well.

![The scanner page after a scan: results table, post-quantum score and "What to fix" list (example data)](docs/unraid-ui.png)

## Install

Needs Unraid 7.0 or later on x86_64. The Dashboard tile needs 7.2 or later.

In the webGui, go to **Plugins → Install Plugin**, paste this and press **Install**:

```
https://raw.githubusercontent.com/FugginOld/Unraid-pqcheck/main/pqcheck.plg
```

Removing it from the Plugins page takes away the program, the command and the schedule. Your settings stay in `/boot/config/plugins/pqcheck`, and your history stays in its folder.

## Scan

Open **Tools → Post-Quantum Check**. The subnet of your server is filled in; press **Scan**. Results arrive as each server answers.

- **Subnet to sweep:** checks SSH (22) and HTTPS (443) on every address. Separate several with commas. Only private (LAN) ranges are swept, up to 4,096 addresses (a `/20`).
- **Extra targets:** one per line, for other ports or names. See the forms below.
- **Stop** ends the scan and shows what finished. Leaving the page ends it too. One scan runs at a time.
- **What to fix:** click an item to see just the services it applies to.
- **History:** click an entry to see that scan again. Each shows when it ran and what it covered.
- **Export:** the results as CSV or JSON.

| Target form | Meaning |
|---|---|
| `ssh://host[:port]` | SSH server |
| `https://host[:port]` (or `tls://`) | TLS service. Add `?sni=name` to send a different hostname, e.g. `https://10.0.0.9?sni=app.example.com` |
| `host:port` | Port 22 is SSH, any other port is TLS |
| `host` | Both SSH on 22 and TLS on 443; closed ports are skipped |

**Tailscale and NetBird:** paste the output of `tailscale status` or `netbird status -d` into Extra targets as it is. Unraid-pqcheck picks out every device's mesh address. Your Unraid server has to be on the mesh itself.

**Reverse proxies** (Nginx Proxy Manager, Traefik, Caddy) only answer for the hostnames they serve, so a bare IP shows "server requires a hostname". Type one of its hostnames into the **Try** box on that row.

## Settings

**Settings → User Utilities → Post-Quantum Check**

| Setting | Default | |
|---|---|---|
| Save scan history | Yes | Stopped scans and single hostname retries are not saved |
| History folder | `/mnt/user/appdata/pqcheck` | Written only when the array provides it |
| Scans to keep | 30 | Oldest are deleted first |
| Scheduled scan | Off | Daily, weekly (Sunday) or monthly (1st), at the hour you pick |
| Subnets and extra targets | | What a scheduled scan checks |
| Notify about new findings | Yes | |

A notification is sent when a scheduled scan finds a service without post-quantum key exchange that earlier scheduled scans did not report. A host that is switched off or erroring keeps its last known state, so it does not alert again when it returns.

## Command line

```bash
pqcheck truenas.lan                          # SSH on 22 and TLS on 443
pqcheck ssh://10.0.0.5:2222 https://unifi.lan
pqcheck --scan 192.168.1.0/24                # find every SSH/TLS service on a subnet
pqcheck -v tower.lan                         # also list every algorithm each server accepts
pqcheck --scan 192.168.1.0/24 --json         # machine-readable
```

`pqcheck -h` lists every option. Exit codes: `0` nothing to report, `1` at least one finding (`--fail-on classical` by default, `non-nist` also flags sntrup761), `2` usage error.

## Reading the results

| Result | Meaning | What to do |
|---|---|---|
| **✔ PQ** | NIST-standard post-quantum key exchange (ML-KEM) | Nothing |
| **◐ PQ (non-NIST)** | Post-quantum, but not NIST-standardized (SSH's `sntrup761`, OpenSSH 9.0–9.8) | Fine for harvest-now-decrypt-later. ML-KEM arrives with OpenSSH 9.9+ |
| **▲ PQ (draft)** | Only pre-standard Kyber, which clients have dropped | Update the server |
| **✘ Classical** | Recorded traffic could be decrypted by a future quantum computer | Upgrade, or follow the hint under "What to fix" |
| **! Error** | Unraid-pqcheck couldn't finish (wrong port, plain HTTP, firewall) | See the details column |

The **Key exchange** column is what a current client (OpenSSH 10, or a current browser) would actually negotiate. If a server supports ML-KEM but is set to prefer a classical group, it is reported as Classical with a hint, because that is what clients really get.

**Certificates** are shown for information only. Every public certificate today is RSA or ECDSA, so a classical certificate isn't a finding.

## Why this matters

Quantum computers that can break RSA and elliptic-curve crypto don't exist yet, but anyone can record your encrypted traffic today and decrypt it later ("harvest now, decrypt later"). NIST plans to retire RSA and elliptic-curve crypto after 2030 and disallow it after 2035. Post-quantum key exchange (ML-KEM, NIST FIPS 203) stops the recording attack, and most modern software already supports it.

## How it works

- **SSH:** a server sends its list of key-exchange algorithms in the clear before authentication. pqcheck reads that list and disconnects.
- **TLS key exchange:** pqcheck sends a TLS 1.3 ClientHello that lists groups but no key shares, so the server has to name the group it wants. Repeating without that group lists every group the server accepts.
- **TLS certificate:** a minimal TLS 1.3 reader completes the key exchange and reads only the Certificate message.

Which algorithm counts as what is in [`internal/rules/rules.json`](internal/rules/rules.json).

## What it doesn't check

**The WireGuard tunnels themselves** (Tailscale, NetBird, plain WireGuard) don't speak TLS or SSH, so a network probe can't see their handshake. pqcheck does check what runs inside them, which is what matters.

## Problems and security

- A result looks wrong, or something misbehaves: [open an issue](https://github.com/FugginOld/Unraid-pqcheck/issues/new/choose).
- A security problem: report it privately. See [SECURITY.md](SECURITY.md).

## Development

See [unraid/README.md](unraid/README.md).

## License

MIT. See [LICENSE](LICENSE).
