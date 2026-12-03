# pqcheck

[![CI](https://github.com/serversathome/pqcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/serversathome/pqcheck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/serversathome/pqcheck?sort=semver)](https://github.com/serversathome/pqcheck/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/serversathome/pqcheck)](go.mod)
[![License: MIT](https://img.shields.io/github/license/serversathome/pqcheck)](LICENSE)

**Is your homelab post-quantum yet?** `pqcheck` checks your SSH servers and TLS services (web UIs, reverse proxies, self-hosted apps, devices on your Tailscale or NetBird mesh) and tells you whether they use post-quantum key exchange. Use it from a web page in your browser, or from the command line.

```
pqcheck v0.3.4 · 6 services on 3 hosts · 1.4s

10.99.0.167  proxmox.lan
  ✔ PQ             ssh :22   mlkem768x25519-sha256   OpenSSH 10.3
  ✘ CLASSICAL      tls :443  x25519                  TLS 1.3 · cert SHA256-RSA

10.99.0.200  truenas.lan
  ◐ PQ (non-NIST)  ssh :22   sntrup761x25519-sha512  OpenSSH 9.2p1 · Debian-2+deb12u5
  ✘ CLASSICAL      tls :443  x25519                  TLS 1.3 · cert SHA256-RSA

jellyfin.example.com
  ✔ PQ             tls :443  X25519MLKEM768          TLS 1.3 · cert ECDSA-SHA256

What to fix
  ✘ No ML-KEM. The server or proxy needs OpenSSL 3.5+, BoringSSL/AWS-LC, or Go 1.24+ (recent Caddy/Traefik).
    10.99.0.167:443, 10.99.0.200:443
  ◐ Post-quantum via sntrup761, which is fine against harvest-now-decrypt-later. NIST ML-KEM needs OpenSSH 9.9+.
    10.99.0.200:22

████████████░░░░░░░░░░░░ 50% post-quantum   ✔ 2 PQ   ◐ 1 PQ (non-NIST)   ✘ 2 classical
```

- **Needs no credentials and changes nothing.** It reads what each server offers before any login.
- **Doesn't depend on your OpenSSL.** Most homelab hosts ship an OpenSSL too old to even *test* for ML-KEM. pqcheck builds its own handshakes, so it works from any machine.
- **A throwaway web UI** (`pqcheck serve`) or a plain command, from the same tool.
- **One static binary** for Linux, macOS, Windows and FreeBSD (amd64, arm64, armv7), plus a ~7 MB container.

![The pqcheck web UI after a scan: a results table, a post-quantum score and a "What to fix" list](docs/web-ui.png)

## Why this matters

Quantum computers that can break RSA and elliptic-curve crypto don't exist yet, but the estimates of how big they need to be keep falling, Google and Microsoft have set 2029 deadlines to migrate, and NIST retires RSA and elliptic-curve crypto after 2030 and bans it after 2035. Anyone can record your encrypted traffic today and decrypt it later ("harvest now, decrypt later"). Post-quantum key exchange (ML-KEM, NIST FIPS 203) stops that, and most modern software already supports it. pqcheck shows you which of your services don't.

## Quick start: the web UI

Run this on TrueNAS or any Docker host on your network:

```bash
docker run --rm -it --pull always --network host ghcr.io/serversathome/pqcheck serve
```

It prints a link like `http://10.0.0.20:8484/?t=K7QF2-9XMBR` and the access code on its own. Open the link in your desktop browser (if your terminal drops the part after the port, as the TrueNAS web shell does, open `http://10.0.0.20:8484` and type the code), check the subnet it filled in, and press **Scan**. Results stream in as each server answers: a sortable, filterable table, a "what to fix" list you can click to see the affected services, a post-quantum score, and CSV/JSON export.

**Running it from the TrueNAS web shell?** Anything running in that shell stops when the shell closes (leaving the Shell page, or the UI logging you out). Start pqcheck in the background instead, and show its output:

```bash
docker run -d --rm --name pqcheck --pull always --network host ghcr.io/serversathome/pqcheck serve && docker logs -f pqcheck
```

Closing the shell or pressing Ctrl+C then only stops the log view. `docker logs pqcheck` shows the link again, and `docker stop pqcheck` (or the page's **Shut down** button) ends it.

It's built to be a throwaway:

- **`--rm`** deletes the container as soon as it stops.
- **It stops by itself** after 15 minutes with no activity (`--idle 30m` to change, `--idle 0` to keep it running), when you press **Shut down** on the page, or on Ctrl+C.
- **Each run has a new access code**, so nobody else on your network can use it. Wrong guesses are slowed down. Set a fixed one with `--token` or `PQCHECK_TOKEN` if you run it long-term.
- **Subnet sweeps are limited to private ranges** (192.168.x, 10.x, 172.16–31.x, 100.64/10). Start it with `--allow-public` to change that. Single targets can be anything.
- **A sweep covers up to 4,096 addresses** (a `/20`), so a typo can't start a scan of millions. For bigger networks, sweep in parts or list the hosts.

**Tailscale and NetBird:** paste the output of `tailscale status` or `netbird status -d` into Extra targets as-is. pqcheck picks out every device's mesh address (100.64.0.0/10, and Tailscale's IPv6 range) with its name, and ignores the relays and public endpoints in that output. From the command line, pipe it in: `netbird status -d | pqcheck -f -` (with Docker: `netbird status -d | docker run --rm -i --network host ghcr.io/serversathome/pqcheck -f -`). pqcheck has to run on a machine that is on the mesh itself. Mesh ranges are too big to sweep, and peers are scattered across them, so pasting the peer list is the way in.

**Reverse proxies (Nginx Proxy Manager, Traefik, Caddy):** a proxy only answers for the hostnames it serves, so a bare IP shows "server requires a hostname". Type one of its hostnames into the **Try** box on that row, or add `https://app.example.com` (or `https://10.0.0.5?sni=app.example.com`) to Extra targets. One hostname usually speaks for every site on that proxy, since they share the same TLS settings.

Other `serve` flags: `--listen :8484`, `--no-dns`, `--timeout`, `--concurrency`, `--rules`. If you run the binary on your desktop instead of in Docker, it opens your browser for you (`--no-open` to skip).

## Command line

**Docker**

```bash
docker run --rm -t --network host ghcr.io/serversathome/pqcheck truenas.lan
docker run --rm -t --network host ghcr.io/serversathome/pqcheck --scan 192.168.1.0/24
docker run --rm -t --network host -v ./targets.txt:/targets.txt:ro ghcr.io/serversathome/pqcheck -f /targets.txt
```

- `--network host` lets the container resolve your LAN hostnames and reach local services exactly like the host does.
- `-t` gives the container a terminal so the output is in color. Without it you still get the ✔ ◐ ✘ symbols; add `--color always` if your tool strips `-t`.
- Add `--pull always` to pick up new releases.

**Binary**: download from [Releases](https://github.com/serversathome/pqcheck/releases), or build it:

```bash
go install github.com/serversathome/pqcheck@latest
```

### Usage

```bash
pqcheck truenas.lan                          # SSH on 22 and TLS on 443
pqcheck ssh://10.0.0.5:2222 https://unifi.lan
pqcheck -f targets.txt                       # one target per line, see targets.example.txt
pqcheck --scan 192.168.1.0/24                # find every SSH/TLS service on a subnet
pqcheck -v -f targets.txt                    # also list every algorithm each server accepts
pqcheck -f targets.txt --json > report.json  # machine-readable
pqcheck --flat -f targets.txt                # one row per service instead of grouping by host
```

Other flags: `--color auto|always|never`, `--no-dns` (skip hostname lookups), `--timeout 5s`, `--concurrency 16`, `--fail-on classical|non-nist|never`, `--rules file.json`. Run `pqcheck -h` for the full list.

| Target form | Meaning |
|---|---|
| `ssh://host[:port]` | SSH server |
| `https://host[:port]` (or `tls://`) | TLS service. Add `?sni=name` to send a different hostname, e.g. `https://10.0.0.9?sni=app.example.com` |
| `host:port` | Port 22 is SSH, any other port is TLS |
| `host` | Both SSH on 22 and TLS on 443; closed ports are skipped |

Results are grouped by host, with the hostname from reverse DNS when you give an IP. If a TLS server refuses connections without a hostname (reverse proxies like Nginx Proxy Manager do), pqcheck retries with the reverse-DNS name, or you can pass one with `?sni=`.

**Check reverse-proxied apps by their public hostname**, not the proxy's IP: proxies pick the certificate and settings by hostname.

## Reading the results

| Result | Meaning | What to do |
|---|---|---|
| **✔ PQ** | NIST-standard post-quantum key exchange (ML-KEM) | Nothing |
| **◐ PQ (non-NIST)** | Post-quantum, but not NIST-standardized (SSH's `sntrup761`, OpenSSH 9.0–9.8) | Fine for harvest-now-decrypt-later. ML-KEM arrives with OpenSSH 9.9+ |
| **▲ PQ (draft)** | Only pre-standard Kyber, which clients have dropped | Update the server |
| **✘ CLASSICAL** | Recorded traffic could be decrypted by a future quantum computer | Upgrade, or follow the hint pqcheck prints |
| **! ERROR** | pqcheck couldn't finish (wrong port, plain HTTP, firewall) | See the details column |

The **KEY EXCHANGE** column is what a current client (OpenSSH 10, or a current browser) would actually negotiate. If a server supports ML-KEM but is configured to prefer a classical group, it is reported as CLASSICAL with a hint, because that's what clients really get.

**Certificates** are shown for information only. Every public certificate today is RSA or ECDSA, because public CAs don't issue ML-DSA certificates yet, so a classical certificate isn't a finding. pqcheck does recognize ML-DSA and SLH-DSA certificates (e.g. from a private CA) when it sees them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing at or below the `--fail-on` level |
| 1 | At least one finding (default `--fail-on classical`; `--fail-on non-nist` also flags sntrup761) |
| 2 | Usage or configuration error |

Use it in cron or CI to catch regressions.

## How it works

- **SSH**: an SSH server sends its list of key-exchange algorithms in the clear right after the connection opens, before authentication. pqcheck reads that list and disconnects. It predicts the negotiated algorithm the same way SSH does: the first entry in the *client's* preference list that the server supports.
- **TLS key exchange**: pqcheck sends a TLS 1.3 ClientHello that lists key-exchange groups but includes no key shares. The server has to reply naming the group it wants. Removing that group and asking again enumerates every group the server accepts, including ones pqcheck can't compute itself.
- **TLS certificate**: a minimal TLS 1.3 reader completes the key exchange and decrypts only the Certificate message. It advertises ML-DSA/SLH-DSA so servers with post-quantum certificates will present them. Nothing is verified or sent beyond that.

## Rules

Which algorithm counts as what lives in [`internal/rules/rules.json`](internal/rules/rules.json), not in code. When new algorithms ship, the rules file is updated. You can also use your own:

```bash
pqcheck --rules my-rules.json -f targets.txt
```

## What it doesn't check (yet)

**The WireGuard tunnels themselves.** Tailscale, NetBird, Pangolin's tunnel, UniFi Site Magic/Teleport and plain WireGuard don't speak TLS or SSH, so a network probe can't see their handshake. pqcheck does check everything that runs *inside* them (see Tailscale and NetBird above), and that's what matters: WireGuard's handshake is classical, so a recording of a tunnel is only safe if the SSH or HTTPS inside it is post-quantum. WireGuard's only post-quantum option today is a pre-shared key. Local detectors for these tunnels are on the roadmap.

## Roadmap

- Scan history in the web UI when run long-term
- Local VPN detectors: WireGuard PSKs, Tailscale, NetBird, Pangolin/Newt
- STARTTLS (SMTP, IMAP, POP3), LDAPS, PostgreSQL/MySQL TLS, RDP, QUIC/HTTP/3
- Discover targets from Docker/Traefik/Caddy labels
- Prometheus exporter mode

## Reporting problems

- **A result looks wrong** (or a server shows as an error): [open an issue](https://github.com/serversathome/pqcheck/issues/new/choose) with the row from your output.
- **A security problem in pqcheck itself**: please report it privately. See [SECURITY.md](SECURITY.md).

## License

MIT
