# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem in pqcheck.

Report it privately through GitHub instead: on this repository, go to **Security → Report a vulnerability** ([direct link](https://github.com/serversathome/pqcheck/security/advisories/new)). Include the version (`pqcheck --version`), how you ran it (binary, `go install`, Docker, web UI) and the steps to reproduce.

You can expect a first reply within a week. Fixes ship as a new release, and the advisory is published once a fixed version is out. Reporters are credited unless they'd rather not be.

Only the latest release is supported. Please check you can reproduce the problem on it.

## What counts

Examples of what we'd treat as a vulnerability:

- getting into the web UI (`pqcheck serve`) without the access code, or using it to make pqcheck connect somewhere a user didn't ask it to (including public addresses without `--allow-public`)
- a malicious server's response crashing pqcheck, hanging it, or making it do anything beyond reporting a result
- anything in the release binaries or container images that isn't built from this repository

A server being classified wrongly (for example reported as CLASSICAL when it supports ML-KEM) is a bug, not a vulnerability: please [open an issue](https://github.com/serversathome/pqcheck/issues/new/choose).

## What pqcheck sends over the network

pqcheck is a scanner, so it's worth being clear about what it does:

- **SSH:** it connects, exchanges version banners and reads the server's key-exchange offer (`KEXINIT`), then disconnects. It never authenticates and never sends credentials.
- **TLS:** it sends TLS ClientHellos to learn which key-exchange groups the server accepts, and completes a handshake to read the certificate. It sends no HTTP requests.
- **DNS:** it looks up the names you give it and, unless you pass `--no-dns`, the reverse DNS of addresses it finds.
- **Nothing else.** No telemetry, no update checks, no data sent to the author or anyone else. Results stay on your machine. The web UI keeps them in memory only, until it shuts down.

The web UI listens on port 8484 by default, requires the access code printed in your terminal, refuses to scan public addresses unless started with `--allow-public`, and shuts itself down after 15 minutes idle.
