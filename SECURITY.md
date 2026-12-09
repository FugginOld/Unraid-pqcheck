# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem.

Report it privately through GitHub: on this repository, go to **Security → Report a vulnerability** ([direct link](https://github.com/FugginOld/Unraid-pqcheck/security/advisories/new)). Include the plugin version (shown at the top of the scanner page), your Unraid version and the steps to reproduce.

Only the latest release is supported.

## What counts

- using the plugin without being signed in to Unraid;
- anything a scanned machine, or a file in the history folder, can do to the webGui or the server beyond being shown as a result;
- making the plugin connect somewhere a user didn't ask it to, including sweeping public address ranges;
- anything in the release package that isn't built from this repository.

A server being classified wrongly is a bug, not a vulnerability: please [open an issue](https://github.com/FugginOld/Unraid-pqcheck/issues/new/choose).

## What the plugin sends over the network

- **SSH:** connects, exchanges version banners and reads the server's key-exchange offer, then disconnects. It never authenticates.
- **TLS:** sends ClientHellos to learn which key-exchange groups the server accepts, and completes a handshake to read the certificate. No HTTP requests.
- **DNS:** looks up the names you give it and the reverse DNS of addresses it finds.
- **Nothing else.** No telemetry and no data sent to anyone.

## What it keeps on the server

- Settings and a summary of the last scan: `/boot/config/plugins/pqcheck`.
- Scan history: the folder in the settings, `/mnt/user/appdata/pqcheck` by default. It lists the hosts and services found on your network, so treat that share accordingly.
