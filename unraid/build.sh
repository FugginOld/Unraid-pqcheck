#!/bin/bash
# Build the release package: unraid/build.sh <version, e.g. 2026.12.08>
set -euo pipefail
VERSION=${1:?usage: build.sh <version>}
cd "$(dirname "$0")/.."
SRC=unraid/source
OUT=unraid/build
rm -rf "$OUT"
mkdir -p "$OUT/root"
cp -R "$SRC/." "$OUT/root/"
P=$OUT/root/usr/local/emhttp/plugins/pqcheck
build() { CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$1" "$2"; }
build "$P/pqcheck" .
build "$P/pqcheck-unraid" ./cmd/pqcheck-unraid
find "$OUT/root" -type d -exec chmod 755 {} +
find "$OUT/root" -type f -exec chmod 644 {} +
chmod 755 "$P/pqcheck" "$P/pqcheck-unraid" "$P"/scripts/*.sh
PKG=$OUT/pqcheck-$VERSION-x86_64-1.txz
tar --owner=root --group=root -C "$OUT/root" -cJf "$PKG" usr
echo "$PKG"
echo "md5: $(md5sum "$PKG" | cut -d' ' -f1)"
