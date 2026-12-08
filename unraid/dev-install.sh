#!/bin/bash
# Test install on an Unraid box from a pushed commit, without a release:
#   dev-install.sh <full commit sha> <SHA256SUMS of that commit's plugin files>
# Builds both binaries in a throwaway Go container. A reboot removes it all.
set -euo pipefail
SHA=${1:?commit sha}
SUMS=$(readlink -f "${2:?checksum file}")
P=${PQ_DEST:-/usr/local/emhttp/plugins/pqcheck}
SRC=unraid/source/usr/local/emhttp/plugins/pqcheck
IMAGE=golang:1.27-alpine
VER=dev-${SHA:0:7}

if pgrep -x pqcheck-unraid >/dev/null 2>&1; then echo "NOT IDLE - nothing installed"; exit 1; fi
T=$(mktemp -d /tmp/pqcheck-dev.XXXXXX)
trap 'rm -rf "$T"' EXIT
curl -fsSL "https://codeload.github.com/FugginOld/Unraid-pqcheck/tar.gz/$SHA" | tar -xz -C "$T" --strip-components=1
(cd "$T" && sha256sum -c --quiet "$SUMS") || { echo "HASH MISMATCH - nothing installed"; exit 1; }

echo "building (the first run downloads $IMAGE)"
docker run --rm -v "$T:/src" -w /src -e CGO_ENABLED=0 "$IMAGE" sh -c "
  go build -trimpath -ldflags '-s -w -X main.version=$VER' -o $SRC/pqcheck . &&
  go build -trimpath -ldflags '-s -w -X main.version=$VER' -o $SRC/pqcheck-unraid ./cmd/pqcheck-unraid"

[ -d "$P" ] && cp -a "$P" "/tmp/pqcheck-backup-$(date +%Y%m%d-%H%M%S)"
(cd "$T/$SRC" && find . -type f) | while read -r f; do
  mode=644
  case $f in *.sh | ./pqcheck | ./pqcheck-unraid) mode=755 ;; esac
  install -D -m "$mode" "$T/$SRC/$f" "$P/$f"
done
(cd "$T/$SRC" && find . -type f -exec sha256sum {} +) > "$T/installed"
(cd "$P" && sha256sum -c --quiet "$T/installed")
[ -n "${PQ_DEST:-}" ] || bash "$P/scripts/install.sh"
echo "INSTALLED $VER ($(wc -l < "$T/installed") files verified)"
