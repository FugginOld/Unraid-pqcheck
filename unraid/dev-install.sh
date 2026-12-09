#!/bin/bash
# Test install on an Unraid box from a pushed commit, without a release:
#   dev-install.sh <full commit sha> <SHA256SUMS of that commit's plugin files>
# Builds both binaries in a throwaway Go container. A reboot removes it all.
set -euo pipefail
SHA=${1:?commit sha}
# The Go source is only as trustworthy as this: a branch name could move.
[[ $SHA =~ ^[0-9a-f]{40}$ ]] || { echo "need the full commit sha"; exit 1; }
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
if [ -z "${PQ_DEST:-}" ]; then
  # Register like an installed plugin (cleared by a reboot): update_cron needs the
  # entry, and `plugin remove` only runs the removal steps when it is a symlink.
  # A released install already links to the flash drive; leave that one alone.
  REG=${PQ_REG:-/var/log/plugins/pqcheck.plg}
  KEEP=${PQ_KEEP:-/var/lib/pqcheck-dev}/pqcheck.plg   # not /tmp: its removal steps run as root
  if [[ $(readlink "$REG") != /boot/* ]]; then
    install -D -m 644 "$T/pqcheck.plg" "$KEEP"   # replaces, never writes through a link
    ln -sfn "$KEEP" "$REG"
  fi
  bash "$P/scripts/install.sh"
fi
echo "INSTALLED $VER ($(wc -l < "$T/installed") files verified)"
