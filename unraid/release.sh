#!/bin/bash
# The release workflow's text steps, kept here so they can be tested:
#   release.sh notes <version>           the CHANGES block for that version
#   release.sh stamp <version> <package> write version and sha256 into pqcheck.plg
#   release.sh verify <version> <binary>... fail unless each was built from a clean checkout of HEAD
set -euo pipefail
PLG=${PLG:-pqcheck.plg}
VER=${2:?version}
[[ $VER =~ ^20[0-9]{2}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?$ ]] || { echo "not a date version: $VER" >&2; exit 1; }

case ${1:?notes, stamp or verify} in
  notes)
    block=$(awk -v v="###$VER###" '{ sub(/\r$/, "") } $0 == v { f = 1; next } /^###|^<\/CHANGES>/ { f = 0 } f' "$PLG")
    [ -n "$block" ] || { echo "no ###$VER### block in $PLG <CHANGES>" >&2; exit 1; }
    printf '%s\n' "$block"
    ;;
  stamp)
    sha=$(sha256sum "${3:?package}" | cut -d' ' -f1)
    sed -i -e "s|^\(<!ENTITY version *\)\"[^\"]*\"|\1\"$VER\"|" -e "s|^\(<!ENTITY sha256 *\)\"[^\"]*\"|\1\"$sha\"|" "$PLG"
    # fail loudly rather than publish a plg that still carries the old values
    grep -q "ENTITY version *\"$VER\"" "$PLG" && grep -q "ENTITY sha256 *\"$sha\"" "$PLG"
    echo "$VER $sha"
    ;;
  verify)
    # Go stamps the commit and a dirty-tree flag into each binary. A release
    # binary must say it came from HEAD with nothing modified or untracked.
    shift 2
    [ $# -gt 0 ] || { echo "no binaries to verify" >&2; exit 1; }
    head=$(git rev-parse HEAD)
    for bin in "$@"; do
      info=$(go version -m "$bin")
      grep -qx $'\tbuild\tvcs.revision='"$head" <<<"$info" || { echo "$bin: not built from $head" >&2; exit 1; }
      grep -qx $'\tbuild\tvcs.modified=false' <<<"$info" || { echo "$bin: built from a modified checkout" >&2; exit 1; }
    done
    echo "$head clean"
    ;;
  *)
    echo "notes, stamp or verify" >&2
    exit 2
    ;;
esac
