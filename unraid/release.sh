#!/bin/bash
# The release workflow's text steps, kept here so they can be tested:
#   release.sh notes <version>           the CHANGES block for that version
#   release.sh stamp <version> <package> write version and md5 into pqcheck.plg
set -euo pipefail
PLG=${PLG:-pqcheck.plg}
VER=${2:?version}
[[ $VER =~ ^20[0-9]{2}\.[0-9]{2}\.[0-9]{2}(\.[0-9]+)?$ ]] || { echo "not a date version: $VER" >&2; exit 1; }

case ${1:?notes or stamp} in
  notes)
    block=$(awk -v v="###$VER###" '{ sub(/\r$/, "") } $0 == v { f = 1; next } /^###|^<\/CHANGES>/ { f = 0 } f' "$PLG")
    [ -n "$block" ] || { echo "no ###$VER### block in $PLG <CHANGES>" >&2; exit 1; }
    printf '%s\n' "$block"
    ;;
  stamp)
    md5=$(md5sum "${3:?package}" | cut -d' ' -f1)
    sed -i -e "s|^\(<!ENTITY version *\)\"[^\"]*\"|\1\"$VER\"|" -e "s|^\(<!ENTITY md5 *\)\"[^\"]*\"|\1\"$md5\"|" "$PLG"
    # fail loudly rather than publish a plg that still carries the old values
    grep -q "ENTITY version *\"$VER\"" "$PLG" && grep -q "ENTITY md5 *\"$md5\"" "$PLG"
    echo "$VER $md5"
    ;;
  *)
    echo "notes or stamp" >&2
    exit 2
    ;;
esac
