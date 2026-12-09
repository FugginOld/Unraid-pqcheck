#!/bin/bash
# bash unraid/tests/release_test.sh — the release steps against a copy of the plg.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp pqcheck.plg "$tmp/pqcheck.plg"
printf 'package' > "$tmp/pkg.txz"
sha=$(sha256sum "$tmp/pkg.txz" | cut -d' ' -f1)
rel() { PLG="$tmp/pqcheck.plg" bash unraid/release.sh "$@"; }
fail=0
ok() { if ! eval "$1"; then echo "FAIL: $2"; fail=1; fi; }

# the newest block, so old ones can be trimmed without breaking this
newest=$(grep -m1 -oE '^###[0-9.]+###' pqcheck.plg | tr -d '#\r')
ok '[ -n "$(rel notes "$newest")" ]' "notes come from the CHANGES block"
ok '! rel notes "$newest" | grep -q "###\|</CHANGES>"' "only that block"
ok '! rel notes 2099.01.01 >/dev/null 2>&1' "no CHANGES block, no release"
ok '! rel stamp "1.0; rm -rf x" "$tmp/pkg.txz" >/dev/null 2>&1' "version must be a date"
rel stamp 2027.01.02 "$tmp/pkg.txz" >/dev/null
ok 'grep -q "ENTITY version *\"2027.01.02\"" "$tmp/pqcheck.plg"' "version written"
ok 'grep -q "ENTITY sha256 *\"$sha\"" "$tmp/pqcheck.plg"' "sha256 written"
ok 'grep -q "<SHA256>&sha256;</SHA256>" "$tmp/pqcheck.plg" && ! grep -q "<MD5>" "$tmp/pqcheck.plg"' "package pinned by sha256"
ok '[ "$(grep -c "" "$tmp/pqcheck.plg")" = "$(grep -c "" pqcheck.plg)" ]' "nothing else added or lost"
[ $fail = 0 ] && echo "release: all passed"
exit $fail
