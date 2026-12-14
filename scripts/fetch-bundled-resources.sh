#!/usr/bin/env bash
# Downloads the starter set of resources that ship inside the APK
# (build/bundled-assets/bundled/*). The app replaces them with fresh copies
# at runtime; these only make the first start work without network access
# to the update sources.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  "") OUT="build/bundled-assets/bundled"; platform=android ;;
  --debian) OUT="build/debian-assets"; platform=desktop ;;
  *) echo "Usage: $0 [--debian]" >&2; exit 2 ;;
esac
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

fetch() { # url dest min_bytes
  curl -fsSL --retry 4 --retry-delay 5 -o "$TMP/$2" "$1" || return 1
  local size; size=$(stat -c %s "$TMP/$2")
  if [ "$size" -lt "$3" ]; then
    echo "$1: only $size bytes, expected at least $3" >&2
    return 1
  fi
}

"${PYTHON:-python3}" scripts/shared-policy.py --starter "$platform" > "$TMP/sources.tsv"
while IFS=$'\t' read -r -a row; do
  name=${row[0]}
  index=${row[1]}
  minimum=${row[2]}
  requirement=${row[3]}
  case "$name" in
    bridges.txt | whitelist-vless.txt) dest="$name.$index" ;;
    *) dest="$name" ;;
  esac
  downloaded=false
  for url in "${row[@]:4}"; do
    if fetch "$url" "$dest" "$minimum"; then
      downloaded=true
      break
    fi
  done
  if ! "$downloaded"; then
    rm -f "$TMP/$dest"
    if [[ $requirement == required ]]; then
      echo "Cannot bundle $name (part $index)" >&2
      exit 1
    fi
  fi
done < "$TMP/sources.tsv"
rm "$TMP/sources.tsv"

# Parts are already ranked in the catalog, best first.
grep -hE '^(obfs4 |webtunnel |[0-9]|\[)' "$TMP"/bridges.txt.* \
  | tr -d '\r' | awk '!seen[$0]++' > "$TMP/bridges.txt"
[ "$(wc -l < "$TMP/bridges.txt")" -ge 5 ] || { echo "too few bridges" >&2; exit 1; }
rm "$TMP"/bridges.txt.*

if compgen -G "$TMP/whitelist-vless.txt.*" > /dev/null; then
  # Interleave the subscriptions so each contributes to the first 20 usable servers.
  awk 'FNR == 1 { rank = 0 } /^vless:\/\// { sub(/\r$/, ""); printf "%d\t%s\n", ++rank, $0 }' \
    "$TMP"/whitelist-vless.txt.* | sort -s -n -k1,1 | cut -f2- \
    | awk '!seen[$0]++' > "$TMP/whitelist-vless.txt"
  rm "$TMP"/whitelist-vless.txt.*
  if [ "$(wc -l < "$TMP/whitelist-vless.txt")" -lt 3 ]; then
    rm "$TMP/whitelist-vless.txt"
  fi
fi
if [ "${1:-}" != "--debian" ] && [ ! -f "$TMP/whitelist-vless.txt" ]; then
  echo "too few VLESS servers" >&2
  exit 1
fi

rm -rf "$OUT" && mkdir -p "$OUT"
mv "$TMP"/* "$OUT/"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/fetched-at"
ls -l "$OUT"
