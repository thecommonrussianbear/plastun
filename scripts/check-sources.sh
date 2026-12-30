#!/usr/bin/env bash
# Checks that every default resource source answers (CI, after the unit tests).
# Usage: scripts/check-sources.sh app/build/test-config/sources.tsv
# Prints one line per URL; exit code 1 when a resource has no working source.
# The User-Agent is the app's own (Go's default, see plastun_fetch.go).
set -uo pipefail
LIST="${1:-app/build/test-config/sources.tsv}"
test -s "$LIST" || { echo "::error::No resource source list"; exit 1; }
declare -A ok
fails=0
while IFS=$'\t' read -r name url; do
  [ -n "$url" ] || continue
  res=$(curl -sS -o /dev/null -w '%{http_code} %{size_download}' -A "Go-http-client/1.1" --max-time 120 -L "$url" 2>&1 | tail -1)
  code=${res%% *}
  if [ "$code" = "200" ]; then ok[$name]=1; mark=OK; else mark=FAIL; fails=$((fails + 1)); fi
  printf '%-4s %-40s %-12s %s\n' "$mark" "$name" "$res" "$url"
done < "$LIST"
echo "failed URLs: $fails"
missing=0
for name in $(cut -f1 "$LIST" | sort -u); do
  [ -n "${ok[$name]:-}" ] || { echo "::error::$name: no source answers"; missing=1; }
done
exit $missing
