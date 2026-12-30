#!/usr/bin/env bash
# Reimport into a fresh repository so a previous export cannot mask missing objects.
set -euo pipefail
dir=${1:?Package directory required}
rpms=("$dir"/*.rpm)
bundles=("$dir"/*.flatpak)
[[ ${#rpms[@]} == 1 && -s ${rpms[0]} && ${#bundles[@]} == 1 && -s ${bundles[0]} ]]
rpmkeys --checksig --nosignature "${rpms[0]}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rpm -qpl "${rpms[0]}" > "$work/files"
for path in /usr/bin/plastun /opt/plastun/AppRun /opt/plastun/usr/bin/Plastun; do
  grep -Fxq "$path" "$work/files"
done
repo=$work/repo
ostree --repo="$repo" init --mode=archive-z2
flatpak build-import-bundle "$repo" "${bundles[0]}"
ostree --repo="$repo" fsck
ref=app/app.plastun.Client/x86_64/stable
ostree --repo="$repo" cat "$ref" /metadata > "$work/metadata"
grep -Fxq 'command=plastun' "$work/metadata"
grep -Fxq 'runtime=org.freedesktop.Platform/x86_64/25.08' "$work/metadata"
ostree --repo="$repo" ls "$ref" /files/bin/plastun /files/client/Plastun
