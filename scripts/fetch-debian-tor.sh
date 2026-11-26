#!/usr/bin/env bash
# Extract the Tor client and its databases from Debian's authenticated packages.
set -euo pipefail
cd "$(dirname "$0")/.."
out="$PWD/build/debian-tor"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(
  cd "$work"
  apt-get download tor tor-geoipdb
)
tor=("$work"/tor_*.deb)
geoip=("$work"/tor-geoipdb_*.deb)
[[ ${#tor[@]} == 1 && ${#geoip[@]} == 1 ]]
[[ $(dpkg-deb -f "${tor[0]}" Architecture) == "$(dpkg --print-architecture)" ]]
version=$(dpkg-deb -f "${tor[0]}" Version)
[[ $version == "$(dpkg-deb -f "${geoip[0]}" Version)" ]]
dpkg-deb -x "${tor[0]}" "$work/tor"
dpkg-deb -x "${geoip[0]}" "$work/geoip"

install -Dm755 "$work/tor/usr/bin/tor" "$out/tor"
for file in geoip geoip6; do
  install -Dm644 "$work/geoip/usr/share/tor/$file" "$out/$file"
done
install -Dm644 "$work/tor/usr/share/doc/tor/copyright" "$out/copyright-tor"
install -Dm644 "$work/geoip/usr/share/doc/tor-geoipdb/copyright" "$out/copyright-geoip"
# The other dependencies belong to Debian's independent Tor service and its
# maintainer scripts, which are never copied into the Plastun package.
dpkg-deb -f "${tor[0]}" Depends | awk -F ', *' '{
  for (i=1; i<=NF; i++) if ($i ~ /^(lib|zlib)/) {
    printf "%s%s", separator, $i
    separator=", "
  }
  print ""
}' > "$out/depends"
grep -q '^lib' "$out/depends"
printf '%s\n' "$version" > "$out/version"
