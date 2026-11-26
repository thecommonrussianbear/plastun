#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:-0.1.0~dev}
dpkg --validate-version "$version"
architecture=$(dpkg --print-architecture)
tor_dir=build/debian-tor
tor_depends=$(cat "$tor_dir/depends")
[[ -n $tor_depends ]]

stage=$(mktemp -d)
chmod 0755 "$stage"
trap 'rm -rf "$stage"' EXIT
install -d "$stage/DEBIAN" dist
install -Dm755 debian/postinst "$stage/DEBIAN/postinst"
install -Dm755 debian/prerm "$stage/DEBIAN/prerm"
install -Dm755 debian/postrm "$stage/DEBIAN/postrm"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: plastun
Version: $version
Architecture: $architecture
Maintainer: Plastun
Section: net
Priority: optional
Depends: python3, systemd, curl, ca-certificates, util-linux, python3-gi, gsettings-desktop-schemas, dconf-gsettings-backend, sudo, $tor_depends
Description: Plastun standalone Tor VPN
 Plastun network service for Debian.
CONTROL

install -Dm600 /dev/null "$stage/etc/plastun/bridges.txt"
install -Dm600 debian/sources.json "$stage/etc/plastun/sources.json"
printf "%s\n" /etc/plastun/bridges.txt /etc/plastun/sources.json > "$stage/DEBIAN/conffiles"
python3 scripts/stage-desktop.py --core "$stage/usr/lib/plastun" --starters "$stage/usr/share/plastun"
chmod 0755 "$stage/usr/lib/plastun/run" "$stage/usr/lib/plastun/resources.py"
install -Dm644 debian/plastun-resources-user@.service "$stage/usr/lib/systemd/user/plastun-resources@.service"
install -Dm644 debian/plastun-resources-system@.service "$stage/usr/lib/systemd/system/plastun-resources@.service"
for scope in user system; do
  install -Dm644 debian/plastun-resources.timer "$stage/usr/lib/systemd/$scope/plastun-resources.timer"
done
install -Dm755 debian/desktop-proxy "$stage/usr/lib/plastun/desktop-proxy"
install -Dm755 debian/plastun "$stage/usr/bin/plastun"
for size in 48 64 128 256 512; do
  install -Dm644 "debian/icons/$size/plastun.png" "$stage/usr/share/icons/hicolor/${size}x${size}/apps/plastun.png"
done
install -Dm644 debian/plastun.desktop "$stage/usr/share/applications/plastun.desktop"
install -Dm644 debian/plastun-proxy.service "$stage/usr/lib/systemd/user/plastun-proxy.service"
install -Dm644 debian/plastun.service "$stage/usr/lib/systemd/system/plastun.service"
for component in sing-box lyrebird; do
  install -Dm755 "native/build/linux/$component" "$stage/usr/lib/plastun/$component"
done
install -Dm755 "$tor_dir/tor" "$stage/usr/lib/plastun/tor"
for resource in geoip geoip6 version; do
  install -Dm644 "$tor_dir/$resource" "$stage/usr/share/plastun/tor/$resource"
done
for license in copyright-tor copyright-geoip; do
  install -Dm644 "$tor_dir/$license" "$stage/usr/share/doc/plastun/licenses/$license"
done
for license in sing-box lyrebird lyrebird-GPL3; do
  install -Dm644 "native/build/linux/licenses/$license" "$stage/usr/share/doc/plastun/licenses/$license"
done
install -Dm644 README.md "$stage/usr/share/doc/plastun/README.md"
install -Dm644 debian/icons/128/plastun.png "$stage/usr/share/doc/plastun/debian/icons/128/plastun.png"
for screenshot in docs/screenshots/*.png docs/screenshots/*.gif; do
  install -Dm644 "$screenshot" "$stage/usr/share/doc/plastun/$screenshot"
done
dpkg-deb --root-owner-group --build "$stage" "dist/plastun_${version}_${architecture}.deb"
