#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source ./versions.env
root=$PWD
out="$root/build/windows"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
export CGO_ENABLED=0 GOOS=windows GOARCH=amd64

git clone --depth 1 --branch "$SING_BOX_VERSION" https://github.com/SagerNet/sing-box "$work/sing-box"
patches="$root/patches/sing-box"
install -D "$patches/protocol/torunix/outbound.go" "$work/sing-box/protocol/torunix/outbound.go"
install -D "$patches/protocol/torunix/bridge_pool.go" "$work/sing-box/protocol/torunix/bridge_pool.go"
cp "$patches"/protocol/torunix/profiles*.go "$work/sing-box/protocol/torunix/"
cp "$patches/protocol/torunix/bridge_pool_test.go" "$work/sing-box/protocol/torunix/"
git -C "$work/sing-box" apply "$patches/registry.patch"
(
  cd "$work/sing-box"
  go vet -tags "$SING_BOX_TAGS" ./protocol/torunix
  if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    mkdir -p "$root/work"
    go test -c -trimpath -ldflags="-checklinkname=0" -tags "$SING_BOX_TAGS" -o "$root/work/switches.test.exe" ./protocol/torunix
  fi
  go test -count=1 -ldflags="-checklinkname=0" -tags "$SING_BOX_TAGS" ./protocol/torunix
  if [[ ${PLASTUN_TEST_ONLY:-0} == 1 ]]; then exit 0; fi
  go build -trimpath -buildvcs=false -tags "$SING_BOX_TAGS" \
    -ldflags "-checklinkname=0 -s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${SING_BOX_VERSION#v}" \
    -o "$out/sing-box.exe" ./cmd/sing-box
)
if [[ ${PLASTUN_TEST_ONLY:-0} == 1 ]]; then exit 0; fi
install -Dm644 "$work/sing-box/LICENSE" "$out/licenses/sing-box"
lyrebird_version=${LYREBIRD_VERSION#lyrebird-}
lyrebird_archive="$work/lyrebird.tar.xz"
curl -fsSL --retry 3 \
  "https://deb.debian.org/debian/pool/main/l/lyrebird/lyrebird_${lyrebird_version}.orig.tar.xz" \
  -o "$lyrebird_archive"
printf '%s  %s\n' "$LYREBIRD_DEBIAN_SOURCE_SHA256" "$lyrebird_archive" | sha256sum -c -
mkdir "$work/lyrebird"
tar -xJf "$lyrebird_archive" --strip-components=1 -C "$work/lyrebird"
(
  cd "$work/lyrebird"
  go build -trimpath -buildvcs=false \
    -ldflags "-checklinkname=0 -s -w -buildid= -X main.lyrebirdVersion=${LYREBIRD_VERSION#lyrebird-}" \
    -o "$out/lyrebird.exe" ./cmd/lyrebird
)
install -Dm644 "$work/lyrebird/LICENSE" "$out/licenses/lyrebird"
install -Dm644 "$work/lyrebird/LICENSE-GPL3.txt" "$out/licenses/lyrebird-GPL3"
