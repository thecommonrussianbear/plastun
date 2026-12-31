#!/usr/bin/env bash
# Builds the lyrebird pluggable transport (obfs4, webtunnel, snowflake, meek) as an
# Android executable for each ABI and places it where Android installs native
# libraries: native/build/jniLibs/<abi>/liblyrebird.so
# Plastun starts it and passes its local SOCKS addresses to Tor.
# Built with cgo against the NDK so that name resolution uses bionic.
set -euo pipefail
cd "$(dirname "$0")"
source ./versions.env

target=${PLASTUN_ANDROID_TARGET:-all}
case "$target" in
  arm|emulator|all) ;;
  *) echo "Unknown PLASTUN_ANDROID_TARGET" >&2; exit 2 ;;
esac

ROOT="$PWD"
WORK="$ROOT/work"
OUT="$ROOT/build/jniLibs"
mkdir -p "$WORK" "$OUT"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME="$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)"
fi
TOOLCHAIN="$(ls -d "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin | head -1)"

SRC="$WORK/lyrebird"
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$LYREBIRD_VERSION" \
    https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird.git "$SRC"
else
  git -C "$SRC" fetch --depth 1 origin "refs/tags/$LYREBIRD_VERSION:refs/tags/$LYREBIRD_VERSION"
  git -C "$SRC" checkout -q --force "$LYREBIRD_VERSION"
fi

build() { # abi goarch cc [goarm]
  local abi="$1" goarch="$2" cc="$3" goarm="${4:-}"
  mkdir -p "$OUT/$abi"
  (cd "$SRC" && \
    CGO_ENABLED=1 GOOS=android GOARCH="$goarch" GOARM="$goarm" \
    CC="$TOOLCHAIN/$cc" \
    go build -trimpath -buildvcs=false \
      -ldflags "-checklinkname=0 -s -w -buildid= -X main.lyrebirdVersion=${LYREBIRD_VERSION#lyrebird-}" \
      -o "$OUT/$abi/liblyrebird.so" ./cmd/lyrebird)
  echo "Built $OUT/$abi/liblyrebird.so"
}

if [[ $target != emulator ]]; then
  build arm64-v8a   arm64 "aarch64-linux-android${ANDROID_API}-clang"
  build armeabi-v7a arm   "armv7a-linux-androideabi${ANDROID_API}-clang" 7
fi
if [[ $target != arm ]]; then
  build x86_64      amd64 "x86_64-linux-android${ANDROID_API}-clang"
fi
