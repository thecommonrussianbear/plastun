#!/usr/bin/env bash
# Builds sing-box libbox as an Android AAR: native/build/libbox.aar
# Requires: Go, JDK 17+, ANDROID_HOME and ANDROID_NDK_HOME (or an NDK under $ANDROID_HOME/ndk).
set -euo pipefail
cd "$(dirname "$0")"
source ./versions.env

case ${PLASTUN_ANDROID_TARGET:-all} in
  arm)      targets=android/arm64,android/arm ;;
  emulator) targets=android/amd64 ;;
  all)      targets=android/arm64,android/arm,android/amd64 ;;
  *) echo "Unknown PLASTUN_ANDROID_TARGET" >&2; exit 2 ;;
esac

ROOT="$PWD"
WORK="$ROOT/work"
OUT="$ROOT/build"
mkdir -p "$WORK" "$OUT"

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME="$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)"
  export ANDROID_NDK_HOME
fi

export GOBIN="$WORK/bin"
export PATH="$GOBIN:$PATH"
go install "github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE_VERSION"
go install "github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE_VERSION"

SRC="$WORK/sing-box"
if [ ! -d "$SRC/.git" ]; then
  git clone --depth 1 --branch "$SING_BOX_VERSION" https://github.com/SagerNet/sing-box "$SRC"
else
  git -C "$SRC" fetch --depth 1 origin "refs/tags/$SING_BOX_VERSION:refs/tags/$SING_BOX_VERSION"
  git -C "$SRC" checkout -q --force "$SING_BOX_VERSION"
fi

# Plastun patches: start from a clean tree, add our files, apply diffs.
git -C "$SRC" checkout -q --force "$SING_BOX_VERSION"
git -C "$SRC" clean -fdq
PATCHES="$ROOT/patches/sing-box"
(cd "$PATCHES" && find . -type f -name '*.go') | while read -r f; do
  mkdir -p "$SRC/$(dirname "$f")"
  cp "$PATCHES/$f" "$SRC/$f"
done
for p in "$PATCHES"/*.patch; do
  git -C "$SRC" apply "$p"
done

cd "$SRC"
# gomobile resolves gobind from the module graph.
go get -d "github.com/sagernet/gomobile@$GOMOBILE_VERSION" >/dev/null 2>&1 || true

LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=${SING_BOX_VERSION#v} -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="

gomobile bind -v \
  -o "$OUT/libbox.aar" \
  -target "$targets" \
  -androidapi "$ANDROID_API" \
  -javapkg=app.plastun.core \
  -libname=box \
  -trimpath \
  -ldflags "$LDFLAGS" \
  -tags "$SING_BOX_TAGS" \
  ./experimental/libbox

# Only the emulator test jobs need the Go test executable.
if [[ ${GITHUB_ACTIONS:-} == true && ${PLASTUN_ANDROID_TARGET:-all} != arm ]]; then
  CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android${ANDROID_API}-clang" \
    CGO_ENABLED=1 GOOS=android GOARCH=amd64 go test -c -trimpath -buildvcs=false \
    -ldflags "$LDFLAGS" -tags "$SING_BOX_TAGS" -o "$OUT/switches.test" ./protocol/torunix
fi
echo "Built $OUT/libbox.aar"
