#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rev=414485f85d1127be6e9a62b8070608f0575b9d9e
repo="$PWD/work/igareck-src"
if [[ ! -d "$repo/.git" ]]; then
  git init -q "$repo"
  git -C "$repo" fetch --depth 1 https://github.com/igareck/anti-dpi-for-russia.git "$rev"
  git -C "$repo" checkout --detach FETCH_HEAD
fi
[[ $(git -C "$repo" rev-parse HEAD) == "$rev" ]]
git -C "$repo" diff --exit-code HEAD -- android
out="$PWD/build/igareck"
src="$repo/android"
java="$out/java/com/igareck/antidpi"
mkdir -p "$out/assets/igareck" "$java"
cp -r "$src/app/src/main/assets/nfqws2" "$out/assets/"
cp -r "$src/app/src/main/assets/licenses" "$src"/{LICENSE,THIRD_PARTY_NOTICES.md,SOURCE_LOCK.json} "$out/assets/igareck/"
cp "$src"/app/src/main/java/com/igareck/antidpi/{PacketBuilder,PacketCommand,Catalogue,TcpIds,DiscordProfiles,QuicProfiles}.java "$java/"
sed 's/AppLog.VERSION/"2.2"/' "$src/app/src/main/java/com/igareck/antidpi/TapSession.java" >"$java/TapSession.java"
sed 's/PACKAGE_NAME="com.igareck.antidpi"/PACKAGE_NAME=app.plastun.BuildConfig.APPLICATION_ID/' "$src/app/src/main/java/com/igareck/antidpi/AppIdentity.java" >"$java/AppIdentity.java"
python3 "$src/tools/build_nfqws2.py" --abi arm64-v8a --ndk "${ANDROID_NDK_HOME:-$PWD/work/android-ndk-r28c}" --output "$out"
