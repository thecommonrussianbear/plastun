#!/usr/bin/env bash
set -euo pipefail
pkg=app.plastun.debug
mkdir -p e2e-out
adb shell am force-stop "$pkg"
printf '%s\n' '{"mode":"tor","strategy":"eco","preview_enabled":true}' > /tmp/preview.json
adb push /tmp/preview.json /data/local/tmp/preview.json
adb shell run-as "$pkg" cp /data/local/tmp/preview.json files/settings/profiles.json
for name in tor-countries tor-pass tor-samples tor-live; do
  adb shell run-as "$pkg" rm -f "files/sing-box/profiles/$name.json"
done
adb shell dumpsys batterystats --reset >/dev/null
adb shell dumpsys battery unplug
finish_sample(){
  adb logcat -d -s PlastunPreview | tail -40 | tee e2e-out/preview-status.txt || true
  adb shell run-as "$pkg" stat -c '%a' app_CountryProbe/sockets app_CountryProbe/data || true
  adb shell dumpsys battery reset || true
  adb shell dumpsys batterystats "$pkg" > e2e-out/preview-power.txt || true
  adb shell dumpsys meminfo "$pkg" > e2e-out/preview-memory.txt || true
}
trap finish_sample EXIT
adb shell am start -W -n "$pkg/app.plastun.MainActivity"
for i in $(seq 1 96); do
  if adb exec-out run-as "$pkg" cat files/sing-box/profiles/tor-countries.json 2>/dev/null |
      python3 -c 'import json,sys; d=json.load(sys.stdin); assert d and all(len(k)==2 and k.isascii() and k.isalpha() and type(v)==int and v>0 for k,v in d.items())' 2>/dev/null &&
     adb exec-out run-as "$pkg" cat files/sing-box/profiles/tor-samples.json 2>/dev/null |
      python3 -c 'import json,sys; samples=json.load(sys.stdin); assert any(len(v["code"])==2 and type(v["ms"])==int and v["ms"]>0 for v in samples.values())' 2>/dev/null; then
    for path in app_CountryProbe/sockets app_CountryProbe/data; do
      mode=$(adb shell run-as "$pkg" stat -c '%a' "$path" | tr -d '\r')
      [[ $mode == 700 ]] || { echo "Unsafe Tor directory mode: $mode" >&2; exit 1; }
    done
    adb exec-out screencap -p > e2e-out/tor-preview.png
    echo "Android Tor preview passed"
    exit 0
  fi
  sleep 5
done
echo "No measured Tor country within 480 seconds" >&2
exit 1
