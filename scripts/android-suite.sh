#!/usr/bin/env bash
# Run local device checks independently of Tor reachability.
set -euo pipefail
pkg=app.plastun.debug
out=e2e-out
mkdir -p "$out"
failed=0
record(){
  printf '%s=%s\n' "$1" "$2" | tee -a "$out/results.txt"
}
run_case(){
  local label=$1
  shift
  if "$@"; then
    record "$label" success
  else
    record "$label" failure
    failed=1
    echo "::error::Failed Android test $label"
    adb exec-out screencap -p > "$out/$label-failure.png" || true
    adb logcat -b crash -d > "$out/$label-crash.txt" || true
  fi
}
adb install -r -g "$1"
adb shell run-as "$pkg" mkdir -p files/settings shared_prefs
printf '%s\n' '{"preview_enabled":false}' > /tmp/ci-profiles.json
printf '%s\n' '<map><boolean name="enabled" value="false" /></map>' > /tmp/ci-release.xml
adb push /tmp/ci-profiles.json /data/local/tmp/ci-profiles.json
adb push /tmp/ci-release.xml /data/local/tmp/ci-release.xml
adb shell run-as "$pkg" cp /data/local/tmp/ci-profiles.json files/settings/profiles.json
adb shell run-as "$pkg" cp /data/local/tmp/ci-release.xml shared_prefs/release-checks.xml
run_case android_ui timeout 300 python3 scripts/check-android-ui.py "$1"
adb shell am force-stop "$pkg"
adb shell run-as "$pkg" rm -f files/settings/options.json shared_prefs/release-checks.xml
adb shell run-as "$pkg" cp /data/local/tmp/ci-profiles.json files/settings/profiles.json
run_case android_idle timeout 180 bash scripts/android-background.sh
if [[ ${PLASTUN_PUBLIC_TEST:-false} == true ]]; then
  if timeout 300 bash scripts/android-preview.sh; then
    record android_preview success
  else
    record android_preview failure
    echo "::warning::Android Tor preview unavailable"
  fi
  adb uninstall "$pkg"
  export PLASTUN_HANDOFF=true
  run_case android_vpn timeout 2700 bash scripts/e2e.sh "$1" "$2"
else
  record android_preview skipped
  record android_handoff skipped
  record android_vpn skipped
fi
exit "$failed"
