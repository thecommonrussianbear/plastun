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
# Collect only the probe state and whether a route was published. The full
# device log can contain server credentials and is cleared by the next case.
diagnose_vpn(){
  {
    adb logcat -d -v raw -s PlastunProbe:I | tr -d '\r' |
      grep -Ex 'VPN_CHECK [A-Za-z0-9_]{1,64}|COLD_OK [0-9]+|SCREEN_OFF_VPN_OK' | tail -20 || true
    if adb shell run-as "$pkg" test -s files/sing-box/profiles/route.json; then
      echo "Route file present"
    else
      echo "No route file"
    fi
    if adb shell pidof "$pkg:core" >/dev/null; then echo "Core running"; else echo "No core"; fi
  } | tee "$out/$1-diagnostics.txt"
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
if ! bash scripts/check-switches.sh android "$1"; then failed=1; fi
if [[ ${PLASTUN_COLD_TEST:-false} == true ]]; then
  adb install -r -g "$1"
  if timeout 720 python3 scripts/cold-start.py android "$2"; then
    record mixed_start success
  else
    record mixed_start failure
    if [[ ${PLASTUN_STRICT:-true} == true ]]; then failed=1; fi
    diagnose_vpn mixed_start
    echo "::warning::Android VPN or Tor HTTPS failed"
  fi
  if timeout "$((60 * ${PLASTUN_SOAK:-15} + 120))" python3 scripts/android-endurance.py; then
    record android_endurance success
  else
    record android_endurance failure
    diagnose_vpn android_endurance
    echo "::warning::VPN endurance or final HTTPS failed"
  fi
  if timeout 150 bash scripts/android-screen-vpn.sh; then
    record android_screen success
  else
    record android_screen failure
    diagnose_vpn android_screen
    echo "::warning::No verified HTTPS through VPN while screen off"
  fi
  # The second pass clears both apps again before configuring the outage.
  if timeout 270 python3 scripts/cold-start.py android-offline "$2"; then
    record cold_start success
  else
    record cold_start failure
    if [[ ${PLASTUN_STRICT:-true} == true ]]; then failed=1; fi
    diagnose_vpn cold_start
    echo "::warning::Android first VPN HTTPS without Tor failed"
  fi
  adb uninstall "$pkg"
  adb uninstall app.plastun.probe || true
else
  record android_endurance skipped
  record android_screen skipped
  record mixed_start skipped
  record cold_start skipped
fi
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
adb shell run-as "$pkg" rm -f files/settings/options.json shared_prefs/release-checks.xml files/sing-box/profiles/countries.json
adb shell run-as "$pkg" cp /data/local/tmp/ci-profiles.json files/settings/profiles.json
run_case android_idle timeout 180 bash scripts/android-background.sh
if [[ ${PLASTUN_PUBLIC_TEST:-false} == true ]]; then
  # Preconnection list downloads and Tor discovery have independent results.
  if timeout 75 python3 scripts/android-vpn-preview.py; then
    record android_vpn_preview success
  else
    record android_vpn_preview failure
    echo "::warning::Android VPN preview did not load and process public profiles"
  fi
  if timeout 540 bash scripts/android-preview.sh; then
    record android_preview success
  else
    record android_preview failure
    echo "::warning::Android Tor preview unavailable"
  fi
  adb uninstall "$pkg"
  export PLASTUN_HANDOFF=true
  run_case android_vpn timeout 2700 bash scripts/e2e.sh "$1" "$2"
else
  record android_vpn_preview skipped
  record android_preview skipped
  record android_handoff skipped
  record android_vpn skipped
fi
exit "$failed"
