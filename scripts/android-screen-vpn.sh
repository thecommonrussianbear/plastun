#!/usr/bin/env bash
# Runs on the disposable emulator while the first VPN session is still active.
set -euo pipefail
pkg=app.plastun.debug
out=e2e-out
[[ $(adb shell getprop ro.kernel.qemu | tr -d '\r') == 1 ||
   $(adb shell getprop ro.boot.qemu | tr -d '\r') == 1 ]]
core_pid() { adb shell pidof "$pkg:core" | tr -d '\r'; }
restore_screen() {
  adb shell input keyevent KEYCODE_WAKEUP || true
  adb shell wm dismiss-keyguard || true
  adb shell dumpsys battery reset >/dev/null || true
}
trap restore_screen EXIT
trap 'exit 1' INT TERM
pid=$(core_pid)
[[ $pid =~ ^[0-9]+$ ]]
adb shell dumpsys meminfo "$pid" > "$out/vpn-memory-before.txt"
adb shell dumpsys batterystats --reset >/dev/null
adb shell dumpsys battery unplug
adb shell am force-stop app.plastun.probe
adb logcat -c
adb shell am start -W -n app.plastun.probe/.ProbeActivity --ez cold true --ez screen_off true
# Do not background the activity before its independent client is running.
ready=false
for attempt in {1..40}; do
  if adb logcat -d -v raw -s PlastunProbe:I | tr -d '\r' | grep -Fx 'VPN_CHECK screen_ready'; then
    ready=true
    break
  fi
  sleep .2
done
[[ $ready == true ]] || { echo "Screen probe did not start"; exit 1; }
adb shell input keyevent KEYCODE_SLEEP
for attempt in {1..50}; do
  sleep 2
  [[ $(core_pid) == "$pid" ]]
  if adb logcat -d -v raw -s PlastunProbe:I | tr -d '\r' | grep -Fx SCREEN_OFF_VPN_OK; then
    adb shell dumpsys meminfo "$pid" > "$out/vpn-memory-after.txt"
    adb shell dumpsys batterystats "$pkg" > "$out/vpn-battery.txt"
    grep -q TOTAL "$out/vpn-memory-before.txt"
    grep -q TOTAL "$out/vpn-memory-after.txt"
    test -s "$out/vpn-battery.txt"
    exit 0
  fi
done
exit 1
