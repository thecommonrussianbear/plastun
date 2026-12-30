#!/usr/bin/env bash
set -euo pipefail
pkg=app.plastun.debug
out=e2e-out
mkdir -p "$out"
cleanup() {
  adb shell dumpsys deviceidle unforce >/dev/null || true
  adb shell dumpsys battery reset >/dev/null || true
  adb shell input keyevent KEYCODE_WAKEUP || true
  adb shell dumpsys deviceidle whitelist +"$pkg" >/dev/null || true
}
trap cleanup EXIT
adb shell am start -W -n "$pkg/app.plastun.MainActivity" >/dev/null
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
for attempt in $(seq 1 20); do
  if adb shell cmd jobscheduler get-job-state "$pkg" 48291 > "$out/job-before.txt" 2>&1 && ! grep -Eqi 'unknown|not found|no such' "$out/job-before.txt"; then break; fi
  sleep 1
done
test -s "$out/job-before.txt"
if grep -Eqi 'unknown|not found|no such' "$out/job-before.txt"; then exit 1; fi
adb shell dumpsys meminfo "$pkg" > "$out/memory-before.txt"
adb shell dumpsys batterystats --reset >/dev/null
adb shell dumpsys deviceidle whitelist -"$pkg" >/dev/null
adb shell dumpsys battery unplug
adb shell input keyevent KEYCODE_HOME
adb shell input keyevent KEYCODE_SLEEP
adb shell dumpsys deviceidle force-idle
sleep 30
adb shell dumpsys deviceidle get deep | tee "$out/deep-idle.txt"
grep -q IDLE "$out/deep-idle.txt"
adb shell dumpsys deviceidle unforce
adb shell input keyevent KEYCODE_WAKEUP
adb shell cmd jobscheduler run -f "$pkg" 48291 | tee "$out/job-force.txt"
grep -qi 'running job' "$out/job-force.txt"
sleep 20
adb shell cmd jobscheduler get-job-state "$pkg" 48291 > "$out/job-after.txt"
adb shell dumpsys batterystats "$pkg" > "$out/battery-sample.txt"
adb shell dumpsys meminfo "$pkg" > "$out/memory-after.txt"
if grep -Eqi 'unknown|not found|no such' "$out/job-after.txt"; then exit 1; fi
adb shell wm dismiss-keyguard
adb shell dumpsys notification | grep -F "$pkg" > "$out/notification-summary.txt" || true
adb shell am start -W -n "$pkg/app.plastun.MainActivity" | tee "$out/after-sleep.txt"
grep -q 'Status: ok' "$out/after-sleep.txt"
adb shell pidof "$pkg" >/dev/null
adb exec-out screencap -p > "$out/after-sleep.png"
test -s "$out/after-sleep.png"

python3 - "$out" <<'CHECK'
from pathlib import Path
import re,sys
folder=Path(sys.argv[1])
def pss(stage):
    text=(folder/f"memory-{stage}.txt").read_text()
    match=re.search(r"TOTAL PSS:\s*([0-9,]+)",text)
    if not match:return None
    return int(match[1].replace(",",""))
before,after=pss("before"),pss("after")
print("App PSS before and after idle (KiB)",before,after)
if before and after and after-before>131072:raise SystemExit("PSS grew by over 128 MiB")
if not before or not after:print("::warning::Android did not expose both PSS samples")
if not (folder/"battery-sample.txt").stat().st_size:raise SystemExit("Missing battery sample")
CHECK
