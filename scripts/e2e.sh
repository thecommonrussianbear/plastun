#!/usr/bin/env bash
# End-to-end test on an emulator (CI job "e2e"), x86_64 debug build:
#   1. install Plastun and the probe app, allow the VPN without a dialog
#   2. connect and wait until tor has bootstrapped through the bridges
#   3. the probe app fetches a foreign and a Russian URL through the VPN:
#      the foreign one must come from a Tor exit, the Russian one must not
# Logs go to e2e-out/.
# Usage: scripts/e2e.sh <plastun-debug.apk> <probe.apk>
set -uo pipefail

APP_APK="$1"; PROBE_APK="$2"
PKG=app.plastun.debug
OUT=e2e-out
mkdir -p "$OUT"

# With pipefail, grep -q can turn a match near the start of a long log into
# an upstream SIGPIPE. Read the whole stream and preserve real adb failures.
stream_matches() { grep -a "$@" > /dev/null; }

fail() { echo "E2E FAIL: $*"; collect; exit 1; }
collect() {
  for f in tor.log tor-daemon.log sing-box.log; do
    adb shell run-as $PKG cat "files/logs/$f" > "$OUT/$f" 2>&1 || true
  done
  adb shell run-as $PKG cat files/lyrebird/lyrebird.log > "$OUT/lyrebird.log" 2>&1 || true
  adb logcat -d > "$OUT/logcat.txt" 2>&1 || true
}

for db in tor-geoip tor-geoip6; do
  bytes=$(unzip -p "$APP_APK" "assets/bundled/$db" | wc -c)
  [ "$bytes" -ge 1000000 ] || fail "missing or incomplete $db in APK"
done
adb install -r -g "$APP_APK" || fail "install app"
adb install -r "$PROBE_APK" || fail "install probe"
adb shell appops set $PKG ACTIVATE_VPN allow || fail "appops"
# Match the app's Settings → Background activity → Allow action by removing battery restrictions.
adb shell dumpsys deviceidle whitelist +$PKG > /dev/null || echo "::warning::cannot whitelist from doze"
adb logcat -c


echo '{"mode":"tor","preview_enabled":false}' > /tmp/profiles.json
adb push /tmp/profiles.json /data/local/tmp/profiles.json
adb shell run-as "$PKG" mkdir -p files/settings
adb shell run-as "$PKG" cp /data/local/tmp/profiles.json files/settings/profiles.json || fail "Tor mode"
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true || fail "start activity"

echo "waiting for the VPN process…"
for _ in $(seq 1 45); do
  adb shell pidof $PKG:core > /dev/null && break
  sleep 2
done
adb shell pidof $PKG:core > /dev/null || fail "VPN process did not start"

# Capture the connection before waiting for Tor to finish bootstrapping.
adb exec-out screencap -p > "$OUT/screen-connecting.png" ||
  rm -f "$OUT/screen-connecting.png"
echo "waiting for tor (up to 8 min)…"
ok=""
for _ in $(seq 1 96); do
  sleep 5
  daemon=$(adb shell run-as $PKG cat files/logs/tor-daemon.log 2>/dev/null || true)
  ctl=$(adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null || true)
  echo "$daemon" | grep -E "Bootstrapped|\[err\]|\[warn\]" | tail -1
  if echo "$ctl" | stream_matches -E "^[0-9:]+ ERROR "; then echo "$ctl" | grep -E "^[0-9:]+ ERROR "; break; fi
  if ! adb shell pidof $PKG:core > /dev/null; then echo "core process is not running"; break; fi
  if echo "$daemon" | stream_matches "Bootstrapped 100%"; then ok=1; break; fi
done
if [ -z "$ok" ]; then
  echo "Last Tor bootstrap milestones and exit probe diagnostics:"
  echo "$daemon" | grep "Bootstrapped" | tail -8
  echo "$ctl" | grep "exit probe:" | tail -20
  adb shell run-as "$PKG" ls -l files/resources/tor-geoip files/resources/tor-geoip6 || true
  echo "$daemon" | grep -Ei 'Parsing GEOIP|Failed to open GEOIP' | tail -6
  adb shell run-as "$PKG" cat app_BridgeProbe/probe.log 2>/dev/null | grep -E 'Bootstrapped|Parsing GEOIP|Failed to open GEOIP' | tail -10
  fail "tor did not bootstrap"
fi

for _ in $(seq 1 12); do
  adb shell run-as $PKG cat files/logs/tor.log | stream_matches "VPN is up" && break
  sleep 5
done
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "VPN is up" || fail "sing-box did not start"

# The lifecycle (CoreMachine) logs every transition as "state: FROM → TO (event)".
for _ in $(seq 1 12); do
  adb shell run-as $PKG cat files/logs/tor.log | stream_matches "state: CONNECTING → CONNECTED" && break
  sleep 5
done
adb shell run-as $PKG cat files/logs/tor.log | grep "state: " || true
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "state: STARTING → CONNECTING" || fail "no STARTING → CONNECTING"
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "state: CONNECTING → CONNECTED" || fail "no CONNECTING → CONNECTED"

# Resource refresh depends on external mirrors. Both starter files must ship in the APK.
for _ in $(seq 1 12); do
  adb shell run-as $PKG cat files/logs/tor.log | stream_matches -E "resources: tor-geoip (updated|up to date)|tor-geoip: no source" && break
  sleep 5
done
adb shell run-as $PKG cat files/logs/tor.log | stream_matches -E "resources: tor-geoip (updated|up to date)" \
  && echo "TOR GEOIP UPDATE: OK" \
  || echo "::warning::tor GeoIP did not update: $(adb shell run-as $PKG cat files/logs/tor.log | grep 'tor-geoip' | tail -2 | tr '\n' ' ')"

# Anti-DPI (on by default): lyrebird's bridge connections enter sing-box via pt-in.
for _ in $(seq 1 20); do
  adb shell run-as $PKG cat files/logs/sing-box.log | stream_matches "inbound/mixed\[pt-in\]" && break
  sleep 3
done
adb shell run-as $PKG cat files/logs/sing-box.log | stream_matches "inbound/mixed\[pt-in\]" \
  || fail "bridge connections did not go through the anti-DPI entry"

adb shell run-as $PKG cat files/logs/tor.log | stream_matches "default network: tun" \
  && fail "the VPN's own tun0 became sing-box's default network"
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "bypasses the VPN" || fail "app not excluded from its VPN"

# Resource updater: the bridge list must be fetched (or found up to date) from a mirror.
for _ in $(seq 1 30); do
  adb shell run-as $PKG cat files/logs/tor.log | stream_matches -E "resources: bridges.txt (updated|up to date)" && break
  sleep 3
done
adb shell run-as $PKG cat files/logs/tor.log | stream_matches -E "resources: bridges.txt (updated|up to date)" \
  || fail "bridge list was not updated"
adb shell run-as $PKG cat files/resources/state.json > "$OUT/resources-state.json" 2>&1 || true

run_probe() {
  adb logcat -c
  adb shell am force-stop app.plastun.probe
  adb shell am start -W -n app.plastun.probe/.ProbeActivity > /dev/null || fail "start probe"
  for _ in $(seq 1 70); do
    sleep 3
    adb logcat -d -s PlastunProbe | stream_matches "PROBE DONE" && return 0
  done
  return 1
}
run_probe || { echo "probe silent, retrying once"; run_probe; }
adb logcat -d -s PlastunProbe | tee "$OUT/probe.txt"
collect

grep -q 'PROBE tor OK 200 .*"IsTor":true' "$OUT/probe.txt" || fail "foreign site did not see a Tor exit"
grep "PROBE ru " "$OUT/probe.txt" | stream_matches "OK 200" || fail "Russian site unreachable"
# Russian names may resolve to IPv6 only when the physical network has IPv6.
if adb shell run-as $PKG cat files/logs/tor.log | grep "default network:" | tail -1 | stream_matches "ipv6 false"; then
  grep "PROBE ru-dns " "$OUT/probe.txt" | stream_matches "\[.*:.*\]" && fail "ya.ru resolved to IPv6 on a network without IPv6"
fi

# Routing, from sing-box's own log: yandex.ru resolved by the Russian resolver
# to real addresses and connected directly; check.torproject.org via tor.
# (Yandex's IP echo answers 127.0.0.1 to datacenter clients, so the IP it
# reports cannot be compared with the runner's.)
SB="$OUT/sing-box.log"
grep -q "outbound/tor-unix\[tor\]: outbound connection to check.torproject.org:443" "$SB" \
  || fail "check.torproject.org did not go through tor"
RU_IPS=$(grep -oE "exchanged A yandex\.ru\. [0-9]+ IN A [0-9.]+" "$SB" | awk '{print $NF}' | sort -u)
[ -n "$RU_IPS" ] || fail "yandex.ru was not resolved by the Russian resolver"
direct=""
for ip in $RU_IPS; do
  grep -q "outbound/direct\[direct\]: outbound connection to $ip:443" "$SB" && direct=1
done
[ -n "$direct" ] || fail "yandex.ru did not go direct"
if grep -q "outbound/tor-unix\[tor\]: outbound connection to yandex.ru" "$SB"; then
  fail "yandex.ru went through tor"
fi
# Screenshots of every tab while connected (for reviewing the UI).
tap_text() { # taps the centre of the first UI node whose text is $1
  adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1
  local b
  b=$(adb shell cat /sdcard/ui.xml | tr '>' '\n' | grep "text=\"$1\"" | head -1 | grep -oE 'bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"' | grep -oE '[0-9]+')
  [ -n "$b" ] || return 1
  set -- $b
  adb shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
shot() { sleep 2; adb exec-out screencap -p > "$OUT/screen-$1.png"; }
adb shell am start -n $PKG/app.plastun.MainActivity > /dev/null
shot home
for t in Приложения Журнал Ещё; do tap_text "$t" && shot "$t"; done
tap_text "Ресурсы  ›" && shot resources
tap_text Сеть || true
collect

# Restricted to the disposable CI emulator. A transport must be observed by the VPN.
last_link() {
  adb shell run-as "$PKG" cat files/logs/tor.log 2>/dev/null |
    tr -d '\r' | awk '/default network: / {t="none"; if ($NF ~ /^transport=/) {split($NF,a,"="); t=a[2]}} END {print t}'
}
wait_link() {
  local target=$1 link
  for attempt in $(seq 1 45); do
    link=$(last_link)
    if [[ $link == "$target" ]]; then echo "$link" >> "$OUT/handoff.txt"; return 0; fi
    sleep 2
  done
  echo "Timed out waiting for $target, last VPN transport: $link" >&2
  return 1
}
verify_link() {
  local label=$1
  [[ $(adb shell pidof "$PKG:core" | tr -d '\r') == "$core_pid" ]] || return 1
  run_probe || return 1
  adb logcat -d -s PlastunProbe > "$OUT/probe-$label.txt"
  grep -q 'PROBE tor OK 200 .*"IsTor":true' "$OUT/probe-$label.txt" || return 1
  [[ $(last_link) == "$label" && $(adb shell pidof "$PKG:core" | tr -d '\r') == "$core_pid" ]]
}
handoff() (
  [[ $(adb shell getprop ro.kernel.qemu | tr -d '\r') == 1 ||
     $(adb shell getprop ro.boot.qemu | tr -d '\r') == 1 ]] || exit 2
  core_pid=$(adb shell pidof "$PKG:core" | tr -d '\r')
  [[ $core_pid =~ ^[0-9]+$ ]] || exit 1
  data=$(adb shell settings get global mobile_data | tr -d '\r')
  wifi=$(adb shell settings get global wifi_on | tr -d '\r')
  restore_link() {
    adb shell svc wifi enable
    if [[ "$data" == 0 ]]; then adb shell svc data disable; fi
    if [[ "$wifi" == 0 ]]; then adb shell svc wifi disable; fi
  }
  trap restore_link EXIT
  trap 'exit 1' TERM INT
  adb shell svc wifi enable || exit 1
  if [[ $(last_link) != wifi ]]; then
    adb shell cmd wifi connect-network AndroidWifi open || true
  fi
  wait_link wifi || exit 2
  adb emu gsm data home || echo "::warning::Could not preset emulator data registration"
  adb shell svc data enable || exit 1
  adb shell svc wifi disable || exit 1
  wait_link cellular || {
    adb shell pidof "$PKG:core" >/dev/null || exit 1
    if adb shell dumpsys connectivity | grep -Ei 'Transports:.*CELLULAR' >/dev/null; then exit 1; fi
    exit 2
  }
  verify_link cellular || exit 1
  adb shell svc wifi enable || exit 1
  wait_link wifi || exit 1
  verify_link wifi || exit 1
  exit 0
)
if [[ ${PLASTUN_HANDOFF:-false} == true ]]; then
  handoff
  case $? in
    0) outcome=success ;;
    2) outcome=skipped; echo "::warning::No usable emulator Wi-Fi/cellular pair" ;;
    *) outcome=failure; echo "::warning::VPN handoff failed" ;;
  esac
  echo "android_handoff=$outcome" >> "$OUT/results.txt"
fi

# After disconnecting, the device must be back on its normal network.
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true || fail "disconnect"
for _ in $(seq 1 30); do
  adb shell pidof $PKG:core > /dev/null || break
  sleep 2
done
adb shell pidof $PKG:core > /dev/null && fail "VPN process still running after disconnect"
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "state: STOPPING → STOPPED" || fail "no STOPPING → STOPPED"
sleep 3
adb exec-out screencap -p > "$OUT/screen-disconnected.png" ||
  rm -f "$OUT/screen-disconnected.png"
adb logcat -c
adb shell am start -n app.plastun.probe/.ProbeActivity || fail "start probe after disconnect"
for _ in $(seq 1 60); do
  sleep 3
  adb logcat -d -s PlastunProbe | stream_matches "PROBE DONE" && break
done
adb logcat -d -s PlastunProbe | tee "$OUT/probe-after-disconnect.txt"
grep -q 'PROBE tor OK 200 .*"IsTor":false' "$OUT/probe-after-disconnect.txt" \
  || fail "no direct internet after disconnect"
grep "PROBE ru " "$OUT/probe-after-disconnect.txt" | stream_matches "OK 200" || fail "Russian site unreachable after disconnect"
# Per-app "direct": the probe is excluded from the VPN, so even with the VPN on
# a foreign site must see the runner's own address, not a Tor exit.
printf '{"app.plastun.probe":"direct"}' > "$OUT/apps.json"
adb push "$OUT/apps.json" /data/local/tmp/apps.json > /dev/null && adb shell chmod 644 /data/local/tmp/apps.json
adb shell run-as $PKG mkdir -p files/settings
adb shell run-as $PKG cp /data/local/tmp/apps.json files/settings/apps.json || fail "write per-app rules"
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null || fail "reconnect"
for _ in $(seq 1 60); do
  sleep 3
  adb shell run-as $PKG cat files/logs/tor.log | stream_matches "app.plastun.probe bypasses the VPN" && break
done
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "app.plastun.probe bypasses the VPN" || fail "probe not excluded"
run_probe || fail "probe (direct mode) did not finish"
adb logcat -d -s PlastunProbe | tee "$OUT/probe-app-direct.txt"
grep -q 'PROBE tor OK 200 .*"IsTor":false' "$OUT/probe-app-direct.txt" || fail "per-app direct still went through tor"
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
for _ in $(seq 1 30); do adb shell pidof $PKG:core > /dev/null || break; sleep 2; done

# White-list mode (soft: public VLESS servers come and go, so a failure is
# reported but does not fail the build): bridges through VLESS, then the probe.
push_setting() { # name json
  printf '%s' "$2" > "$OUT/$1"
  adb push "$OUT/$1" "/data/local/tmp/$1" > /dev/null && adb shell chmod 644 "/data/local/tmp/$1"
  adb shell run-as $PKG cp "/data/local/tmp/$1" "files/settings/$1"
}
push_setting apps.json '{}'
push_setting options.json '{"whitelist_mode":true}'
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null
wl=""
for _ in $(seq 1 72); do
  sleep 5
  log=$(adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null || true)
  if echo "$log" | stream_matches "PROGRESS=100"; then wl=bootstrapped; break; fi
  if echo "$log" | stream_matches -E "^[0-9:]+ ERROR "; then break; fi
done
adb shell run-as $PKG cat files/logs/tor.log > "$OUT/tor-whitelist.log" 2>&1 || true
adb shell run-as $PKG cat files/logs/sing-box.log > "$OUT/sing-box-whitelist.log" 2>&1 || true
if [ -n "$wl" ] && run_probe && adb logcat -d -s PlastunProbe | stream_matches '"IsTor":true'; then
  echo "WHITE-LIST MODE: OK (tor through VLESS)"
else
  echo "::warning::WHITE-LIST MODE: tor did not work through the VLESS servers (see tor-whitelist.log)"
fi
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
for _ in $(seq 1 30); do adb shell pidof $PKG:core > /dev/null || break; sleep 2; done

# Own bridges only: the first 24 of the bundled list typed in by hand (with
# a "Bridge " prefix and a junk line), downloaded ones switched off.
own=$(unzip -p "$APP_APK" assets/bundled/bridges.txt | grep -v '^#' | grep . | head -24 | sed 's/^/Bridge /')
push_setting bridges.txt "$(printf '# My bridges\nне мост\n%s\n' "$own")" || fail "write own bridges"
push_setting options.json '{"custom_bridges_only":true,"lan_proxy":true}'
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null
ownok=""
for _ in $(seq 1 96); do
  sleep 5
  log=$(adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null || true)
  if echo "$log" | stream_matches "PROGRESS=100"; then ownok=1; break; fi
  if echo "$log" | stream_matches -E "^[0-9:]+ ERROR "; then break; fi
done
adb shell run-as $PKG cat files/logs/tor.log > "$OUT/tor-own-bridges.log" 2>&1 || true
grep -qE "custom bridges: [0-9]+ own sets first \(only own bridges\)" "$OUT/tor-own-bridges.log" || fail "own bridges not used"
[ -n "$ownok" ] || fail "tor did not bootstrap with own bridges"
run_probe || fail "probe (own bridges) did not finish"
adb logcat -d -s PlastunProbe | stream_matches '"IsTor":true' || fail "own bridges: traffic not through tor"
echo "OWN BRIDGES: OK"
# Hotspot proxy: listening on 3128, but a client outside 192.168.x.x (here the
# runner through adb forward, seen as 127.0.0.1) must be refused.
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "hotspot proxy on port 3128" || fail "hotspot proxy not enabled"
adb forward tcp:13128 tcp:3128 > /dev/null || fail "adb forward"
code=$(curl -s -o /dev/null -w '%{http_code}' -m 20 -x http://127.0.0.1:13128 http://example.com/ || true)
adb forward --remove tcp:13128 || true
echo "hotspot proxy from a non-LAN address: HTTP ${code:-none}"
[ "$code" = "200" ] && fail "hotspot proxy served a non-192.168 client"
adb shell run-as $PKG cat files/logs/sing-box.log | stream_matches "proxy-in" || fail "hotspot proxy inbound not seen in sing-box log"
echo "HOTSPOT PROXY: refuses outsiders"
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
for _ in $(seq 1 30); do adb shell pidof $PKG:core > /dev/null || break; sleep 2; done

# Auto-reconnect: switching anti-DPI off while connected restarts the VPN by
# itself, and the new connection runs without it.
push_setting options.json '{}'
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null
for _ in $(seq 1 96); do
  adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null | stream_matches "state: CONNECTING → CONNECTED" && break
  sleep 5
done
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "starting sing-box.*(anti-DPI on)" || fail "reconnect: first connection without anti-DPI"
adb shell run-as $PKG cat files/logs/tor.log | stream_matches "state: CONNECTING → CONNECTED" || fail "reconnect: first connection did not connect"
old_pid=$(adb shell pidof $PKG:core)
adb shell am start -n $PKG/app.plastun.MainActivity --ez anti_dpi false > /dev/null
reco=""
for _ in $(seq 1 96); do
  sleep 5
  pid=$(adb shell pidof $PKG:core 2>/dev/null || true)
  [ -n "$pid" ] && [ "$pid" != "$old_pid" ] || continue
  log=$(adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null || true)
  if echo "$log" | stream_matches "state: CONNECTING → CONNECTED"; then reco=1; break; fi
done
adb shell run-as $PKG cat files/logs/tor.log > "$OUT/tor-reconnect.log" 2>&1 || true
[ -n "$reco" ] || fail "reconnect: the VPN did not come back by itself"
grep -q "starting sing-box" "$OUT/tor-reconnect.log" || fail "reconnect: no new start"
grep "starting sing-box" "$OUT/tor-reconnect.log" | stream_matches "anti-DPI on" && fail "reconnect: anti-DPI still on"
echo "AUTO-RECONNECT: OK"

# "Connect" right after "disconnect", while the old process is still exiting:
# the new connection must start by itself once the old process is gone.
old_pid=$(adb shell pidof $PKG:core)
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null
again=""
for _ in $(seq 1 96); do
  sleep 5
  pid=$(adb shell pidof $PKG:core 2>/dev/null || true)
  [ -n "$pid" ] && [ "$pid" != "$old_pid" ] || continue
  if adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null | stream_matches "state: CONNECTING → CONNECTED"; then again=1; break; fi
done
adb shell run-as $PKG cat files/logs/tor.log > "$OUT/tor-connect-while-stopping.log" 2>&1 || true
[ -n "$again" ] || fail "connect during stop: the VPN did not come back"
echo "CONNECT WHILE STOPPING: OK"
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
for _ in $(seq 1 30); do adb shell pidof $PKG:core > /dev/null || break; sleep 2; done

# Disconnect while still starting: must end STOPPED, never FAILED, and a late
# "VPN is up" must not bring the connection back.
push_setting options.json '{}'
adb shell am start -n $PKG/app.plastun.MainActivity --ez connect true > /dev/null
for _ in $(seq 1 40); do
  adb shell run-as $PKG cat files/logs/tor.log 2>/dev/null | stream_matches "state: IDLE → STARTING" && break
  sleep 0.5
done
adb shell am start -n $PKG/app.plastun.MainActivity --ez disconnect true > /dev/null
for _ in $(seq 1 30); do adb shell pidof $PKG:core > /dev/null || break; sleep 2; done
adb shell run-as $PKG cat files/logs/tor.log > "$OUT/tor-cancel.log" 2>&1 || true
grep "state: " "$OUT/tor-cancel.log" || true
grep -q "state: IDLE → STARTING" "$OUT/tor-cancel.log" || fail "cancel: start not logged"
grep -qE "state: (STARTING|CONNECTING|CONNECTED) → STOPPING" "$OUT/tor-cancel.log" || fail "cancel: no move to STOPPING"
grep -q "state: STOPPING → STOPPED" "$OUT/tor-cancel.log" || fail "cancel: did not end STOPPED"
grep -q "→ FAILED" "$OUT/tor-cancel.log" && fail "cancel: a stop during start was reported as a failure"
sed -n '/→ STOPPING/,$p' "$OUT/tor-cancel.log" | stream_matches -E "→ (CONNECTING|CONNECTED)" && fail "cancel: came back up after stop"
echo "CANCEL DURING START: OK"
echo "VPN E2E PASS"
