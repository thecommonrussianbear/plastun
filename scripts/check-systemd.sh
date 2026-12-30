#!/usr/bin/env bash
# Hosted Ubuntu runner only. Use a temporary unit, an empty private source list
# and an isolated network namespace. Never activate a system VPN.
set -euo pipefail
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && -d /run/systemd/system ]]
[[ $# == 1 && -f $1 ]]
name=pl-ci-$$
base=/run/$name
unit=$name.service
file=/run/systemd/system/$unit
state=/var/lib/$name
[[ ! -e $file && ! -e $state && ! -e /run/plastun ]]
mkdir -m755 "$base"
cleanup(){
  code=$?
  set +e
  if ((code)); then journalctl --no-pager -u "$unit" -n 50; fi
  systemctl stop "$unit"
  systemctl clean --what=state "$unit"
  rm -f "$file"
  systemctl daemon-reload
  rm -rf "$base"
  exit "$code"
}
trap cleanup EXIT
dpkg-deb -x "$1" "$base/root"
printf '%s\n' '{"profile_mode":"auto","strategy":"private","preview_enabled":true,"automatic_updates":false}' > "$base/sources.json"
touch "$base/bridges.txt"
sed -e "s|/etc/plastun/|$base/|g" -e "s/^User=plastun$/User=$name/" \
    -e "s/^StateDirectory=plastun$/StateDirectory=$name/" \
    "$base/root/usr/lib/systemd/system/plastun-preview.service" > "$file"
cat >> "$file" <<EOF
PrivateNetwork=yes
BindReadOnlyPaths=$base/root/usr/lib/plastun:/usr/lib/plastun
BindReadOnlyPaths=$base/root/usr/share/plastun:/usr/share/plastun
EOF
systemctl daemon-reload
systemctl start "$unit"
report=$state/profiles/routes.json
for n in {1..45}; do
  systemctl is-active --quiet "$unit"
  [[ -s $report ]] && break
  sleep 1
done
python3 - "$report" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["Working"]==r["Checked"]==r["Total"]==0
PY
pid=$(systemctl show -p MainPID --value "$unit")
[[ $pid -gt 1 ]]
if flock -n "$state/.profiles.lock" true; then echo "Missing exclusive lock";exit 1;fi
systemctl reload "$unit"
sleep 1
systemctl is-active --quiet "$unit"
[[ $(systemctl show -p MainPID --value "$unit") == "$pid" ]]
systemctl stop "$unit"
flock -n "$state/.profiles.lock" true
test -s "$report"
systemctl start "$unit"
sleep 3
systemctl is-active --quiet "$unit"
[[ $(systemctl show -p MainPID --value "$unit") != "$pid" ]]
if flock -n "$state/.profiles.lock" true; then exit 1; fi
echo "Preview start, report, lock, reload, stop, persistence and restart passed"
