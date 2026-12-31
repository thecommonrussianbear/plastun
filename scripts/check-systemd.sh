#!/usr/bin/env bash
# Hosted Ubuntu runner only. Use a temporary unit, an empty private source list
# and an isolated network namespace. Never activate a system VPN.
set -euo pipefail
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && -d /run/systemd/system ]]
[[ $# == 1 && -f $1 ]]
name=pl-ci-$$
# /run may be mounted noexec, including through read-only bind mounts.
unit=$name.service
file=/run/systemd/system/$unit
state=/var/lib/$name
[[ ! -e $file && ! -e $state && ! -e /run/plastun ]]
base=$(mktemp -d "/opt/$name.XXXXXXXX")
cleanup(){
  code=$?
  set +e
  if ((code)); then
    systemctl status --no-pager --full "$unit"
    journalctl --no-pager -u "$unit" -n 50
    namei -l "$base/root/usr/lib/plastun/run"
    findmnt -T "$base" -o TARGET,OPTIONS
  fi
  systemctl stop "$unit"
  systemctl reset-failed "$unit" 2>/dev/null || true
  systemctl clean --what=state "$unit"
  rm -f "$file"
  systemctl daemon-reload
  rm -rf "$base"
  exit "$code"
}
trap cleanup EXIT
chmod 0755 "$base"
options=$(findmnt -n -T "$base" -o OPTIONS)
if [[ ,$options, == *,noexec,* ]]; then
  echo "Cannot execute the extracted DEB on a noexec mount: $base" >&2
  exit 1
fi
dpkg-deb -x "$1" "$base/root"
source "$(dirname "$0")/preview-checks.sh"
check_launcher "$base"
printf '%s\n' '{"profile_mode":"auto","strategy":"private","preview_enabled":true,"automatic_updates":false}' > "$base/sources.json"
touch "$base/bridges.txt"
sed -e "s|/etc/plastun/|$base/|g" -e "s/^User=plastun$/User=$name/" \
    -e "s/^StateDirectory=plastun$/StateDirectory=$name/" \
    "$base/root/usr/lib/systemd/system/plastun-preview.service" > "$file"
cat >> "$file" <<EOF
PrivateNetwork=yes
# The test service is started by systemd, outside the workflow environment.
Environment=PYTHONFAULTHANDLER=1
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
check_lock "$state"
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
check_lock "$state"
echo "Preview start, report, lock, reload, stop, persistence and restart passed"

# Crash only the disposable test unit, then require a newly generated report.
systemctl kill --signal=SIGKILL "$unit"
for n in {1..30}; do
  systemctl is-failed --quiet "$unit" && break
  sleep 1
done
systemctl is-failed --quiet "$unit"
flock -n "$state/.profiles.lock" true
systemctl reset-failed "$unit"
mv "$report" "$report.previous"
systemctl start "$unit"
for n in {1..45}; do
  systemctl is-active --quiet "$unit"
  [[ -s $report ]] && break
  sleep 1
done
test -s "$report"
test -s "$report.previous"
check_lock "$state"
echo "Recovery after forced termination passed"
