#!/usr/bin/env bash
# Shared by the systemd integration test and its unprivileged regression tests.
check_launcher(){
  local base=$1 launcher program
  launcher=$base/root/usr/lib/plastun/run
  for program in run sing-box; do
    test -x "$base/root/usr/lib/plastun/$program"
  done
  [[ $(head -n 1 "$launcher") == '#!/usr/bin/env python3' ]] || {
    echo "Unexpected preview launcher interpreter or CRLF line ending" >&2
    exit 1
  }
}

check_lock(){
  local state=$1
  test -f "$state/.profiles.lock"
  local result=0
  flock -n -E 77 "$state/.profiles.lock" true || result=$?
  [[ $result == 77 ]] || { echo "Expected lock contention, got flock status $result" >&2; return 1; }
}
