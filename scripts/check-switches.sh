#!/usr/bin/env bash
# Local fault injection. Each result is mandatory even when public tests are off.
set -euo pipefail
platform=${1:?platform}
out=${GITHUB_OUTPUT:-/dev/stdout}
failed=0
case "$platform" in
  linux|windows)
    export TMPDIR="$PWD/native/work"
    results=native/work/torunix.log
    ;;
  android)
    out=e2e-out/results.txt
    remote=/data/local/tmp/plastun-switches
    trap 'adb shell rm -f "$remote" "$remote.apk" || true' EXIT
    adb push e2e-apks/switches.test "$remote"
    adb push "$2" "$remote.apk"
    adb shell chmod 755 "$remote"
    adb shell chmod 444 "$remote.apk"
    ;;
  *) exit 2 ;;
esac

vpn(){
  local test=$1 log
  local -a command
  if [[ $platform == android ]]; then
    command=(adb shell env TMPDIR=/data/local/tmp "$remote")
  else
    grep -E "^--- PASS: ${test} [(]" "$results"; return $?
  fi
  log=$("${command[@]}" -test.v -test.timeout=40s "-test.run=^${test}$" 2>&1) || {
    printf '%s\n' "$log"; return 1;
  }
  printf '%s\n' "$log"
  grep -Eq "^--- PASS: ${test} [(]" <<<"$log"
}

tor(){
  local kind=$1
  shift
  if [[ $platform == android ]]; then
    local log
    log=$(timeout 45 adb shell "CLASSPATH=$remote.apk app_process /system/bin app.plastun.SwitchChecks $kind" |
      tr -d '\r') || {
      printf '%s\n' "$log"; return 1;
    }
    printf '%s\n' "$log"
    grep -Fxq "PASS $kind" <<<"$log"
  else
    local py=python3
    if [[ $platform == windows ]]; then py=python; fi
    (cd debian/tests && PYTHONPATH=.. "$py" -m unittest -v "$@")
  fi
}

check(){
  local name=$1
  shift
  echo "::group::$platform · $name"
  if "$@"; then
    echo "$name=success" >> "$out"
  else
    echo "$name=failure" >> "$out"
    echo "::error::$platform / $name failed"
    failed=1
  fi
  echo "::endgroup::"
}

# Build already ran the native tests on both desktops (even on cache hits).
# Require named, successful results. A missing, renamed or skipped test must
# not pass just because the rest of the Go package succeeded.
check vpn_probe_partial vpn TestVPNPartialServiceOutage
check vpn_probe_total vpn TestVPNTotalServiceOutage
check vpn_probe_recovery vpn TestVPNServiceRecovery
check vpn_probe_active vpn TestVPNActiveProbeOutage

if [[ $platform != android && ${2:-} == --probe-results ]]; then
  exit "$failed"
fi

check vpn_failover vpn TestFailureUsesFastestRemainingInCountry
check vpn_reconnect vpn TestVPNReconnectTraffic
sweep(){
  vpn TestVPNSweepContinuity && vpn TestDelayedSubscription &&
    vpn TestVPNBackgroundRecheck && vpn TestVPNRecheckDuringSweep && vpn TestVPNRecheckRequiresContent &&
    vpn TestVPNPreviewHandoff && vpn TestVPNServerDiagnostics && vpn TestVPNRequestStages &&
    vpn TestVPNRetryAddress && vpn TestVPNPartialDeadline && vpn TestVPNPartialFixedCountry &&
    vpn TestVPNDeadlineRejectsLateData && vpn TestVLESSWebSocketShareLink && vpn TestVLESSWebSocketBoundaries &&
    vpn TestVPNPreviewDNS && vpn TestVPNPreviewIncrementalFeeds && vpn TestVPNUpdateJournal && vpn TestVPNLogRetention && vpn TestVPNLogLegacyMidnight && vpn TestVPNLogRotationAndConcurrentCleanup
}
traffic(){
  vpn TestVPNRealTraffic && vpn TestIndependentStreamFailures && vpn TestFirstConfirmedFailure && vpn TestVPNPhoneFailures && vpn TestVPNFakeIPRestart && vpn TestCheckReportPrivacy && vpn TestVPNUncertainRetention
}
check vpn_sweep sweep
check vpn_countries vpn TestVPNIncrementalCountries
check vpn_geo_outage vpn TestVPNGeoOutage
check vpn_dead_prefix vpn TestVPNDeadPrefix
check vpn_real_traffic traffic
check vpn_gain vpn TestAutomaticSpeedSwitch
check tor_bridge tor tor_bridge \
  test_bridge_health.BridgeHealthTests.test_speed_comparison_uses_three_paired_rounds \
  test_bridge_health.BridgeHealthTests.test_supervisor_offers_fast_candidate_after_metered_probe \
  test_run.RunTests.test_speed_switch_preserves_previous_bridge_set_for_recovery \
  test_run.RunTests.test_rejected_promotion_keeps_the_active_and_fallback_batches
check tor_exit tor tor_exit \
  test_exit_pin.ExitPinTests.test_stability_and_switch_threshold \
  test_exit_pin.ExitPinTests.test_automatic_uses_extra_baseline_and_preserves_fixed_file \
  test_exit_pin.ExitPinTests.test_unavailable_probe_does_not_replace_automatic_baseline \
  test_exit_pin.ExitPinTests.test_measured_winner_changes_circuit
exit "$failed"
