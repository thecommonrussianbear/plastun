import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-switches.sh"
PROBES = {
    "vpn_probe_partial": "TestVPNPartialServiceOutage",
    "vpn_probe_total": "TestVPNTotalServiceOutage",
    "vpn_probe_recovery": "TestVPNServiceRecovery",
    "vpn_probe_active": "TestVPNActiveProbeOutage",
}


@unittest.skipUnless(shutil.which("bash") and os.name == "posix", "Bash runner required")
class AndroidSwitchOutput(unittest.TestCase):
    def test_build_requires_each_desktop_probe_without_rerunning_native_tests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log = root / "native/work/torunix.log"
            log.parent.mkdir(parents=True)
            out = root / "results"
            for platform in ("linux", "windows"):
                for skipped in (None, *PROBES):
                    with self.subTest(platform=platform, skipped=skipped):
                        log.write_text("".join(
                            f"--- {'SKIP' if key == skipped else 'PASS'}: {test} (0.01s)\n"
                            for key, test in PROBES.items()) + "PASS\n")
                        out.write_text("")
                        result = subprocess.run(["bash", SCRIPT, platform, "--probe-results"], cwd=root,
                                                env=dict(os.environ, GITHUB_OUTPUT=str(out)),
                                                capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, int(skipped is not None), result)
                        self.assertEqual(out.read_text().splitlines(), [
                            key + ("=failure" if key == skipped else "=success") for key in PROBES])

    def test_marker_and_process_status_are_both_required(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            adb = root / "adb"
            adb.write_text(r"""#!/bin/bash
case "$*" in
  *-test.run='^TestVPNPartialServiceOutage$')
    [[ $CASE == probes ]] && exit 0
    echo '--- PASS: TestVPNPartialServiceOutage (0.01s)' ;;
  *-test.run='^TestVPNTotalServiceOutage$')
    echo '--- PASS: TestVPNTotalServiceOutage (0.01s)'
    [[ $CASE != probes ]] || exit 7 ;;
  *-test.run='^TestVPNServiceRecovery$')
    [[ $CASE == probes ]] && echo '--- SKIP: TestVPNServiceRecovery (0.01s)' && exit 0
    echo '--- PASS: TestVPNServiceRecovery (0.01s)' ;;
  *-test.run='^TestVPNActiveProbeOutage$')
    [[ $CASE == probes ]] && printf 'unexpected prefix '
    echo '--- PASS: TestVPNActiveProbeOutage (0.01s)' ;;
  *-test.run=*) printf '%s\n' '--- PASS: TestFailureUsesFastestRemainingInCountry (0.01s)' '--- PASS: TestVPNReconnectTraffic (0.01s)' '--- PASS: TestVPNSweepContinuity (0.01s)' '--- PASS: TestVPNIncrementalCountries (0.01s)' '--- PASS: TestVPNGeoOutage (0.01s)' '--- PASS: TestVPNDeadPrefix (0.01s)' '--- PASS: TestVPNRealTraffic (0.01s)' '--- PASS: TestVPNPhoneFailures (0.01s)' '--- PASS: TestVPNFakeIPRestart (0.01s)' '--- PASS: TestCheckReportPrivacy (0.01s)' '--- PASS: TestVPNUncertainRetention (0.01s)' '--- PASS: TestIndependentStreamFailures (0.01s)' '--- PASS: TestFirstConfirmedFailure (0.01s)' '--- PASS: TestDelayedSubscription (0.01s)' '--- PASS: TestVPNBackgroundRecheck (0.01s)' '--- PASS: TestVPNRecheckDuringSweep (0.01s)' '--- PASS: TestVPNRecheckRequiresContent (0.01s)' '--- PASS: TestVPNPreviewHandoff (0.01s)' '--- PASS: TestVPNServerDiagnostics (0.01s)' '--- PASS: TestVPNRequestStages (0.01s)' '--- PASS: TestVPNRetryAddress (0.01s)' '--- PASS: TestVPNPartialDeadline (0.01s)' '--- PASS: TestVPNPartialFixedCountry (0.01s)' '--- PASS: TestVPNDeadlineRejectsLateData (0.01s)' '--- PASS: TestVLESSWebSocketShareLink (0.01s)' '--- PASS: TestVLESSWebSocketBoundaries (0.01s)' '--- PASS: TestVPNPreviewDNS (0.01s)' '--- PASS: TestVPNPreviewIncrementalFeeds (0.01s)' '--- PASS: TestVPNUpdateJournal (0.01s)' '--- PASS: TestVPNLogRetention (0.01s)' '--- PASS: TestVPNLogLegacyMidnight (0.01s)' '--- PASS: TestVPNLogRotationAndConcurrentCleanup (0.01s)' '--- PASS: TestAutomaticSpeedSwitch (0.01s)' ;;
  *SwitchChecks*)
    kind=${2##* }
    [[ $CASE == missing ]] && exit 0
    [[ $CASE == malformed ]] && printf 'PASS %s extra\n' "$kind" && exit 0
    printf 'PASS %s\r\n' "$kind"
    [[ $CASE != failed ]] || exit 7 ;;
esac
""")
            adb.chmod(0o755)
            out = root / "e2e-out/results.txt"
            out.parent.mkdir()
            for case in ("ok", "failed", "missing", "malformed", "probes"):
                with self.subTest(case=case):
                    out.write_text("")
                    result = subprocess.run(["bash", SCRIPT, "android", "test.apk"], cwd=root,
                                            env=dict(os.environ, PATH=folder + ":" + os.environ["PATH"], CASE=case),
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0 if case == "ok" else 1, result)
                    status = "success" if case in ("ok", "probes") else "failure"
                    probe_status = "failure" if case == "probes" else "success"
                    self.assertEqual(out.read_text().splitlines(), [
                        *(key + "=" + probe_status for key in PROBES),
                        "vpn_failover=success", "vpn_reconnect=success", "vpn_sweep=success", "vpn_countries=success", "vpn_geo_outage=success", "vpn_dead_prefix=success", "vpn_real_traffic=success", "vpn_gain=success",
                        "tor_bridge=" + status, "tor_exit=" + status])
