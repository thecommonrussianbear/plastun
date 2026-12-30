import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]


class ProbeChecks(unittest.TestCase):
    def test_both_clocks_start_before_activity_wait(self):
        android = runpy.run_path(str(SCRIPTS / "cold-start.py"))["android"]

        def adb(*args):
            if "clear" in args:
                return "Success"
            if args[0] == "shell" and args[1].startswith("cat /proc/uptime"):
                self.assertIn("cat /proc/uptime; am start -W", args[1])
                return "10.00 0\nStatus: ok"
            if "start" in args:
                self.assertIn("-W", args)
            if "-d" in args:
                return f"VPN_CHECK cold_ready\nCOLD_OK {stamp}"
            if "run-as" in args:
                return '{"Protocol":"vless"}'
            return ""

        with patch.dict(android.__globals__, {"adb": adb}):
            stamp = 160000
            self.assertEqual(android("probe.apk"), 150000)
            for stamp in (160001, 9999):
                with self.assertRaises(TimeoutError):
                    android("probe.apk")

    @unittest.skipUnless(os.name == "posix", "Bash runner required")
    def test_screen_requires_ready_same_pid_and_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "e2e-out").mkdir()
            for name, content in {
                "sleep": "exit 0",
                "adb": r"""
case "$*" in
  *getprop*) echo 1 ;;
  *pidof*) if [[ -f asleep && $CASE == restart ]]; then echo 9; else echo 8; fi ;;
  *meminfo*) echo TOTAL ;;
  *batterystats*) echo stats ;;
  *KEYCODE_SLEEP*) test -f ready || exit 1; touch asleep ;;
  *KEYCODE_WAKEUP*) touch restored ;;
  'logcat -d'*)
    if [[ -f asleep ]]; then
      [[ $CASE != missing ]] && echo SCREEN_OFF_VPN_OK
    elif [[ $CASE != late ]]; then
      touch ready; echo 'VPN_CHECK screen_ready'
    fi ;;
esac
exit 0""",
            }.items():
                file = root / name
                file.write_text("#!/bin/bash\n" + content)
                file.chmod(0o755)
            for case in ("ok", "restart", "late", "missing"):
                with self.subTest(case=case):
                    for name in ("ready", "asleep", "restored"):
                        (root / name).unlink(missing_ok=True)
                    result = subprocess.run(["bash", SCRIPTS / "android-screen-vpn.sh"],
                                            cwd=tmp, capture_output=True, timeout=25,
                                            env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"], CASE=case))
                    self.assertEqual(result.returncode == 0, case == "ok", result)
                    self.assertTrue((root / "restored").exists())
                    self.assertEqual((root / "asleep").exists(), case != "late")
