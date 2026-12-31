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

        def adb(*args, timeout=30):
            if "clear" in args:
                return "Success"
            if args[0] == "shell" and args[1].startswith("cat /proc/uptime"):
                self.assertTrue(30 < timeout <= 150)
                self.assertIn("cat /proc/uptime; am start -W", args[1])
                return "10.00 0\nStatus: ok"
            if "start" in args:
                self.assertIn("-W", args)
                return "Status: ok"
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


class AndroidSessionTests(unittest.TestCase):
    def test_slow_activity_consumes_one_deadline(self):
        android = runpy.run_path(str(SCRIPTS / "cold-start.py"))["android"]
        calls = []
        def adb(*args, timeout=30):
            calls.append(args)
            if "clear" in args:
                return "Success"
            if args[1].startswith("cat /proc/uptime"):
                self.assertEqual(timeout,150)
                return "42.00 0\nStatus: ok"
            if "-W" in args:
                self.assertEqual(timeout,109)
                return "Status: ok"
            if "-d" in args:
                return "COLD_OK 85000"
            if "run-as" in args:
                return '{"Protocol":"vless"}'
            return ""
        with patch.dict(android.__globals__, {"adb": adb}), patch("time.monotonic",side_effect=[1,1,42,43]):
            self.assertEqual(android("probe.apk"),43000)
        self.assertIn(("shell","input","keyevent","KEYCODE_WAKEUP"),calls)
        self.assertIn(("shell","wm","dismiss-keyguard"),calls)
        with patch.dict(android.__globals__, {"adb": adb}), patch("time.monotonic",side_effect=[1,1,152]):
            with self.assertRaises(TimeoutError):
                android("probe.apk")

    def test_keyboard_disconnect_does_not_replay_input(self):
        search = runpy.run_path(str(SCRIPTS / "check-android-ui.py"))["search_country"]
        for shown in (True,False):
            commands = []
            def invoke(cmd, **kw):
                commands.append(cmd)
                if len(commands)==1:
                    raise subprocess.CalledProcessError(255,cmd)
                return b"mInputShown=true" if shown else b"mInputShown=false"
            with patch.dict(search.__globals__, {"tap":lambda text:None}), patch("time.sleep"), \
                    patch("subprocess.check_output",side_effect=invoke), \
                    patch("subprocess.run",return_value=subprocess.CompletedProcess([],1,b"offline")) as run:
                if shown:
                    search("au")
                else:
                    with self.assertRaisesRegex(AssertionError,"keyboard"):
                        search("au")
                self.assertEqual([c.args[0][1] for c in run.call_args_list],["get-state","reconnect","wait-for-device"])
                self.assertEqual(commands.count(["adb","shell","input","text","au"]),int(shown))

    def test_no_replay_of_uncertain_tap(self):
        adb = runpy.run_path(str(SCRIPTS / "check-android-ui.py"))["adb"]
        with patch("subprocess.check_output",side_effect=subprocess.CalledProcessError(255,[])) as call:
            with self.assertRaises(subprocess.CalledProcessError):
                adb("shell","input","tap",100,200)
            self.assertEqual(call.call_count,1)
