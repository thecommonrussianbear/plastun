"""Preconnection checks use only synthetic counters and a simulated ADB session."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
case = runpy.run_path(str(SCRIPTS / "android-vpn-preview.py"))
ci = runpy.run_path(str(SCRIPTS / "check-results.py"))
PKG = case["PKG"]
START = ("am", "start", "-W", "-n", PKG + "/app.plastun.MainActivity")
PROGRESS = dict(Preview=True, PublicLoaded=1, PublicQueued=15, Total=44, Checked=1)


class AndroidVPNPreviewTests(unittest.TestCase):
    def simulate(self, rows, *, stale=False, route=False, core=False):
        commands = []
        rows = iter(rows)

        def shell(*args):
            commands.append(args)
            if args[:2] == ("pm", "clear"):
                return "Success"
            if args[:3] == ("run-as", PKG, "ls"):
                if stale or START in commands:
                    return "progress.json route.json" if route else "progress.json"
            if args == START:
                return "Status: ok"
            if args[:3] == ("run-as", PKG, "cat"):
                return json.dumps(next(rows))
            if args == ("pidof", PKG):
                return "1220"
            return ""

        result = subprocess.CompletedProcess([], 0 if core else 1, b"1212" if core else b"", b"")
        with (patch.dict(os.environ, ANDROID_SERIAL="emulator-5554"),
              patch.dict(case["check"].__globals__, shell=shell),
              patch("subprocess.run", return_value=result),
              patch("time.sleep"), patch("builtins.print")):
            case["check"]()
        self.assertLess(commands.index(("pm", "clear", PKG)), commands.index(START))
        self.assertEqual(commands[-1], ("am", "force-stop", PKG))
        return sum(command[:3] == ("run-as", PKG, "cat") for command in commands)

    def test_starter_only_or_no_completed_probes_cannot_pass(self):
        rows = [dict(PROGRESS, PublicLoaded=0, PublicQueued=0, Total=29),
                dict(PROGRESS, PublicQueued=0), dict(PROGRESS, Checked=0), PROGRESS]
        self.assertEqual(self.simulate(rows), 4)

    def test_live_or_stale_state_rejected(self):
        for key in ("route", "stale", "core"):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                self.simulate([PROGRESS], **{key: True})
        for override in ({"Preview": False}, {"PublicLoaded": 0}, {"PublicQueued": True},
                         {"PublicQueued": 45}, {"Checked": 45}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                case["counters"](dict(PROGRESS, **override))

    def test_reset_is_restricted_to_emulator(self):
        with (patch.dict(os.environ, ANDROID_SERIAL="phone"),
              patch("subprocess.check_output") as run, self.assertRaises(RuntimeError)):
            case["check"]()
        run.assert_not_called()

    def test_public_preview_has_separate_strict_gate_on_each_android_version(self):
        jobs = {k: dict(result="success", outputs=dict.fromkeys(ci["EXPECTED"].get(k, ()), "success"))
                for k in ci["TITLES"]}
        for name in ci["COLD"]:
            jobs[name]["outputs"].update(cold_start="success", cold_ms="123", mixed_start="success", mixed_ms="456")
        jobs["apk"]["outputs"]["signed"] = "true"
        for name in ("e2e", "android35", "android37"):
            states = jobs[name]["outputs"]
            for state in ("failure", "skipped", ""):
                states["android_vpn_preview"] = state
                self.assertEqual(states["android_preview"], "success")
                self.assertEqual(ci["report"](jobs, True, True)[1], [name + "/android_vpn_preview"])
                self.assertEqual(ci["report"](jobs, False, True)[1], [])
                self.assertEqual(ci["report"](jobs, True, False)[1], [])
                self.assertEqual(ci["report"](jobs, False, False, True)[1], [name + "/android_vpn_preview"])
            states["android_vpn_preview"] = "success"
