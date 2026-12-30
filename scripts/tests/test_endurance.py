from pathlib import Path
import json
import runpy
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
module = runpy.run_path(str(ROOT / "android-endurance.py"))
sample = module["sample"]
validate = module["validate"]


class EnduranceTests(unittest.TestCase):
    def test_numeric_only(self):
        data = dict(Pass=1, Checked=4, Total=8, Working=3, Failed=1, Countries=2, secret="private")
        for memory in (" TOTAL PSS: 4321 TOTAL RSS: 5000", " TOTAL 4321 5000"):
            with patch.dict(sample.__globals__, adb=lambda *a: {"pidof":"42", "dumpsys":memory,
                            "run-as":json.dumps(dict(Protocol="vless") if a[-1].endswith("route.json") else data)}[a[0]]):
                row = sample("42")
                self.assertEqual(4321, row["pss_kib"])
                self.assertNotIn("secret", row)
                with self.assertRaises(RuntimeError):
                    sample("43")
                data["Failed"] = 2
                with self.assertRaises(RuntimeError):
                    sample("42")
                data["Failed"] = 1

    def test_sweep(self):
        def rows(*pairs):
            return [dict(Pass=p, Checked=n, Total=10, active=True) for p,n in pairs]
        validate(rows((1,9),(2,0),(2,3)))
        validate(rows((1,10),(1,10),(1,10)))
        outages = rows((1,1),(1,2),(1,3))
        outages[0]["active"] = outages[1]["active"] = False
        for bad in (outages, rows((1,2),(1,2),(1,2)), rows((1,5),(1,2),(1,6)), rows((2,1),(1,2),(1,3))):
            with self.assertRaises(RuntimeError):
                validate(bad)

    def test_api37(self):
        import os
        with patch.dict(os.environ, PLASTUN_API="37"):
            self.assertEqual("system-images;android-37;google_apis;x86_64",
                             runpy.run_path(str(ROOT/"prepare-emulator.py"))["IMAGE"])

    def test_repeat_public_https(self):
        from unittest.mock import Mock
        from types import SimpleNamespace
        main = runpy.run_path(str(ROOT/"mixed-live.py"))["main"]
        for ok in (True, False):
            clock = [0]
            timer = SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda n: clock.__setitem__(0,clock[0]+n))
            proc = Mock()
            proc.poll.return_value = None
            def launch(*args, cwd, **kwargs):
                (Path(cwd)/"route.json").write_text(json.dumps(dict(Protocol="vless",IP="8.8.8.8")))
                return proc
            def reply(*args, **kwargs):
                return SimpleNamespace(returncode=0 if ok or clock[0]<10 else 1,
                                       stdout=b'{"ip":"8.8.8.8","country_code":"US"}')
            with patch.dict(main.__globals__, time=timer, subprocess=Mock(Popen=launch, run=reply)):
                if ok:
                    main("test")
                else:
                    with self.assertRaisesRegex(RuntimeError,"repeat HTTPS"):
                        main("test")
                self.assertGreaterEqual(clock[0],15)
                proc.terminate.assert_called_once()
