import json
from pathlib import Path
import shutil
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
STAGER = ROOT / "scripts/stage-desktop.py"
stager = runpy.run_path(str(STAGER))
stage_core = stager["stage_core"]


class StageDesktopTests(unittest.TestCase):
    def test_portable_and_service_use_identical_source_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root / "service", portable=False)
            stage_core(root / "portable", portable=True)
            for name in ("resources.py", "shared_policy.py", "vless.py"):
                self.assertEqual((root / "service" / name).read_bytes(),
                                 (root / "portable" / name).read_bytes())
            self.assertEqual((root / "service/run").read_bytes(),
                             (root / "portable/core.py").read_bytes())
            subprocess.run([sys.executable, "-c", "import core, resources; assert resources.RESOURCES"],
                           cwd=root / "portable", check=True)


    def test_catalog_addition_is_packaged_and_optional_resource_can_be_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for directory in ("scripts", "shared", "debian", "build/debian-assets"):
                (root / directory).mkdir(parents=True)
            script = root / "scripts/stage-desktop.py"
            shutil.copyfile(STAGER, script)
            (root / "debian/sources.json").write_text("{}")
            catalog = {"resources": [
                {"name": "new.srs", "kind": "RULE_SET", "desktop": True},
                {"name": "optional.txt", "kind": "VLESS", "desktop": True, "desktop_optional": True},
                {"name": "tor/geoip", "kind": "TOR_GEOIP", "desktop": True},
                {"name": "android.txt", "kind": "RULE_SET", "desktop": False},
            ]}
            (root / "shared/policy.json").write_text(json.dumps(catalog))
            assets = root / "build/debian-assets"
            (assets / "fetched-at").write_text("timestamp")
            (assets / "new.srs").write_bytes(b"rule set")
            output = root / "package"
            runpy.run_path(str(script))["stage_starters"](output)
            self.assertEqual({"sources.json", "fetched-at", "new.srs"}, {p.name for p in output.iterdir()})
            (assets / "new.srs").unlink()
            with self.assertRaises(FileNotFoundError):
                runpy.run_path(str(script))["stage_starters"](output)


if __name__ == "__main__":
    unittest.main()
