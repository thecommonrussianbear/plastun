"""Exercise the actual CI preflight and lock checks without root or a system bus."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which("flock") and shutil.which("bash"), "Linux CI tools")
class LinuxChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.helper = ROOT / "scripts/preview-checks.sh"
        self.lib = self.base / "root/usr/lib/plastun"
        self.lib.mkdir(parents=True)
        self.launcher = self.lib / "run"
        shutil.copy(ROOT / "debian/run", self.launcher)
        self.launcher.chmod(0o755)
        (self.lib / "sing-box").symlink_to("/bin/true")

    def check(self, command):
        return subprocess.run(["bash", "-euc", 'source "$1"\n' + command, "test", self.helper],
                              env=dict(os.environ, base=str(self.base), state=str(self.base)),
                              capture_output=True).returncode

    def test_launcher(self):
        preflight = 'check_launcher "$base"'
        self.assertEqual(self.check(preflight), 0)
        self.launcher.chmod(0o644)
        self.assertNotEqual(self.check(preflight), 0)
        self.launcher.chmod(0o755)
        self.launcher.write_bytes(b"#!/usr/bin/env python3\r\n")
        self.assertNotEqual(self.check(preflight), 0)

    def test_lock_contention_only(self):
        import fcntl
        command = 'check_lock "$state"'
        self.assertNotEqual(self.check(command), 0)
        with (self.base / ".profiles.lock").open("a") as lock:
            self.assertNotEqual(self.check(command), 0)
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.check(command), 0)
            self.assertNotEqual(self.check("flock(){ return 66; }\n" + command), 0)
