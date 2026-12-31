"""Offline tests for GitHub Actions package and tag selection."""
from pathlib import Path
import os
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

build = runpy.run_path(str(Path(__file__).resolve().parents[1] / "build-version.py"))
version = build["package_version"]


class BuildVersionTests(unittest.TestCase):
    def test_next_patch_is_numeric(self):
        tags = ["v0.4.9", "v0.4.11-rc1", "v0.4.5", "nightly", "v01.0.0", "v0.4.2"]
        self.assertEqual(version("", tags, 123), "0.4.10")
        self.assertEqual(version("", tags + ["v0.11.0", "v0.9.10"], 123), "0.11.1")
        self.assertEqual(version("", [], 123), "0.1.0")
        self.assertEqual(version("", ["v1.0.0-dev"], 123), "0.1.0")

    def test_manual_release_must_be_new_and_valid(self):
        for bad in ("0.4.9", "0.4.8", "v1.0.0", "1.0.00", "1.0", "1.0.0\ncode=2"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                version(bad, ["v0.4.9"], 123)
        self.assertEqual(version("0.5.0", ["v0.4.9"], 123), "0.5.0")
        with self.assertRaises(ValueError):
            version("", ["v1.2.999999999"], 123)

    def test_outputs_and_failed_tag_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "outputs"
            summary = Path(tmp) / "summary"
            env = dict(PUBLISH="true", FULL_BUILD="0", GITHUB_REPOSITORY="test/plastun",
                       RELEASE_INPUT="", GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary))
            with patch.dict(os.environ, env), patch("subprocess.check_output") as tags, \
                    patch("subprocess.run") as dpkg, patch("time.time", return_value=1735689660):
                tags.side_effect = subprocess.CalledProcessError(1, "gh")
                with self.assertRaises(subprocess.CalledProcessError):
                    build["main"]()
                self.assertFalse(output.exists())
                tags.side_effect = None
                tags.return_value = "v0.4.9\nv0.4.7\n"
                build["main"]()
                self.assertIn("--paginate", tags.call_args.args[0])
                self.assertIn("repos/test/plastun/tags?per_page=100", tags.call_args.args[0])
                self.assertEqual(output.read_text(), "apk=0.4.10\ndeb=0.4.10\ncode=120\n")
                self.assertIn("v0.4.10", summary.read_text())
                dpkg.assert_called_once_with(["dpkg", "--validate-version", "0.4.10"], check=True)
                tags.reset_mock()
                output.unlink()
                os.environ.update(PUBLISH="false", FULL_BUILD="1")
                build["main"]()
                tags.assert_not_called()
                self.assertEqual(output.read_text(), "apk=0.0.121\ndeb=0.0.121\ncode=121\n")
