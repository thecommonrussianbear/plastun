import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("prepare_emulator", Path(__file__).parents[1] / "prepare-emulator.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.directory = self.root.joinpath(*sdk.IMAGE.split(";"))
        self.directory.mkdir(parents=True)
        self.packages = {sdk.IMAGE: ["system.img"]}

    def valid(self):
        (self.directory / "package.xml").write_text(f'<repository><localPackage path="{sdk.IMAGE}"/></repository>')
        (self.directory / "system.img").write_bytes(b"image")

    def test_success_does_not_retry(self):
        self.valid()
        with patch.object(sdk.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            sdk.install(self.root, "sdkmanager", self.packages)
        self.assertEqual(run.call_count, 1)

    def test_corrupt_download_is_removed_before_retry(self):
        staging = self.root / ".temp"
        staging.mkdir()
        (staging / "broken.zip").write_bytes(b"broken")
        unrelated = self.root / "platform-tools"
        unrelated.mkdir()
        calls = 0

        def run(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return subprocess.CompletedProcess([], 1)
            self.assertFalse(staging.exists())
            self.assertFalse(self.directory.exists())
            self.directory.mkdir(parents=True)
            self.valid()
            return subprocess.CompletedProcess([], 0)

        with patch.object(sdk.subprocess, "run", side_effect=run), patch.object(sdk.time, "sleep"):
            sdk.install(self.root, "sdkmanager", self.packages)
        self.assertEqual(calls, 2)
        self.assertTrue(unrelated.exists())

    def test_persistent_failure_is_not_hidden(self):
        with patch.object(sdk.subprocess, "run", side_effect=subprocess.TimeoutExpired("sdkmanager", 240)) as run, patch.object(sdk.time, "sleep"):
            with self.assertRaises(RuntimeError):
                sdk.install(self.root, "sdkmanager", self.packages)
        self.assertEqual(run.call_count, 3)

    def test_zero_exit_without_complete_image_is_failure(self):
        with patch.object(sdk.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)), patch.object(sdk.time, "sleep"):
            with self.assertRaises(RuntimeError):
                sdk.install(self.root, "sdkmanager", self.packages)

    def test_empty_or_wrong_package_is_not_valid(self):
        self.valid()
        (self.directory / "system.img").write_bytes(b"")
        self.assertFalse(sdk.installed(self.root, sdk.IMAGE, ["system.img"]))
        self.valid()
        (self.directory / "package.xml").write_text('<repository><localPackage path="other"/></repository>')
        self.assertFalse(sdk.installed(self.root, sdk.IMAGE, ["system.img"]))

class Android17Tests(unittest.TestCase):
    def test_independent_packages(self):
        catalog = """platforms;android-37.0 | 1
        platforms;android-37.2 | 2
        platforms;android-38 | 1
        system-images;android-37;google_apis;x86_64 | 4
        system-images;android-37.2;google_apis;arm64-v8a | 2"""
        self.assertEqual(sdk.resolve37(catalog), ("37.2", "37"))
        self.assertEqual(sdk.resolve37(catalog.replace("37;google","37.0;google")), ("37.2", "37.0"))
        with self.assertRaises(ValueError):
            sdk.resolve37(catalog.replace("37;google","36;google"))
        with self.assertRaises(ValueError):
            sdk.resolve37(catalog.replace("platforms;android-37","platforms;android-36"))

    def test_resolved_packages_are_installed(self):
        import os
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, ANDROID_HOME=root,
                PLASTUN_PLATFORM="37.2", PLASTUN_IMAGE="37.0"), patch.object(sdk, "API", "37"), \
                patch.object(sdk, "install") as install:
            sdk.main()
            self.assertIn("platforms;android-37.2", install.call_args_list[0].args[2])
            self.assertIn("system-images;android-37.0;google_apis;x86_64", install.call_args_list[1].args[2])
