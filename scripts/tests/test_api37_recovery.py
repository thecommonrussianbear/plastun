import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from subprocess import CompletedProcess

runner = runpy.run_path(str(Path(__file__).resolve().parents[1]/"run-api37.py"))


class BootTests(unittest.TestCase):
    @patch("time.sleep")
    @patch("subprocess.run")
    def test_offline_then_package_manager_ready(self, run, sleep):
        states = iter(["offline"]*19+["device"]*2)
        package = iter(["", "package:/system/framework/framework-res.apk"])
        def respond(cmd, **kw):
            if cmd[-1] == "get-state":
                return CompletedProcess(cmd, 0, next(states))
            if cmd[-1] == "android":
                return CompletedProcess(cmd, 0, next(package))
            return CompletedProcess(cmd, 0, "1")
        run.side_effect = respond
        self.assertTrue(runner["booted"](Mock(**{"poll.return_value":None})))
        commands = [c.args[0] for c in run.call_args_list]
        self.assertIn(["adb","reconnect","offline"],commands)
        self.assertIn(["adb","start-server"],commands)
        self.assertEqual(commands.count(["adb","shell","pm","path","android"]),2)

    def test_dead_process_is_failure(self):
        with self.assertRaises(RuntimeError):
            runner["booted"](Mock(**{"poll.return_value":1}))

    def test_retry_only_boot(self):
        import tempfile
        from itertools import product
        exited = runner["EmulatorExited"]("emulator terminated")
        for (api, image), (boots, status, expected) in product(
                [("34", "34"), ("35", "35"), ("37", "37.2")],
                [([False, True], 0, 0), ([True], 7, 7), ([False, False], 0, 1),
                 ([exited, True], 0, 0), ([exited, exited], 0, 1)]):
            with self.subTest(api=api,boots=boots), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp)/"outputs"
                with (patch.dict(os.environ, ANDROID_HOME=tmp, PLASTUN_IMAGE=image, PLASTUN_API=api,
                                 GITHUB_OUTPUT=str(output)),
                      patch.dict(runner["main"].__globals__, booted=Mock(side_effect=boots)),
                      patch("subprocess.Popen") as launch,
                      patch("subprocess.check_output",return_value=api),
                      patch("subprocess.run",return_value=CompletedProcess([],status)) as run,
                      patch("sys.argv",["run-api37.py","app.apk","probe.apk"])):
                    prev = os.getcwd()
                    try:
                        os.chdir(tmp)
                        self.assertEqual(expected,runner["run_emulator"](Path(tmp),Path(tmp)))
                    finally:
                        os.chdir(prev)
                    self.assertEqual(len(boots),launch.call_count)
                    self.assertEqual(int(True in boots),sum(c.args[0][0]=="bash" for c in run.call_args_list))
                    reason = "ready" if True in boots else "exited" if exited in boots else "timeout"
                    self.assertEqual("boot="+reason,output.read_text().strip())


@unittest.skipUnless(os.name == "posix", "Emulator jobs run on Ubuntu")
class LauncherProcessTests(unittest.TestCase):
    """Run the real launcher as a child with a minimal PATH, like the Actions job."""

    def setUp(self):
        import shutil
        import sys
        import tempfile
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.sdk = self.root/"android sdk"
        tools = self.root/"bin"
        tools.mkdir()
        (tools/"bash").symlink_to(shutil.which("bash"))
        (tools/"python3").symlink_to(sys.executable)
        self.env = dict(os.environ, ANDROID_HOME=str(self.sdk), PATH=str(tools),
                        GITHUB_OUTPUT=str(self.root/"outputs"))
        self.stub(self.sdk/"cmdline-tools/latest/bin/avdmanager", 'echo "$@" >> avds')
        self.stub(self.sdk/"emulator/emulator", 'exec /bin/sleep 30')
        self.stub(self.sdk/"platform-tools/adb", """
echo "$*" >> adb-commands
case "$*" in
    version) echo "Android Debug Bridge version 1.0.41" ;;
    start-server|kill-server) ;;
    get-state) echo device ;;
    "shell getprop sys.boot_completed") echo 1 ;;
    "shell getprop ro.build.version.sdk") echo "$PLASTUN_API" ;;
    "shell pm path android") echo package:/system/framework/framework-res.apk ;;
    "shell settings put global "*|"shell wm dismiss-keyguard") ;;
    *) exit 84 ;;
esac""")
        self.stub(self.root/"scripts/android-suite.sh", """
set -eu
test "$ANDROID_SERIAL" = emulator-5554
test "$*" = "app.apk probe.apk"
test "$(command -v adb)" = "$ANDROID_HOME/platform-tools/adb"
test "$(adb get-state)" = device
python3 -c 'import subprocess; assert subprocess.check_output(["adb","get-state"]).strip()==b"device"'
echo "$PLASTUN_API" >> suites
exit 7""")

    def stub(self, path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    def launch(self, api, image):
        import sys
        import subprocess
        script = Path(__file__).resolve().parents[1]/"run-api37.py"
        return subprocess.run([sys.executable,str(script),"app.apk","probe.apk"],
                              env=dict(self.env, PLASTUN_API=api, PLASTUN_IMAGE=image),
                              cwd=self.root, text=True, capture_output=True, timeout=15)

    def test_sdk_path_reaches_launcher_bash_and_python(self):
        for api, image in (("34","34"),("35","35"),("37","37.2")):
            with self.subTest(api=api):
                result = self.launch(api,image)
                # The child suite intentionally fails. Never retry it or hide its status.
                self.assertEqual(result.returncode, 7, result.stdout+result.stderr)
                self.assertIn("system-images;android-"+image+";google_apis;x86_64",
                              (self.root/"avds").read_text())
        self.assertEqual((self.root/"suites").read_text().splitlines(),["34","35","37"])

    def test_sdk_adb_takes_priority_over_stale_host_binary(self):
        self.stub(self.root/"bin/adb", ": > unexpected; exit 99")
        result = self.launch("34","34")
        self.assertEqual(result.returncode,7,result.stdout+result.stderr)
        self.assertFalse((self.root/"unexpected").exists())
        self.assertEqual((self.root/"adb-commands").read_text().splitlines()[0],"version")

    def test_missing_sdk_adb_does_not_use_unrelated_host_binary(self):
        (self.sdk/"platform-tools/adb").unlink()
        self.stub(self.root/"bin/adb", ": > unexpected; exit 99")
        result = self.launch("35","35")
        self.assertNotEqual(result.returncode,0)
        self.assertEqual("boot=sdk", (self.root/"outputs").read_text().strip())
        self.assertIn("platform-tools/adb", result.stdout+result.stderr)
        self.assertFalse((self.root/"unexpected").exists())
        self.assertFalse((self.root/"avds").exists())
        self.assertFalse((self.root/"suites").exists())
