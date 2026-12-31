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
        import os
        import tempfile
        from itertools import product
        for (api, image), (boots, status, expected) in product(
                [("34", "34"), ("35", "35"), ("37", "37.2")],
                [([False, True], 0, 0), ([True], 7, 7), ([False, False], 0, 1)]):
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
                        self.assertEqual(expected,runner["main"]())
                    finally:
                        os.chdir(prev)
                    self.assertEqual(len(boots),launch.call_count)
                    self.assertEqual(int(any(boots)),sum(c.args[0][0]=="bash" for c in run.call_args_list))
                    if not any(boots):
                        self.assertEqual("boot=timeout",output.read_text().strip())
