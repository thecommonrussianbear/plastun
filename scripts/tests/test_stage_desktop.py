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
            for name in ("settings_ui.py", "resources.py", "exit_pin.py", "bridge_health.py", "shared_policy.py", "vless.py"):
                self.assertEqual((root / "service" / name).read_bytes(),
                                 (root / "portable" / name).read_bytes())
            self.assertEqual((root / "service/run").read_bytes(),
                             (root / "portable/core.py").read_bytes())
            subprocess.run([sys.executable, "-c", "import core, resources; assert resources.RESOURCES"],
                           cwd=root / "portable", check=True)


    def test_portable_live_editor_keeps_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root, portable=True)
            subprocess.run([sys.executable, "-X", "faulthandler", "-c", r"""
import curses, faulthandler, json, runpy
from pathlib import Path
from unittest.mock import patch, MagicMock
# Dump all thread stacks before the parent times out, even if the UI hangs.
faulthandler.dump_traceback_later(20, exit=True)
client = runpy.run_path("plastun.py")
app = client["Application"].__new__(client["Application"])
app.config = Path("sources.json")
app.pin = client["core"].ExitPin(Path("."), Path("geoip"), "", False)
app.pin.current = "AB"*20
app.progress, app.mode = 100, "proxy"
app.children = [object()]
app.exit_status = app.message = ""
app.exit_label = "192.0.2.2"
app.tick = MagicMock()
app.stop = MagicMock()
app.start = MagicMock()
screen = MagicMock()
screen.getmaxyx.return_value = (18, 50)
screen.get_wch.side_effect = map(ord, "4i7\ni2\x1bq")
# Keep the real settings and sync paths. A short-lived UI test must not
# exit while a daemon is opening an HTTPS connection to GitHub.
with (patch.dict(client["resources"].DEFAULTS, automatic_updates=False),
      patch.object(client["settings_ui"].Profiles, "check") as update_check,
      patch.object(curses, "has_colors", return_value=False),
      patch.object(curses, "curs_set"),
      patch.object(curses, "mousemask", create=True)):
    client["interface"](screen, app)
update_check.assert_not_called()
assert app.pin.interval_seconds == 420
assert app.pin.current == "AB"*20 and app.tick.call_count >= 8
assert json.loads(app.config.read_text()) == {"exit_probe_interval_minutes":7}
app.stop.assert_not_called()
app.start.assert_not_called()
faulthandler.cancel_dump_traceback_later()
"""], cwd=root, check=True, timeout=30)

    def test_windows_sing_box_config_argument_is_relative(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root, portable=True)
            subprocess.run([sys.executable, "-c", """
from pathlib import Path
import runpy
client = runpy.run_path('plastun.py')
assert len(set(client['local_ports']())) == 3
config = Path('runtime/sing-box.json')
command, cwd = client['sing_box_command'](config)
assert command[-1] == config and cwd == client['LIB']
torrc = Path('runtime/torrc')
command, cwd = client['tor_command'](torrc)
assert command[-1] == torrc and cwd == client['LIB']
client['sing_box_command'].__globals__['WINDOWS'] = True
command, cwd = client['sing_box_command'](config)
assert command[0].name == 'sing-box.exe'
assert command[-2:] == ['-c', 'sing-box.json']
assert cwd == config.parent
command, cwd = client['tor_command'](torrc)
assert command[0].name == 'tor.exe'
assert command[-2:] == ['-f', 'torrc']
assert cwd == torrc.parent
"""], cwd=root, check=True)


    def test_portable_restarts_failed_components_with_a_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root, portable=True)
            subprocess.run([sys.executable, "-c", """
import runpy
from unittest.mock import Mock
client = runpy.run_path("plastun.py")
Application = client["Application"]
app = Application.__new__(Application)
app.stop = Mock()
app.start = Mock()
app.updater = None
app.children = [Mock()]
app.children[0].poll.return_value = 1
app.progress, app.connected_at, app.restart_count = 0, 0, 0
app.tick()
assert app.restart_count == 1 and app.reconnect_at is not None
app.stop.assert_called_once()
app.children = []
app.reconnect_at = 0
app.tick()
app.start.assert_called_once()
app.update = Mock(side_effect=OSError("updater unavailable"))
app.background_update()
app.background_update(recovery=True)
assert app.update.call_count == 2 and "updater unavailable" in app.message
app.stop.assert_called_once()
app.restart_count = 3
app.schedule_restart()
assert app.reconnect_at is None
"""], cwd=root, check=True)

    def test_portable_exit_action_uses_the_primary_tor_control(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root, portable=True)
            subprocess.run([sys.executable, "-c", """
from contextlib import contextmanager
from unittest.mock import patch, Mock
import runpy
client = runpy.run_path("plastun.py")
app = client["Application"].__new__(client["Application"])
app.pin = None
app.control_port = 45550
app.tor_port = 45551
app.exit_worker = None
app.exit_history = []
calls = []

@contextmanager
def control(cookie, address):
    assert cookie.name == "control.authcookie"
    assert address == ("127.0.0.1", 45550)
    def exchange(command):
        calls.append(command)
        return "PROGRESS=100" if command.startswith("GETINFO") else "OK"
    yield exchange

with patch.object(client["core"], "tor_control", control), patch.object(
        client["core"], "exit_ip", side_effect=["192.0.2.1", "192.0.2.2"]) as fetch, patch.dict(
        app.change_exit.__globals__, Event=lambda: Mock(wait=lambda _: False, is_set=lambda: False)):
    app.change_exit()
    app.exit_worker.join(2)
assert calls == ["GETINFO status/bootstrap-phase", "SIGNAL NEWNYM", "GETINFO ip-to-country/192.0.2.2"]
assert "IP изменён" in app.exit_status
assert fetch.call_args.args == ("socks5h://127.0.0.1:45551",)
"""], cwd=root, check=True)

    def test_windows_tor_runtime_escapes_only_non_ascii_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stage_core(root, portable=True)
            subprocess.run([sys.executable, "-c", """
from pathlib import Path
import runpy
client = runpy.run_path('plastun.py')
layout = client['tor_layout']
g = layout.__globals__
g['WINDOWS'] = True
root = Path.cwd()
alias = root / 'ascii-drive'
g['ascii_alias'] = lambda path: alias
g['LIB'] = root / 'bin'
g['PACKAGED'] = root / 'packaged'
g['resources'].PACKAGED = g['PACKAGED']
(g['LIB']).mkdir()
(g['LIB'] / 'lyrebird.exe').write_bytes(b'transport')
(g['PACKAGED'] / 'tor').mkdir(parents=True)
(g['PACKAGED'] / 'tor/geoip').write_bytes(b'ipv4')
(g['PACKAGED'] / 'tor/geoip6').write_bytes(b'ipv6')
updated = root / 'ascii/resources'
ascii_runtime = root / 'ascii/runtime'
result = layout(ascii_runtime, root / 'ascii/state', updated)
assert result[0] == ascii_runtime
assert not (ascii_runtime / 'tor-support').exists()
runtime = root / 'кириллица/runtime'
runtime.mkdir(parents=True)
result = layout(runtime, root / 'кириллица/state', updated)
assert result[0] == alias / 'runtime'
assert result[1] == alias / 'state'
assert result[5] == alias / 'runtime/control.authcookie'
assert all(str(item).isascii() for item in result if item is not None)
support = runtime / 'tor-support'
assert (support / 'lyrebird.exe').read_bytes() == b'transport'
assert (support / 'geoip').read_bytes() == b'ipv4'
assert (support / 'geoip6').read_bytes() == b'ipv6'
text = client['core'].tor_config(result[0], result[1], ['obfs4 1.2.3.4:443 ' + '0' * 40],
                                 result[2], result[3], result[4])
assert text.isascii()
command, cwd = client['tor_command'](result[0] / 'torrc')
assert command[-2:] == ['-f', 'torrc']
assert cwd == result[0]
assert all(str(item).isascii() for item in command[1:])
assert str(cwd).isascii()
"""], cwd=root, check=True)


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
