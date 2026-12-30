import io
import json
from pathlib import Path
import runpy
import socket
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

import resources
from exit_pin import ExitPin, PENDING
from test_run import run


class LiveProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pin = ExitPin(self.root, self.root / "geoip", "", False)

    def test_shorter_and_longer_use_last_completion(self):
        self.pin.current = "AB"*20
        with patch("exit_pin.time.monotonic", return_value=100):
            self.pin.schedule_next()
        self.pin.update_option(resources.PROBE_MINUTES, 2)
        self.assertEqual(220, self.pin.next_try)
        self.pin.update_option(resources.PROBE_MINUTES, 60)
        self.assertEqual(3700, self.pin.next_try)
        self.pin.update_option(resources.PROBE_COUNT, 10)
        self.assertEqual(3700, self.pin.next_try)
        self.assertEqual("AB"*20, self.pin.current)

    def test_pending_and_fixed_keep_their_schedule(self):
        with patch("exit_pin.time.monotonic", return_value=100):
            self.pin.schedule_next()
        self.pin.update_option(resources.PROBE_MINUTES, 60)
        self.assertEqual(160, self.pin.next_try)
        self.assertEqual(PENDING, self.pin.current)
        self.pin.fixed = True
        self.pin.current = "AB"*20
        self.pin.update_option(resources.PROBE_MINUTES, 1)
        self.pin.tick(None, 200)
        self.assertFalse(self.pin.busy)

    def test_legacy_count_cannot_truncate_pool(self):
        self.pin.choices = lambda _: list(range(12))
        def sample(ids, report, baseline):
            self.pin.update_option(resources.PROBE_COUNT, 3)
            return ids
        self.pin.test = sample
        self.assertEqual(12, len(self.pin.tested(None, None)))
        self.assertEqual(12, len(self.pin.tested(None, None)))

    def test_preserve_other_fields_and_reject_invalid(self):
        path = self.root / "sources.json"
        path.write_text('{"lan_proxy":true,"fixed_exit":false,"exit_country":"de"}')
        before = json.loads(path.read_text())
        resources.save_probe_option(path, resources.PROBE_COUNT, 10)
        expected = {**before, resources.PROBE_COUNT: 10}
        for key, value in [(resources.PROBE_COUNT, 7), (resources.PROBE_MINUTES, True),
                           (resources.PROBE_MINUTES, 1441), ("fixed_exit", True)]:
            with self.assertRaises(ValueError):
                resources.save_probe_option(path, key, value)
        self.assertEqual(expected, json.loads(path.read_text()))

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "Unix service only")
    def test_service_accepts_only_validated_settings(self):
        stop = threading.Event()
        listener = MagicMock()
        listener.bind.side_effect = lambda path: Path(path).touch()
        clients = []
        for pair in [["fixed_exit", True], [resources.PROBE_COUNT, 4], [resources.PROBE_COUNT, 10],
                     [resources.PROBE_MINUTES, 9]]:
            client = MagicMock()
            client.makefile.return_value = io.BytesIO(json.dumps(pair).encode() + b"\n")
            clients.append(client)
        clients[-1].sendall.side_effect = lambda _: stop.set()
        listener.accept.side_effect = [(c, None) for c in clients]
        with patch.object(socket, "socket") as factory:
            factory.return_value.__enter__.return_value = listener
            run.serve_probe_options(self.root, self.pin, stop)
        self.assertEqual([0, 0, 1, 1], [c.sendall.call_count for c in clients])
        self.assertEqual((False, 10, 540), (self.pin.fixed, self.pin.count, self.pin.interval_seconds))

    def test_debian_interface(self):
        ui = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))
        screen = MagicMock()
        screen.getmaxyx.return_value = (18, 60)
        screen.get_wch.side_effect = map(ord, "4i12\ni9\x1bq")
        status = ui["Status"]("active")
        with patch.dict(ui["interface"].__globals__, palette=lambda: (0,)*5,
                        status=lambda *args: status, set_probe_option=(save := MagicMock(return_value="ok"))):
            ui["interface"](screen, "proxy")
        self.assertEqual([(resources.PROBE_MINUTES, 12)],
                         [call.args[2:4] for call in save.call_args_list])

    def test_debian_status_separates_probe_values(self):
        status = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))["status"]
        reply = "ActiveState=active\nStatusText=Tor · IP [probes=10,120]"
        with patch.dict(status.__globals__, command=lambda *args: reply):
            current = status("vpn")
        self.assertEqual(("Tor · IP", 10, 120), (current.exit_label, current.probe_count, current.probe_minutes))

    def test_mixed_uses_live_status_and_ignores_old_service_text(self):
        status = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))["status"]
        for state,expected in (("active",100), ("inactive",None), ("failed",None)):
            reply = f"ActiveState={state}\nInvocationID={'a'*32}\nStatusText=Маршрут · VLESS | IP уточняется…"
            command = MagicMock(return_value=reply)
            with patch.dict(status.__globals__, command=command):
                current = status("vpn")
            self.assertEqual(current.progress,expected)
            self.assertEqual(bool(current.exit_label),state=="active")
            if state=="active":
                command.assert_called_once()

    def test_service_readiness_is_independent_of_bootstrap(self):
        status = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))["status"]
        for ready in (0,1):
            reply = f"ActiveState=active\nStatusText=Tor · Авто · IP [ready={ready}] [probes=5,15]"
            with patch.dict(status.__globals__,command=lambda *args:reply):
                current = status("vpn")
            self.assertEqual(current.route_ready,bool(ready))
            self.assertEqual(current.exit_label,"Tor · Авто · IP")
            self.assertEqual((current.probe_count,current.probe_minutes),(5,15))

    def test_status_notification_retried_only_until_published(self):
        notify=MagicMock(side_effect=[OSError("busy"),None])
        publish=run.publish_status
        with patch.dict(publish.__globals__,notify_systemd=notify):
            previous=publish("socket",None,"active")
            self.assertIsNone(previous)
            previous=publish("socket",previous,"active")
            self.assertEqual(publish("socket",previous,"active"),"active")
        self.assertEqual(notify.call_count,2)
