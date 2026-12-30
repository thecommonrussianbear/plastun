from pathlib import Path
import os
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from bridge_health import AdaptiveRoutes


class RouteTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.now = 0
        self.routes = AdaptiveRoutes(Path(directory.name), lambda: self.now)
        self.addCleanup(self.routes.close)

    def test_degradation_and_cooldown(self):
        r = self.routes
        times = [0.6, 1.5, 1.1]
        r.sample = Mock(side_effect=lambda i, cancel: times[i])
        def tick(t):
            self.now = t
            changed = r.tick(True, 1, "net")
            if r.pending:
                r.pending.result(timeout=2)
                changed |= r.tick(True, 1, "net")
            return changed
        tick(0)
        tick(30)
        times[0] = 2.1
        tick(150)
        self.assertEqual(r.active, 0)
        tick(180)
        self.assertTrue(tick(181))
        self.assertEqual(r.link.resolve(), r.paths[2])
        times[2] = 5
        tick(310)
        tick(340)
        self.assertEqual(r.active, 2)

    def test_no_gain_or_all_failed(self):
        r = self.routes
        for scores in ([1, .85, 1.2], [None]*3):
            r.sample = lambda i, cancel: scores[i]
            self.assertIsNone(r.check(0, r.cancel, True)[1])

    def test_stale_result(self):
        r = self.routes
        r.tick(True, 0, "net")
        self.now = 40
        r.check = Mock(return_value=(.2, 1))
        r.tick(True, 0, "net")
        r.pending.result(timeout=2)
        self.assertFalse(r.tick(True, 0, "other"))
        self.assertEqual(r.active, 0)

    def test_existing_socket_survives_selection(self):
        r = self.routes
        def new_socket():
            try:
                s = socket.socket(socket.AF_UNIX)
            except PermissionError:
                if os.getenv("GITHUB_ACTIONS") == "true":
                    raise
                self.skipTest("AF_UNIX blocked by sandbox")
            self.addCleanup(s.close)
            s.settimeout(1)
            return s
        pairs = []
        for i in (0, 1):
            listener = new_socket()
            listener.bind(str(r.paths[i]))
            listener.listen()
            r.select(i)
            client = new_socket()
            client.connect(str(r.link))
            peer, _ = listener.accept()
            self.addCleanup(peer.close)
            pairs.append((client, peer))
        for client, peer in pairs:
            peer.sendall(b'ok')
            self.assertEqual(client.recv(2), b'ok')

    def test_switch_keeps_open_descriptor(self):
        r = self.routes
        for i, path in enumerate(r.paths):
            path.write_text(str(i))
        with r.link.open() as live:
            r.select(2)
            self.assertEqual(live.read(), "0")
            self.assertEqual(r.link.read_text(), "2")

    def test_n_does_not_leave_curses(self):
        import runpy
        from unittest.mock import patch
        ui = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))
        with patch("curses.endwin", side_effect=AssertionError), patch("subprocess.run") as call:
            call.return_value.returncode = 0
            call.return_value.stdout = '["ok", []]'
            for mode in ("proxy", "vpn"):
                ui["rotate_background"](mode, []).result(timeout=2)
                args = call.call_args.args[0]
                self.assertEqual(args[-2:], ["--newnym", mode])
                self.assertTrue(call.call_args.kwargs["capture_output"])
                if mode == "vpn":
                    self.assertIn("-n", args)

    def test_windows_route_credentials_and_file(self):
        from unittest.mock import patch
        r = AdaptiveRoutes(self.routes.link.parent, port=12345)
        self.addCleanup(r.close)
        self.assertEqual(r.link.read_bytes(), b"0")
        with patch("bridge_health.measure", return_value=1) as fetch:
            r.sample(2, r.cancel)
            self.assertEqual(fetch.call_args.args[0], "socks5h://127.0.0.1:12345")
            self.assertEqual(fetch.call_args.kwargs, {"identity": "plastun-route-2", "password": "update"})
        r.select(2)
        self.assertEqual(r.link.read_bytes(), b"2")

    def test_slow_exit_rechecked_only_in_automatic_mode(self):
        from threading import Lock
        from types import SimpleNamespace
        r = self.routes
        for fixed in (True, False):
            pin = SimpleNamespace(fixed=fixed, schedule_lock=Lock(), busy=False, next_try=9999)
            r.tick(True, fixed, "net", pin)
            r.slow = 2
            r.sample = lambda i, cancel: 4
            self.now += 40
            r.tick(True, fixed, "net", pin)
            r.pending.result(timeout=2)
            r.tick(True, fixed, "net", pin)
            self.assertEqual(pin.next_try, 9999 if fixed else self.now)
