from contextlib import contextmanager
import os
import shutil
import socket
from threading import Thread
import json
import subprocess
import unittest
from unittest.mock import patch, Mock

from test_run import run


class ExitRotationTests(unittest.TestCase):
    def setUp(self):
        self.commands = []
        self.history = []
        self.wait = Mock(return_value=False)

    @contextmanager
    def control(self):
        def execute(line):
            self.commands.append(line)
            return ("PROGRESS=100" if "bootstrap" in line else
                    line.removeprefix("GETINFO ") + "=de OK")
        yield execute

    def rotate(self, replies):
        with patch.object(run, "exit_ip", side_effect=replies):
            return run.rotate_exit(self.control, "socks5h://localhost/tor.sock", self.history,
                                   lambda message: None, self.wait)

    def test_display_refresh_without_newnym(self):
        monitor = run.ExitMonitor(self.control, "socks5h://localhost/tor.sock")
        with patch.object(run, "exit_ip", side_effect=["192.0.2.1", OSError(), "192.0.2.2"]) as read:
            self.assertEqual("", monitor.tick(None, 0))
            read.assert_not_called()
            self.assertIn("Проверяем", monitor.tick(1, 0))
            monitor.worker.join(2)
            self.assertIn("192.0.2.1 · Германия", monitor.tick(1, 1))
            monitor.tick(1, 300)
            self.assertEqual(1, read.call_count)
            monitor.tick(1, 301)
            monitor.worker.join(2)
            self.assertIn("неизвестны", monitor.tick(1, 302))
            monitor.tick(1, 361)
            self.assertEqual(2, read.call_count)
            monitor.tick(1, 362)
            monitor.worker.join(2)
            self.assertIn("192.0.2.2", monitor.tick(1, 363))
            self.assertEqual("", monitor.tick(None, 364))
            self.assertNotIn("SIGNAL NEWNYM", self.commands)

    def test_route_change_ignores_old_display_result(self):
        monitor = run.ExitMonitor(self.control, "socks5h://localhost/tor.sock")
        with patch.object(run, "exit_ip", side_effect=["192.0.2.1", "192.0.2.2"]):
            monitor.tick(1, 0)
            monitor.worker.join(2)
            self.assertIn("Проверяем", monitor.tick(2, 1))
            monitor.worker.join(2)
            self.assertIn("192.0.2.2", monitor.tick(2, 2))

    def test_repeated_address_and_failed_check(self):
        result = self.rotate(["a", "a", OSError(), "b"])
        self.assertIn("a → b", result)
        self.assertIn("Германия · DE", result)
        self.assertEqual(3, self.commands.count("SIGNAL NEWNYM"))
        self.assertEqual([0, 11] * 3, [call.args[0] for call in self.wait.call_args_list])
        self.assertIn("b → c", self.rotate(["b", "a", "c"]))
        self.assertTrue(all(cmd.startswith("GETINFO ") or cmd == "SIGNAL NEWNYM" for cmd in self.commands))

    def test_no_false_success(self):
        self.assertIn("старый IP неизвестен", self.rotate([ValueError(), "b"]))
        self.assertEqual(1, self.commands.count("SIGNAL NEWNYM"))
        self.assertFalse(any(cmd.startswith("SETCONF") for cmd in self.commands))
        self.commands.clear()
        self.assertIn("прежний", self.rotate(["a"] * 6))
        self.assertEqual(5, self.commands.count("SIGNAL NEWNYM"))
        self.assertIn("Не удалось", self.rotate(["a"] + [OSError()] * 5))

    def test_cancel_and_failed_control(self):
        self.wait.return_value = True
        self.assertEqual("Отменено", self.rotate(["a"]))
        self.assertFalse(self.commands)
        self.wait.return_value = False
        with patch.object(run, "request_newnym", side_effect=OSError()):
            self.assertIn("не подтверждена", self.rotate(["a"]))

    def test_history_is_bounded_and_best_effort(self):
        for i in range(15):
            self.rotate([str(i), str(i + 1)])
        self.assertEqual(10, len(self.history))
        self.assertIn("15 → 14", self.rotate(["15"] + ["14"] * 5))

    def test_does_not_accept_unverified_or_malformed_responses(self):
        for ip, flag in [("example.org", True), ("192.0.2.1", False), ("192.0.2.1", "true"),
                         ("fe80::1%lo", True), (1234, True)]:
            with patch.object(subprocess, "run", return_value=Mock(stdout=json.dumps({"IP": ip, "IsTor": flag}))):
                with self.assertRaises(ValueError):
                    run.exit_ip("socks5h://localhost/tor.sock")

    @unittest.skipUnless(shutil.which("curl"), "curl unavailable")
    def test_exit_checker_sends_hostname_to_socks_even_with_no_proxy(self):
        seen = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            def serve():
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as stream:
                    conn.settimeout(3)
                    greeting = stream.read(2)
                    stream.read(greeting[1])
                    conn.sendall(bytes([5, 0]))
                    req = stream.read(5)
                    seen.append((req[3], stream.read(req[4]), stream.read(2)))
                    conn.sendall(bytes([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
            thread = Thread(target=serve, daemon=True)
            thread.start()
            with patch.dict(os.environ, {"NO_PROXY": "*"}), patch.object(run.resources, "CURL", shutil.which("curl")):
                with self.assertRaises(subprocess.CalledProcessError):
                    run.exit_ip(f"socks5h://127.0.0.1:{listener.getsockname()[1]}")
            thread.join(4)
            self.assertEqual([(3, b"check.torproject.org", (443).to_bytes(2, "big"))], seen)

    def test_check_is_socks_only_and_ipv6_normalized(self):
        with patch.object(subprocess, "run", return_value=Mock(stdout='{"IsTor":true,"IP":"2001:0db8::1"}')) as curl:
            for proxy in ("", "http://direct"):
                with self.assertRaises(ValueError):
                    run.exit_ip(proxy)
            curl.assert_not_called()
            for proxy in ("socks5h://localhost/run/plastun/tor.sock", "socks5h://127.0.0.1:12345"):
                self.assertEqual("2001:db8::1", run.exit_ip(proxy))
                cmd = curl.call_args.args[0]
                self.assertEqual(proxy, cmd[cmd.index("--proxy") + 1])
                self.assertEqual("", cmd[cmd.index("--noproxy") + 1])
                self.assertEqual("https://check.torproject.org/api/ip", cmd[-1])
