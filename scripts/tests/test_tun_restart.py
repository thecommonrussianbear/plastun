import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

tun = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check-tun-restart.py"))


def route(device):
    return subprocess.CompletedProcess([], 0, json.dumps([{"dev": device}]), "")


@patch.object(sys, "platform", "linux")
class TunnelExchangeTest(unittest.TestCase):
    def setUp(self):
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(2)
        self.connect = socket.create_connection

    def local(self, address, timeout):
        self.assertEqual(address, (tun["TARGET"], 8443))
        return self.connect(self.listener.getsockname(), timeout=timeout)

    def test_no_connection_until_route_matches_on_each_exchange(self):
        events = []
        def lookup(*args, **kwargs):
            device = "eth0" if len(events) % 3 == 0 else tun["NAME"]
            events.append(device)
            return route(device)
        def connect(*args, **kwargs):
            events.append("connect")
            return self.local(*args, **kwargs)
        with patch.object(subprocess, "run", lookup), patch.object(socket, "create_connection", connect):
            for _ in range(2):
                tun["exchange"](self.proc, self.listener)
        self.assertEqual(events, ["eth0", tun["NAME"], "connect"] * 2)

    def test_stale_or_corrupt_peer_is_fatal(self):
        for payload in (b"", b"x"*12, b"x"*32):
            with self.subTest(size=len(payload)), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(2)
                with self.connect(listener.getsockname()) as stale:
                    stale.sendall(payload)
                with patch.object(subprocess, "run", return_value=route(tun["NAME"])), \
                     patch.object(socket, "create_connection", side_effect=lambda *a, **kw: self.connect(listener.getsockname())) as dial:
                    with self.assertRaisesRegex(AssertionError, "request mismatch"):
                        tun["exchange"](self.proc, listener)
                    dial.assert_called_once()

    def test_no_dial_when_process_dies(self):
        self.proc.poll.return_value = 1
        with patch.object(socket, "create_connection") as dial:
            with self.assertRaises(RuntimeError):
                tun["exchange"](self.proc, self.listener)
            dial.assert_not_called()

    def test_no_dial_on_wrong_route(self):
        with patch.object(subprocess, "run", return_value=route("eth0")), \
             patch("time.monotonic", side_effect=[0, 1, 22]), patch.object(socket, "create_connection") as dial:
            with self.assertRaisesRegex(TimeoutError, "eth0"):
                tun["exchange"](self.proc, self.listener)
            dial.assert_not_called()

    def test_two_distinct_lifecycles_and_four_full_exchanges(self):
        procs = [Mock(), Mock()]
        for proc in procs:
            proc.poll.return_value = None
        listeners = []
        def launch(*args, **kwargs):
            cfg = json.loads((Path(kwargs["cwd"]) / "tun.json").read_text())
            listeners.append(cfg["route"]["rules"][0]["override_port"])
            return procs[len(listeners) - 1]
        def connect(address, timeout):
            return self.connect(("127.0.0.1", listeners[-1]), timeout=timeout)
        with patch.dict("os.environ", GITHUB_ACTIONS="true"), \
             patch.object(subprocess, "Popen", side_effect=launch), \
             patch.object(subprocess, "run", return_value=route(tun["NAME"])), \
             patch.object(socket, "if_nameindex", return_value=[]) as interfaces, \
             patch.object(socket, "create_connection", side_effect=connect) as dial:
            tun["run"]("test-binary")
        self.assertEqual(dial.call_count, 4)
        self.assertEqual(interfaces.call_count, 4)
        procs[0].kill.assert_called_once()
        procs[1].terminate.assert_called_once()

    def test_corrupt_response_is_fatal(self):
        class CorruptReply(socket.socket):
            def sendall(self, data):
                super().sendall(b"x" * len(data))

        accept = self.listener.accept
        def corrupt():
            peer, address = accept()
            return CorruptReply(fileno=peer.detach()), address

        server = Mock()
        server.accept.side_effect = corrupt
        with patch.object(subprocess, "run", return_value=route(tun["NAME"])), \
             patch.object(socket, "create_connection", side_effect=self.local), \
             patch("secrets.token_bytes", return_value=b"a"*32):
            with self.assertRaisesRegex(AssertionError, "response mismatch"):
                tun["exchange"](self.proc, server)
