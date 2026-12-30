import base64
from contextlib import contextmanager
import io
import json
import socket
import threading
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from test_run import run
from exit_pin import ExitPin, PENDING


def row(n, flags="Exit Running Valid"):
    identity = base64.b64encode(bytes([n]) * 20).decode().rstrip("=")
    return f"r Relay {identity} digest 2026-01-01 00:00:00 0.0.0.{n} 443 0\ns {flags}\n"


class ExitPinTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.geo = self.root / "geoip"
        self.geo.write_text("# test\n0,1,DE\n2,2,RU\n3,6,FR\n")
        self.pin = ExitPin(self.root, self.geo, "", fixed=True)
        self.pin.test = lambda ids, report, baseline: ids
        self.lines = row(1) + row(2) + row(3, "Exit Running Valid BadExit") + row(4, "Running Valid") + row(5)
        self.calls = []

    @contextmanager
    def control(self):
        def exchange(line):
            self.calls.append(line)
            if line == "GETINFO status/bootstrap-phase":
                return "PROGRESS=100"
            if line == "GETINFO ns/all":
                return self.lines
            return "OK"
        yield exchange

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "Unix service only")
    def test_automatic_rotation_through_service_socket(self):
        stop = threading.Event()
        client = MagicMock()
        client.makefile.return_value = io.BytesIO(b"[]\n")
        listener = MagicMock()
        listener.accept.return_value = (client, None)
        def respond(data):
            if json.loads(data)[1] is not None:
                stop.set()
        client.sendall.side_effect = respond
        with patch.object(run, "exit_ip", side_effect=[OSError(), "192.0.2.9"]), \
                patch.object(stop, "wait", return_value=False), \
                patch.object(socket, "socket") as factory:
            factory.return_value.__enter__.return_value = listener
            listener.bind.side_effect = lambda path: Path(path).touch()
            run.serve_rotation(self.root, self.control, "socks", None, stop)
        result, history = json.loads(client.sendall.call_args.args[0])
        self.assertIn("старый IP неизвестен", result)
        self.assertEqual(["192.0.2.9"], history)
        self.assertIn("SIGNAL NEWNYM", self.calls)
        self.assertFalse(self.pin.path.exists())
        self.assertTrue((self.root / "exit-refresh").exists())

    def test_rank_bootstrap_and_manual_change(self):
        flags = "Exit Running Valid Stable Fast"
        self.geo.write_text("0,1,DE\n2,6,FR\n")
        self.pin = ExitPin(self.root, self.geo, "fr", fixed=True)
        self.pin.test = lambda ids, report, baseline: ids
        self.lines = (row(1, flags) + "w Bandwidth=9000\n" +
                      row(2, flags) + "w Bandwidth=50\n" +
                      row(3, flags) + "w Bandwidth=100\n" +
                      row(4, "Exit Running Valid Fast") + "w Bandwidth=9999\n" +
                      row(5, flags) + "w Bandwidth=8000 Unmeasured=1\n" +
                      row(6, "Exit Running Valid Stable") + "w Bandwidth=200\n")
        ids = [f"{i:02X}" * 20 for i in (3, 2, 5, 6, 4)]
        self.assertEqual(ids, self.pin.choices(self.control))
        self.pin.bootstrap(self.control)
        self.assertEqual(ids[0], self.pin.current)
        with patch.object(run, "exit_ip", side_effect=["192.0.2.1", "192.0.2.2"]):
            run.rotate_exit(self.control, "socks", [], lambda _: None, lambda _: False, self.pin)
        self.assertEqual(ids[1], self.pin.current)

    def test_pending_pin_can_select_at_50_percent(self):
        self.assertFalse(self.pin.can_probe(49))
        self.assertTrue(self.pin.can_probe(50))
        self.pin.bootstrap(self.control)
        self.assertNotEqual(PENDING, self.pin.current)
        self.assertFalse(self.pin.can_probe(100))
        auto = ExitPin(self.root, self.geo, "", False)
        self.assertFalse(auto.can_probe(50))
        self.assertTrue(auto.can_probe(100))

    def test_automatic_default_and_explicit_fixed(self):
        config = self.root / "settings"
        self.assertFalse(run.resources.settings(config)["fixed_exit"])
        config.write_text('{"fixed_exit":true}')
        self.assertTrue(run.resources.settings(config)["fixed_exit"])
        config.write_text('{"fixed_exit":"true"}')
        with self.assertRaises(ValueError):
            run.resources.settings(config)

    def test_only_one_exit_directive(self):
        def exits(pin):
            config = run.tor_config(self.root, self.root, [], "lyrebird", self.root, exit_country="de", pin=pin)
            return [line for line in config.splitlines() if line.startswith("ExitNodes ")]
        self.assertEqual(["ExitNodes {de}"], exits(None))
        self.assertEqual(["ExitNodes $" + PENDING], exits(self.pin))
        self.pin.install(self.control, "01" * 20)
        self.assertEqual(["ExitNodes $" + "01" * 20], exits(self.pin))

    def test_persistence_and_country(self):
        self.assertEqual(set(self.pin.choices(self.control)), {"01" * 20, "05" * 20})
        self.pin.install(self.control, "01" * 20)
        restored = ExitPin(self.root, self.geo, "", fixed=True)
        self.assertEqual("01" * 20, restored.current)
        self.assertEqual(["05" * 20], restored.choices(self.control))
        self.assertEqual(["02" * 20], ExitPin(self.root, self.geo, "ru", fixed=True).choices(self.control))
        self.assertEqual([], ExitPin(self.root, self.geo, "it", fixed=True).choices(self.control))
        self.lines = row(5)
        restored.tick(self.control, 9999)
        self.assertFalse(restored.busy)
        self.assertEqual("01" * 20, restored.current)
        self.pin.path.write_text("arbitrary")
        with self.assertRaises(ValueError):
            ExitPin(self.root, self.geo, "", fixed=True)

    def test_dead_exit_manual_replacement(self):
        self.pin.install(self.control, "01" * 20)
        with patch.object(run, "exit_ip", side_effect=[OSError(), "192.0.2.3"]):
            result = run.rotate_exit(self.control, "socks", [], lambda _: None, lambda _: False, self.pin)
        self.assertIn("старый IP неизвестен", result)
        self.assertEqual("05" * 20, self.pin.current)

    def test_empty_consensus_then_bootstrap(self):
        self.lines = ""
        self.pin.bootstrap(self.control)
        self.assertEqual(PENDING, self.pin.current)
        self.assertFalse(self.pin.path.exists())
        self.lines = row(1)
        self.pin.bootstrap(self.control)
        self.assertEqual("01" * 20, self.pin.current)
        self.assertIn("SETCONF ExitNodes=$" + "01" * 20, self.calls)

    def test_multiline_response(self):
        data = ("250+ns/all=\n" + self.lines + ".\n250 OK\n").replace("\n", "\r\n").encode()
        reply = run.control_exchange(Mock(), io.BytesIO(data), "GETINFO ns/all")
        self.assertEqual(reply, self.lines.strip())
        with self.assertRaises(OSError):
            run.control_exchange(Mock(), io.BytesIO(data[:-10]), "GETINFO ns/all")

    def test_exit_interval_settings(self):
        key = "exit_probe_interval_minutes"
        config = self.root / "settings"
        self.assertEqual(15, run.resources.settings(config)[key])
        for minutes in [1, 7, 60, 1440]:
            config.write_text(json.dumps({key: minutes}))
            self.assertEqual(minutes, run.resources.settings(config)[key])
        for minutes in [-1, 0, 1441, "5", 1.5, True, None]:
            config.write_text(json.dumps({key: minutes}))
            with self.assertRaises(ValueError):
                run.resources.settings(config)

    def test_custom_interval_after_auto_manual_and_failed_initial(self):
        pin = ExitPin(self.root, self.geo, "", False)
        checks = Mock(policy={"exit_probe_count": 5, "exit_probe_interval_minutes": 7})
        run.configure_exit_tests(pin, checks, self.root, Mock(), Mock())
        pin.test = Mock(return_value=[])
        with patch("exit_pin.time.monotonic", return_value=10):
            pin.bootstrap(self.control)
            self.assertEqual(70, pin.next_try)
            pin.test.return_value = ["01"*20]
            pin.bootstrap(self.control)
            self.assertEqual(430, pin.next_try)
        pin.tick(self.control, 429)
        self.assertFalse(pin.busy)
        pin.test.return_value = ["05"*20]
        with patch("exit_pin.time.monotonic", return_value=90), patch.object(
                run, "exit_ip", side_effect=["192.0.2.1", "192.0.2.2"]):
            run.rotate_exit(self.control, "socks", [], lambda _: None, lambda _: False, pin)
        self.assertEqual(510, pin.next_try)
        self.pin.install(self.control, "01"*20)
        self.pin.tick(self.control, float("inf"))
        self.assertFalse(self.pin.busy)

    def test_depth_bounds_and_default(self):
        config = self.root / "settings"
        self.assertEqual(5, run.resources.settings(config)["exit_probe_count"])
        for count in [3, 5, 10]:
            config.write_text(json.dumps({"exit_probe_count": count}))
            self.assertEqual(count, run.resources.settings(config)["exit_probe_count"])
        for count in [3.0, True, 4, "5", -1, 11, None]:
            config.write_text(json.dumps({"exit_probe_count": count}))
            with self.assertRaises(ValueError):
                run.resources.settings(config)

    def test_probe_isolated_identities_and_rejects_partial_downloads(self):
        ids = ["01"*20, "02"*20, "03"*20]
        cancel = threading.Event()
        messages = []
        with patch("bridge_health.measure", side_effect=[.1, .5, .5, .5, .1, .2, None, .1, .3, .3, .3]) as m:
            result = run.test_exits(ids, "probe", self.control, cancel, messages.append, "de")
        self.assertEqual([ids[2], ids[0]], result)
        self.assertEqual(11, m.call_count)
        self.assertTrue(all(c.args[0] == "probe" for c in m.call_args_list))
        self.assertEqual(3, len({c.kwargs["identity"] for c in m.call_args_list}))
        self.assertEqual(3, self.calls.count("SIGNAL NEWNYM"))
        self.assertIn("3/3", messages[-1])
        self.assertIn("Мбит/с", messages[-1])
        self.assertFalse(self.pin.path.exists())

    def test_cancel_discards_even_completed_results(self):
        cancel = threading.Event()
        def report(message):
            if "лидер" in message:
                cancel.set()
        with patch("bridge_health.measure", return_value=.5):
            self.assertEqual([], run.test_exits(["01"*20], "probe", self.control, cancel, report, ""))
        self.assertEqual(PENDING, self.pin.current)

    def test_measured_winner_changes_circuit(self):
        old, new = "05"*20, "01"*20
        pin=ExitPin(self.root,self.geo,"",False)
        pin.install(self.control,old)
        def measured(ids, report, baseline):
            self.assertEqual(old,baseline)
            self.assertIn(new,ids)
            rows=[(old,[100]*3,100),(new,[duration]*3,100)]
            return [sample[0] for sample in run.rank_samples(rows,baseline)]
        pin.test=measured
        for duration in (95,50):
            self.calls.clear()
            pin.tick(self.control,float("inf"))
            pin.worker.join(3)
            self.assertFalse(pin.busy)
            self.assertEqual(new if duration==50 else old,pin.current)
            expected=["GETINFO ns/all"]
            if duration==50:expected+=["SETCONF ExitNodes=$"+new,"SIGNAL NEWNYM"]
            self.assertEqual(expected,self.calls)

    def test_stability_and_switch_threshold(self):
        active = ("a", [100]*3, 100)
        close = ("b", [95]*3, 100)
        fast = ("c", [50]*3, 100)
        noisy = ("d", [40, 45, 500], 100)
        self.assertEqual(active, run.rank_samples([active, close], "a")[0])
        self.assertEqual(close, run.rank_samples([active, close])[0])
        self.assertEqual(fast, run.rank_samples([active, fast, noisy], "a")[0])
        self.assertEqual([], run.rank_samples([]))

    def test_automatic_uses_extra_baseline_and_preserves_fixed_file(self):
        self.pin.install(self.control, "01"*20)
        auto = ExitPin(self.root, self.geo, "", False)
        self.assertEqual(PENDING, auto.current)
        auto.install(self.control, "05"*20)
        auto.test = Mock(return_value=["05"*20])
        self.calls.clear()
        with patch("exit_pin.time.monotonic", return_value=20):
            auto.bootstrap(self.control)
        self.assertEqual(920, auto.next_try)
        self.assertEqual(["01"*20, "05"*20], auto.test.call_args.args[0])
        self.assertEqual("05"*20, auto.test.call_args.args[2])
        self.assertEqual(["GETINFO ns/all"], self.calls)
        auto.test.return_value = ["01"*20]
        auto.tick(self.control, 919)
        self.assertFalse(auto.busy)
        auto.tick(self.control, 920)
        auto.worker.join(2)
        self.assertEqual("01"*20, auto.current)
        auto.install(self.control, "05"*20)
        self.assertEqual("01"*20, self.pin.path.read_text())

    def test_all_fail_keeps_active_without_signal(self):
        self.pin.install(self.control, "01"*20)
        self.calls.clear()
        self.pin.test = Mock(return_value=[])
        with patch.object(run, "exit_ip", return_value="192.0.2.1"):
            result = run.rotate_exit(self.control, "socks", [], lambda _: None, lambda _: False, self.pin)
        self.assertIn("сохранён", result)
        self.assertEqual(["GETINFO ns/all"], self.calls)
        self.assertEqual("01"*20, self.pin.current)

    def test_device_test_runs_in_probe_not_main_without_candidate_cap(self):
        self.pin.fixed = False
        checks = Mock(active_batch=("bridge",), cancel=threading.Event(), policy={"exit_probe_count": 5, "exit_probe_interval_minutes": 15})
        self.pin.choices = Mock(return_value=[f"{n:02X}"*20 for n in range(1, 11)])
        probe_calls = []
        @contextmanager
        def isolated_control():
            yield probe_calls.append
        def probe(batch, cancel, runtime, start, render, tcp_loopback, benchmark):
            self.assertTrue(checks.testing_exits)
            self.assertEqual(("bridge",), batch)
            self.assertEqual([], self.calls)
            return benchmark("isolated", isolated_control)
        run.configure_exit_tests(self.pin, checks, self.root, Mock(), Mock())
        with patch.object(run, "probe_bridge", side_effect=probe), patch("bridge_health.measure", return_value=.5):
            self.pin.bootstrap(self.control)
        self.assertFalse(checks.testing_exits)
        self.assertEqual(10, probe_calls.count("SIGNAL NEWNYM"))
        self.assertEqual(["SETCONF ExitNodes=$" + "01"*20, "SIGNAL NEWNYM"], self.calls)

    def test_directory_fallback_survives_restart_and_verifies_without_rotation(self):
        self.pin.choices = Mock(return_value=["05"*20, "01"*20])
        self.pin.test = Mock(return_value=None)
        with patch("exit_pin.time.monotonic", return_value=1):
            self.pin.bootstrap(self.control)
        self.assertEqual(61, self.pin.next_try)
        self.assertEqual("05"*20, self.pin.current)
        restored = ExitPin(self.root, self.geo, "", fixed=True)
        self.assertTrue(restored.can_probe(100))
        self.calls.clear()
        restored.test = Mock(side_effect=[None, [], ["05"*20]])
        for expected in (True, True, False):
            restored.bootstrap(self.control)
            self.assertEqual(expected, restored.needs_check)
            self.assertEqual(["05"*20], restored.test.call_args.args[0])
            self.assertEqual("05"*20, restored.current)
        self.assertFalse(self.calls)
        self.assertFalse(ExitPin(self.root, self.geo, "", fixed=True).can_probe(100))

    def test_unavailable_probe_does_not_replace_automatic_baseline(self):
        auto = ExitPin(self.root, self.geo, "", False)
        auto.test = Mock(return_value=None)
        auto.bootstrap(self.control)
        self.assertNotEqual(PENDING, auto.current)
        previous = auto.current
        self.calls.clear()
        auto.bootstrap(self.control)
        self.assertEqual(previous, auto.current)
        self.assertNotIn("SIGNAL NEWNYM", self.calls)
        self.assertFalse(auto.path.exists())
        with patch.object(run, "exit_ip", side_effect=["192.0.2.1", "192.0.2.2"]):
            result = run.rotate_exit(self.control, "socks", [], lambda _: None, lambda _: False, auto)
        self.assertIn("рейтингу Tor", result)
        self.assertNotEqual(previous, auto.current)

    def test_real_probe_wrapper_distinguishes_cancel_rejection_and_start_failure(self):
        checks = Mock(active_batch=("bridge",), cancel=threading.Event(),
                      policy={"exit_probe_count": 5, "exit_probe_interval_minutes": 15})
        run.configure_exit_tests(self.pin, checks, self.root, Mock(), Mock())
        with patch.object(run, "probe_bridge", return_value=[]):
            self.pin.bootstrap(self.control)
            self.assertEqual(PENDING, self.pin.current)
        def cancel(*args, **kwargs):
            checks.cancel.set()
        with patch.object(run, "probe_bridge", side_effect=cancel):
            self.pin.bootstrap(self.control)
            self.assertEqual(PENDING, self.pin.current)
        checks.cancel.clear()
        with patch.object(run, "probe_bridge", side_effect=OSError()):
            self.pin.bootstrap(self.control)
            self.assertTrue(self.pin.needs_check)
            self.assertNotEqual(PENDING, self.pin.current)
