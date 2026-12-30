import os
from contextlib import contextmanager
from pathlib import Path
import re
import shutil
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
import unittest
from unittest.mock import patch

import bridge_health as health
from test_run import run


class BridgeHealthTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.clock = 1000
        self.history_path = self.root / "history.json"
        self.history = health.BridgeHistory(self.history_path, lambda: self.clock)

    def test_ranks_stable_bridges_before_faster_one_offs_and_expires(self):
        self.history.record("wifi", "stable", 2)
        self.history.record("wifi", "stable", 1)
        self.history.record("wifi", "one-off", 0.1)
        self.history.record("cellular", "other", 0.01)
        self.assertEqual(["stable", "one-off"], self.history.rank("wifi", ["other", "one-off", "stable"]))
        self.assertEqual("unknown", self.history.next_candidate("wifi", ["one-off", "unknown"]))
        self.history.record("wifi", "stable", None)
        self.assertEqual([],self.history.available("wifi",["stable"]))
        self.assertEqual(["stable"],self.history.available("wifi",["stable"],True))
        self.history.record("wifi","stable",None)
        self.assertEqual([],self.history.available("wifi",["stable"],True))
        self.assertEqual(["stable"],self.history.available("cellular",["stable"],True))
        self.assertEqual(["one-off"], self.history.rank("wifi", ["stable", "one-off"]))
        self.clock += health.BRIDGE_CHECKS["profile_timeout"]
        self.assertEqual([], self.history.rank("wifi", ["one-off"]))

    def test_plan_preserves_custom_order_and_separates_downloads(self):
        own = "192.0.2.1:443\n192.0.2.2:443"
        previous = "192.0.2.3:443"
        best = "192.0.2.4:443"
        health.BridgeHistory(self.history_path).record("wifi", best, 0.5)
        with patch.object(run, "network_profile", return_value="wifi"):
            batches, candidates = run.bridge_plan(own, f"{previous}\n{best}\n{own}", {}, self.history_path)
            self.assertEqual([own.splitlines(), [best], [previous]], batches)
            self.assertEqual([previous, best], candidates)
            self.assertEqual(([own.splitlines()], []),
                             run.bridge_plan(own, best, {"custom_only": True}, self.history_path))
            batches, _ = run.bridge_plan(own, f"{previous}\n{best}",
                                         {"adaptive_bridges": False}, self.history_path)
            self.assertEqual([own.splitlines(), [previous, best]], batches)

    def test_bad_history_is_ignored(self):
        self.history_path.write_text('{"wifi": {"bad": [null, 0, 1]}}')
        self.assertEqual([], self.history.rank("wifi", ["mybridge"]))
        self.history_path.write_text("{")
        self.history.record("wifi", "mybridge", 1)
        self.assertEqual(["mybridge"], self.history.rank("wifi", ["mybridge"]))

    def test_health_requires_consecutive_failures_and_recovers_after_good_result(self):
        outcomes = iter((False, True, False, False, False))
        clock = [100]
        supervisor = health.BridgeChecks(self.history_path, {"adaptive_bridges": True}, [], "main",
                                         None, lambda: clock[0])
        self.addCleanup(supervisor.close)
        with patch.object(health, "network_profile", return_value="wifi"), \
                patch.object(health, "healthy", side_effect=lambda *_, **kwargs: next(outcomes)):
            for expected in (False, False, False, False, True):
                self.assertFalse(supervisor.tick(True, 0))
                supervisor.pending.result(timeout=2)
                self.assertEqual(expected, supervisor.tick(True, 0))
                clock[0] += health.BRIDGE_CHECKS["health_interval"]

    def test_resume_rechecks_even_if_monotonic_clock_paused(self):
        checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": False}, [], "main", None, lambda: 100)
        self.addCleanup(checks.close)
        with patch.object(health, "network_profile", return_value="wifi"), patch.object(
                health, "healthy", return_value=True) as live:
            checks.tick(True, 0)
            checks.pending.result(timeout=2)
            checks.tick(True, 0)
            for hours in (8, 24, 48):
                checks.last_tick -= hours * 3600
                checks.tick(True, 0)
                self.assertTrue(checks.resumed)
                checks.pending.result(timeout=2)
                live.assert_called_with("main", checks.cancel, fresh=True)
            self.assertEqual(4, live.call_count)

    def test_outage_survives_bridge_changes_until_success(self):
        clock = [0]
        checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": False}, [], "main", None, lambda: clock[0])
        self.addCleanup(checks.close)
        with patch.object(health, "network_profile", return_value="wifi"), patch.object(
                health, "healthy", return_value=False) as live:
            for i in range(12):
                checks.tick(True, i // 3)
                checks.pending.result(timeout=2)
                self.assertEqual(i % 3 == 2, checks.tick(True, i // 3))
                self.assertEqual(i >= 11, checks.needs_reset())
                clock[0] += 10 if i < 9 else 60
            live.return_value = True
            checks.tick(True, 4)
            checks.pending.result(timeout=2)
            checks.tick(True, 4)
            self.assertFalse(checks.needs_reset())

    def test_strict_network_reset_always_reenables_tor(self):
        calls = []

        @contextmanager
        def control():
            def request(line):
                calls.append(line)
                if len(calls) == 1:
                    raise OSError("lost response")
            yield request

        with self.assertRaises(OSError):
            run.reset_tor_network(control)
        self.assertEqual(["SETCONF DisableNetwork=1", "SETCONF DisableNetwork=0"], calls)

    def test_offline_cancels_checks_and_discards_stale_candidate_result(self):
        profile = ["wifi"]
        started = Event()
        canceled = Event()
        clock = [100]

        def probe(candidate, cancel, main_socks):
            self.assertEqual("candidate", candidate)
            started.set()
            if cancel.wait(2):
                canceled.set()
            return health.ProbeSample(0.01, True)

        supervisor = health.BridgeChecks(self.history_path, {"adaptive_bridges": True}, ["candidate"],
                                         "main", probe, lambda: clock[0])
        self.addCleanup(supervisor.close)
        with patch.object(health, "network_profile", side_effect=lambda _: profile[0]), \
                patch.object(health, "healthy", return_value=True):
            supervisor.tick(True, 0)
            supervisor.pending.result(timeout=2)
            clock[0] += health.BRIDGE_CHECKS["health_interval"]
            supervisor.tick(True, 0)
            supervisor.pending.result(timeout=2)
            supervisor.tick(True, 0)
            self.assertTrue(started.wait(2))
            profile[0] = None
            clock[0] += 3
            self.assertFalse(supervisor.tick(True, 0))
            self.assertTrue(canceled.wait(2))
            supervisor.probing.result(timeout=2)
            self.assertFalse(supervisor.tick(True, 0))
            self.assertFalse(self.history_path.exists())

    def test_speed_comparison_uses_three_paired_rounds(self):
        for durations, expected in (
            ((0.70, 1.00, 1.00, 0.74, 0.91, 1.00), True),
            ((0.70, 1.00, 1.00, 0.76, 0.91, 1.00), False),
            ((0.70, None), False),
        ):
            with self.subTest(durations=durations), patch.object(health, "measure", side_effect=durations) as measure:
                sample = health.measure_candidate("candidate", "active", Event())
                self.assertEqual(expected, sample.faster)
                self.assertEqual(["candidate", "active", "active", "candidate", "candidate", "active"][:len(durations)],
                                 [call.args[0] for call in measure.call_args_list])

    def test_live_health_preempts_running_candidate(self):
        clock = [100]
        started, canceled = Event(), Event()

        def probe(_, cancel, _socks):
            started.set()
            if cancel.wait(2):
                canceled.set()
            return None

        checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": True}, ["candidate"],
                                     "main", probe, lambda: clock[0])
        self.addCleanup(checks.close)
        outcomes = iter((True, True, False))
        with patch.object(health, "network_profile", return_value="wifi"), \
                patch.object(health, "healthy", side_effect=lambda *_, **kwargs: next(outcomes)):
            checks.tick(True, 0)
            checks.pending.result(timeout=2)
            clock[0] += 60
            checks.tick(True, 0)
            checks.pending.result(timeout=2)
            checks.tick(True, 0)
            self.assertTrue(started.wait(2))
            clock[0] += 60
            checks.tick(True, 0)
            checks.pending.result(timeout=2)
            checks.tick(True, 0)
            self.assertTrue(canceled.wait(2))
            self.assertEqual(1, checks.failures)

    def test_supervisor_offers_fast_candidate_after_metered_probe(self):
        clock = [100]
        probe = lambda _, cancel, socks: health.ProbeSample(0.25, socks == "main")
        checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": True}, ["candidate"],
                                     "main", probe, lambda: clock[0], custom={"user"})
        self.addCleanup(checks.close)
        with patch.object(health, "network_profile", return_value="wifi"), patch.object(health, "healthy", return_value=True):
            checks.tick(True, 0, ("active",))
            checks.pending.result(timeout=2)
            clock[0] += health.BRIDGE_CHECKS["health_interval"]
            checks.tick(True, 0, ("active",))
            checks.pending.result(timeout=2)
            checks.tick(True, 0, ("active",))
            checks.probing.result(timeout=2)
            self.assertFalse(checks.tick(True, 0, ("active",)))
            self.assertEqual("candidate", checks.promotion)
            checks.promoted()
            self.assertFalse(checks.can_promote(clock[0], ("active",)))
            checks.tick(True, 1, ("candidate",))
            checks.pending.result(timeout=2)
            checks.tick(True, 1, ("candidate",))
            self.assertTrue(checks.confirmed)
            clock[0] += health.BRIDGE_CHECKS["promotion_cooldown"]
            self.assertTrue(checks.can_promote(clock[0], ("active",)))
            self.assertFalse(checks.can_promote(clock[0], ("user",)))
            checks.custom.add("user2")
            self.assertTrue(checks.can_promote(clock[0], ("user",),"user2"))
            self.assertFalse(checks.can_promote(clock[0], ("user",),"candidate"))

    def test_remove_personal_bridge_only_after_two_healthy_comparisons(self):
        from concurrent.futures import Future
        clock=[100]
        path=self.root/"private-bridges.txt"
        path.write_text("Bridge 192.0.2.10:443\n# keep\n192.0.2.11:443\n")
        bad="192.0.2.10:443"
        checks=health.BridgeChecks(self.history_path,{"adaptive_bridges":True},[],"main",
                                  lambda *_:None,lambda:clock[0],custom=[bad],custom_path=path)
        self.addCleanup(checks.close)
        with patch.object(health,"network_profile",return_value="wifi"),patch.object(health,"healthy",return_value=True):
            checks.tick(True,0,("active",))
            checks.pending.result(timeout=2)
            for count in (1,2):
                done=Future()
                done.set_result(("wifi",checks.epoch,bad,None))
                checks.probing=done
                checks.tick(True,0,("active",))
                self.assertEqual(bad in path.read_text(),count==1)
            self.assertEqual("# keep\n192.0.2.11:443\n",path.read_text())

    def test_downloaded_bridge_reader_picks_up_updated_resources(self):
        with patch.object(health.resources, "cache_file", side_effect=lambda directory, name: directory / name):
            load = health.downloaded_bridge_reader(self.root, {"192.0.2.2:443"}, {})
            path = self.root / "bridges.txt"
            path.write_text("192.0.2.1:443\n192.0.2.2:443\n")
            self.assertEqual(["192.0.2.1:443"], load())
            path.write_text("192.0.2.3:443\n")
            self.assertEqual(["192.0.2.3:443"], load())
            checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": False}, [],
                                        "main", None, refresh=load)
            self.addCleanup(checks.close)
            batches = [["192.0.2.1:443"]]
            checks.refresh_fallback(batches)
            checks.refresh_fallback(batches)
            self.assertEqual([["192.0.2.1:443"], ["192.0.2.3:443"]], batches)

    def test_disabled_optimization_keeps_health_checks(self):
        supervisor = health.BridgeChecks(self.history_path, {"adaptive_bridges": False},
                                         ["candidate"], "main", None)
        self.addCleanup(supervisor.close)
        with patch.object(health, "network_profile", return_value="wifi"), \
                patch.object(health, "healthy", return_value=True) as live:
            self.assertFalse(supervisor.tick(True, 0))
            supervisor.pending.result(timeout=2)
            live.assert_called_once()
            self.assertIsNone(supervisor.probing)

    def test_failed_candidate_requests_immediate_restore(self):
        checks = health.BridgeChecks(self.history_path, {"adaptive_bridges": True}, [],
                                     "main", None, lambda: 100)
        self.addCleanup(checks.close)
        with patch.object(health, "network_profile", return_value="wifi"), \
                patch.object(health, "healthy", return_value=False) as live:
            checks.promoted()
            self.assertFalse(checks.tick(True, 1))
            checks.pending.result(timeout=2)
            self.assertTrue(checks.tick(True, 1))
            live.assert_called_once_with("main", checks.cancel, fresh=True)
            self.assertFalse(checks.confirmed)

    def test_unhealthy_can_rotate_after_bootstrap_but_one_batch_is_left_alone(self):
        requests = []

        @contextmanager
        def control():
            def request(line):
                requests.append(line)
                return "PROGRESS=100 TAG=done" if line.startswith("GETINFO") else "OK"
            yield request

        batches = [["192.0.2.1:443"], ["192.0.2.2:443"]]
        self.assertEqual(0, run.check_bridge_progress(control, batches, 0, 100, 0)[0])
        self.assertEqual(1, run.check_bridge_progress(control, batches, 0, 100, 0, True)[0])
        self.assertEqual(0, run.check_bridge_progress(control, batches[:1], 0, 100, 0, True)[0])
        self.assertEqual(0, run.check_bridge_progress(control, batches, 0, 100, 0, True, online=False)[0])
        self.assertEqual(2, requests.count("SIGNAL NEWNYM"))
        self.assertEqual(['SETCONF Bridge="192.0.2.2:443"'],
                         [request for request in requests if request.startswith("SETCONF")])

    def test_candidate_uses_its_own_control_and_socks_on_both_layouts(self):
        for windows in (False, True):
            with self.subTest(tcp_loopback=windows):
                self.check_isolated_probe(windows)

    def check_isolated_probe(self, windows):
        requests, work = [], []
        if not windows:
            try:
                with socket.socket(socket.AF_UNIX):
                    pass
            except OSError:
                # Some build sandboxes prohibit even loopback Unix sockets.
                @contextmanager
                def control(cookie, address):
                    self.assertEqual(work[0] / "control.authcookie", cookie)
                    self.assertEqual(str(work[0] / "control.sock"), address)
                    yield lambda _: "PROGRESS=100"
                @contextmanager
                def process(_):
                    yield type("Process", (), {"poll": lambda self: None})()
                def render(directory, *_):
                    work.append(directory)
                    return "probe configuration"
                with patch.object(run, "tor_control", control), patch.object(run, "measure_candidate", return_value=health.ProbeSample(0.25, False)) as measure:
                    self.assertEqual(health.ProbeSample(0.25, False), run.probe_bridge("192.0.2.2:443", Event(), self.root, process, render))
                self.assertEqual(f"socks5h://localhost{work[0] / 'tor.sock'}", measure.call_args.args[0])
                self.assertFalse(work[0].exists())
                return

        class Running:
            def poll(self):
                return None

        @contextmanager
        def start(path):
            (path.parent / "control.authcookie").write_bytes(b"x" * 32)
            with socket.socket(socket.AF_INET if windows else socket.AF_UNIX) as listener:
                address = ("127.0.0.1", 0) if windows else str(path.parent / "control.sock")
                listener.bind(address)
                listener.listen()
                listener.settimeout(3)
                if windows:
                    (path.parent / "port").write_text(f"PORT=127.0.0.1:{listener.getsockname()[1]}\n")

                def serve():
                    connection, _ = listener.accept()
                    with connection, connection.makefile("rb") as reader:
                        for raw in reader:
                            line = raw.decode().strip()
                            requests.append(line)
                            if line.startswith("AUTHENTICATE "):
                                reply = "250 OK\r\n"
                            elif line == "GETINFO status/bootstrap-phase":
                                reply = "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n"
                            else:
                                reply = '250-net/listeners/socks="127.0.0.1:44999"\r\n250 OK\r\n'
                            connection.sendall(reply.encode())

                thread = Thread(target=serve, daemon=True)
                thread.start()
                try:
                    yield Running()
                finally:
                    thread.join(3)
                    self.assertFalse(thread.is_alive())

        def render(directory, bridge, listeners):
            work.append(directory)
            config = run.tor_config(directory, directory, [bridge], self.root / "lyrebird",
                                    self.root, listeners=listeners)
            self.assertIn(f'Bridge {bridge}\n', config)
            self.assertIn(str(directory), config)
            self.assertNotIn("main.sock", config)
            return config

        primary = self.root / "main.sock"
        primary.touch()
        with patch.object(run, "measure_candidate", return_value=health.ProbeSample(0.25, False)) as measure:
            self.assertEqual(health.ProbeSample(0.25, False), run.probe_bridge("192.0.2.2:443", Event(), self.root, start, render,
                                                     tcp_loopback=windows))
        expected = "socks5h://127.0.0.1:44999" if windows else f"socks5h://localhost{work[0] / 'tor.sock'}"
        self.assertEqual(expected, measure.call_args.args[0])
        self.assertFalse(work[0].exists())
        self.assertTrue(primary.exists())
        self.assertEqual(2 + windows, len(requests))
        self.assertFalse(any(line.startswith("SETCONF") for line in requests))

    @unittest.skipUnless(shutil.which("curl"), "curl unavailable")
    def test_curl_resolves_the_probe_hostname_through_socks(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            hostname = []

            def serve():
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as read:
                    conn.settimeout(3)
                    greeting = read.read(2)
                    if not greeting:
                        return
                    read.read(greeting[1])
                    conn.sendall(b"\x05\x00")
                    request = read.read(5)
                    hostname.append(read.read(request[4]).decode())
                    read.read(2)
                    conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")

            thread = Thread(target=serve, daemon=True)
            thread.start()
            proxy = f"socks5h://127.0.0.1:{listener.getsockname()[1]}"
            with patch.dict(os.environ, {"NO_PROXY": "*"}), patch.object(health.resources, "CURL", shutil.which("curl")):
                self.assertIsNone(health.measure(proxy, "https://bridge-test.invalid/", 10, Event()))
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(["bridge-test.invalid"], hostname)

    def test_transport_path_is_quoted_only_on_windows(self):
        for platform, executable, expected in (
            ("nt",r"C:\Program Files\Plastun\lyrebird.exe",'"C:/Program Files/Plastun/lyrebird.exe"'),
            ("posix","./lyrebird","./lyrebird"),
            ("posix","/usr/lib/plastun/lyrebird","/usr/lib/plastun/lyrebird"),
        ):
            with self.subTest(platform=platform, executable=executable), patch.object(run.os,"name",platform):
                config=run.tor_config(self.root,self.root,[],executable,self.root)
                plugin=next(line for line in config.splitlines() if line.startswith("ClientTransportPlugin "))
                self.assertEqual(plugin.split(" exec ",1)[1],expected)

    @unittest.skipUnless(os.environ.get("PLASTUN_TEST_TOR"), "Tor executable unavailable")
    def test_real_tor_launches_portable_preview_transport(self):
        # --verify-config alone accepts a path containing literal quote characters.
        import runpy
        import sys
        project=Path(__file__).resolve().parents[2]
        bundle=self.root/"portable with spaces"
        runpy.run_path(str(project/"scripts/stage-desktop.py"))["stage_core"](bundle,portable=True)
        binary=bundle/"bin"
        binary.mkdir()
        (binary/"tor").symlink_to(Path(os.environ["PLASTUN_TEST_TOR"]).resolve())
        transport=binary/"lyrebird"
        transport.write_text("#!/bin/sh\nset -eu\n"
                             "test -n \"$TOR_PT_MANAGED_TRANSPORT_VER\"\n"
                             "echo VERSION 1\necho CMETHODS DONE\n"
                             "touch launched\nexec sleep 10\n")
        transport.chmod(0o755)
        subprocess.run([sys.executable,"-c","""
from pathlib import Path
from threading import Event,Thread
import time
import plastun
import resources
data=plastun.DATA
data.mkdir()
(data/"bridges.txt").write_text("obfs4 127.0.0.1:1\\n")
resources.PACKAGED=plastun.PACKAGED
policy=resources.validate_settings({"profile_mode":"tor","custom_only":True})
marker=plastun.LIB/"launched"
stop=Event()
def watch():
    for _ in range(100):
        if marker.exists() or stop.wait(.05):break
    stop.set()
thread=Thread(target=watch,daemon=True)
thread.start()
try:
    plastun.preview_tor(policy,data/"state"/"preview-test",stop)
finally:
    stop.set()
    thread.join()
assert marker.exists(), "Tor failed to execute the staged bridge transport"
"""],cwd=bundle,check=True,timeout=15)

    @unittest.skipUnless(os.environ.get("PLASTUN_TEST_TOR"), "Tor executable unavailable")
    def test_real_tor_keeps_primary_control_live_when_probe_process_stops(self):
        tor = os.environ["PLASTUN_TEST_TOR"]
        with TemporaryDirectory(prefix="pt-") as short:
            root = Path(short)
            def port_address(file):
                return "127.0.0.1", int(re.search(r":(\d+)", file.read_text())[1])

            for name in ("main", "probe"):
                work = root / name
                work.mkdir(mode=0o700)
                listeners = [
                    "SocksPort auto", "ControlPort auto", f"ControlPortWriteToFile {work / 'port'}",
                    f"CookieAuthFile {work / 'control.authcookie'}",
                ]
                config = run.tor_config(work, work, ["192.0.2.1:443"], "/bin/false", work,
                                        listeners=listeners).replace("ClientTransportPlugin ", "# ")
                (work / "geoip").write_text("0,4294967295,DE\n")
                config += "DisableNetwork 1\n"
                path = work / "torrc"
                path.write_text(config)
                log = (work / "log").open("w+")
                self.addCleanup(log.close)
                child = subprocess.Popen([tor, "--defaults-torrc", "/dev/null", "-f", path],
                                         stdout=log, stderr=subprocess.STDOUT)
                def stop(process=child):
                    if process.poll() is None:
                        process.terminate()
                    process.wait(timeout=5)
                self.addCleanup(stop)
                deadline = time.monotonic() + 5
                actual = work / "port"
                while (not actual.exists() or not (work / "control.authcookie").exists()) and child.poll() is None:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.02)
                log.seek(0)
                self.assertIsNone(child.poll(), log.read())
                with run.tor_control(work / "control.authcookie", port_address(actual)) as check:
                    self.assertIn("PID", check("GETINFO process/pid").upper())
                if name == "probe":
                    main = root / "main"
                    def probe_control():
                        return run.tor_control(work / "control.authcookie", port_address(actual))
                    def main_control():
                        return run.tor_control(main / "control.authcookie", port_address(main / "port"))
                    with main_control() as command:
                        command("SETCONF ExitNodes=$" + "AB"*20)
                    ids = ["01"*20, "02"*20, "03"*20]
                    def download(*args, **kwargs):
                        with main_control() as main_check:
                            self.assertIn("ExitNodes=$" + "AB"*20, main_check("GETCONF ExitNodes"))
                        with probe_control() as probe_check:
                            self.assertIn("ExitNodes=$" + ids[(mock.call_count-1)//4], probe_check("GETCONF ExitNodes"))
                        return .1
                    with patch.object(health, "measure", side_effect=download) as mock:
                        result = run.test_exits(ids, "isolated", probe_control, Event(), lambda _: None, "")
                    self.assertEqual(ids, result)
                    self.assertEqual(12, mock.call_count)
                    stop()
            main = root / "main"
            def control():
                return run.tor_control(main / "control.authcookie", port_address(main / "port"))
            self.assertEqual("Германия · DE", run.exit_country(control, "8.8.8.8"))
            with control() as check:
                for identifier in ("0" * 40, "AB" * 20, "12" * 20):
                    self.assertEqual("OK", check("SETCONF ExitNodes=$" + identifier))
                    self.assertIn("ExitNodes=$" + identifier, check("GETCONF ExitNodes"))
                    self.assertEqual("OK", check("SIGNAL NEWNYM"))
                    self.assertIn("ExitNodes=$" + identifier, check("GETCONF ExitNodes"))
            with run.tor_control(main / "control.authcookie", port_address(main / "port")) as check:
                self.assertIn("PID", check("GETINFO process/pid").upper())
