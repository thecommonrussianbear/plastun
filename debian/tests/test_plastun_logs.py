import io
import json
import runpy
import sys
import subprocess
import os
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock, patch

import plastun_logs as logs
import resources
import settings_ui


def entry(stamp, message):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace("+00:00", "Z") + " " + message + "\n"


class LogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profiles = self.root / "state/profiles"
        self.resources = self.root / "resources"
        self.journal = self.root / "journal.log"
        self.profiles.mkdir(parents=True)
        self.resources.mkdir()
        self.now = int(time.time())
        self.old = self.now - logs.RETENTION - 100
        self.maintenance = logs.Maintenance(self.profiles, self.resources, self.journal)

    def test_mixed_age_startup_and_periodic_cleanup_keeps_schedule(self):
        paths = (self.resources / "updates.log", self.profiles / "app-updates.log", self.journal,
                 self.root / "journal.log.1")
        state = self.resources / "updates.json"
        state.write_text("{}", encoding="utf-8")
        for path in paths:
            path.write_text(entry(self.old, "stale") + entry(self.old + 210, "recent"), encoding="utf-8")
        with patch.object(logs.time, "monotonic", return_value=300):
            self.maintenance.tick(True)
        for path in paths:
            self.assertEqual(path.read_text(encoding="utf-8"), entry(self.old + 210, "recent"))
        with patch.object(logs.time, "time", return_value=self.now + 300):
            with patch.object(logs.time, "monotonic", return_value=599):
                self.maintenance.tick(True)
                self.assertTrue(self.journal.exists())
            with patch.object(logs.time, "monotonic", return_value=600):
                self.maintenance.tick(True)
        self.assertFalse(any(path.exists() for path in paths))
        self.assertEqual(state.read_text(encoding="utf-8"), "{}")

    def test_tor_connection_continues_expiring_inactive_vpn_logs(self):
        path = self.profiles / "updates.log"
        path.write_text(entry(self.old, "expired") + entry(self.now, "recent"))
        config = self.root / "sources.json"
        config.write_text('{"profile_mode":"tor","automatic_updates":false}')
        view = settings_ui.Profiles(self.root / "sing-box", self.profiles, portable_data=self.root)
        view.sync(config, active=True)
        self.assertEqual(path.read_text(), entry(self.now, "recent"))

    def test_native_logs_left_to_active_writer_and_removed_when_stale(self):
        for name in ("vpn-checks.log", "switches.log", "updates.log"):
            for suffix in ("", ".1"):
                path = self.profiles / (name + suffix)
                path.write_text(entry(self.old, "old"))
                os.utime(path, (self.old, self.old))
        self.maintenance.tick(True)
        self.assertEqual(len(list(self.profiles.iterdir())), 6)
        fresh = self.profiles / "updates.log"
        fresh.write_text(entry(self.old, "old") + entry(self.now, "fresh"))
        self.maintenance.due = 0
        self.maintenance.tick(False)
        self.assertEqual(list(self.profiles.iterdir()), [fresh])
        self.assertEqual(fresh.read_text(), entry(self.now, "fresh"))

    def test_concurrent_native_append_cancels_rewrite(self):
        path = self.profiles / "updates.log"
        path.write_text(entry(self.old, "old"))
        read = logs._read
        def append_while_reading(file, **kwargs):
            yield from read(file, **kwargs)
            with file.open("a") as stream:
                stream.write(entry(self.now, "new"))
        with patch.object(logs, "_read", append_while_reading):
            self.maintenance.tick(False)
        self.assertIn("new", path.read_text())
        self.maintenance.due = 0
        self.maintenance.tick(False)
        self.assertEqual(path.read_text(), entry(self.now, "new"))

    def test_uncertain_timestamps_do_not_gain_time_on_rewrite(self):
        path = self.profiles / "vpn-checks.log.1"
        path.write_text("legacy line without date\n")
        os.utime(path, (self.old + 400, self.old + 400))
        self.maintenance.tick(False)
        self.assertEqual(list(logs.recent(self.profiles / "vpn-checks.log")),
                         [(self.old + 400, "legacy line without date")])
        self.maintenance.due = 0
        with patch.object(logs.time, "time", return_value=self.now + 500):
            self.maintenance.tick(False)
        self.assertFalse(path.exists())

    def test_logs_include_resources_vpn_and_app_in_order_without_private_details(self):
        item = resources.Resource("bridges.txt", 100, 1, (("https://private.example/path",),))
        with patch.object(resources, "RESOURCES", (item,)), \
             patch.object(resources, "refresh", side_effect=[["private.example"], []]), \
             patch.object(resources, "publish_vless_feed"), patch.object(resources, "publish_status"):
            self.assertFalse(resources.update(self.resources, self.root / "sources.json", "", True))
            self.assertTrue(resources.update(self.resources, self.root / "sources.json", "", True))
        with patch.object(settings_ui, "latest", return_value="https://github.com/test/releases/tag/v1.2.3"):
            settings_ui.check_release(self.profiles)
        with patch.object(settings_ui, "latest", side_effect=ValueError("private.example")):
            with self.assertRaises(ValueError):
                settings_ui.check_release(self.profiles)
        (self.profiles / "updates.log.1").write_text(entry(self.old, "stale") + entry(self.now - 60, "VPN 1"))
        (self.profiles / "updates.log").write_text(entry(self.now - 55, "VPN 2"))
        view = settings_ui.Profiles(None, self.profiles, portable_data=self.root)
        lines = view.updates()
        self.assertEqual(len(lines), 13)
        self.assertEqual(sum("Ресурсы · начало" in line for line in lines), 2)
        self.assertEqual(sum("Ресурсы · итог" in line for line in lines), 2)
        self.assertEqual(sum("Plastun · начало проверки" in line for line in lines), 2)
        self.assertIn("VPN 1", lines[0])
        self.assertIn("VPN 2", lines[1])
        # Distinct writers may share the same clock tick on Windows.
        messages = "\n".join(lines[2:])
        self.assertIn("Мосты Tor · проверено", messages)
        self.assertIn("Мосты Tor · не удалось", messages)
        self.assertIn("Plastun · доступна v1.2.3", messages)
        self.assertIn("Plastun · не удалось", messages)
        self.assertNotIn("private.example", "\n".join(lines))
        self.assertNotIn("https://", "\n".join(lines))

    def test_vpn_checks_local_filter_and_safe_copy_across_rotation(self):
        (self.profiles/"vpn-checks.log.1").write_text(
            entry(self.old, "expired") + entry(self.now - 60, "#A vless | сервер=first.invalid:443"), encoding="utf-8")
        path = self.profiles/"vpn-checks.log"
        path.write_text("".join(entry(self.now-i, f"#B vless {i} | DNS | сервер=peer.invalid:443 (192.0.2.1)")
                                for i in range(55, 0, -1)), encoding="utf-8")
        view = settings_ui.Profiles(None, self.profiles, portable_data=self.root)
        lines = view.vpn_checks()
        self.assertEqual(len(lines), 56)
        self.assertEqual(len(settings_ui.filter_checks(lines, " #a ")), 1)
        self.assertIn("first.invalid", lines[0])
        self.assertEqual(len(settings_ui.filter_checks(lines, "dns")), 55)
        shared = settings_ui.filter_checks(lines, "PEER.invalid", share=True)
        self.assertEqual(len(shared), 50)
        self.assertTrue(shared[0].endswith("#B vless 50 | DNS"))
        self.assertTrue(shared[-1].endswith("#B vless 1 | DNS"))
        self.assertFalse(any("сервер" in line or "invalid" in line or "192.0.2" in line for line in shared))
        self.assertFalse(view.updates())
        view.policy["strict_privacy"] = True
        self.assertFalse(view.vpn_checks())

    def test_protected_vpn_checks_are_separate_and_expire(self):
        (self.profiles / "vpn-checks.log").write_text(entry(self.now, "user log"))
        view = settings_ui.Profiles(None, self.profiles)
        view.system = True
        view.system_updates = [(self.now, "system update")]
        self.assertFalse(view.vpn_checks())
        view.system_checks = [(self.now, "system validation")]
        self.assertIn("system validation", view.vpn_checks()[0])
        self.assertNotIn("system validation", str(view.updates()))
        with patch.object(logs.time, "time", return_value=self.now + logs.RETENTION + 1):
            self.assertFalse(view.vpn_checks())

    def test_debian_terminal_loads_protected_checks_only_on_enter(self):
        ui = runpy.run_path(str(Path(__file__).resolve().parents[1] / "plastun"))
        view = settings_ui.Profiles(None, self.profiles)
        view.system = True
        screen = MagicMock()
        screen.getmaxyx.return_value = (18, 60)
        screen.get_wch.side_effect = iter("5K\nkq")
        with patch.object(view, "sync"), patch.object(settings_ui, "system_settings",
                return_value=[(self.now, "#AB | сервер=test.invalid:443")]) as helper, \
             patch.dict(ui["terminal"].__globals__, palette=lambda: (0,)*5, status=lambda *args:ui["Status"]("inactive")):
            ui["terminal"](screen, "vpn", view)
        helper.assert_called_once_with(screen, ["vpn-checks"])
        shown = [call.args[2] for call in screen.addnstr.call_args_list]
        self.assertTrue(any("Загрузить проверки VPN" in line for line in shown))
        self.assertTrue(any("test.invalid" in line for line in shown))
        self.assertIsNone(view.system_checks)

    def test_portable_terminal_opens_checks_and_returns_to_updates(self):
        path = Path(__file__).resolve().parents[2] / "portable/client.py"
        with patch.dict(sys.modules, core=MagicMock(), platform_win=MagicMock(), platform_linux=MagicMock()):
            ui = runpy.run_path(str(path))
        view = settings_ui.Profiles(None, self.profiles)
        view.policy = resources.validate_settings({})
        (self.profiles / "vpn-checks.log").write_text(entry(self.now, "#XYZ vless"))
        screen = MagicMock()
        screen.getmaxyx.return_value = (18, 60)
        screen.get_wch.side_effect = iter("5kKq")
        app = MagicMock(children=False, progress=0, message="")
        with patch.object(view, "sync"), patch("curses.has_colors", return_value=False):
            ui["terminal"](screen, app, view)
        shown = [call.args[2] for call in screen.addnstr.call_args_list]
        self.assertEqual(sum("#XYZ" in line for line in shown), 1)
        self.assertEqual(sum("Обновления · последние" in line for line in shown), 2)

    def test_legacy_local_clock_across_midnight(self):
        midnight = datetime(2026, 10, 7).timestamp()
        stamp, message = logs._stamp("23:59:30 VPN", midnight + 60)
        self.assertEqual(stamp, midnight - 30)
        self.assertEqual(message, "VPN")
        stamp, message = logs._stamp("+0300 2026-10-07 03:00:00 INFO", midnight + 60)
        self.assertEqual(stamp, datetime(2026, 10, 7, tzinfo=timezone.utc).timestamp())
        self.assertEqual(message, "INFO")

    def test_portable_children_can_write_and_reconnect_without_erasing_previous_entries(self):
        def write(i):
            logs.pump(io.BytesIO(f"event {i}\n".encode()), self.journal)
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(write, range(20)))
        self.maintenance.tick(True)
        self.assertCountEqual([message for _, message in logs.recent(self.journal)],
                              [f"event {i}" for i in range(20)])

    @unittest.skipIf(os.name == "nt", "Symlinks require Windows Developer Mode")
    def test_reader_and_journal_writer_skip_symlinks(self):
        target = self.root / "sensitive"
        target.write_text("secret")
        self.journal.symlink_to(target)
        logs.pump(io.BytesIO(b"ignored\n"), self.journal)
        self.maintenance.tick(True)
        self.assertEqual(list(logs.recent(self.journal)), [])
        self.assertEqual(target.read_text(), "secret")

    def test_resource_trace_includes_curl_failures_invalid_data_fallback_and_no_idle_spam(self):
        item = resources.Resource("bridges.txt", 100, 1,
            (("https://one.example/path?key=SECRET", "https://two.example/list"),))
        proxy = "socks5h://localhost:9123"
        valid = "".join(f"192.0.2.{n}:443\n" for n in range(1, 6)).encode()
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            self.assertEqual(args[args.index("--write-out") + 1], "%{http_code} %{size_download}")
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            if len(calls) == 1:
                raise subprocess.CalledProcessError(22, args, output=b"503 0", stderr=b"SECRET")
            if len(calls) == 2:
                raise subprocess.TimeoutExpired(args, 3, output=b"secret redirect")
            if len(calls) in (3, 4):
                self.assertEqual(args[args.index("--proxy") + 1], proxy)
            content = b"invalid SECRET" if len(calls) == 3 else valid
            Path(args[args.index("--output") + 1]).write_bytes(content)
            return subprocess.CompletedProcess(args, 0, stdout=f"200 {len(content)}".encode())
        config = self.root / "sources.json"
        log = self.resources / "updates.log"
        with patch.object(resources, "RESOURCES", (item,)), patch.object(resources.subprocess, "run", side_effect=run), \
             patch.object(resources, "publish_vless_feed"), patch.object(resources, "publish_status"):
            self.assertFalse(resources.update(self.resources, config, proxy, True, scope="vpn"))
            self.assertEqual(len(calls), 4)
            first = log.read_bytes()
            self.assertFalse(resources.update(self.resources, config, proxy, False))
            self.assertEqual(log.read_bytes(), first)
            self.assertFalse(resources.update(self.resources, config, proxy, True))
        details = log.read_text(encoding="utf-8")
        for expected in ("вручную · VPN / TUN", "попытка 1 · источник 1 · зеркало 1/2 · напрямую",
                         "HTTP 503", "отказ HTTP", "следующая попытка", "таймаут", "через Tor",
                         "проверка не пройдена", "меньше пяти корректных мостов", "проверка пройдена",
                         f"HTTP 200 · получено {len(valid)} Б", "первая загрузка", "записей 5", "без изменений 1",
                         "попыток 4 · неудачных 3", "итог · вручную · успешно 1/1", " мс"):
            self.assertIn(expected, details)
        for secret in ("SECRET", "secret", "example", "localhost", "https://", "192.0.2."):
            self.assertNotIn(secret, details)

    def test_automatic_release_check_at_startup_and_next_day(self):
        view = settings_ui.Profiles(self.root / "sing-box", self.profiles, portable_data=self.root)
        self.addCleanup(view.close)
        config = self.root / "sources.json"
        workers = []

        def track_worker(*args, **kwargs):
            worker = Thread(*args, **kwargs)
            workers.append(worker)
            return worker

        # Exercise the default policy and real background worker without network
        # access. Finish each worker before advancing the clock or removing mocks.
        with (patch.object(settings_ui, "check_release", return_value="") as check,
              patch("threading.Thread", side_effect=track_worker),
              patch("time.monotonic") as clock):
            for elapsed, expected in ((0, 1), (1, 1), (86399, 1), (86400, 2)):
                clock.return_value = 100 + elapsed
                view.sync(config, active=True)
                for worker in workers:
                    worker.join(timeout=5)
                    self.assertFalse(worker.is_alive())
                self.assertEqual(len(workers), expected)
                self.assertEqual(check.call_count, expected)
                check.assert_called_with(self.profiles, manual=False)
                self.assertFalse(view.checking)

    def test_release_trace_reports_validated_versions_and_safe_error_categories(self):
        with patch("http.client.HTTPSConnection") as connection, patch.object(settings_ui, "APP_VERSION", "1.2.3"):
            response = connection.return_value.getresponse.return_value
            response.status = 200
            data = dict(tag_name="v1.2.3", draft=False, prerelease=False)
            response.read.return_value = json.dumps(data).encode()
            self.assertEqual(settings_ui.check_release(self.profiles, manual=False), "")
            response.status = 429
            with self.assertRaises(ValueError):
                settings_ui.check_release(self.profiles)
            response.status = 200
            response.read.return_value = json.dumps(dict(data, tag_name="v2.0.1/SECRET")).encode()
            with self.assertRaises(ValueError):
                settings_ui.check_release(self.profiles)
            response.read.side_effect = TimeoutError("SECRET")
            with self.assertRaises(TimeoutError):
                settings_ui.check_release(self.profiles)
        details = (self.profiles / "app-updates.log").read_text(encoding="utf-8")
        for expected in ("автоматически · установлена 1.2.3", "последняя v1.2.3", "HTTP 200", "вручную",
                         "HTTP 429", "некорректная версия релиза", "таймаут", " мс"):
            self.assertIn(expected, details)
        self.assertNotIn("SECRET", details)
        self.assertNotIn("github.com", details)

    def test_update_details_wrap_to_small_terminal_and_survive_rotation(self):
        path = self.resources / "updates.log"
        with patch.object(logs, "MAX_BYTES", 170):
            logs.event(path, "Мосты Tor · попытка 1 · напрямую · HTTP 503 · отказ HTTP")
            logs.event(path, "Мосты Tor · попытка 2 · через Tor · HTTP 200 · проверка пройдена")
        self.assertTrue(path.with_name("updates.log.1").exists())
        rows = logs.display(logs.recent(path))
        self.assertEqual(len(rows), 2)
        wrapped = settings_ui.wrap_updates(tuple(rows), 42)
        self.assertTrue(all(len(line) <= 38 for line in wrapped))
        self.assertEqual(" ".join(wrapped).split(), " ".join(rows).split())
