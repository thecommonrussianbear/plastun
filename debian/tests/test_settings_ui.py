import curses
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import resources
from settings_ui import ROWS, TOGGLES, SettingsPage, read_values, write_value


class DesktopSettingsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "sources.json"
        self.page = SettingsPage(self.path, "proxy", self.save_probe)

    def save_probe(self, key, value):
        resources.save_probe_option(self.path, key, value)

    def enter(self, text):
        for char in text:
            self.page.feed(ord(char))
        self.page.feed(10)

    def test_every_desktop_toggle_and_preservation(self):
        self.assertEqual(set(resources.DEFAULTS)-{"captive_portal"}, TOGGLES)
        self.path.write_text('{"lan_proxy":true,"exit_country":"fr"}')
        self.page.load()
        for key in TOGGLES:
            self.page.shortcut(key)
            self.assertEqual(not resources.DEFAULTS[key], resources.settings(self.path)[key])
        self.assertEqual("fr", resources.settings(self.path)["exit_country"])
        self.assertTrue(json.loads(self.path.read_text())["lan_proxy"])

    def test_edit_visible_numeric_control_and_cancel(self):
        screen = MagicMock()
        screen.getmaxyx.return_value = (15, 42)
        self.page.feed(ord("i"))
        self.page.feed(ord("7"))
        self.page.draw(screen, 4, 12, 1, 2)
        self.assertTrue(any("Интервал" in c.args[2] and "7▏" in c.args[2]
                            for c in screen.addnstr.call_args_list))
        self.page.feed(27)
        self.assertFalse(self.path.exists())
        self.page.feed(ord("c"))
        self.enter("4")
        self.assertIsNotNone(self.page.text)
        self.assertFalse(self.path.exists())
        self.enter("11\x7f0")
        self.assertEqual(10, resources.settings(self.path)[resources.PROBE_COUNT])

    def test_mouse_and_keyboard_navigation(self):
        screen = MagicMock()
        screen.getmaxyx.return_value = (18, 60)
        self.page.draw(screen, 5, 15, 1, 2)
        with patch.object(curses, "getmouse", return_value=(0, 12, 7, 0, 0)):
            self.page.feed(curses.KEY_MOUSE)
        self.assertTrue(self.page.values["fixed_exit"])
        self.page.feed(9)
        self.page.feed(10)
        self.enter("DE")
        self.assertEqual("de", resources.settings(self.path)["exit_country"])
        self.page.feed(curses.KEY_UP)
        self.page.feed(32)
        self.assertFalse(self.page.values["fixed_exit"])

    def test_country_error_and_clear(self):
        self.page.shortcut("exit_country")
        self.enter("zz")
        self.assertIsNotNone(self.page.text)
        self.enter("fr")
        self.page.shortcut("exit_country")
        self.page.feed(curses.KEY_BACKSPACE)
        self.page.feed(10)
        self.assertEqual("", resources.settings(self.path)["exit_country"])

    def test_domains_and_delete_confirmation(self):
        self.page.shortcut("direct_domains")
        self.page.feed(10)
        self.enter("пример.рф")
        self.assertEqual(["xn--e1afmkfd.xn--p1ai"], self.page.items())
        self.page.feed(curses.KEY_DC)
        self.assertTrue(self.page.items())
        self.page.feed(curses.KEY_DC)
        self.assertEqual([], resources.settings(self.path)["direct_domains"])
        self.page.feed(27)
        self.assertIsNone(self.page.section)

    def test_bridge_and_application(self):
        self.page.shortcut("bridges")
        self.page.feed(10)
        self.enter("bad")
        self.assertIsNotNone(self.page.text)
        self.enter("192.0.2.1:443")
        self.assertEqual(["192.0.2.1:443"], read_values(self.path)["bridges"])
        self.page.feed(27)
        self.page.shortcut("applications")
        self.page.feed(10)
        self.enter(str(self.path))
        for mode in ("tor", "direct", "block"):
            self.assertEqual({str(self.path):mode}, resources.settings(self.path)["applications"])
            self.page.feed(32)

    def test_mirror_add_remove_and_invalid(self):
        self.page.shortcut("mirrors")
        self.page.feed(10)
        name = self.page.resource
        self.page.feed(10)
        self.enter("file:///x")
        self.assertFalse(self.path.exists())
        self.enter("https://example.org/test")
        self.assertEqual(["https://example.org/test"], resources.settings(self.path)["mirrors"][name])
        self.page.feed(curses.KEY_DC)
        self.page.feed(curses.KEY_DC)
        self.assertEqual({}, resources.settings(self.path)["mirrors"])

    def test_system_unlock_then_modify_one_setting(self):
        def system(args):
            if args:
                return write_value(self.path, *args)
            return read_values(self.path)
        page = SettingsPage(self.path, "vpn", self.save_probe, system)
        page.feed(ord("i"))
        page.feed(ord("3"))
        page.feed(10)
        page.shortcut("anti_dpi")
        self.assertFalse(page.locked)
        page.feed(10)
        self.assertFalse(resources.settings(self.path)["anti_dpi"])
        self.assertEqual(3, resources.settings(self.path)[resources.PROBE_MINUTES])

    def test_external_edit_conflict(self):
        self.path.write_text('{"exit_country":"fr"}')
        self.page.shortcut("exit_country")
        self.enter("de")
        self.assertIn("изменилось", self.page.message)
        self.assertEqual("fr", resources.settings(self.path)["exit_country"])
