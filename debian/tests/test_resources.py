"""Regression checks for Debian configuration and resource updates."""

from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import resources
from vless import outbound


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "sources.json"
        self.directory = self.root / "resources"
        self.directory.mkdir()
        self.resource = resources.Resource("bridges.txt", 3600, 1, (("https://default.example/list",),))

    def test_defaults_preserve_explicit_choices(self):
        generated = Path(__file__).resolve().parents[1] / "sources.json"
        self.assertNotIn("captive_portal", resources.settings(generated))
        self.config.write_text('{"captive_portal":false}')
        self.assertFalse(resources.settings(self.config)["captive_portal"])
        self.assertTrue(resources.settings(self.config)["anti_dpi"])
        self.assertFalse(resources.settings(self.config)["whitelist"])
        self.config.write_text('{"anti_dpi":false,"whitelist":true}', encoding="utf-8")
        options = resources.settings(self.config)
        self.assertFalse(options["anti_dpi"])
        self.assertTrue(options["whitelist"])

    def test_network_policy_and_block_mode_are_validated(self):
        self.config.write_text(json.dumps({
            "strict_udp": True, "allow_lan": False,
            "applications": {"/usr/bin/example": "block"},
        }), encoding="utf-8")
        options = resources.settings(self.config)
        self.assertTrue(options["strict_udp"])
        self.assertFalse(options["allow_lan"])
        self.assertEqual("block", options["applications"]["/usr/bin/example"])
        self.config.write_text('{"strict_udp":"yes"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            resources.settings(self.config)

    def test_direct_domains_normalize_and_default_to_empty(self):
        self.assertEqual([], resources.settings(self.config)["direct_domains"])
        values = {"direct_domains": [" Example.ORG. ", "пример.рф", "example.org"]}
        self.config.write_text(json.dumps(values), encoding="utf-8")
        self.assertEqual(["example.org", "xn--e1afmkfd.xn--p1ai"],
                         resources.settings(self.config)["direct_domains"])

    def test_direct_domains_reject_urls_wildcards_addresses_and_wrong_types(self):
        for value in ("example.org", None, [3], ["https://example.org"], ["example.org:443"],
                      ["192.0.2.1"], ["*.example.org"], ["example..org"], ["foo_bar.org"], ["org"]):
            with self.subTest(value=value):
                original = json.dumps({"direct_domains": value})
                self.config.write_text(original, encoding="utf-8")
                with self.assertRaises(ValueError):
                    resources.settings(self.config)
                self.assertEqual(original, self.config.read_text(encoding="utf-8"))

    def test_exit_country_is_optional_and_validated(self):
        self.assertEqual("", resources.settings(self.config)["exit_country"])
        self.config.write_text('{"exit_country": " DE "}')
        self.assertEqual("de", resources.settings(self.config)["exit_country"])
        for value in (None, 1, "zz", "{de}", "de,fr", "de\nStrictNodes 1"):
            with self.subTest(value=value):
                self.config.write_text(json.dumps({"exit_country": value}))
                with self.assertRaises(ValueError):
                    resources.settings(self.config)

    def test_invalid_mirror_ports(self):
        for port in ("zero", "0", "65536"):
            with self.subTest(port=port):
                self.config.write_text(json.dumps({"mirrors": {"bridges.txt": [f"https://example.org:{port}/list"]}}))
                with self.assertRaises(ValueError):
                    resources.settings(self.config)

    def test_failed_refresh_preserves_last_copy_and_retry_delay(self):
        target = self.directory / "bridges.txt"
        target.write_bytes(b"last validated copy")
        self.config.write_text(json.dumps({"mirrors": {"bridges.txt": ["https://custom.example/list"]}}))
        with patch.object(resources, "RESOURCES", (self.resource,)), patch.object(
            resources, "download", return_value=(None, None)
        ) as download:
            self.assertTrue(resources.update(self.directory, self.config, self.root / "sock", True))
            self.assertEqual(download.call_args.args[1], ["https://custom.example/list"])
            self.assertEqual(target.read_bytes(), b"last validated copy")
            download.reset_mock()
            self.assertFalse(resources.update(self.directory, self.config, self.root / "sock", False))
            download.assert_not_called()

    def test_recovery_respects_ten_minute_limit(self):
        with patch.object(resources, "RESOURCES", (self.resource,)), patch.object(
                resources, "download", return_value=(None, None)) as download, patch.object(
                resources.time, "time", return_value=10000) as clock:
            for elapsed, expected in ((0, 1), (599, 1), (600, 2)):
                clock.return_value = 10000 + elapsed
                resources.update(self.directory, self.config, "", False, recovery=True)
                self.assertEqual(expected, download.call_count)

    def test_bridge_endpoint_syntax(self):
        for value in ("192.0.2.1:+443", "[192.0.2.1]:443", "2001:db8::1:80", "[::1]:65536"):
            self.assertEqual([], resources.bridge_lines("obfs4 " + value))
        self.assertEqual(["[::1]:443"], resources.bridge_lines("[::1]:443"))

    def test_custom_lists_merge_in_user_order(self):
        urls = ["https://a.example/list", "https://b.example/list"]
        for resource in resources.RESOURCES:
            if resource.name not in ("bridges.txt", "whitelist-vless.txt"):
                continue
            with patch.object(resources, "download", side_effect=[
                (b"192.0.2.1:80\n192.0.2.2:80\n", "a.example"),
                (b"192.0.2.3:80\n192.0.2.1:80\n", "b.example"),
            ]) as download:
                resources.refresh(resource, {resource.name: urls}, "", self.directory)
                self.assertEqual([[url] for url in urls], [call.args[1] for call in download.call_args_list])
                self.assertEqual(["192.0.2.1:80", "192.0.2.2:80", "192.0.2.3:80"],
                                 (self.directory / resource.name).read_text().splitlines())

    def test_revalidated_cache_becomes_active_after_package_upgrade(self):
        cache = self.directory / self.resource.name
        cache.write_bytes(b"192.0.2.1:80\n")
        os.utime(cache, (1, 1))
        (self.root / "fetched-at").write_text("2025-01-01T00:00:00Z")
        bundled = self.root / self.resource.name
        bundled.write_text("192.0.2.2:80")
        with patch.object(resources, "PACKAGED", self.root), patch.object(
                resources, "download", return_value=(cache.read_bytes(), "example.org")):
            self.assertEqual(bundled, resources.cache_file(self.directory, cache.name))
            resources.refresh(self.resource, {}, "", self.directory)
            self.assertEqual(cache, resources.cache_file(self.directory, cache.name))

    def test_default_vless_subscriptions_share_the_candidate_list(self):
        subscription = next(r for r in resources.RESOURCES if r.name == "whitelist-vless.txt")
        first, second, third = subscription.mirrors
        downloads = {
            first: (b"first\nthird\nfourth\n", "first.example"),
            second: (None, None),
            third: (b"second\nthird\n", "second.example"),
        }
        with patch.object(resources, "download", side_effect=lambda _, mirrors, *_args: downloads[mirrors]):
            hosts = resources.refresh(subscription, {}, "", self.directory)

        self.assertEqual(["first.example", "second.example"], hosts)
        self.assertEqual(b"first\nsecond\nthird\nfourth\n", (self.directory / subscription.name).read_bytes())

    def test_active_strict_feed_is_isolated_from_settings_edits(self):
        link = "vless://00000000-0000-4000-8000-000000000001@example.org:443?security="
        path = self.directory / "whitelist-vless.txt"
        path.write_text(link + "tls")
        strict = resources.publish_vless_feed(self.directory, private=True)
        original = strict.read_bytes()
        path.write_text(link + "none")
        ordinary = resources.publish_vless_feed(self.directory, private=False)
        self.assertNotEqual(strict, ordinary)
        self.assertEqual(original, strict.read_bytes())
        self.assertIsNone(resources.publish_vless_feed(self.directory, private=True))

    def test_private_resource_updates_do_not_fall_back_to_direct(self):
        with patch.object(resources.subprocess, "run", side_effect=OSError) as curl:
            dest = self.directory / "download"
            mirrors = ("https://example.org/list",)
            resources.download(self.resource, mirrors, "", dest, private=True)
            curl.assert_not_called()
            resources.download(self.resource, mirrors, "socks5h://localhost:9050", dest, private=True)
            curl.assert_called_once()
            args = curl.call_args.args[0]
            self.assertEqual("socks5h://localhost:9050", args[args.index("--proxy") + 1])
            self.assertEqual("=https", args[args.index("--proto-redir") + 1])

    def test_runtime_rule_set_keeps_the_watched_path_after_first_update(self):
        packaged = self.root / "packaged"
        packaged.mkdir()
        (packaged / "geoip-ru.srs").write_bytes(b"bundled")
        with patch.object(resources, "PACKAGED", packaged):
            paths = resources.runtime_rule_sets(self.directory, ["geoip-ru"])
            watched = paths["geoip-ru"]
            self.assertEqual(self.directory / "geoip-ru.srs", watched)
            self.assertEqual(b"bundled", watched.read_bytes())
            resources.save(watched, b"updated")
            self.assertEqual(paths, resources.runtime_rule_sets(self.directory, ["geoip-ru"]))
            self.assertEqual(b"updated", watched.read_bytes())

    def test_clock_rollback_does_not_block_updates(self):
        resources.save(self.directory / "updates.json", json.dumps({
            "bridges.txt": {"attempt": 2000, "result": "ok"}
        }).encode())
        with patch.object(resources, "RESOURCES", (self.resource,)), patch.object(
            resources.time, "time", return_value=1000
        ), patch.object(resources, "refresh", return_value=["example.org"]) as refresh:
            self.assertFalse(resources.update(self.directory, self.config, self.root / "sock", False))
            refresh.assert_called_once()

    def test_corrupt_record_does_not_discard_good_records(self):
        (self.directory / "updates.json").write_text(json.dumps({
            "bridges.txt": {"attempt": "invalid"},
            "geoip-ru.srs": {"attempt": 1, "result": "ok"},
        }))
        self.assertEqual(resources.read_state(self.directory), {"geoip-ru.srs": {"attempt": 1, "result": "ok"}})

    def test_damaged_history_is_preserved_before_any_download(self):
        state = self.directory / "updates.json"
        state.write_text("{ damaged", encoding="utf-8")
        with patch.object(resources, "RESOURCES", (self.resource,)), patch.object(
            resources, "download"
        ) as download:
            with self.assertRaises(ValueError):
                resources.update(self.directory, self.config, self.root / "sock", True)
            download.assert_not_called()
        self.assertEqual(state.read_text(encoding="utf-8"), "{ damaged")

    def test_wrong_history_types_are_preserved_before_any_download(self):
        state = self.directory / "updates.json"
        original = json.dumps({"bridges.txt": {"attempt": "invalid"}})
        state.write_text(original, encoding="utf-8")
        self.assertEqual(resources.read_state(self.directory), {})
        with patch.object(resources, "RESOURCES", (self.resource,)), patch.object(
            resources, "download"
        ) as download:
            with self.assertRaises(ValueError):
                resources.update(self.directory, self.config, self.root / "sock", True)
            download.assert_not_called()
        self.assertEqual(state.read_text(encoding="utf-8"), original)

    def test_public_summary_does_not_include_mirrors(self):
        with patch.dict(os.environ, {"PLASTUN_PUBLIC_STATUS": str(self.root)}):
            resources.publish_status({"bridges.txt": {
                "attempt": 1, "updated": 1, "result": "ok", "mirrors": ["private.example/token"]
            }})
        record = json.loads((self.root / "updates.json").read_text())
        self.assertEqual(record, {"bridges.txt": {"attempt": 1, "updated": 1, "result": "ok"}})
        self.assertEqual((self.root / "updates.json").stat().st_mode & 0o777, 0o644)

    def test_vless_early_data_keeps_other_query_parameters(self):
        link = ("vless://00000000-0000-4000-8000-000000000001@example.org:443"
                "?security=tls&type=ws&path=%2F%3Fed%3D2048%26token%3Dabc")
        config = outbound(link, "test")
        self.assertEqual(config["transport"]["path"], "/?token=abc")
        self.assertEqual(config["transport"]["max_early_data"], 2048)
        self.assertNotIn("insecure", config["tls"])


if __name__ == "__main__":
    unittest.main()
