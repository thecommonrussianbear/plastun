"""Checks for the generated sing-box configuration of debian/run."""

from contextlib import contextmanager
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
import tempfile
import unittest

loader = SourceFileLoader("plastun_run", str(Path(__file__).resolve().parents[1] / "run"))
spec = spec_from_loader("plastun_run", loader)
run = module_from_spec(spec)
loader.exec_module(run)

ZERO = "0" * 32


def route(dest, prefix, iface):
    return f"{dest} {prefix} {ZERO} 00 {ZERO} 00000400 00000001 00000000 00000003 {iface}\n"


class RunTests(unittest.TestCase):
    def table(self, text):
        temp = tempfile.NamedTemporaryFile("w", delete=False)
        temp.write(text)
        temp.close()
        self.addCleanup(Path(temp.name).unlink)
        return Path(temp.name)

    def test_exit_country_keeps_auto_defaults_and_allows_explicit_selection(self):
        def config(country=""):
            return run.tor_config(Path("/run"), Path("/state"), ["192.0.2.1:443"],
                                  Path("/lyrebird"), Path("/geoip"), exit_country=country).splitlines()
        self.assertIn("ExcludeExitNodes {ru},{by}", config())
        self.assertFalse(any(line.startswith("ExitNodes ") for line in config()))
        self.assertIn("ExitNodes {de}", config(" DE "))
        self.assertIn("ExitNodes {ru}", config("ru"))
        self.assertIn("ExcludeExitNodes {by}", config("ru"))
        self.assertIn("ExcludeExitNodes {ru}", config("by"))

    def test_newnym_requests_a_fresh_circuit_only_after_bootstrap(self):
        requests = []

        def tor_with_progress(progress):
            @contextmanager
            def control():
                def exchange(line):
                    requests.append(line)
                    return f"PROGRESS={progress}" if line.startswith("GETINFO") else "OK"
                yield exchange
            return control

        with self.assertRaises(RuntimeError):
            run.request_newnym(tor_with_progress(80))
        self.assertEqual(["GETINFO status/bootstrap-phase"], requests)
        run.request_newnym(tor_with_progress(100))
        self.assertEqual(["GETINFO status/bootstrap-phase", "SIGNAL NEWNYM"], requests[-2:])

    def test_ipv6_default_route(self):
        self.assertTrue(run.has_ipv6(self.table(route(ZERO, "00", "wlan0"))))
        # Loopback, Plastun's own TUN and non-default routes do not count.
        self.assertFalse(run.has_ipv6(self.table(
            route(ZERO, "00", "lo") + route(ZERO, "00", "plastun0") + route("fe80" + "0" * 28, "40", "wlan0"))))
        self.assertFalse(run.has_ipv6(Path("/nonexistent/ipv6_route")))

    def test_network_policy_controls_udp_and_lan(self):
        def rules(policy):
            return run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"), policy=policy)["route"]["rules"]
        default = rules({})
        self.assertIn({"network": "udp", "outbound": "direct"}, default)
        self.assertIn({"ip_is_private": True, "outbound": "direct"}, default)
        strict = rules({"strict_udp": True, "allow_lan": False})
        self.assertIn({"network": "udp", "action": "reject"}, strict)
        self.assertIn({"ip_is_private": True, "action": "reject"}, strict)
        self.assertNotIn({"network": "udp", "outbound": "direct"}, strict)
        self.assertLess(strict.index({"ip_cidr": run.FAKEIP_RANGES, "outbound": "tor"}),
                        strict.index({"ip_is_private": True, "action": "reject"}))

    def test_blocked_process_is_rejected_before_dns_hijack(self):
        policy = {"applications": {"/usr/bin/blocked": "block", "/usr/bin/curl": "tor"}}
        rules = run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"), policy=policy)["route"]["rules"]
        blocked = rules[0]
        self.assertEqual(["/usr/bin/blocked"], blocked["process_path"])
        self.assertEqual("reject", blocked["action"])
        self.assertEqual("sniff", rules[1]["action"])
        self.assertEqual("hijack-dns", rules[2]["action"])

    def test_custom_domains_are_resolved_directly_after_app_overrides(self):
        domain = ["example.org"]
        policy = {"direct_domains": domain, "allow_lan": False,
                  "applications": {"/usr/bin/example": "tor", "/usr/bin/blocked": "block"}}
        for proxy in (False, True):
            with self.subTest(proxy=proxy):
                config = run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"),
                                             proxy=proxy, policy=policy, ipv6=False)
                dns = config["dns"]["rules"]
                rules = config["route"]["rules"]
                self.assertEqual(["AAAA"], dns[0]["query_type"])
                self.assertEqual("dns-fake", dns[1]["server"])
                self.assertEqual(domain, dns[1]["domain_suffix"])
                direct = rules.index({"domain_suffix": domain, "outbound": "direct"})
                self.assertEqual("ipv4_only", rules[direct - 2]["strategy"])
                self.assertEqual("dns-ru", rules[direct - 2]["server"])
                self.assertEqual({"ip_is_private": True}, rules[direct - 1]["rules"][1])
                if not proxy:
                    tor = rules.index({"inbound": ["tun-in"], "process_path": ["/usr/bin/example"],
                                       "outbound": "tor"})
                    self.assertLess(tor, direct - 2)
                self.assertEqual("tor", config["route"]["final"])

    def test_custom_domains_keep_ipv6_when_available(self):
        config = run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"),
                                     policy={"direct_domains": ["example.org"]}, ipv6=True)
        self.assertEqual(["A", "AAAA"], config["dns"]["rules"][0]["query_type"])
        custom = [rule for rule in config["route"]["rules"] if rule.get("domain_suffix") == ["example.org"]]
        self.assertEqual("prefer_ipv4", custom[0]["strategy"])
        self.assertEqual("direct", custom[1]["outbound"])

    def test_russian_aaaa_only_with_ipv6(self):
        def aaaa_rules(ipv6):
            config = run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"), ipv6=ipv6)
            return [rule for rule in config["dns"]["rules"] if rule.get("query_type") == ["AAAA"]]
        self.assertEqual([], aaaa_rules(True))
        rules = aaaa_rules(False)
        self.assertEqual(2, len(rules))
        self.assertTrue(all(rule["action"] == "predefined" for rule in rules))


if __name__ == "__main__":
    unittest.main()
