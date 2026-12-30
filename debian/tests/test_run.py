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
    def test_bridge_modes_with_real_tor_when_available(self):
        import os
        import subprocess
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            for bridges in ([], [" ", "# comment"], ["192.0.2.1:443"]):
                with self.subTest(bridges=bridges):
                    active = "192.0.2.1:443" in bridges
                    config = run.tor_config(work, work, bridges, "/bin/false", work,
                                            listeners=["SocksPort auto"])
                    lines = config.splitlines()
                    self.assertEqual([x for x in lines if x.startswith("UseBridges ")],
                                     [f"UseBridges {int(active)}"])
                    self.assertEqual("DisableNetwork 1" in lines, not active)
                    self.assertEqual([x for x in lines if x.startswith("Bridge ")],
                                     ["Bridge 192.0.2.1:443"] if active else [])
                    if tor := os.environ.get("PLASTUN_TEST_TOR"):
                        path = work / "torrc"
                        path.write_text(config)
                        subprocess.run([tor, "--defaults-torrc", os.devnull, "-f", path,
                                        "--verify-config"], check=True, timeout=10)

    def test_strict_dns_uses_tor_and_udp_is_rejected_before_direct_routes(self):
        policy = {"strict_privacy": True, "direct_domains": ["direct.example"],
                  "applications": {"/usr/bin/app": "direct"}}
        config = run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"), policy=policy)
        self.assertEqual({"type": "https", "tag": "dns-tor", "server": "1.1.1.1", "detour": "tor"},
                         config["dns"]["servers"][1])
        self.assertEqual({"server": "dns-tor"}, config["dns"]["rules"][-1])
        self.assertNotIn("dns-ru", [rule.get("server") for rule in config["dns"]["rules"]])
        rules = config["route"]["rules"]
        self.assertLess(rules.index({"network": "udp", "action": "reject"}),
                        rules.index({"domain_suffix": ["direct.example"], "outbound": "direct"}))
        self.assertFalse(any("process_path" in rule for rule in rules))
        with self.assertRaises(ValueError):
            run.sing_box_config(1000, Path("/r"), Path("/s"), Path("/res"), proxy=True, policy=policy)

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

    def test_speed_switch_preserves_previous_bridge_set_for_recovery(self):
        commands = []

        @contextmanager
        def control():
            yield commands.append

        faster = "192.0.2.2:443"
        previous = ["192.0.2.1:443"]
        other = ["192.0.2.3:443"]
        batches = [[faster], previous, other]
        index = run.promote_bridge(control, batches, 1, faster)
        self.assertEqual(0, index)
        self.assertEqual([[faster], previous, other], batches)
        self.assertEqual(['SETCONF Bridge="192.0.2.2:443"', "SIGNAL NEWNYM"], commands)

    def test_rejected_promotion_keeps_the_active_and_fallback_batches(self):
        @contextmanager
        def control():
            def fail(_):
                raise OSError("Tor rejected the bridge")
            yield fail

        batches = [["one"], ["two"]]
        with self.assertRaises(OSError):
            run.promote_bridge(control, batches, 0, "two")
        self.assertEqual([["one"], ["two"]], batches)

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
