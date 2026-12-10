"""Checks for the generated sing-box configuration of debian/run."""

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
