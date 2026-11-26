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
