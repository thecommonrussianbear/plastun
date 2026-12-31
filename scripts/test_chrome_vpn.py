"""Offline checks for the Android Chrome VPN measurement script."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("chrome_lte", Path(__file__).with_name("chrome-lte.py"))
chrome = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chrome)


class ChromeVPNTest(unittest.TestCase):
    def test_underlying_network(self):
        state = ("Active default network: {}\nnetwork{{1}} MOBILE[LTE] CONNECTED\n"
                 "network{{2}} WIFI CONNECTED\n")
        for index, expected in [(1, "lte"), (2, "wifi"), (3, None)]:
            with patch.object(chrome, "adb", return_value=state.format(index)):
                self.assertEqual(chrome.active_network(), expected)

    def test_stream_correlation(self):
        for addr, family in [("198.18.0.1", "v4"), ("[fc00::1]", "v6")]:
            stream = [
                f"[12 1ms] inbound/tun[test]: inbound connection to {addr}:443",
                "[12 2ms] found package name: com.android.chrome",
                "[12 3ms] outbound/plastun-profiles[test]: outbound connection to example.com:443",
                "[12 4ms] outbound/direct[test]: outbound connection to 192.0.2.1:443",
            ]
            self.assertEqual(chrome.evidence(stream, "example.com"), ("12", [family]))
            self.assertIsNone(chrome.evidence(stream[1:], "example.com"))
            self.assertIsNone(chrome.evidence(stream, "example.org"))
            stream.append("[12 5ms] outbound/plastun-stream[plastun-ss]: stream Shadowsocks TCP ms=37")
            self.assertIsNone(chrome.evidence(stream, "example.com", "shadowsocks"))
            stream.append("[12 8ms] outbound/plastun-stream[plastun-ss]: stream rx bytes=42 ms=3")
            self.assertEqual(chrome.evidence(stream, "example.com", "shadowsocks"), ("12", [family]))
            stream.append("[13 5ms] outbound/direct[test]: outbound connection to example.com:443")
            self.assertIsNone(chrome.evidence(stream, "example.com"))

    def test_standalone_cannot_pass(self):
        with patch.object(chrome, "read", return_value='{"route":{"final":"direct"}}'):
            self.assertFalse(chrome.vpn_selected())


if __name__ == "__main__":
    unittest.main()
