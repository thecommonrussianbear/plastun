import unittest
from unittest.mock import patch

from settings_ui import NetworkMeter, network_panel


class NetworkMeterTests(unittest.TestCase):
    def test_sample_throttle_and_reset(self):
        meter = NetworkMeter()
        with patch("settings_ui.time.monotonic",side_effect=[1,1.2,3,4,5]), \
             patch("settings_ui.tun_counters",side_effect=[(10,20),(2058,1044),(0,0)]) as counters:
            meter.tick("vpn",True)
            meter.tick("vpn",True)
            meter.tick("vpn",True)
            self.assertEqual(meter.samples,[(1024,512)])
            self.assertIn("КБ/с",meter.lines(40)[0])
            meter.tick("vpn",True)
            self.assertFalse(meter.lines(40))
            meter.tick("proxy",True)
            self.assertEqual(counters.call_count,3)
            meter.tick("proxy",False)
            self.assertIsNone(meter.started)

    def test_status_requires_ready_route(self):
        def panel(ready):
            out={}
            network_panel(lambda y,x,text,style:out.update({(y,x):text}),6,80,
                          {"profile_mode":"auto"},"vpn","Подключение…",ready,
                          "VLESS · PL · 42 мс | IP 192.0.2.8 · Проверено 10",
                          NetworkMeter(),1,2,3)
            return out
        self.assertNotIn("Подключено",panel(False)[6,2])
        self.assertIn("Подключено",panel(True)[6,2])
        self.assertEqual(panel(True)[8,2],"IP  192.0.2.8")
