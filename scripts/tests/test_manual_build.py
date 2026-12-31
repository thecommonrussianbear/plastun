"""Offline checks for CI behavior, including fail-closed release gating."""
from pathlib import Path
import runpy
import tempfile
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[2]
ci=runpy.run_path(str(ROOT/"scripts/check-results.py"))
apk=runpy.run_path(str(ROOT/"scripts/check-apk.py"))


class ManualBuildTests(unittest.TestCase):
    def setUp(self):
        self.jobs={key:{"result":"success","outputs":dict.fromkeys(ci["EXPECTED"].get(key,()),"success")} for key in ci["TITLES"]}
        for job in ci["COLD"]:
            self.jobs[job]["outputs"].update(cold_start="success",cold_ms="2345",mixed_start="success",mixed_ms="1234")

    def failures(self,strict=False,public=True):
        return ci["report"](self.jobs,strict,public)[1]

    def test_api37_boot_timeout(self):
        self.jobs["android37"]["outputs"]={"boot":"timeout"}
        md,errors=ci["report"](self.jobs,False,True)
        self.assertIn("Не проверено",md)
        self.assertEqual(["android37"],errors)
        self.assertIn("android37",self.failures(True))
        self.assertIn("android37",ci["report"](self.jobs,False,True,True)[1])
        self.jobs["android37"]["result"]="failure"
        self.assertIn("android37",self.failures())

    def test_switch_checks_required_even_offline(self):
        for job in ("core-linux","core-windows","e2e","android35","android37"):
            for key in ("vpn_failover","vpn_reconnect","vpn_sweep","vpn_countries","vpn_geo_outage","vpn_dead_prefix","vpn_real_traffic","vpn_gain","tor_bridge","tor_exit"):
                outputs=self.jobs[job]["outputs"]
                self.assertEqual("success",outputs.pop(key))
                self.assertEqual([job+"/"+key],self.failures(False,False))
                for state in ("failure","skipped"):
                    outputs[key]=state
                    self.assertEqual([job+"/"+key],self.failures(False,False))
                outputs[key]="success"

    def test_cold_start(self):
        summary, failures = ci["report"](self.jobs,True,True)
        self.assertEqual([],failures)
        self.assertEqual(5,summary.count("1.234 с"))
        for ms in ("", "0", "-1", "150001", "1|oops", "NaN"):
            self.jobs["android35"]["outputs"]["mixed_ms"]=ms
            self.assertEqual(["android35/mixed_start"],self.failures(True))
            self.assertEqual([],self.failures(True,False))
        self.jobs["android35"]["outputs"].update(mixed_start="failure",mixed_ms="1234")
        self.assertEqual(["android35/mixed_start"],self.failures(True))
        self.assertEqual([],self.failures(False))
        summary,_ = ci["report"](self.jobs,True,True)
        self.assertIn("1.234 с | Не подтверждён",summary)
        self.assertEqual(5,summary.count("2.345 с"))
        for job in ("e2e", "android35", "android37"):
            self.jobs[job]["outputs"]["cold_start"]="failure"
            self.assertIn(job+"/cold_start", self.failures(True))
            self.assertEqual([], self.failures(True,False))
            self.assertEqual([], self.failures(False))
            self.jobs[job]["outputs"]["cold_start"]="success"
        self.jobs["windows"]["outputs"]["cold_ms"]="0"
        self.assertIn("windows/cold_start",self.failures(True))

    def test_required_platform_checks_cannot_disappear(self):
        self.assertEqual(ci["EXPECTED"]["e2e"],ci["EXPECTED"]["android35"])
        for job,key in (("deb","routing_live"),("windows","routing_live"),
                        ("core-windows","native_win"),("systemd","service_restart"),
                        ("systemd","tun_restart"),("windows","tun_restart"),("bundle","android_rules")):
            with self.subTest(job=job,key=key):
                outputs=self.jobs[job]["outputs"]
                original=outputs.pop(key)
                self.assertIn(job+"/"+key,self.failures(False,False))
                outputs[key]=original
        for job in ("e2e","android35","android37"):
            for key in ("android_endurance","android_screen","android_handoff","android_preview","android_vpn"):
                outputs=self.jobs[job]["outputs"]
                outputs[key]="skipped"
                self.assertIn(job+"/"+key,self.failures(True))
                self.assertEqual([],self.failures(True,False))
                outputs[key]="success"

    def test_tunnel_restart_has_no_default_route(self):
        script=runpy.run_path(str(ROOT/"scripts/check-tun-restart.py"))
        cfg=script["configuration"](12345)
        self.assertEqual(cfg["inbounds"][0]["route_address"],["192.0.2.124/32"])
        self.assertEqual(cfg["route"]["rules"][0]["override_address"],"127.0.0.1")
        self.assertEqual(cfg["route"]["rules"][0]["override_port"],12345)

    def test_optional_network_and_local_failures(self):
        self.jobs["windows"]["outputs"].update({"mixed_live":"failure","tray":"success"})
        self.assertEqual([],self.failures())
        self.assertEqual(["windows/mixed_live"],self.failures(True))
        self.jobs["windows"]["outputs"]["tray"]="failure"
        self.assertIn("windows/tray",self.failures())

    def test_disabled_probes_and_missing_jobs(self):
        self.jobs["e2e"]["outputs"].update({"android_vpn":"skipped","android_preview":"skipped"})
        self.assertEqual([],self.failures(True,False))
        self.assertIn("e2e/android_vpn",self.failures())
        del self.jobs["systemd"]
        self.assertIn("systemd",self.failures())

    def test_manual_trigger_and_release(self):
        y=(ROOT/".github/workflows/build.yml").read_text()
        self.assertIn("workflow_dispatch:",y)
        self.assertIn("needs: [version, apk, bundle, e2e, checks-summary]",y)
        self.assertIn("if: inputs.publish && needs.apk.outputs.signed == 'true'",y)
        self.assertEqual(y.count("contents: write"),1)
        self.assertIn("PLASTUN_TEST_ONLY:",y)
        self.assertEqual(3,y.count("run: python3 scripts/run-api37.py e2e-apks/plastun-x86_64-debug.apk e2e-apks/probe.apk"))
        self.assertNotIn("reactivecircus/android-emulator-runner",y)
        self.assertIn('"bash", "scripts/android-suite.sh"',(ROOT/"scripts/run-api37.py").read_text())
        self.assertIn("scripts/check-systemd.sh",y)
        self.assertIn("windows/check-tray.py",y)

    def test_both_soaks_required_even_without_strict_mode(self):
        self.jobs["soak-linux"]["outputs"]["endurance"]="failure"
        self.jobs["soak-windows"]["outputs"]["endurance"]="skipped"
        self.assertEqual(set(self.failures(False,False)),
                         {"soak-linux/endurance","soak-windows/endurance"})

    def test_missing_outcome_blocks_release(self):
        del self.jobs["android35"]["outputs"]["android_ui"]
        self.assertEqual(["android35/android_ui"],self.failures(False,False))

    def test_manual_platform_gates(self):
        y=(ROOT/".github/workflows/build.yml").read_text()
        self.assertEqual(y.count("scripts/check-matrix.py"),2)
        self.assertEqual(y.count("scripts/check-bundle.py"),1)
        for job,api in (("e2e",34),("android35",35)):
            block=y.split("  "+job+":\n")[1].split("      - name: Capture individual")[0]
            self.assertIn(f"PLASTUN_IMAGE: '{api}'",block)
            self.assertIn(f"PLASTUN_API: '{api}'",block)
        api37=y.split("  android37:\n")[1]
        self.assertIn("PLASTUN_IMAGE: ${{ steps.sdk-path.outputs.level }}",api37)
        self.assertIn("scripts/run-api37.py",api37)
        self.assertIn("ro.build.version.sdk",(ROOT/"scripts/run-api37.py").read_text())
        self.assertIn("PLASTUN_API: '37'",api37)
        self.assertEqual(ci["EXPECTED"]["e2e"],ci["EXPECTED"]["android37"])
        self.assertIn("sha256sum --strict -c SHA256SUMS.release",y)
        self.jobs["android35"]["outputs"].update({"android_idle":"failure"})
        self.jobs["windows"]["outputs"].update({"combinations":"skipped"})
        self.jobs["deb"]["outputs"].update({"combinations":"failure"})
        self.assertEqual(set(self.failures(False,False)),
                         {"android35/android_idle","windows/combinations","deb/combinations"})

    def test_wrong_elf_architecture_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"test.apk"
            with zipfile.ZipFile(path,"w",zipfile.ZIP_DEFLATED) as out:
                for file in ("AndroidManifest.xml","classes.dex","assets/bundled/bridges.txt"):
                    out.writestr(file,b"test")
                for suffix in ("","6"):
                    out.writestr("assets/bundled/tor-geoip"+suffix,b"1"*1000000)
                for lib in ("lyrebird","gojni"):
                    data=bytearray(20)
                    data[:6]=bytes([127,69,76,70,2,1])
                    data[18]=62
                    for abi in ("x86_64","arm64-v8a"):
                        out.writestr("lib/"+abi+"/lib"+lib+".so",data)
            apk["check"](path,["x86_64"])
            with self.assertRaises(AssertionError):
                apk["check"](path,["arm64-v8a"])


class BundleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.check = runpy.run_path(str(ROOT/"scripts/check-bundle.py"))["check"]
        for filename, data in {"plastun-1.0.0-windows-x64.exe": b"MZ", "app.deb": b"!<arch>\n",
                               "app.rpm": b"\xed\xab\xee\xdb", "app.flatpak": b"x",
                               "app.AppImage": b"\x7fELF"}.items():
            (self.folder/filename).write_bytes(data)
        self.debug = self.folder/"plastun-1.0.0-debug.apk"
        with zipfile.ZipFile(self.debug, "w") as apk:
            apk.writestr("AndroidManifest.xml", b"test")

    def test_unsigned(self):
        self.check(self.folder, "1.0.0", False)
        self.assertEqual(6, len((self.folder/"SHA256SUMS").read_text().splitlines()))

    def test_release_required_when_signed(self):
        with self.assertRaises(ValueError):
            self.check(self.folder, "1.0.0", True)
        (self.folder/"plastun-1.0.0.apk").write_bytes(self.debug.read_bytes())
        self.check(self.folder, "1.0.0", True)

    def test_unexpected_file(self):
        (self.folder/"secret.key").touch()
        with self.assertRaises(ValueError):
            self.check(self.folder, "1.0.0", False)

    def test_damaged_apk(self):
        self.debug.write_bytes(b"PKbroken")
        with self.assertRaises(zipfile.BadZipFile):
            self.check(self.folder, "1.0.0", False)

    def test_missing_linux_package(self):
        (self.folder/"app.rpm").unlink()
        with self.assertRaises(ValueError):
            self.check(self.folder, "1.0.0", False)


class AdditionalChecks(unittest.TestCase):
    def test_public_feeds(self):
        import base64
        feeds=runpy.run_path(str(ROOT/"scripts/check-feeds.py"))
        self.assertEqual(6,len(feeds["catalog"]()))
        body=b"trojan://abc@example.org:443#tag\nvmess://sample"
        for value in [body,base64.b64encode(body).rstrip(b"=")]:
            self.assertEqual(2,feeds["count"](value))
        self.assertEqual(0,feeds["count"](b"<html>maintenance</html>"))

    def test_manual_gates(self):
        jobs={key:{"result":"success","outputs":dict.fromkeys(ci["EXPECTED"].get(key,()),"success")} for key in ci["TITLES"]}
        for job in ci["COLD"]:
            jobs[job]["outputs"].update(cold_start="success",cold_ms="2345",mixed_start="success",mixed_ms="1234")
        jobs["e2e"]["outputs"]["android_handoff"]="skipped"
        jobs["deb"]["outputs"]["feeds"]="failure"
        self.assertEqual([],ci["report"](jobs,True,False)[1])
        self.assertEqual([],ci["report"](jobs,False,True)[1])
        self.assertEqual({"deb/feeds","e2e/android_handoff"},set(ci["report"](jobs,True,True)[1]))
        jobs["soak-windows"]["outputs"]["endurance"]="failure"
        self.assertIn("soak-windows/endurance",ci["report"](jobs,False,False)[1])

    def test_handoff_outcomes_and_restoration(self):
        import subprocess,shutil
        if not shutil.which("bash"):self.skipTest("bash required")
        script=(ROOT/"scripts/e2e.sh").read_text()
        segment=script[script.index("last_link()"):script.index("# After disconnecting, the device")]
        fixture=r"""
set -uo pipefail
OUT=. PKG=fixture PLASTUN_HANDOFF=true
echo wifi > link
adb(){
    case "$*" in
        "shell getprop ro.kernel.qemu") echo 1;;
        "shell settings get global mobile_data") echo 0;;
        "shell run-as fixture cat files/logs/tor.log") echo "default network: eth0 (index 2, ipv6 false) transport=$(cat link)";;
        "shell svc wifi disable") echo cellular > link;;
        "shell svc wifi enable") echo wifi > link;;
        "shell svc data disable") touch restored;;
        "shell pidof fixture:core") echo 10;;
        "logcat -d -s PlastunProbe") echo 'PROBE tor OK 200 {"IsTor":true}';;
    esac
}
run_probe(){ test "$mode" != bad; }
"""
        for mode,result in [("good","success"),("bad","failure"),("absent","skipped"),("restart","failure"),("direct","failure")]:
            with tempfile.TemporaryDirectory() as tmp:
                run=fixture.replace("echo cellular > link","echo none > link") if mode=="absent" else fixture
                if mode=="restart":run=run.replace("echo 10;;",'if [[ $(cat link) == cellular ]]; then echo 20; else echo 10; fi;;')
                if mode=="direct":run=run.replace('"IsTor":true','"IsTor":false')
                subprocess.run(["bash","-c","mode="+mode+"\nsleep(){ :; }\n"+run+segment],cwd=tmp,check=True,timeout=10)
                self.assertEqual((Path(tmp)/"results.txt").read_text().strip(),"android_handoff="+result)
                self.assertEqual((Path(tmp)/"link").read_text().strip(),"wifi")
                self.assertTrue((Path(tmp)/"restored").exists())


class ColdStartTests(unittest.TestCase):
    def setUp(self):
        self.cold = runpy.run_path(str(ROOT / "scripts/cold-start.py"))

    def test_empty_profile_and_single_test_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            starter = root / "whitelist-vless.txt"
            for bundled in (False, True):
                if bundled:
                    starter.touch()
                config = self.cold["desktop_config"](root, starter, 12345)
                profile = config["outbounds"][-1]
                self.assertEqual(profile["mode"], "auto")
                self.assertEqual(profile["strategy"], "auto")
                self.assertFalse(Path(profile["dir"]).exists())
                self.assertEqual("starter" in profile, bundled)
                self.assertEqual(config["inbounds"][0]["route_address"], ["192.0.2.123/32"])
                self.assertEqual(config["route"]["rules"][0]["outbound"], "profiles")

    def test_device_clock_and_route_required(self):
        from unittest.mock import patch
        def adb(*args, timeout=30):
            if "clear" in args:
                return "Success"
            if args[0] == "shell" and args[1].startswith("cat /proc/uptime"):
                return "80.25 12.0\nStatus: ok"
            if "-W" in args: return "Status: ok"
            if "-d" in args:
                return "COLD_OK 83000"
            if "run-as" in args:
                return route
            return ""
        measure = self.cold["android"]
        with patch.dict(measure.__globals__, {"adb": adb}):
            route = '{"Protocol":"vless"}'
            self.assertEqual(measure("probe.apk"), 2750)
            route = '{"Protocol":"tor"}'
            with self.assertRaises(RuntimeError):
                measure("probe.apk")
            route = '{"Protocol":""}'
            with self.assertRaises(TimeoutError):
                measure("probe.apk")

    def test_normal_vpn_preserves_bridge_and_tor(self):
        tun = dict(type="tun",tag="tun-in",auto_route=True,strict_route=True)
        bridge = dict(type="socks",tag="bridge-in")
        config = {"inbounds":[tun,bridge],
                  "outbounds":[dict(tag="tor",type="tor-unix"),
                               dict(tag="profiles",dir="empty",mode="auto",strategy="auto")],
                  "route":{"rules":[{"inbound":["bridge-in"],"outbound":"direct"}]}}
        self.assertEqual(self.cold["isolate"](config),Path("empty"))
        self.assertEqual(tun["route_address"],["192.0.2.123/32"])
        self.assertEqual(config["route"]["rules"][0]["inbound"],["tun-in"])
        self.assertEqual(config["route"]["rules"][1]["inbound"],["bridge-in"])
        self.assertEqual(config["outbounds"][0]["type"],"tor-unix")
        self.assertFalse(tun["strict_route"])

    def test_tor_must_confirm_before_deadline(self):
        from unittest.mock import patch
        wait = self.cold["wait_tor"]
        with patch("time.monotonic", side_effect=[0,481]), patch("time.sleep"):
            with self.assertRaises(TimeoutError):
                wait(0, lambda: False, lambda: None)

    def test_android_offline_clears_apps_and_requires_non_tor_https(self):
        from unittest.mock import patch
        import json
        calls = []
        def adb(*args, timeout=30):
            calls.append(args)
            if "clear" in args:
                return "Success"
            if args[0] == "push":
                self.assertEqual(json.loads(Path(args[1]).read_text()), {"custom_bridges_only":True})
            if args[0] == "shell" and args[1].startswith("cat /proc/uptime"):
                return "80.25 12.0\nStatus: ok"
            if "-W" in args: return "Status: ok"
            if "-d" in args:
                return "COLD_OK 83000"
            return files.get(args[-1], "")
        files = {"files/settings/options.json":'{"custom_bridges_only":true}',
                 "files/sing-box/profiles/route.json":'{"Protocol":"vless"}'}
        measure = self.cold["android"]
        with patch.dict(measure.__globals__, {"adb": adb}):
            self.assertEqual(measure("probe.apk", offline=True), 2750)
            self.assertEqual([a[-1] for a in calls if "clear" in a],
                             ["app.plastun.debug","app.plastun.probe"])
            self.assertLess(next(i for i,a in enumerate(calls) if a[0]=="push"),
                            next(i for i,a in enumerate(calls) if "am start" in a[-1]))
            for path, bad in (("files/sing-box/profiles/route.json",'{"Protocol":"tor"}'),
                              ("files/sing-box/profiles/route.json",'{"Protocol":"direct"}'),
                              ("files/settings/options.json","{}"),("files/settings","bridges.txt"),
                              ("files/tor","s:0"),("files/tor","s:0.route"),
                              ("files/sing-box/profiles","tor-verified.json")):
                with self.subTest(path=path,bad=bad),patch.dict(files,{path:bad}):
                    with self.assertRaises(RuntimeError):
                        measure("probe.apk",offline=True)

    def test_desktop_cold_requires_expected_route(self):
        import json,time
        from unittest.mock import Mock,patch
        proc=Mock()
        proc.poll.return_value=None
        with tempfile.TemporaryDirectory() as tmp,patch("subprocess.run") as request:
            route=Path(tmp)/"route.json"
            request.return_value=Mock(returncode=0,stdout=b'{"ip":"8.8.8.8"}')
            for protocol in ("tor","direct","unknown"):
                route.write_text(json.dumps({"Protocol":protocol}))
                with self.assertRaises(RuntimeError):
                    self.cold["first_https"](time.monotonic(),route,proc)
            request.assert_not_called()
            route.write_text('{"Protocol":"tor"}')
            self.cold["first_https"](time.monotonic(),route,proc,allow_tor=True)
            request.assert_called_once()
