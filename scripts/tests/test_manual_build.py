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

    def failures(self,strict=False,public=True):
        return ci["report"](self.jobs,strict,public)[1]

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
        self.assertIn("bash scripts/android-suite.sh",y)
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
        self.assertIn("api-level: 35",y)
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
