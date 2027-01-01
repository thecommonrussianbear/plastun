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

    def test_android_setup_failures_do_not_invent_vpn_failures(self):
        for job in ("e2e", "android35", "android37"):
            for cause in ("sdk", "exited", "timeout", ""):
                with self.subTest(job=job, cause=cause):
                    outputs = dict.fromkeys(ci["ANDROID"], "skipped")
                    outputs["boot"] = cause
                    jobs = dict(self.jobs, **{job: {"result":"failure", "outputs":outputs}})
                    summary, failed = ci["report"](jobs,True,True)
                    self.assertEqual(failed,[job])
                    self.assertIn("Не проверено",summary)
            # Once the emulator is ready each individual result must still count.
            self.jobs[job]["outputs"]["boot"] = "ready"
            self.jobs[job]["outputs"]["android_ui"] = "failure"
            self.assertEqual(self.failures(True),[job+"/android_ui"])
            self.jobs[job]["outputs"]["android_ui"] = "success"

    def test_switch_checks_required_even_offline(self):
        for job in ("core-linux","core-windows","e2e","android35","android37"):
            for key in ("vpn_failover","vpn_reconnect","vpn_sweep","vpn_countries","vpn_geo_outage",
                        "vpn_probe_partial","vpn_probe_total","vpn_probe_recovery","vpn_probe_active",
                        "vpn_dead_prefix","vpn_real_traffic","vpn_gain","tor_bridge","tor_exit"):
                outputs=self.jobs[job]["outputs"]
                self.assertEqual("success",outputs.pop(key))
                self.assertEqual([job+"/"+key],self.failures(False,False))
                for state in ("failure","skipped"):
                    outputs[key]=state
                    self.assertEqual([job+"/"+key],self.failures(False,False))
                outputs[key]="success"

    def test_service_outages_are_reported_per_platform_and_preserved_by_android_filter(self):
        import re
        y = (ROOT / ".github/workflows/build.yml").read_text()
        jobs = dict(re.findall(r"(?ms)^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:|\Z)", y.split("\njobs:\n")[1]))
        summary, failed = ci["report"](self.jobs, False, False)
        self.assertFalse(failed)
        for job in ("core-linux", "core-windows", "e2e", "android35", "android37"):
            block = jobs[job]
            src = "switches" if job.startswith("core-") else "device"
            if src == "switches":
                self.assertIn(f"scripts/check-switches.sh {job[5:]} --probe-results", block)
            else:
                allowed = re.search(r"grep -Ex '([^']+)' e2e-out/results.txt", block).group(1)
            for key in ("vpn_probe_partial", "vpn_probe_total", "vpn_probe_recovery", "vpn_probe_active"):
                with self.subTest(job=job, key=key):
                    basic = f"steps.probes.outputs.{key} || " if src == "switches" else ""
                    self.assertIn(f"{key}: ${{{{ steps.{src}.outputs.{key} || {basic}'skipped' }}}}", block)
                    self.assertIn(f"| {ci['TITLES'][job]} | {ci['LABELS'][key]} | Пройдено |", summary)
                    if src == "device":
                        for result in ("success", "failure", "skipped"):
                            self.assertIsNotNone(re.fullmatch(allowed, f"{key}={result}"))
                        self.assertIsNone(re.fullmatch(allowed, f"{key}=untrusted"))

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
        self.jobs["windows"]["outputs"].update({"mixed_live":"failure","desktop":"success"})
        self.assertEqual([],self.failures())
        self.assertEqual(["windows/mixed_live"],self.failures(True))
        self.jobs["windows"]["outputs"]["desktop"]="failure"
        self.assertIn("windows/desktop",self.failures())

    def test_disabled_probes_and_missing_jobs(self):
        self.jobs["e2e"]["outputs"].update({"android_vpn":"skipped","android_preview":"skipped"})
        self.assertEqual([],self.failures(True,False))
        self.assertIn("e2e/android_vpn",self.failures())
        del self.jobs["systemd"]
        self.assertIn("systemd",self.failures())

    def test_manual_trigger_and_release(self):
        y=(ROOT/".github/workflows/build.yml").read_text()
        self.assertIn("workflow_dispatch:",y)
        full=(ROOT/".github/workflows/full-test.yml").read_text()
        for workflow, default in ((y.split("  workflow_call:")[0], "true"), (full, "false")):
            self.assertNotRegex(workflow,r"(?m)^  (push|pull_request|schedule):")
            self.assertIn("  workflow_dispatch:", workflow)
            self.assertRegex(workflow, r"(?m)^      publish:\n        description: .+\n        type: boolean\n        default: "+default+"$")
            self.assertIn("      release:\n",workflow)
            self.assertIn("        required: false", workflow.split("      release:\n", 1)[1].split("\n\n", 1)[0])
        self.assertIn("inputs.publish && 'plastun-release' ||", y)
        self.assertIn("run: python3 scripts/build-version.py", y)
        repo = "thecommonrussianbear/plastun"
        for workflow, job in ((y, "version"), (full, "validate")):
            self.assertIn(f"  {job}:\n    if: github.repository == '{repo}'", workflow)
        self.assertIn("GH_REPO: "+repo, y)
        self.assertIn("uses: ./.github/workflows/build.yml",full)
        self.assertIn("      full: true",full)
        self.assertIn("publish: ${{ inputs.publish }}",full)
        self.assertIn("public_test: ${{ inputs.public_test || inputs.publish }}",full)
        self.assertIn("strict_checks: ${{ inputs.strict_checks || inputs.publish }}",full)
        self.assertIn("PLASTUN_RELEASE_ED25519_B64: ${{ secrets.PLASTUN_RELEASE_ED25519_B64 }}",full)
        self.assertEqual(full.count("contents: write"),1)
        self.assertNotIn("gh release create", full)
        build, release = y.split("\n  release:\n")
        self.assertNotIn("contents: write", build)
        self.assertIn("contents: write", release)
        self.assertIn("needs: [version, apk, bundle, checks-summary]", release)
        condition = release.split("    if: >-",1)[1].split("    runs-on:",1)[0]
        self.assertEqual(" ".join(condition.split()),
            "inputs.publish && !cancelled() && "
            "needs.version.result == 'success' && needs.apk.result == 'success' && "
            "needs.apk.outputs.signed == 'true' && needs.bundle.result == 'success' && "
            "((!inputs.full && needs.checks-summary.result == 'skipped') || "
            "(inputs.full && needs.checks-summary.result == 'success'))")
        self.assertIn("RELEASE_TAG: v${{ needs.version.outputs.apk }}",release)
        self.assertIn("sha256sum --strict -c SHA256SUMS.release",release)
        self.assertIn("PLASTUN_TEST_ONLY:",y)
        self.assertEqual(3,y.count("run: python3 scripts/run-api37.py e2e-apks/plastun-x86_64-debug.apk e2e-apks/probe.apk"))
        self.assertNotIn("reactivecircus/android-emulator-runner",y)
        self.assertIn('"bash", "scripts/android-suite.sh"',(ROOT/"scripts/run-api37.py").read_text())
        self.assertIn("scripts/check-systemd.sh",y)
        self.assertIn("windows/tui-start.ps1",y)

    def test_build_does_not_depend_on_device_or_network_checks(self):
        import re
        y=(ROOT/".github/workflows/build.yml").read_text()
        jobs=dict(re.findall(r"(?ms)^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:|\Z)", y.split("\njobs:\n")[1]))
        full={"e2e-apks","e2e","android35","android37","systemd","soak-linux","soak-windows","checks-summary"}
        basic={"version","apk","deb","windows","core-linux","core-windows","linux-packages","bundle"}
        self.assertEqual(set(jobs), basic | full | {"release"})
        for job in full:
            expected="always() && inputs.full" if job=="checks-summary" else "inputs.full"
            self.assertTrue(jobs[job].startswith("    if: "+expected+"\n"),job)
        for job in basic:
            for deps in re.findall(r"(?m)^    needs: (.+)$",jobs[job]):
                self.assertLessEqual(set(re.findall(r"[a-z0-9-]+",deps)),basic)
            for step in jobs[job].split("\n      - ")[1:]:
                if any(t in step for t in ("scripts/check-switches.sh", "scripts/check-sources.sh",
                         "scripts/cold-start.py","scripts/check-tor-preview.py","scripts/mixed-live.py",
                         "scripts/check-routing-live.py","scripts/check-feeds.py","scripts/check-tun-restart.py",
                         "scripts/check-tui.py","android-routing-config","flatpak run --user")):
                    self.assertRegex(step,r"(?m)^        if: .*inputs\.full",step)
        for job,target in (("apk","arm"),("e2e-apks","emulator")):
            self.assertIn("PLASTUN_ANDROID_TARGET: "+target,jobs[job])
            self.assertIn("key: native-${{ env.PLASTUN_ANDROID_TARGET }}-",jobs[job])
        self.assertIn("scripts/check-apk.py",jobs["apk"])
        self.assertIn("scripts/verify-linux-packages.sh",jobs["linux-packages"])
        self.assertIn("scripts/check-bundle.py",jobs["bundle"])
        self.assertIn("sha256sum --strict -c SHA256SUMS.txt",jobs["bundle"])

    def test_publish_requires_all_probes_and_a_signed_apk(self):
        self.jobs["windows"]["outputs"]["mixed_live"]="failure"
        self.jobs["android35"]["outputs"]["cold_start"]="skipped"
        self.assertEqual(self.failures(False,False),[])
        errors=ci["report"](self.jobs,False,False,True)[1]
        self.assertEqual(set(errors),{"windows/mixed_live","android35/cold_start","apk/signed"})
        self.jobs["apk"]["outputs"]["signed"]="true"
        self.assertNotIn("apk/signed",ci["report"](self.jobs,True,True,True)[1])

    def test_android_target_selection(self):
        import os, shutil, subprocess
        if os.name != "posix" or not shutil.which("bash"):
            self.skipTest("Linux runner required")
        for mode,targets,abis in (
            ("arm","android/arm64,android/arm",{"arm64-v8a","armeabi-v7a"}),
            ("emulator","android/amd64",{"x86_64"}),
            ("all","android/arm64,android/arm,android/amd64",{"arm64-v8a","armeabi-v7a","x86_64"})):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve()
                for name in ("build-libbox.sh","build-lyrebird.sh","versions.env"):
                    shutil.copy(ROOT/"native"/name,root/name)
                for folder in ("work/sing-box/.git","work/lyrebird/.git","patches/sing-box",
                               "ndk/toolchains/llvm/prebuilt/test/bin","work/bin"):
                    (root/folder).mkdir(parents=True)
                for name in ("git","go","gomobile"):
                    tool=root/"work/bin"/name
                    tool.write_text('#!/bin/sh\necho "${0##*/} $*" >> "$LOG"\n')
                    tool.chmod(0o755)
                env=dict(os.environ,PATH=str(root/"work/bin")+os.pathsep+os.environ["PATH"],
                         LOG=str(root/"log"),ANDROID_NDK_HOME=str(root/"ndk"),
                         PLASTUN_ANDROID_TARGET=mode,GITHUB_ACTIONS="true")
                for script in ("build-libbox.sh","build-lyrebird.sh"):
                    subprocess.run(["bash",str(root/script)],env=env,check=True,capture_output=True,timeout=10)
                commands=(root/"log").read_text()
                self.assertIn(" -target "+targets+" ",commands)
                self.assertEqual("switches.test" in commands,mode!="arm")
                self.assertEqual({p.name for p in (root/"build/jniLibs").iterdir()},abis)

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

    def test_release_assets_and_checksum_gate(self):
        import os, shutil, subprocess, textwrap
        if os.name != "posix" or not all(shutil.which(x) for x in ("bash", "sha256sum")):
            self.skipTest("Linux runner required")
        y = (ROOT/".github/workflows/build.yml").read_text()
        script = y.split("\n  release:\n",1)[1].split("        run: |\n",1)[1]
        # Run the real packaging commands offline. No token or repository access.
        stub = r"""gh() {
            if [[ "$1" == api ]]; then
                [[ "$2" == repos/test/plastun/git/matching-refs/tags/v1.0.0 ]] || return 2
                echo "$EXISTING_TAG"
                return 0
            fi
            printf '%s\n' "$@" > ../args
            echo https://example.invalid/release
        }
"""
        (self.folder/"plastun-1.0.0.apk").write_bytes(self.debug.read_bytes())
        self.check(self.folder, "1.0.0", True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = shutil.copytree(self.folder,root/"dist")
            summary = root/"summary"
            env = dict(PATH=os.environ["PATH"], RELEASE_TAG="v1.0.0", SIGN_KEY="",
                       GH_REPO="test/plastun", GITHUB_SHA="abc123", GITHUB_STEP_SUMMARY=str(summary))
            def publish():
                return subprocess.run(["bash", "-e", "-c", stub+textwrap.dedent(script)],
                                      cwd=root, env=env, capture_output=True, text=True)
            package = dist/"app.deb"
            package.write_bytes(b"damaged")
            self.assertNotEqual(publish().returncode, 0)
            self.assertFalse((root/"args").exists())
            self.assertFalse(summary.exists())
            shutil.copyfile(self.folder/"app.deb", package)
            env["EXISTING_TAG"] = "refs/tags/v1.0.0"
            self.assertNotEqual(publish().returncode, 0)
            self.assertFalse((root/"args").exists())
            self.assertFalse(summary.exists())
            env["EXISTING_TAG"] = "refs/tags/v1.0.0-rc1"
            result = publish()
            self.assertEqual(result.returncode, 0, result.stderr)
            args = (root/"args").read_text().splitlines()
            self.assertEqual(args[:5], ["release","create","v1.0.0","--target","abc123"])
            assets = {"plastun-1.0.0.apk", "plastun-1.0.0-windows-x64.exe",
                      "app.deb", "app.rpm", "app.AppImage", "app.flatpak"}
            self.assertEqual(set(args[9:]), assets | {"SHA256SUMS.release"})
            manifest = (dist/"SHA256SUMS.release").read_text().splitlines()
            self.assertEqual({line.split("  ",1)[1] for line in manifest}, assets)
            self.assertIn("[v1.0.0](https://example.invalid/release)",summary.read_text())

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
        body=b"hy2://pw@example.org:443\nss://fixture\ntrojan://abc@example.org:443#tag\nvmess://sample"
        for value in [body,base64.b64encode(body).rstrip(b"=")]:
            self.assertEqual(1,feeds["count"](value))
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
                subprocess.run(["bash","-c","mode="+mode+"\nsleep(){ :; }\n"+run+segment],cwd=tmp,check=True,timeout=10,capture_output=True)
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
