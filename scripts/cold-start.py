"""Measure first usable HTTPS, excluding installation, SDK setup and emulator boot."""
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys
import tempfile
import time

LIMIT = 150
TOR_LIMIT = 480
PKG = "app.plastun.debug"
PROBE = "app.plastun.probe"
# Only this documentation address is captured. No change to the runner default route.
TARGET = "192.0.2.123"
HOST = "api64.ipify.org"
PROXIES = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic"}


def desktop_config(root, starter, offline):
    profile = dict(type="plastun-profiles", tag="profiles", dir=str(root / "profiles"),
                   mode="auto", strategy="auto")
    if starter.is_file():
        profile["starter"] = str(starter.resolve())
    return {
        "log": {"disabled": True},
        "inbounds": [dict(type="tun", tag="test", address=["172.30.197.1/30"],
                          stack="gvisor", dns_mode="disabled", auto_route=True, route_address=[TARGET + "/32"])],
        "outbounds": [dict(type="direct", tag="direct"),
                      dict(type="socks", tag="tor", server="127.0.0.1", server_port=offline, version="5"),
                      profile],
        "route": {"final": "profiles", "rules": [
            dict(inbound=["test"], action="route", outbound="profiles", override_address=HOST)]}}


def desktop(binary, resources):
    binary = Path(binary).resolve()
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as offline:
        offline.bind(("127.0.0.1", 0))
        root = Path(tmp)
        cfg = desktop_config(root, Path(resources) / "whitelist-vless.txt", offline.getsockname()[1])
        (root / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        route = root / "profiles/route.json"
        start = time.monotonic()
        proc = subprocess.Popen([str(binary), "run", "-c", "config.json"], cwd=root,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            return first_https(start, route, proc)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def first_https(start, route, proc, *, allow_tor=False):
    while time.monotonic() - start < LIMIT:
        if proc.poll() is not None:
            raise RuntimeError("TUN engine stopped during cold start")
        try:
            ready = json.loads(route.read_text(encoding="utf-8")).get("Protocol")
        except (OSError, ValueError):
            ready = None
        if not ready:
            time.sleep(.1)
            continue
        if ready not in PROXIES and not (allow_tor and ready == "tor"):
            raise RuntimeError("Unexpected active protocol in desktop VPN test")
        # Only the TUN rule can turn TEST-NET into the real destination.
        result = subprocess.run(["curl", "-q", "-fs", "--noproxy", "*", "--max-time", "5",
            "--max-filesize", "8192", "--resolve", f"{HOST}:443:{TARGET}",
            f"https://{HOST}/?format=json"], capture_output=True, timeout=8)
        elapsed = time.monotonic() - start
        try:
            valid=ipaddress.ip_address(json.loads(result.stdout)["ip"]).is_global
        except (TypeError,ValueError,KeyError):
            valid=False
        if not result.returncode and valid and elapsed <= LIMIT:
            return round(elapsed * 1000)
        time.sleep(.2)
    raise TimeoutError("No HTTPS through cold TUN within 150 s")


def isolate(config):
    # Keep the application's bridge transport, DNS and outbound configuration.
    # Capture only the synthetic probe destination, never the runner's traffic.
    tun, = [i for i in config["inbounds"] if i["type"] == "tun"]
    tun.update(address=["172.30.197.1/30"], auto_route=True, route_address=[TARGET + "/32"], dns_mode="disabled",
               strict_route=False)
    config["route"]["rules"].insert(0, dict(inbound=[tun["tag"]], action="route",
                                            outbound="profiles", override_address=HOST))
    profiles, = [o for o in config["outbounds"] if o["tag"] == "profiles"]
    if profiles["mode"] != "auto" or profiles.get("strategy", "auto") != "auto":
        raise RuntimeError("Unexpected initial routing policy")
    return Path(profiles["dir"])


def wait_tor(start, verified, tick):
    while time.monotonic() - start < TOR_LIMIT:
        if verified() and time.monotonic()-start <= TOR_LIMIT:
            print("Tor HTTPS confirmed in separate Tor session")
            return
        tick()
        time.sleep(1)
    raise TimeoutError("Tor HTTPS not confirmed within 480 s")


def normal_desktop(binary, resources):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        runpy.run_path(str(Path(__file__).with_name("stage-desktop.py")))["stage_core"](root, True)
        sys.path.insert(0, tmp)
        import plastun
        plastun.DATA = root / "data"
        plastun.LIB = Path(binary).resolve().parent
        plastun.PACKAGED = Path(resources).resolve()
        app = plastun.Application(plastun.configure())
        app.mode = "vpn"
        original = plastun.sing_box_command
        folders = []

        def command(path, action="run"):
            config = json.loads(path.read_text(encoding="utf-8"))
            folders.append(isolate(config))
            path.write_text(json.dumps(config), encoding="utf-8")
            return original(path, action)

        plastun.sing_box_command = command
        try:
            start = time.monotonic()
            app.start()
            folder, = folders
            if app.tor_child is not None:
                raise RuntimeError("Default VPN unexpectedly launched Tor")
            ms = first_https(start, folder / "route.json", app.children[0])
            emit("mixed_ms", ms)
            app.stop()
            policy=json.loads(app.config.read_text(encoding="utf-8"))
            policy["profile_mode"]="tor"
            app.config.write_text(json.dumps(policy),encoding="utf-8")
            def tor_command(path, action="run"):
                config=json.loads(path.read_text(encoding="utf-8"))
                if config["route"]["final"]!="tor":raise RuntimeError("Expected Tor route")
                tun,=[i for i in config["inbounds"] if i["type"]=="tun"]
                tun.update(address=["172.30.197.1/30"],auto_route=True,route_address=[TARGET+"/32"],dns_mode="disabled",strict_route=False)
                config["route"]["rules"].insert(0,dict(inbound=[tun["tag"]],action="route",outbound="tor",override_address="check.torproject.org"))
                path.write_text(json.dumps(config),encoding="utf-8")
                return original(path,action)
            plastun.sing_box_command=tor_command
            start=time.monotonic()
            app.start()
            def tick():
                if app.tor_child is None or app.tor_child.poll() is not None:
                    raise RuntimeError("Tor stopped")
                app.tick()
            def verified():
                if app.progress<100:return False
                reply=subprocess.run(["curl","-q","-fs","--noproxy","*","--max-time","8",
                    "--resolve","check.torproject.org:443:"+TARGET,"https://check.torproject.org/api/ip"],
                    capture_output=True,timeout=10)
                return not reply.returncode and json.loads(reply.stdout).get("IsTor") is True
            wait_tor(start,verified,tick)
        finally:
            app.close()



def adb(*args, timeout=30):
    return subprocess.check_output(["adb", *args], timeout=timeout, text=True).strip()


def disable_android_tor():
    # Real user setting: no supplied bridges + custom-only keeps Tor's socket
    # unavailable without changing VPN or disabling public proxy discovery.
    remote = "/data/local/tmp/plastun-cold-options.json"
    with tempfile.TemporaryDirectory() as tmp:
        options = Path(tmp) / "options.json"
        options.write_text(json.dumps({"custom_bridges_only": True}), encoding="utf-8")
        adb("push", str(options), remote)
    try:
        adb("shell", "run-as", PKG, "mkdir", "-p", "files/settings")
        adb("shell", "run-as", PKG, "cp", remote, "files/settings/options.json")
    finally:
        adb("shell", "rm", "-f", remote)


def verify_android_fallback(protocol):
    def app(*args):
        return adb("shell", "run-as", PKG, *args)
    if protocol not in PROXIES:
        raise RuntimeError("No supported non-Tor route")
    options = json.loads(app("cat", "files/settings/options.json"))
    if (options.get("custom_bridges_only") is not True
            or "bridges.txt" in app("ls", "-a", "files/settings").splitlines()
            or {"s:0", "s:0.route"}.intersection(app("ls", "-a", "files/tor").splitlines())
            or "tor-verified.json" in app("ls", "-a", "files/sing-box/profiles").splitlines()):
        raise RuntimeError("Cannot confirm Tor was unavailable")
    print("Android VPN via", protocol)


def android_tor(probe):
    adb("install","-r",probe)
    for package in (PKG,PROBE):
        if "Success" not in adb("shell","pm","clear",package):raise RuntimeError("Cannot clear data")
    adb("shell","pm","grant",PKG,"android.permission.POST_NOTIFICATIONS")
    adb("shell","appops","set",PKG,"ACTIVATE_VPN","allow")
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"profiles.json"
        path.write_text('{"mode":"tor","preview_enabled":false}',encoding="utf-8")
        remote="/data/local/tmp/plastun-test-tor.json"
        adb("push",str(path),remote)
        adb("shell","run-as",PKG,"mkdir","-p","files/settings")
        adb("shell","run-as",PKG,"cp",remote,"files/settings/profiles.json")
        adb("shell","rm","-f",remote)
    adb("logcat","-c")
    start=time.monotonic()
    adb("shell","am","start","-n",PKG+"/app.plastun.MainActivity","--ez","connect","true")
    last=0
    def confirmed():
        nonlocal last
        state=adb("shell",f"run-as {PKG} cat files/logs/tor.log 2>/dev/null || true")
        if "CONNECTING → CONNECTED" not in state:return False
        if time.monotonic()-last>30:
            last=time.monotonic()
            adb("shell","am","force-stop",PROBE)
            adb("shell","am","start","-n",PROBE+"/.ProbeActivity")
        return bool(re.search(r'PROBE tor OK 200 .*"IsTor":true',adb("logcat","-d","-s","PlastunProbe")))
    wait_tor(start,confirmed,lambda:None)


def android(probe, started=None, offline=False):
    adb("install", "-r", probe)
    for package in (PKG, PROBE):
        if "Success" not in adb("shell", "pm", "clear", package):
            raise RuntimeError("Cannot clear emulator app data")
    if offline:
        disable_android_tor()
    adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
    adb("shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")
    # The preceding screen-off test may leave Android waking or locked.
    adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
    adb("shell", "wm", "dismiss-keyguard")
    adb("logcat", "-c")
    start = time.monotonic()
    if started is not None:
        started.append(start)
    def timed(*args):
        remaining = LIMIT - (time.monotonic() - start)
        if remaining <= 0:
            raise TimeoutError("Android cold start exceeded the HTTPS deadline")
        return adb(*args, timeout=remaining)

    # /proc/uptime and elapsedRealtime both include device suspend time.
    stamp = timed("shell", f"cat /proc/uptime; am start -W -n {PKG}/app.plastun.MainActivity --ez connect true")
    if "Error:" in stamp or "Status: ok" not in stamp:
        raise RuntimeError("Android failed to start the VPN activity")
    origin = round(float(stamp.split()[0]) * 1000)
    result = timed("shell", "am", "start", "-W", "-n", PROBE + "/.ProbeActivity", "--ez", "cold", "true")
    if "Status: ok" not in result or "Error:" in result:
        raise RuntimeError("Android failed to start the HTTPS probe")
    while time.monotonic() - start < LIMIT + 3:
        log = adb("logcat", "-d", "-v", "raw", "-s", "PlastunProbe:I")
        match = re.search(r"^COLD_OK ([0-9]+)$", log, re.M)
        if match:
            ms = int(match[1]) - origin
            route = adb("shell", "run-as", PKG, "cat", "files/sing-box/profiles/route.json")
            protocol = json.loads(route).get("Protocol")
            if protocol and protocol not in PROXIES:
                raise RuntimeError("Unexpected active protocol in Android VPN test")
            if 0 < ms <= LIMIT * 1000 and protocol:
                if offline:
                    verify_android_fallback(protocol)
                return ms
            break
        time.sleep(.5)
    raise TimeoutError("No HTTPS through cold Android VPN within 150 s")


def emit(name, ms, device=False):
    print(f"{name}: first VPN HTTPS in {ms/1000:.3f} s", flush=True)
    output = Path("e2e-out/results.txt") if device else Path(os.environ["GITHUB_OUTPUT"])
    with output.open("a", encoding="utf-8") as file:
        print(f"{name}={ms}", file=file)


if __name__ == "__main__":
    if sys.argv[1] == "android":
        try:
            android_tor(sys.argv[2])
        finally:
            emit("mixed_ms", android(sys.argv[2]), True)
    elif sys.argv[1] == "android-offline":
        emit("cold_ms", android(sys.argv[2], offline=True), True)
    elif sys.argv[1] == "mixed":
        normal_desktop(*sys.argv[2:])
    else:
        emit("cold_ms", desktop(*sys.argv[1:]))
