"""Verify a fresh Android preview can download public profiles before VPN start."""
import json
import os
import re
import subprocess
import time


PKG = "app.plastun.debug"
FOLDER = "files/sing-box/profiles"


def shell(*args):
    return subprocess.check_output(["adb", "shell", *args], text=True, timeout=12,
                                   stderr=subprocess.PIPE).strip()


def profile_files():
    return shell("run-as", PKG, "ls", "-A", FOLDER).split()


def counters(data):
    if not isinstance(data, dict) or data.get("Preview") is not True:
        raise ValueError("Missing preconnection progress")
    values = [data.get(key) for key in ("PublicLoaded", "PublicQueued", "Checked", "Total")]
    if not all(type(n) is int and n >= 0 for n in values):
        raise ValueError("Invalid preview counters")
    loaded, queued, checked, total = values
    if queued > total or checked > total or (queued and not loaded):
        raise ValueError("Inconsistent preview counters")
    return loaded, queued, checked, total


def check():
    # This job uses a disposable CI emulator. Never reset an attached phone.
    if not re.fullmatch(r"emulator-\d+", os.getenv("ANDROID_SERIAL", "")):
        raise RuntimeError("A disposable Android emulator is required")
    shell("am", "force-stop", PKG)
    if shell("pm", "clear", PKG) != "Success":
        raise RuntimeError("Unable to clear debug app state")
    # Leave the settings directory and notification grant ready for the Tor case.
    shell("run-as", PKG, "mkdir", "-p", "files/settings", FOLDER)
    shell("pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS")
    if profile_files():
        raise RuntimeError("Stale preview files after reset")
    started = time.monotonic()
    try:
        # Use the real first-run defaults. No VPN permission or connect intent.
        launch = shell("am", "start", "-W", "-n", PKG + "/app.plastun.MainActivity")
        if "Status: ok" not in launch or "Error:" in launch:
            raise RuntimeError("Preview activity did not start")
        last = None
        while time.monotonic() - started < 45:
            files = profile_files()
            if "route.json" in files:
                raise RuntimeError("Live route state appeared during preview")
            if "progress.json" in files:
                data = json.loads(shell("run-as", PKG, "cat", FOLDER + "/progress.json"))
                row = counters(data)
                if last != row:
                    print("Android preview: feeds=%d public=%d checked=%d/%d" % row, flush=True)
                    last = row
                # A bundled starter can progress even if all public feeds fail.
                # Accept partial feed availability; do not require a working proxy.
                if all(row):
                    if not shell("pidof", PKG).isdecimal():
                        raise RuntimeError("Preview activity stopped")
                    core = subprocess.run(["adb", "shell", "pidof", PKG + ":core"],
                                          capture_output=True, timeout=8)
                    if core.returncode != 1 or core.stdout.strip() or core.stderr.strip():
                        raise RuntimeError("Cannot confirm that the VPN service is stopped")
                    if "route.json" in profile_files():
                        raise RuntimeError("VPN route published during preview")
                    print(f"Android VPN preview passed in {time.monotonic() - started:.1f} s")
                    return
            time.sleep(1)
        raise TimeoutError("No fresh public VPN queue with completed checks before connecting")
    finally:
        shell("am", "force-stop", PKG)


if __name__ == "__main__":
    check()
