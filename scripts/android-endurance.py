"""Collect numeric VPN counters on a disposable emulator. Never export profiles."""
import json
import os
from pathlib import Path
import re
import subprocess
import time

PKG = "app.plastun.debug"


def adb(*args):
    return subprocess.check_output(["adb", "shell", *args], text=True, timeout=20).strip()


def sample(pid):
    if not pid.isdecimal() or adb("pidof", PKG+":core") != pid:
        raise RuntimeError("VPN core stopped or restarted")
    memory = adb("dumpsys", "meminfo", pid)
    pss = re.search(r"TOTAL PSS:\s*([0-9]+)", memory) or re.search(r"(?m)^\s*TOTAL\s+([0-9]+)", memory)
    if not pss or int(pss[1]) <= 0:
        raise RuntimeError("Missing PSS measurement")
    data = json.loads(adb("run-as", PKG, "cat", "files/sing-box/profiles/progress.json"))
    row = {k: data[k] for k in ("Pass", "Checked", "Total", "Working", "Failed", "Countries")}
    row["Unstable"]=data.get("Unstable",0)
    if any(type(v) is not int or v < 0 for v in row.values()) or not (
            row["Pass"] and row["Checked"] <= row["Total"] and
            row["Working"] + row["Failed"] + row["Unstable"] == row["Checked"]):
        raise RuntimeError("Invalid VPN counters")
    route = json.loads(adb("run-as", PKG, "cat", "files/sing-box/profiles/route.json"))
    protocol = route.get("Protocol")
    return dict(row, pss_kib=int(pss[1]), active=bool(protocol and protocol != "tor"))


def validate(rows):
    if len(rows) < 3:
        raise RuntimeError("Too few samples")
    for a, b in zip(rows, rows[1:]):
        if not a["active"] and not b["active"]:
            raise RuntimeError("No VPN route on consecutive samples")
        if (a["Pass"], a["Checked"]) > (b["Pass"], b["Checked"]):
            raise RuntimeError("VPN sweep reset")
    if not any(r["Checked"] == r["Total"] > 0 for r in rows) and not any(
            (r["Pass"], r["Checked"]) != (rows[0]["Pass"], rows[0]["Checked"]) for r in rows):
        raise RuntimeError("VPN sweep stalled")


def main():
    minutes = int(os.environ.get("PLASTUN_SOAK", "15"))
    if minutes not in (1, 15, 60, 180):
        raise ValueError("Unexpected duration")
    if not any(adb("getprop", key) == "1" for key in ("ro.kernel.qemu", "ro.boot.qemu")):
        raise RuntimeError("Emulator required")
    pid = adb("pidof", PKG+":core")
    out = Path("e2e-out")
    rows = []
    adb("dumpsys", "batterystats", "--reset")
    try:
        adb("dumpsys", "battery", "unplug")
        adb("input", "keyevent", "KEYCODE_SLEEP")
        start = time.monotonic()
        with (out/"vpn-samples.jsonl").open("w", encoding="utf-8") as stream:
            for sec in range(0, minutes*60+1, 30):
                time.sleep(max(0, start+sec-time.monotonic()))
                if sec and not re.search(r"mWakefulness=(Asleep|Dozing)\b", adb("dumpsys", "power")):
                    raise RuntimeError("Emulator did not stay asleep")
                row = sample(pid)
                row["seconds"] = round(time.monotonic()-start, 1)
                rows.append(row)
                print(json.dumps(row), file=stream, flush=True)
        validate(rows)
        stats = adb("dumpsys", "batterystats", PKG)
        if not stats or "Permission Denial" in stats:
            raise RuntimeError("No battery stats")
        (out/"vpn-endurance-battery.txt").write_text(stats, encoding="utf-8")
        print("VPN PSS KiB first/peak/last:", rows[0]["pss_kib"], max(r["pss_kib"] for r in rows), rows[-1]["pss_kib"])
    finally:
        adb("dumpsys", "battery", "reset")
        adb("input", "keyevent", "KEYCODE_WAKEUP")
        adb("wm", "dismiss-keyguard")


if __name__ == "__main__":
    main()
