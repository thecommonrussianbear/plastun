#!/usr/bin/env python3
"""Stage the desktop files that are common to DEB, AppImage and Windows."""

import argparse
import os
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]

CORE = ("plastun_logs.py", "dashboard.py","run", "settings_ui.py", "exit_pin.py", "resources.py", "bridge_health.py", "shared_policy.py", "vless.py")


def stage_core(destination, portable):
    destination.mkdir(parents=True, exist_ok=True)
    for name in CORE:
        filename = "core.py" if portable and name == "run" else name
        shutil.copy(ROOT / "debian" / name, destination / filename)
    ui=destination/"settings_ui.py"
    if os.getenv("PLASTUN_VERSION_NAME"):
        ui.write_text(ui.read_text(encoding="utf-8").replace('"0.1.0-dev"',repr(os.environ["PLASTUN_VERSION_NAME"])),encoding="utf-8")
    if portable:
        shutil.copy(ROOT / "windows/tray_win.py", destination)
        shutil.copy(ROOT / "portable/client.py", destination / "plastun.py")
        shutil.copy(ROOT / "portable/platform_linux.py", destination)
        shutil.copy(ROOT / "windows/platform_win.py", destination)


def stage_starters(destination):
    catalog = json.loads((ROOT / "shared/policy.json").read_text(encoding="utf-8"))
    assets = ROOT / "build/debian-assets"
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "debian/sources.json", destination / "sources.json")
    shutil.copyfile(assets / "fetched-at", destination / "fetched-at")
    for item in catalog["resources"]:
        # Tor GeoIP is packaged with the platform's own Tor binary.
        if not item["desktop"] or item["kind"] == "TOR_GEOIP":
            continue
        name = item["name"]
        source = assets / name
        if item.get("desktop_optional", False) and not source.is_file():
            continue
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--starters", type=Path)
    parser.add_argument("--portable", action="store_true")
    args = parser.parse_args()
    stage_core(args.core, args.portable)
    if args.starters is not None:
        stage_starters(args.starters)


if __name__ == "__main__":
    main()
