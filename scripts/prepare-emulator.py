"""Install CI emulator dependencies with bounded retries before starting tests."""

import os
import re
import sys
from pathlib import Path
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET


API = os.environ.get("PLASTUN_API", "34")
if API not in ("34", "35", "37"):
    raise ValueError("Unsupported emulator API")
IMAGE = f"system-images;android-{API};google_apis;x86_64"


def installed(root, package, files):
    directory = root.joinpath(*package.split(";"))
    try:
        document = ET.parse(directory / "package.xml")
        local = document.find("localPackage")
        return (local is not None and local.get("path") == package
                and all((directory / name).is_file() and (directory / name).stat().st_size > 0
                        for name in files))
    except (OSError, ET.ParseError):
        return False


def install(root, manager, packages):
    for attempt in range(1, 4):
        print(f"SDK install attempt {attempt}/3: {', '.join(packages)}", flush=True)
        try:
            result = subprocess.run([str(manager), "--install", *packages, "--channel=0"],
                                    input="y\n" * 1000, text=True, timeout=240)
            if result.returncode == 0 and all(installed(root, p, f) for p, f in packages.items()):
                return
        except subprocess.TimeoutExpired:
            print("::warning::SDK installation timed out", flush=True)
        if attempt == 3:
            raise RuntimeError("SDK installation failed after 3 attempts; tests were not started")
        # This job installs packages sequentially. Discard interrupted downloads
        # and incomplete packages so sdkmanager cannot reuse a corrupt ZIP.
        shutil.rmtree(root / ".temp", ignore_errors=True)
        for package, files in packages.items():
            if not installed(root, package, files):
                shutil.rmtree(root.joinpath(*package.split(";")), ignore_errors=True)
        print("::warning::Retrying SDK download with clean temporary files", flush=True)
        time.sleep(10 * attempt)


def resolve37(catalog):
    # sdkmanager uses independent platform and image package identifiers.
    packages = {line.split("|", 1)[0].strip() for line in catalog.splitlines()}
    def level(pattern):
        values = [m[1] for package in packages if (m := re.fullmatch(pattern, package))]
        if not values:
            raise ValueError("No stable API 37 package matching " + pattern)
        return max(values, key=lambda v: tuple(map(int, v.split("."))))
    return (level(r"platforms;android-(37(?:\.[0-9]+)?)"),
            level(r"system-images;android-(37(?:\.[0-9]+)?);google_apis;x86_64"))


def resolve_outputs(root, manager):
    for attempt in range(3):
        try:
            catalog = subprocess.check_output([str(manager), "--list", "--channel=0"],
                                              text=True, timeout=90)
            platform, image = resolve37(catalog)
            break
        except (subprocess.SubprocessError, ValueError):
            if attempt == 2:
                raise
            time.sleep(10)
    print(f"Android 17 SDK platform {platform}, emulator image {image}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"platform={platform}", file=out)
        print(f"level={image}", file=out)
        print(f"image={root}/system-images/android-{image}/google_apis/x86_64", file=out)


def main():
    root = Path(os.environ["ANDROID_HOME"]).resolve()
    manager = root / "cmdline-tools/latest/bin/sdkmanager"
    if sys.argv[1:] == ["--resolve37"]:
        return resolve_outputs(root, manager)
    platform, image = API, API
    if API == "37":
        platform = os.environ["PLASTUN_PLATFORM"]
        image = os.environ["PLASTUN_IMAGE"]
        if not all(re.fullmatch(r"37(?:\.[0-9]+)?", v) for v in (platform, image)):
            raise ValueError("API 37 required")
    # Also prepare the packages installed by android-emulator-runner so its
    # own setup has no large downloads left. sdkmanager validates the archives.
    install(root, manager, {
        "platform-tools": ["adb"],
        f"platforms;android-{platform}": ["android.jar"],
        "build-tools;37.0.0": ["aapt2"],
        "emulator": ["emulator"],
    })
    install(root, manager, {f"system-images;android-{image};google_apis;x86_64": ["system.img", "ramdisk.img", "source.properties"]})


if __name__ == "__main__":
    main()
