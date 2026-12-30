"""Build the standalone executable on a Windows x64 GitHub runner."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/windows-package"
BIN = BUILD / "bin"
DATA = BUILD / "resources"
TOR_VERSION = "16.0"
TOR_SHA256 = "2ee123e9167318a3742778ff704e75f01d4780f05a14522d451fe011011077c4"
WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"


def fetch(url, filename, expected):
    request = urllib.request.Request(url, headers={"User-Agent": "Plastun-build"})
    with urllib.request.urlopen(request, timeout=120) as response:
        with filename.open("wb") as target:
            shutil.copyfileobj(response, target)
    if hashlib.sha256(filename.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"Checksum mismatch: {filename.name}")


def main():
    if sys.platform != "win32":
        raise SystemExit("Build this executable on Windows")
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BIN.mkdir(parents=True)
    subprocess.run([sys.executable, ROOT / "scripts/stage-desktop.py", "--portable",
                    "--core", BUILD, "--starters", DATA], check=True)
    native = ROOT / "native/build/windows"
    for name in ("sing-box.exe", "lyrebird.exe"):
        shutil.copy(native / name, BIN / name)
    shutil.copytree(native / "licenses", BIN / "licenses")
    archive = BUILD / "tor.tar.gz"
    fetch(f"https://archive.torproject.org/tor-package-archive/torbrowser/{TOR_VERSION}/"
          f"tor-expert-bundle-windows-x86_64-{TOR_VERSION}.tar.gz", archive, TOR_SHA256)
    extracted = BUILD / "expert"
    extracted.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(extracted, filter="data")
    tor = next(extracted.rglob("tor.exe"))
    for source in tor.parent.iterdir():
        if source.is_dir():
            shutil.copytree(source, BIN / source.name, dirs_exist_ok=True)
        elif source.name != "lyrebird.exe":
            shutil.copy(source, BIN / source.name)
    shutil.copy(native / "lyrebird.exe", BIN / "lyrebird.exe")
    (DATA / "tor").mkdir()
    for name in ("geoip", "geoip6"):
        shutil.copy(next(extracted.rglob(name)), DATA / "tor" / name)
    for source in extracted.rglob("*"):
        if source.is_file() and any(word in source.name.lower() for word in ("license", "copyright")):
            destination = BIN / "licenses/tor" / source.relative_to(extracted)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, destination)
    wintun = BUILD / "wintun.zip"
    fetch("https://www.wintun.net/builds/wintun-0.14.1.zip", wintun, WINTUN_SHA256)
    with zipfile.ZipFile(wintun) as bundle:
        for name in ("wintun/bin/amd64/wintun.dll", "wintun/LICENSE.txt"):
            destination = BIN / ("wintun.dll" if name.endswith(".dll") else "licenses/wintun.txt")
            destination.write_bytes(bundle.read(name))
    from PIL import Image
    with Image.open(ROOT / "debian/icons/256/plastun.png") as icon:
        icon.save(BUILD / "plastun.ico", sizes=[(16, 16), (32, 32), (48, 48), (256, 256)])
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console", "--noupx",
        "--name", "Plastun", "--icon", str(BUILD / "plastun.ico"),
        "--paths", str(BUILD),
        "--hidden-import","pystray._win32","--add-data",f"{ROOT / 'debian/icons/128/plastun.png'};.",
        "--add-data", f"{BIN};bin", "--add-data", f"{DATA};resources",
        "--distpath", str(ROOT / "dist/windows"), "--workpath", str(BUILD / "pyinstaller"),
        "--specpath", str(BUILD), str(BUILD / "plastun.py"),
    ], check=True)


if __name__ == "__main__":
    main()
