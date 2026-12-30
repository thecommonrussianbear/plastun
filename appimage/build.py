"""Build an AppImage from the Debian components and the shared portable client."""

import argparse
import os
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/appimage"
RUNTIME_URL = "https://github.com/AppImage/type2-runtime/releases/download/continuous/runtime-x86_64"
RUNTIME_SHA256 = "617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46"


def license_for(source, destination):
    result = subprocess.run(["dpkg-query", "-S", str(source.resolve())], text=True, capture_output=True)
    if result.returncode:
        return
    package = result.stdout.split(": ", 1)[0].split(":", 1)[0]
    copyright_file = Path("/usr/share/doc") / package / "copyright"
    if copyright_file.is_file():
        target = destination / "licenses/system" / package / "copyright"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(copyright_file, target)


def dependencies(executable, destination):
    result = subprocess.check_output(["ldd", str(executable)], text=True)
    if "not found" in result:
        raise RuntimeError(f"Missing library for {executable}: {result}")
    for path in re.findall(r"=> (/[^\s]+)", result):
        library = Path(path)
        # The system loader and glibc must match the host.
        if library.name.startswith(("libc.so", "libm.so", "libpthread.so", "libdl.so", "librt.so", "ld-linux")):
            continue
        shutil.copy(library, destination / library.name)
        license_for(library, destination)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("version")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Za-z.+~_-]+", args.version):
        parser.error("Invalid version")
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True)
    packages = list((ROOT / "dist").glob("*.deb"))
    if len(packages) != 1:
        raise RuntimeError("Expected one Debian package in dist")
    unpacked = BUILD / "deb"
    subprocess.run(["dpkg-deb", "-x", packages[0], unpacked], check=True)
    binary = BUILD / "bin"
    binary.mkdir()
    for name in ("tor", "sing-box", "lyrebird"):
        shutil.copy(unpacked / "usr/lib/plastun" / name, binary / name)
    shutil.copy(shutil.which("curl"), binary / "curl")
    for name in ("tor", "curl"):
        dependencies(binary / name, binary)
    license_for(Path(shutil.which("curl")), binary)
    shutil.copytree(unpacked / "usr/share/doc/plastun", binary / "licenses", dirs_exist_ok=True)
    data = BUILD / "resources"
    shutil.copytree(unpacked / "usr/share/plastun", data)
    os.environ["PLASTUN_VERSION_NAME"]=args.version
    subprocess.run([sys.executable, ROOT / "scripts/stage-desktop.py",
                    "--portable", "--core", BUILD], check=True)
    subprocess.run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--console", "--noupx",
        "--name", "Plastun", "--paths", str(BUILD),
        "--add-data", f"{binary}:bin", "--add-data", f"{data}:resources",
        "--distpath", str(BUILD / "distribution"), "--workpath", str(BUILD / "pyinstaller"),
        "--specpath", str(BUILD), str(BUILD / "plastun.py"),
    ], check=True)
    appdir = BUILD / "Plastun.AppDir"
    shutil.copytree(BUILD / "distribution/Plastun", appdir / "usr/bin")
    icon = ROOT / "debian/icons/256/plastun.png"
    shutil.copy(icon, appdir / "plastun.png")
    shutil.copy(icon, appdir / ".DirIcon")
    (appdir / "plastun.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Plastun\nExec=Plastun\nIcon=plastun\n"
        "Categories=Network;\nTerminal=true\n", encoding="utf-8")
    app_run = appdir / "AppRun"
    app_run.write_text(
        '#!/bin/sh\nset -eu\n'
        'APPDIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
        'export LD_LIBRARY_PATH="$APPDIR/usr/bin/_internal/bin${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
        'if [ "$#" -eq 0 ] && [ ! -t 0 ] && [ "${PLASTUN_TERMINAL:-}" != 1 ]; then\n'
        '  export PLASTUN_TERMINAL=1\n'
        '  exec x-terminal-emulator -e "${APPIMAGE:-$APPDIR/AppRun}"\n'
        'fi\n'
        'exec "$APPDIR/usr/bin/Plastun" "$@"\n', encoding="utf-8")
    app_run.chmod(0o755)
    runtime = BUILD / "runtime"
    request = urllib.request.Request(RUNTIME_URL, headers={"User-Agent": "Plastun-build"})
    with urllib.request.urlopen(request, timeout=120) as response:
        runtime.write_bytes(response.read())
    if hashlib.sha256(runtime.read_bytes()).hexdigest() != RUNTIME_SHA256:
        raise RuntimeError("AppImage runtime checksum mismatch")
    squashfs = BUILD / "app.squashfs"
    subprocess.run(["mksquashfs", appdir, squashfs, "-noappend", "-all-root", "-no-xattrs",
                    "-comp", "gzip", "-processors", "2"], check=True)
    output = ROOT / "dist" / f"plastun-{args.version}-x86_64.AppImage"
    with output.open("wb") as target:
        for source in (runtime, squashfs):
            with source.open("rb") as data:
                shutil.copyfileobj(data, target)
    output.chmod(0o755)
    subprocess.run([output, "--appimage-extract-and-run", "--check"], check=True)
    print(output)


if __name__ == "__main__":
    main()
