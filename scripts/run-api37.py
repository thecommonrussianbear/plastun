"""Retry emulator boot only. Never retry a failing application suite."""
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time


def prepare_tools(sdk):
    # sdkmanager installs platform-tools but does not edit the runner's PATH.
    # The suite and its Bash/Python children also invoke adb by name.
    tools = sdk / "platform-tools"
    for path in (tools / "adb", sdk / "emulator/emulator", sdk / "cmdline-tools/latest/bin/avdmanager"):
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"Missing or non-executable Android SDK tool: {path}")
    os.environ["PATH"] = os.pathsep.join([str(tools), os.environ.get("PATH", os.defpath)])
    sp.run(["adb", "version"], check=True, timeout=15)


def record_boot(status):
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print(f"boot={status}", file=stream)


class EmulatorExited(RuntimeError):
    pass


def booted(proc):
    until = time.monotonic() + 360
    offline = 0
    while time.monotonic() < until:
        code = proc.poll()
        if code is not None:
            raise EmulatorExited(f"Android emulator exited during boot (status {code})")
        try:
            state = sp.run(["adb", "get-state"], capture_output=True, text=True, timeout=8)
            if state.stdout.strip() != "device" or state.returncode:
                offline += 1
                if offline in (4, 12, 24):
                    print("ADB unavailable, reconnecting", offline, flush=True)
                    sp.run(["adb", "reconnect", "offline"], timeout=10)
                if offline == 18:
                    sp.run(["adb", "kill-server"], timeout=10)
                    sp.run(["adb", "start-server"], timeout=20, check=True)
                time.sleep(3)
                continue
            offline = 0
            result = sp.run(["adb", "shell", "getprop", "sys.boot_completed"],
                            capture_output=True, text=True, timeout=10)
            if result.returncode == 0 and result.stdout.strip() == "1":
                ready = sp.run(["adb", "shell", "pm", "path", "android"],
                               capture_output=True, text=True, timeout=15)
                if ready.returncode == 0 and "package:" in ready.stdout:
                    return True
        except sp.TimeoutExpired:
            pass
        time.sleep(3)
    return False


def run_emulator(sdk, out):
    level = os.environ["PLASTUN_IMAGE"]
    api = os.environ.get("PLASTUN_API", "37")
    if api not in ("34", "35", "37") or not re.fullmatch(api + (r"(?:\.\d+)?" if api == "37" else ""), level):
        raise ValueError(level)
    os.environ["ANDROID_SERIAL"] = "emulator-5554"
    for n, gpu in enumerate(("swiftshader", "software"), 1):
        name = f"plastun{api}_{n}"
        sp.run([sdk/"cmdline-tools/latest/bin/avdmanager", "create", "avd", "--force",
                "-n", name, "--package", f"system-images;android-{level};google_apis;x86_64"],
               input="no\n", text=True, timeout=90, check=True)
        if n == 2:
            sp.run(["adb", "kill-server"], timeout=30)
        sp.run(["adb", "start-server"], check=True, timeout=30)
        with (out/f"boot-{n}.log").open("w") as log:
            proc = sp.Popen([sdk/"emulator/emulator", "-avd", name, "-port", "5554",
                             "-no-window", "-no-snapshot", "-wipe-data", "-gpu", gpu,
                             "-noaudio", "-no-boot-anim", "-camera-back", "none",
                             "-memory", "3072", "-cores", "2", "-show-kernel"],
                            stdout=log, stderr=sp.STDOUT)
            try:
                try:
                    ready = booted(proc)
                except EmulatorExited as exc:
                    failure = "exited"
                    print(f"::warning::{exc}, see boot-{n}.log", flush=True)
                    continue
                if not ready:
                    failure = "timeout"
                    print(f"::warning::Android API {api} boot timeout {n}")
                    continue
                if sp.check_output(["adb", "shell", "getprop", "ro.build.version.sdk"],
                                   text=True, timeout=15).strip() != api:
                    raise RuntimeError(f"Expected API {api}")
                print(f"Emulator API {api} ready, attempt {n}", flush=True)
                for key in ("window_animation_scale", "transition_animation_scale", "animator_duration_scale"):
                    sp.run(["adb", "shell", "settings", "put", "global", key, "0"], timeout=15, check=True)
                sp.run(["adb", "shell", "wm", "dismiss-keyguard"], timeout=15, check=True)
                record_boot("ready")
                return sp.run(["bash", "scripts/android-suite.sh", *sys.argv[1:]]).returncode
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=20)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    record_boot(failure)
    print(f"::error::Android API {api} failed to boot twice. See boot-1.log and boot-2.log.")
    return 1


def main():
    out = Path("e2e-out")
    out.mkdir(exist_ok=True)
    try:
        sdk = Path(os.environ["ANDROID_HOME"]).resolve()
        prepare_tools(sdk)
    except (KeyError, OSError, RuntimeError, sp.SubprocessError) as exc:
        record_boot("sdk")
        (out/"sdk-error.log").write_text(str(exc) + "\n", encoding="utf-8")
        print(f"::error::Android SDK setup failed: {exc}", flush=True)
        return 1
    return run_emulator(sdk, out)


if __name__ == "__main__":
    sys.exit(main())
