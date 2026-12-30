"""Exercise the real tray callbacks against an isolated per-run registry key."""
import queue
import subprocess
import sys
import tempfile
import uuid
import winreg
from pathlib import Path
from unittest.mock import patch

from PIL import Image
import tray_win


def autostart_command(executable):
    path = r"Software\Plastun-CI-" + uuid.uuid4().hex
    try:
        with patch.object(tray_win, "RUN", path), patch.object(sys, "executable", executable):
            tray_win.startup(None, None)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                command, kind = winreg.QueryValueEx(key, "Plastun")
            if kind != winreg.REG_SZ or command != subprocess.list2cmdline([executable, "--tray"]):
                raise RuntimeError("Invalid autostart command")
            print(command)
    finally:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
        except FileNotFoundError:
            pass


def main():
    path = r"Software\Plastun-CI-" + uuid.uuid4().hex
    events = queue.Queue()
    try:
        with tempfile.TemporaryDirectory(prefix="Plastun тест ") as folder:
            exe = str(Path(folder) / "Plastun.exe")
            Image.new("RGB", (16, 16)).save(Path(folder) / "plastun.png")
            with patch.object(tray_win, "RUN", path), patch.object(sys, "executable", exe), \
                 patch.object(sys, "_MEIPASS", folder, create=True), \
                 patch.object(tray_win.pystray.Icon, "run_detached") as launch:
                icon = tray_win.start(events)
                launch.assert_called_once()
                items = list(icon.menu)
                assert len(items) == 6
                for index, command in [(0,"show"),(1,"switch"),(2,"rotate"),(3,"check"),(5,"quit")]:
                    items[index](icon)
                    assert events.get_nowait() == command
                assert not tray_win.enabled(None)
                items[4](icon)
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER,path) as key:
                    assert winreg.QueryValueEx(key, "Plastun") == (subprocess.list2cmdline([exe,"--tray"]),winreg.REG_SZ)
                assert tray_win.enabled(None)
                items[4](icon)
                assert not tray_win.enabled(None)
                icon.icon.close()
    finally:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER,path)
        except FileNotFoundError:
            pass
    print("Tray actions and autostart round trip passed")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--autostart":
        autostart_command(sys.argv[2])
    else:
        main()
