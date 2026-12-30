import sys
import subprocess
import winreg
from pathlib import Path
import pystray
from PIL import Image

RUN=r"Software\Microsoft\Windows\CurrentVersion\Run"


def enabled(item):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN) as key:
            return winreg.QueryValueEx(key,"Plastun")[0]==subprocess.list2cmdline([sys.executable,"--tray"])
    except FileNotFoundError:return False


def startup(icon,item):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,RUN) as key:
        if enabled(item):winreg.DeleteValue(key,"Plastun")
        else:winreg.SetValueEx(key,"Plastun",0,winreg.REG_SZ,subprocess.list2cmdline([sys.executable,"--tray"]))


def start(events):
    def command(key):
        def send(icon,item):events.put(key)
        return send
    item=pystray.MenuItem
    menu=pystray.Menu(item("Открыть",command("show"),default=True),
        item("Подключить / отключить",command("switch")),item("Сменить сервер",command("rotate")),
        item("Проверить обновления",command("check")),item("Автозапуск",startup,checked=enabled),
        item("Выход",command("quit")))
    icon=pystray.Icon("Plastun",Image.open(Path(sys._MEIPASS)/"plastun.png"),"Plastun",menu)
    icon.run_detached()
    return icon
