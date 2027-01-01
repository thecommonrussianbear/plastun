"""Drive the installed debug app on a fresh CI emulator without a public route."""
import json
import sys
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

PKG="app.plastun.debug"
OUT=Path("e2e-out")


def adb(*args):
    command = ["adb", *map(str,args)]
    # Never replay taps, text, launches or installs after a transport error.
    safe = (args[:2] == ("shell", "dumpsys") or
            args[:2] == ("shell", "settings") or
            args[:2] == ("exec-out", "cat") or
            args[:2] == ("shell", "uiautomator"))
    try:
        return subprocess.check_output(command, timeout=25, stderr=subprocess.PIPE if safe else None)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        if not safe:
            raise
        state = subprocess.run(["adb", "get-state"], capture_output=True, timeout=5)
        if state.returncode or state.stdout.strip() != b"device":
            print("ADB disconnected, restoring emulator connection", flush=True)
            subprocess.run(["adb","reconnect","offline"],timeout=10,check=True)
            subprocess.run(["adb","wait-for-device"],timeout=30,check=True)
        elif getattr(exc, "returncode", None) != 255:
            # The device can come back online between the command and get-state.
            error = exc.stderr or b""
            if b"device offline" not in error and b"no devices/emulators found" not in error:
                if error:
                    sys.stderr.buffer.write(error)
                raise
        # ADB can briefly reconnect before the input method service responds.
        time.sleep(1)
        return subprocess.check_output(command, timeout=25)


def shell(*args):
    return adb("shell",*args).decode().strip()


def settings(name):
    return json.loads(adb("exec-out","run-as",PKG,"cat","files/settings/"+name+".json"))


def snapshot(name):
    data=adb("exec-out","screencap","-p")
    assert data.startswith(b"\x89PNG") and len(data)>1024
    (OUT/(name+".png")).write_bytes(data)


def find(prefix,scroll=False):
    needle=prefix.casefold()
    for attempt in range(8):
        shell("uiautomator","dump","/data/local/tmp/plastun-ui.xml")
        data=adb("exec-out","cat","/data/local/tmp/plastun-ui.xml")
        nodes=ET.fromstring(data)
        (OUT/"last-window.xml").write_bytes(data)
        for node in nodes.iter("node"):
            text=node.get("text","").casefold()
            search = prefix=="Название или код страны" and node.get("class")=="android.widget.EditText"
            if not search and not text.startswith(needle) and not node.get("content-desc","").casefold().startswith(needle):continue
            x,y,right,bottom=map(int,re.findall(r"\d+",node.get("bounds")))
            if x<right and y<bottom:return ((x+right)//2,(y+bottom)//2)
        if scroll and attempt>=1:
            w,h=map(int,re.findall(r"(\d+)x(\d+)",shell("wm","size"))[-1])
            shell("input","swipe",w//2,h*7//10,w//2,h*4//10,350)
        time.sleep(.5)
    raise AssertionError("Control not found: "+prefix)


def tap(text,scroll=False):
    shell("input","tap",*find(text,scroll))
    time.sleep(.7)


def search_country(query):
    # adb input text alone also works with a hidden keyboard.
    tap("Название или код страны")
    for _ in range(20):
        if re.search(r"\bmInputShown=true\b", shell("dumpsys","input_method")):
            break
        time.sleep(.25)
    else:
        raise AssertionError("Country filter did not open the software keyboard")
    shell("input","text",query)
    shell("input","keyevent","BACK")


def open_app():
    result=shell("am","start","-W","-n",PKG+"/app.plastun.MainActivity")
    assert "Status: ok" in result,result
    time.sleep(2)


def main():
    OUT.mkdir(exist_ok=True)
    open_app()
    snapshot("vpn-home")
    tap("Тип подключения · VPN",True)
    find("Tor")
    find("VPN")
    tap("Tor")
    assert settings("profiles")["mode"]=="tor"
    tap("Страна · Авто",True)
    search_country("au")
    find("AU · Австралия")
    tap("AU · Австралия")
    assert settings("options")["exit_country"]=="au"
    tap("Страна · AU",True)
    tap("Авто")
    tap("Тип подключения · Tor",True)
    tap("VPN")
    assert settings("profiles")["mode"]=="auto"
    # Seed a deterministic measurement, independent of public server availability.
    folder="files/sing-box/profiles"
    shell("run-as",PKG,"mkdir","-p",folder)
    subprocess.run(["adb","exec-in","run-as",PKG,"tee",folder+"/countries.json"],
                   input=b'{"DE":{"vless":25},"AU":{"tor":80}}',check=True,timeout=15)
    tap("Страна · Авто",True)
    search_country("de")
    find("DE · Германия")
    snapshot("country-search")
    tap("DE · Германия")
    assert settings("options")["exit_country"]=="de"
    tap("Тип подключения · VPN",True)
    find("VPN")
    assert any(n.get("text","").split("\n")[0]=="Tor" for n in ET.parse(OUT/"last-window.xml").iter("node"))
    tap("VPN")
    tap("Ещё")
    tap("Подключение",True)
    tap("Протокол VPN · По скорости",True)
    tap("VLESS")
    tap("СЕТЬ")
    assert settings("profiles")["mode"]=="vless"
    snapshot("selected-route")
    tap("Страна · DE",True)
    find("DE · Германия")
    assert not any(n.get("text","").startswith("AU ·") for n in ET.parse(OUT/"last-window.xml").iter("node"))
    shell("input","keyevent","BACK")
    shell("am","force-stop",PKG)
    open_app()
    find("Страна · DE",True)
    find("Тип подключения · VPN",True)
    find("Подключить",True)
    assert settings("options")["exit_country"]=="de"
    assert settings("profiles")["mode"]=="vless"
    shell("am","force-stop",PKG)
    result=adb("install","-r",sys.argv[1])
    assert b"Success" in result,result
    open_app()
    find("Страна · DE",True)
    find("Тип подключения · VPN",True)
    assert settings("options")["exit_country"]=="de"
    assert settings("profiles")["mode"]=="vless"
    snapshot("after-reinstall")
    original=shell("settings","get","system","font_scale")
    try:
        shell("wm","size","720x1280")
        shell("wm","density","320")
        shell("settings","put","system","font_scale","1.3")
        shell("am","force-stop",PKG)
        open_app()
        find("Страна · DE",True)
        find("Тип подключения · VPN",True)
        find("Подключить",True)
        snapshot("compact-large-text")
    finally:
        shell("wm","size","reset")
        shell("wm","density","reset")
        if original=="null":shell("settings","delete","system","font_scale")
        else:shell("settings","put","system","font_scale",original)
    print("Country filter, independent mode, Connect and persistence passed")


if __name__=="__main__":
    key="show_ime_with_hard_keyboard"
    initial=shell("settings","get","secure",key)
    try:
        shell("settings","put","secure",key,"1")
        main()
    finally:
        if initial=="null":
            shell("settings","delete","secure",key)
        else:
            shell("settings","put","secure",key,initial)
