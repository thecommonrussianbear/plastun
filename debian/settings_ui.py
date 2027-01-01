"""Shared, nonblocking settings page for Debian, AppImage and Windows."""
import curses
from functools import lru_cache
import http.client
import socket
import ssl
import textwrap
import time
import json
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import resources
import plastun_logs
from resources import PROBE_COUNT, PROBE_MINUTES
from shared_policy import EXIT_COUNTRY_NAMES

TABS = ("СЕТЬ", "РЕСУРСЫ", "ЖУРНАЛ", "НАСТРОЙКИ", "ОБНОВЛЕНИЯ")
RESOURCE_FILES = resources.RESOURCE_FILES
APP_VERSION = "0.1.0-dev"


@lru_cache(maxsize=2)
def wrap_updates(lines, width):
    # Keep every detail available even in a small terminal, while avoiding
    # wrapping the same history again on every screen redraw.
    wrapper = textwrap.TextWrapper(width=max(10, width - 4), subsequent_indent="  ")
    return tuple(part for line in lines for part in wrapper.wrap(line))


def update_records(folder, resource_dir):
    return [*plastun_logs.recent(resource_dir / "updates.log"),
            *plastun_logs.recent(folder / "updates.log")]


def check_records(folder):
    return list(plastun_logs.recent(folder / "vpn-checks.log"))


def filter_checks(lines, query="", *, share=False):
    # Match locally before removing the endpoint, including any resolved IP.
    term = query.strip().casefold()
    matches = [line for line in lines if term in line.casefold()] if term else lines
    if share:
        return [line.partition(" | сервер=")[0] for line in matches[-50:]]
    return matches


SETTING_GROUPS = {
    "Система": {
        "mode": "Режим системы",
    },
    "Выход": {
        "fixed_exit": "Выход Tor",
        "exit_country": "Страна",
        PROBE_MINUTES: "Интервал авто, мин",
    },
    "Мосты": {
        "bridges": "Личные мосты",
        "custom_only": "Только свои мосты",
        "obfuscated_only": "Только маскируемые",
        "adaptive_bridges": "Автоподбор мостов",
        "anti_dpi": "Анти-DPI",
        "whitelist": "Белые списки / VLESS",
    },
    "Защита": {
        "strict_privacy": "Строгая приватность",
        "allow_direct_resource_bootstrap": "Загрузка без Tor",
    },
    "Маршруты": {
        "strict_udp": "Блокировать UDP",
        "allow_lan": "Локальная сеть",
        "direct_domains": "Прямые домены",
        "applications": "Приложения TUN",
    },
    "Ресурсы": {
        "mirrors": "Зеркала ресурсов",
        "automatic_updates":"Проверять обновления",
    },
}
ROWS = {key:label for group in SETTING_GROUPS.values() for key,label in group.items()}
ROW_GROUP = {key:name for name,fields in SETTING_GROUPS.items() for key in fields}
TOGGLES = set(ROWS) & resources.DEFAULTS.keys()
ACTIONS = {"tor": "Tor", "direct": "Напрямую", "block": "Блок"}
ENTER = (10, 13, curses.KEY_ENTER)
HOTKEYS = {"i": PROBE_MINUTES, "b": "bridges", "o": "obfuscated_only"}
HINTS = {
    PROBE_MINUTES: "1–1440 мин · только авторежим",
    "exit_country": "Код страны, напр. DE · пусто = авто",
    "fixed_exit": "Авто может менять IP при улучшении",
    "allow_direct_resource_bootstrap": "Разрешить загрузку ресурсов до Tor",
    "strict_privacy": "Строгий режим требует TUN",
    "applications": "Полный путь · пробел меняет маршрут",
    "bridges": "Один мост на строку",
    "direct_domains": "Домен без https:// и пути",
    "mirrors": "Пустой список вернёт встроенные URL",
}


def prune_personal(path,folder):
    import hashlib
    marker=folder/"removed-personal.json"
    if not marker.is_file():return
    evidence=marker.read_bytes()
    gone=json.loads(evidence)
    current=read_values(path)
    links=current["proxy_links"]
    kept=[uri for uri in links if uri.startswith("sub+") or
          gone.get(hashlib.sha256(uri.partition("#")[0].strip().encode()).hexdigest()) is not True]
    if links!=kept:write_value(path,"proxy_links",links,kept)
    if marker.read_bytes()==evidence:marker.unlink()


def read_values(path):
    values = resources.settings(path)
    bridges = path.with_name("bridges.txt")
    values["bridges"] = bridges.read_text(encoding="utf-8").splitlines() if bridges.exists() else []
    values.setdefault("applications", {})
    values.setdefault("mirrors", {})
    return values


def write_value(path, key, previous, value):
    write_values(path, {key:previous}, {key:value})


def write_values(path, previous, changes):
    if not changes:return
    if any((key not in ROWS and key not in resources.PROFILE_KEYS) or key in ("mode", PROBE_COUNT, PROBE_MINUTES)
           for key in changes) or ("bridges" in changes and len(changes)!=1):
        raise ValueError("Недопустимое поле")
    target = path.with_name("bridges.txt") if "bridges" in changes else path
    original = target.read_bytes() if target.exists() else None
    if "bridges" in changes:
        current = {"bridges": (original or b"").decode("utf-8").splitlines()}
    else:
        raw = json.loads(original.decode("utf-8")) if original is not None else {}
        current = resources.validate_settings(raw.copy() if isinstance(raw, dict) else raw)
        current.setdefault("applications", {})
        current.setdefault("mirrors", {})
    if any(current[key]!=previous[key] for key in changes):
        raise ValueError("Поле изменилось. Откройте настройки заново")
    if "bridges" in changes:
        value = changes["bridges"]
        if not isinstance(value, list) or not all(isinstance(line, str) and
                not any(c in line for c in "\r\n\0") for line in value):
            raise ValueError("Некорректные строки мостов")
        content = "".join(line + "\n" for line in value).encode()
    else:
        # Migrate the previous settings before applying new pins. Keep implicit defaults implicit.
        # Legacy links are ignored on migration, but never report a new unsupported entry as saved.
        normalized = resources.validate_settings({**current, **changes})
        if any(normalized[k]!=changes[k] for k in ("proxy_links","imported_links") if k in changes):
            raise ValueError("Поддерживаются только VLESS и Hysteria2")
        data = {key: normalized.get(key, val) for key, val in {**raw, **changes}.items()}
        content = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    if (target.read_bytes() if target.exists() else None) != original:
        raise ValueError("Файл изменился. Повторите ввод")
    resources.save(target, content)


def system_settings(screen, request):
    # Only the installed helper may touch the two system files. Never pass secrets in argv.
    curses.def_prog_mode()
    curses.endwin()
    try:
        result = subprocess.run(["/usr/bin/sudo", "/usr/bin/python3",
                                 "/usr/lib/plastun/settings_ui.py", "--system"],
                                input=json.dumps(request), text=True, stdout=subprocess.PIPE, check=True)
        return json.loads(result.stdout)
    finally:
        curses.reset_prog_mode()
        screen.clearok(True)
        screen.refresh()


def keypress(screen):
    try:
        key = screen.get_wch()
    except curses.error:
        return -1
    return ord(key) if isinstance(key, str) else key


def enable_mouse():
    try:
        curses.mousemask(curses.BUTTON1_CLICKED | curses.BUTTON1_DOUBLE_CLICKED)
    except (AttributeError, curses.error):
        pass


class SettingsPage:
    def __init__(self, path, mode, save_probe, system=None):
        self.path, self.mode = path, mode
        self.save_probe, self.system = save_probe, system
        self.values = {}
        self.locked = bool(system)
        self.index = self.top = 0
        self.section = self.resource = None
        self.text = None
        self.message = ""
        self.targets = {}
        self.load()

    def shortcut(self, name):
        self.section = self.resource = self.text = None
        self.index = list(ROWS).index(name)
        self.feed(10)

    def load(self, unlock=False):
        try:
            if self.system and not unlock:
                self.index = list(ROWS).index("fixed_exit")
                self.message = "Enter · открыть настройки VPN (sudo)"
                return
            self.values = self.system([]) if self.system else read_values(self.path)
            self.locked = False
            self.message = ""
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            self.message = str(error)

    def rows(self):
        if not self.section:
            return list(ROWS)
        if self.section == "mirrors" and not self.resource:
            return [r.name for r in resources.RESOURCES] + [None]
        return list(range(len(self.items()))) + ["add", None]

    def items(self):
        value = self.values[self.section]
        if self.resource:
            value = value.get(self.resource, [])
        return list(value)

    def describe(self, key, width):
        if self.section:
            if key is None:
                return "‹ Назад"
            if self.section == "mirrors" and not self.resource:
                n = len(self.values["mirrors"].get(key, []))
                return f"{key}  ·  {n or 'встроенные'}  ›"
            if key == "add":
                return "+ Добавить"
            item = self.items()[key]
            prefix = ACTIONS[self.values["applications"][item]] if self.section == "applications" else str(key + 1)
            return f"{prefix}  {item}"
        value = self.values.get(key)
        if key == "mode":
            label = "TUN" if self.mode == "vpn" else "Системный прокси"
        elif value is None:
            label = "sudo" if self.locked else "—"
        elif key == "fixed_exit":
            label = "Фиксированный" if value else "Авто"
        elif key in TOGGLES:
            label = "● Да" if value else "○ Нет"
        elif key == "exit_country":
            label = (value.upper() + " " + EXIT_COUNTRY_NAMES.get(value.upper(), "")) if value else "Авто"
        elif key in (PROBE_COUNT, PROBE_MINUTES):
            label = str(value)
        else:
            label = f"{len(value)}  ›"
        available = width - 32
        if len(label) > available:
            if key == "fixed_exit":
                label = "Фикс."
            elif key == "mode":
                label = "Прокси"
            elif key == "exit_country":
                label = value.upper() or "Авто"
        return f"{ROWS[key]:<21} [ {label} ]"

    def draw(self, screen, start, end, style, selected):
        _, width = screen.getmaxyx()
        rows = self.rows()
        self.index = min(self.index, len(rows)-1)
        capacity = max(1, end-start-1)
        self.top = max(0, min(max(self.top, self.index-capacity+1), self.index, max(0, len(rows)-capacity)))
        title = self.resource or ROWS.get(self.section, "Настройки")
        self.targets.clear()

        def line(y, text, attr):
            clean = "".join(c if c.isprintable() else " " for c in text)
            try:
                screen.addnstr(y, 2, clean, width-4, attr)
            except curses.error:
                pass

        if not self.section:
            title=ROW_GROUP[rows[self.index]]
        line(start, f"{title}   {self.index+1}/{len(rows)}   ↑↓ Tab", style)
        for pos in range(self.top, min(self.top+capacity, len(rows))):
            y = start + 1 + pos - self.top
            self.targets[y] = pos
            key = rows[pos]
            active = pos == self.index
            if active and self.text is not None:
                name = ROWS[key] if not self.section else "Значение"
                space = max(3, width-len(name)-13-(12 if not self.section and width>=66 else 0))
                offset = max(0, self.cursor-space+1)
                visible = (self.text[:self.cursor] + "▏" + self.text[self.cursor:])[offset:offset+space]
                label = f"{name}  [ {visible:<{space}} ]"
            else:
                label = self.describe(key, width-12 if not self.section and width>=66 else width)
            if not self.section and width>=66:
                group=ROW_GROUP[key] if pos==self.top or ROW_GROUP[key]!=ROW_GROUP[rows[pos-1]] else ""
                label=f"{group:<10}  {label}"
            line(y, ("› " if active else "  ") + label, selected if active else 0)
        key = self.section or rows[self.index]
        hint = HINTS.get(key, "")
        if key == "exit_country" and self.text is not None:
            hint = EXIT_COUNTRY_NAMES.get(self.text.upper(), hint)
        end=min(end,start+len(self.targets)+2)
        line(end, self.message or hint, style)
        if self.text is not None:
            help_text = "Enter сохранить · Esc отменить"
        elif self.section:
            help_text = ("Пробел маршрут · Del удалить · Esc назад" if self.section == "applications"
                         else "Enter правка · Del удалить · Esc назад")
        else:
            help_text = "Enter изменить · M режим"
        line(end+1, help_text, style)

    def save(self, key, value):
        if key in (PROBE_COUNT, PROBE_MINUTES):
            resources.validate_probe_option(key, value)
            self.message = self.save_probe(key, value) or "Применено"
        else:
            if key == "exit_country":
                value = resources.normalize_exit_country(value)
            if key == "direct_domains":
                value = resources.normalize_direct_domains(value)
            args = [key, self.values[key], value]
            if self.system:
                self.system(args)
            else:
                write_value(self.path, *args)
            self.message = "Сохранено · применится при загрузке" if key == "mirrors" else "Сохранено · переподключитесь"
        self.values[key] = value

    def change_item(self, key, text):
        items = self.items()
        new = key == "add"
        if text is not None:
            if not text:
                raise ValueError("Пустая строка")
            if self.section == "bridges" and not resources.bridge_lines(text):
                raise ValueError("Проверьте адрес и порт моста")
            if self.section == "applications":
                if not Path(text).is_absolute():
                    raise ValueError("Введите полный путь программы")
                if text in items and (new or items[key] != text):
                    raise ValueError("Программа уже в списке")
        if self.section == "applications":
            apps = self.values[self.section].copy()
            mode = "tor" if new else apps.pop(items[key])
            if text is not None:
                apps[text] = mode
            self.save(self.section, apps)
            if text is not None:
                self.index = list(apps).index(text)
            return
        if text is None:
            items.pop(key)
        elif new:
            items.append(text)
        else:
            items[key] = text
        if self.resource:
            mirrors = self.values["mirrors"].copy()
            if items:
                mirrors[self.resource] = items
            else:
                mirrors.pop(self.resource, None)
            self.save("mirrors", mirrors)
        else:
            self.save(self.section, items)

    def edit(self, key, value):
        if key == 27:
            self.text = None
            self.message = ""
        elif key in ENTER:
            if self.section:
                self.change_item(value, self.text.strip())
            elif value == "exit_country":
                self.save(value, self.text.strip())
            else:
                self.save(value, int(self.text) if self.text else 0)
            self.text = None
        elif key == curses.KEY_LEFT:
            self.cursor = max(0, self.cursor-1)
        elif key == curses.KEY_RIGHT:
            self.cursor = min(len(self.text), self.cursor+1)
        elif key == curses.KEY_HOME:
            self.cursor = 0
        elif key == curses.KEY_END:
            self.cursor = len(self.text)
        elif key in (8, 127, curses.KEY_BACKSPACE, curses.KEY_DC, 21):
            if self.replace or key == 21:
                self.text, self.cursor = "", 0
            elif key == curses.KEY_DC:
                self.text = self.text[:self.cursor] + self.text[self.cursor+1:]
            elif self.cursor:
                self.text = self.text[:self.cursor-1] + self.text[self.cursor:]
                self.cursor -= 1
        elif 32 <= key <= 0x10ffff and (key < 256 or key > getattr(curses, "KEY_MAX", 511)) and chr(key).isprintable():
            if value in (PROBE_COUNT, PROBE_MINUTES) and not chr(key).isascii():
                return
            if value in (PROBE_COUNT, PROBE_MINUTES) and not chr(key).isdigit():
                return
            if self.replace:
                self.text, self.cursor = "", 0
            self.text = self.text[:self.cursor] + chr(key) + self.text[self.cursor:]
            self.cursor += 1
            self.message = ""
        else:
            return
        self.replace = False

    def feed(self, key):
        try:
            return self.handle(key)
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            self.message = str(exc)
            if self.text is not None:
                self.replace = True
            return True

    def handle(self, key):
        if key == -1:
            return True
        rows = self.rows()
        self.index = min(self.index, len(rows)-1)
        if self.text is not None:
            self.edit(key, rows[self.index])
            return True
        if key == getattr(curses, "KEY_MOUSE", -99):
            try:
                _, _, y, _, _ = curses.getmouse()
            except curses.error:
                return True
            if y not in self.targets:
                return True
            self.index = self.targets[y]
            key = 10
        if key in (curses.KEY_UP, curses.KEY_DOWN, 9, curses.KEY_BTAB, curses.KEY_NPAGE, curses.KEY_PPAGE):
            step = -1 if key in (curses.KEY_UP, curses.KEY_BTAB, curses.KEY_PPAGE) else 1
            if key in (curses.KEY_NPAGE, curses.KEY_PPAGE):
                step *= max(1, len(self.targets))
            self.index = (self.index + step) % len(rows)
            self.message = ""
            return True
        if not self.section and key in map(ord, "iIoObB"):
            self.index = rows.index(HOTKEYS[chr(key).lower()])
            key = 10
        value = rows[self.index]
        if self.section and (key == 27 or value is None and key in (*ENTER, 32)):
            if self.resource:
                self.index = [r.name for r in resources.RESOURCES].index(self.resource)
                self.resource = None
            else:
                self.index = list(ROWS).index(self.section)
                self.section = None
            self.message = ""
            return True
        if self.section and isinstance(value, int) and key == curses.KEY_DC:
            if self.message == "Del ещё раз для удаления":
                self.change_item(value, None)
            else:
                self.message = "Del ещё раз для удаления"
            return True
        if self.section == "applications" and isinstance(value, int) and key == 32:
            apps = self.values["applications"].copy()
            path = self.items()[value]
            modes = list(ACTIONS)
            apps[path] = modes[(modes.index(apps[path])+1) % len(modes)]
            self.save("applications", apps)
            return True
        if key not in (*ENTER, 32):
            return False
        if not self.section and value == "mode":
            return "mode"
        if self.locked and value not in (PROBE_MINUTES, PROBE_COUNT):
            self.load(True)
            if self.locked:
                return True
            if value in TOGGLES:
                self.message = "Настройки VPN открыты"
                return True
        self.message = ""
        if not self.section and not self.values and not self.locked:
            self.load()
            return True
        if self.section == "mirrors" and not self.resource:
            self.resource = value
            self.index = 0
        elif self.section or value in (PROBE_COUNT, PROBE_MINUTES, "exit_country"):
            if self.section:
                self.text = "" if value == "add" else self.items()[value]
            else:
                self.text = str(self.values.get(value, ""))
            self.cursor = len(self.text)
            self.replace = True
        elif value in TOGGLES:
            self.save(value, not self.values[value])
        else:
            self.section = value
            self.index = 0
        return True


def notify_import(folder,policy,*,system=False):
    if not resources.uses_vpn(policy) or policy["profile_mode"]=="manual" or policy["strategy"]=="private":
        return
    content=json.dumps(policy["imported_links"],ensure_ascii=False).encode()
    if not system:
        resources.save(folder/"import-next.json",content)
        return
    # Service runs as a dynamic user, while the settings helper runs as root.
    # Publish only within the opened directory and never follow a replacement link.
    import os,secrets
    directory=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        owner=os.fstat(directory)
        name=".import-"+secrets.token_hex(16)
        fd=os.open(name,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(content)
                stream.flush()
                os.fchown(stream.fileno(),owner.st_uid,owner.st_gid)
            os.replace(name,"import-next.json",src_dir_fd=directory,dst_dir_fd=directory)
        finally:
            try:os.unlink(name,dir_fd=directory)
            except FileNotFoundError:pass
    finally:
        os.close(directory)


def tor_progress(folder):
    try:
        state=json.loads((folder/"tor-pass.json").read_text(encoding="utf-8"))
        return f" · выходы Tor {int(state['checked'])}/{int(state['total'])}"
    except (OSError,ValueError,TypeError,KeyError):
        return ""


def merge_tor(stats,folder):
    import time
    path=folder/"tor-countries.json"
    try:
        if not 0<=time.time()-path.stat().st_mtime<1800:return stats
        for code,ms in json.loads(path.read_text(encoding="utf-8")).items():
            if code in EXIT_COUNTRY_NAMES and type(ms)==int and ms>0:
                stats.setdefault(code,{}).setdefault("tor",ms)
    except (OSError,ValueError,AttributeError):pass
    return stats


def read_report(folder):
    try:
        data=json.loads((folder/"routes.json").read_text(encoding="utf-8"))
        if not isinstance(data,dict):return {}
        if not isinstance(data.get("Sources"),dict):data["Sources"]={}
        rows=data.get("Servers")
        keys=("ID","Country","Protocol","IP")
        data["Servers"]=[row for row in rows if isinstance(row,dict)
                         and all(isinstance(row.get(k),str) for k in keys)
                         and row["ID"] and row["Protocol"].lower() in PROTOCOLS
                         and type(row.get("MS")) is int] if isinstance(rows,list) else []
        return data
    except (ValueError,OSError):
        return {}


if __name__ == "__main__":
    if sys.argv[1:] != ["--system"]:
        raise SystemExit(2)
    try:
        request = json.load(sys.stdin)
        config = Path("/etc/plastun/sources.json")
        running=Path("/run/plastun").exists()
        folder=Path("/var/lib/plastun/profiles")
        def start_preview(policy,restart=False):
            if running:return
            eligible=(resources.uses_vpn(policy) and policy.get("preview_enabled",True)) or resources.tor_preview_allowed(policy)
            action=("restart" if restart else "reload-or-restart") if eligible else "stop"
            subprocess.run(["/usr/bin/systemctl","--no-block",action,"plastun-preview.service"],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        if request == ["updates"]:
            rows=update_records(folder, folder.parent / "resources")
            print(json.dumps(sorted(rows, key=lambda row: row[0])[-2000:]))
        elif request == ["vpn-checks"]:
            if resources.settings(config)["strict_privacy"]:
                raise ValueError("Проверки VPN скрыты в строгом режиме")
            print(json.dumps(check_records(folder)[-2000:]))
        elif request==["preview"]:
            values=read_values(config)
            start_preview(values)
            print(json.dumps({k:values[k] for k in ("profile_mode","strict_privacy","automatic_updates","exit_country")}))
        elif request==["refresh"]:
            if not folder.is_dir() or not resources.uses_vpn(read_values(config)):
                raise ValueError("Выберите VPN")
            # Never follow a service-provided link from a privileged process.
            import os
            fd=os.open(folder,os.O_NOFOLLOW|os.O_DIRECTORY|os.O_RDONLY)
            try:
                try:os.close(os.open("refresh",os.O_EXCL|os.O_CREAT|os.O_WRONLY,0o600,dir_fd=fd))
                except FileExistsError:pass
            finally:os.close(fd)
            print("true")
        elif request == []:
            values=read_values(config)
            start_preview(values)
            if not values["strict_privacy"]:
                values["_routes.json"]=read_report(folder)
                try:values["_countries.json"]=json.loads((folder/"countries.json").read_text(encoding="utf-8"))
                except (OSError,ValueError):pass
                values["_progress"]=tor_progress(folder)
                values["_countries.json"]=merge_tor(values.get("_countries.json",{}),folder)
            print(json.dumps(values))
        elif request==["export"]:
            import base64
            archive=resources.public_archive(folder,read_values(config))
            print(json.dumps(base64.b64encode(archive.read_bytes()).decode()))
        elif isinstance(request, list) and len(request) == 3:
            write_value(config, *request)
            if running and request[0]=="imported_links" and folder.is_dir():notify_import(folder,read_values(config),system=True)
            if request[0] in resources.PROFILE_KEYS or request[0] in ("strict_privacy","exit_country"):
                start_preview(read_values(config),True)
            print("true")
        else:
            raise SystemExit(2)
    except (ValueError, OSError, TypeError) as error:
        raise SystemExit(str(error)) from None


def version_parts(value,*,release=False):
    import re
    part=r"(0|[1-9][0-9]{0,8})"
    number=r"\.".join([part]*3)
    pattern="v"+number if release else number+r"([-~](?:dev|reality\.(?:0|[1-9][0-9]{0,8})))?"
    match=re.fullmatch(pattern,value) if isinstance(value,str) else None
    if not match:raise ValueError("Неверный номер версии")
    return tuple(int(match[i]) for i in (1,2,3))+(int(release or not match[4]),)


def release_failure(error, details):
    if isinstance(error, TimeoutError):
        return "таймаут"
    if isinstance(error, socket.gaierror):
        return "ошибка DNS"
    if isinstance(error, ssl.SSLError):
        return "ошибка TLS"
    if isinstance(error, (OSError, http.client.HTTPException)):
        return "сбой соединения"
    if isinstance(error, ValueError):
        return details.get("failure", "некорректные данные")
    return "ошибка проверки"


def check_release(folder, *, manual=True):
    log = folder / "app-updates.log"
    started = time.monotonic()
    reason = "вручную" if manual else "автоматически"
    details = {}
    def finish(message):
        status = f" · HTTP {details['status']}" if "status" in details else ""
        size = f" · {details['size']} Б" if "size" in details else ""
        plastun_logs.event(log, f"Plastun · {message} · {reason}{status}{size} · {plastun_logs.elapsed(started)}")
    try:
        version_parts(APP_VERSION)
        plastun_logs.event(log)
        plastun_logs.event(log, f"Plastun · начало проверки · {reason} · установлена {APP_VERSION}")
        url = latest(details=details)
        if url:
            tag = url.rsplit("/", 1)[-1]
            version_parts(tag, release=True)
            message = "доступна " + tag
        else:
            message = "установлена актуальная версия"
            if "tag" in details:
                message += " · последняя " + details["tag"]
    except Exception as error:
        finish("не удалось проверить обновление · " + release_failure(error, details))
        raise
    finish(message)
    return url


def latest(*, details=None):
    details = {} if details is None else details
    repo = "thecommonrussianbear/plastun"
    conn = http.client.HTTPSConnection("api.github.com", timeout=8)
    try:
        conn.request("GET", "/repos/"+repo+"/releases/latest",headers={"User-Agent":"Plastun"})
        response=conn.getresponse()
        if type(response.status) is int and 100 <= response.status <= 599:
            details["status"] = response.status
        if response.status!=200:
            details["failure"] = "отказ HTTP"
            raise ValueError("HTTP "+str(response.status))
        raw=response.read(1048577)
        details["size"] = len(raw)
        if len(raw)>1048576:
            details["failure"] = "ответ слишком большой"
            raise ValueError("Ответ слишком большой")
        details["failure"] = "неверный формат JSON"
        info=json.loads(raw)
        details["failure"] = "неверное описание релиза"
        if not isinstance(info,dict) or info.get("draft") is not False or info.get("prerelease") is not False:
            raise ValueError("Неверный релиз")
        tag=info.get("tag_name")
        details["failure"] = "некорректная версия релиза"
        newer=version_parts(tag,release=True)>version_parts(APP_VERSION)
        details["tag"] = tag
        return "https://github.com/"+repo+"/releases/tag/"+tag if newer else ""
    finally:
        conn.close()


def route_summary(policy):
    if resources.standalone(policy):
        return "Anti-DPI · сайты видят ваш IP"
    if policy.get("strict_privacy"):
        return "Строгий режим · Tor · блок UDP и LAN"
    return "Россия → напрямую · Остальной TCP → маршрут"


def tun_counters():
    """TUN receives downloads from userspace and transmits uploads to it."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        class Interface(ctypes.Structure):
            # MIB_IFROW from ipmib.h
            _fields_ = [("name", wintypes.WCHAR*256), ("index", wintypes.DWORD),
                        ("parameters", wintypes.DWORD*4), ("address", ctypes.c_byte*8),
                        ("states", wintypes.DWORD*3), ("rx", wintypes.DWORD),
                        ("incoming", wintypes.DWORD*5), ("tx", wintypes.DWORD),
                        ("outgoing", wintypes.DWORD*7), ("description", ctypes.c_byte*256)]
        row=Interface()
        row.index=socket.if_nametoindex("plastun0")
        if ctypes.windll.iphlpapi.GetIfEntry(ctypes.byref(row)):
            raise OSError("TUN недоступен")
        return row.rx,row.tx
    base=Path("/sys/class/net/plastun0/statistics")
    return int((base/"rx_bytes").read_text()),int((base/"tx_bytes").read_text())


class NetworkMeter:
    def __init__(self):
        self.started=self.last=self.previous=self.mode=None
        self.samples=[]

    def tick(self,mode,ready):
        if not ready or mode!=self.mode:
            self.started=self.last=self.previous=None
            self.samples.clear()
            self.mode=mode
        if not ready:return
        now=time.monotonic()
        if self.started is None:self.started=now
        if mode!="vpn" or (self.last is not None and now-self.last<1):return
        try:
            pair=tun_counters()
        except (OSError,ValueError):
            pair=None
        if pair is None or self.previous is None or any(a<b for a,b in zip(pair,self.previous)):
            self.samples.clear()
        else:
            self.samples.append(tuple((a-b)/(now-self.last) for a,b in zip(pair,self.previous)))
            del self.samples[:-48]
        self.previous,self.last=pair,now

    def lines(self,width):
        if not self.samples:return []
        peak=max(1,max(max(pair) for pair in self.samples))
        rows=[]
        for index,arrow in enumerate(("↓","↑")):
            value=self.samples[-1][index]
            unit="Б/с"
            for suffix in ("КБ/с","МБ/с","ГБ/с"):
                if value<1024:break
                value/=1024
                unit=suffix
            graph="".join(" ▁▂▃▄▅▆▇█"[min(8,1+int(pair[index]*7/peak)) if pair[index] else 0]
                          for pair in self.samples[-max(1,width-18):])
            rows.append(f"{arrow} {value:6.1f} {unit:<5}  {graph}")
        return rows


def network_panel(put,top,width,policy,mode,state,ready,line,meter,accent,muted,ok,compact=False):
    """Shared VPN and Anti-DPI page. Never infer connectivity from process uptime."""
    dpi=resources.standalone(policy)
    label="Anti-DPI" if dpi else "VPN"
    target=policy.get("exit_country","").upper() or "Авто"
    if ready:
        state="Ограничено" if line.startswith("Ограниченное соединение") else "Подключено"
    elif line.startswith("Восстановление"):state="Восстановление"
    title=("●  " if ready else "○  ")+state
    put(top,2,title,ok if ready and state=="Подключено" else accent)
    if ready and meter.started is not None and width>=55:
        elapsed=int(time.monotonic()-meter.started)
        timer=f"Наблюдение  {elapsed//3600:02}:{elapsed//60%60:02}:{elapsed%60:02}"
        put(top,width-len(timer)-3,timer,muted)
    main,_,extra=line.partition(" | IP ")
    main=main.removeprefix("Ограниченное соединение · ").split(" · Проверено")[0]
    if not dpi and not main:main="Выберите страну или оставьте автовыбор" if target=="Авто" else "Страна выхода  "+target
    put(top+1,2,resources.ANTI_STATUS if dpi else main,accent)
    ip=extra.split(" · ")[0]
    if ip:put(top+2,2,"IP  "+ip,muted)
    elif not dpi:put(top+2,2,route_summary(policy),muted)
    if not compact:
        for i,row in enumerate(meter.lines(width-5)):put(top+3+i,2,row,ok if i==0 else accent)
    transport="TUN  plastun0" if mode=="vpn" else "SOCKS5 / HTTP  127.0.0.1:12334"
    setting=label+("" if dpi else "  ·  Страна "+target)
    put(top+(3 if compact else 5),2,setting+"     "+transport if len(setting)+len(transport)+10<=width else transport,muted)


def network_keys(active,width,dpi=False):
    action="Отключить" if active else "Подключить"
    if dpi:
        return f"Enter {action} · P Тип подключения · ? Помощь" if width>=52 else "Enter  P  ?"
    for text in (f"[Enter] {action}  [N] Сменить сервер  [C] Страна  [P] Тип подключения  [S] Рейтинг  [?] Помощь",
                 f"Enter {action} · N Сменить · C Страна · P Тип · S Рейтинг · ? Помощь",
                 f"Enter {action}  C Страна  P Тип  ?"):
        if len(text)<=width:return text
    return "Enter  C  P  ?"


def country_colors():
    try:
        if curses.has_colors() and curses.COLORS>=256 and curses.COLOR_PAIRS>8:
            for pair,fg,bg in ((6,255,234),(7,255,236),(8,231,24)):
                curses.init_pair(pair,fg,bg)
            return tuple(curses.color_pair(i) for i in (6,7,8))
    except curses.error:
        pass
    return (0,0,curses.A_REVERSE)


def detail_page(screen,items,visible,pos,count,width,colors):
    pages=[0]
    used=0
    for n,i in enumerate(visible):
        height=min(count,items[i].count("\n")+1)
        if used+height>count:
            pages.append(n)
            used=0
        used+=height
    page=max(k for k,start in enumerate(pages) if start<=pos)
    start=pages[page]
    end=pages[page+1] if page+1<len(pages) else len(visible)
    y=1
    for n in range(start,end):
        base=colors[2 if n==pos else n%2]
        for j,line in enumerate(items[visible[n]].splitlines()[:count]):
            marker="> " if n==pos and j==0 else "  "
            text=marker+("   " if j else "")+line
            screen.addnstr(y,0,text.ljust(width),width,base|(curses.A_DIM if j else curses.A_BOLD))
            y+=1
    return pages[page-1],pages[(page+1)%len(pages)],y


def choose(screen,title,items,refresh=None,*,initial=0,search=False):
    if not items:
        return None
    screen.timeout(500 if refresh else -1)
    detailed=search or any("\n" in item for item in items)
    colors=country_colors() if detailed else None
    pos=initial if 0<=initial<len(items) else 0
    query=""
    selected=None
    try:
        while True:
            h,w=screen.getmaxyx()
            count=max(1,h-2)
            screen.erase()
            if h<2 or w<2:
                if screen.getch()==27:return None
                continue
            visible=[i for i,label in enumerate(items) if not query or query.casefold() in label.partition("\n")[0].casefold()]
            if selected:
                pos=next((n for n,i in enumerate(visible) if items[i].split()[0]==selected),0)
                selected=None
            header="Поиск · "+query if query else title
            number=f"{pos+1 if visible else 0}/{len(visible)}"
            width=max(1,w-1)
            left=max(0,width-len(number)-1)
            screen.addnstr(0,0,header[:left].ljust(left)+" "+number,width,curses.A_BOLD)
            if detailed:
                prev_page,next_page,bottom=detail_page(screen,items,visible,pos,count,max(1,w-1),colors)
            else:
                start=pos//count*count
                for n,i in enumerate(visible[start:start+count]):
                    screen.addnstr(n+1,0,items[i],max(1,w-1),curses.A_REVERSE if start+n==pos else 0)
            if not visible:screen.addnstr(1,0,"Нет совпадений",width)
            if h>=3:
                if not detailed:bottom=1+min(count,len(visible)-start)
                help_text="↑↓ Выбор · Enter · Esc"
                if search:help_text+=" · Поиск по стране или коду"
                elif len(visible)>count:help_text+=" · PgUp/PgDn"
                screen.addnstr(max(2,bottom),0,help_text,width,curses.A_DIM)
            try:key=screen.get_wch() if search else screen.getch()
            except curses.error:key=-1
            if isinstance(key,str):key=ord(key)
            if key==-1 and refresh:
                selected=items[visible[pos]].split()[0] if visible else None
                title,items=refresh()
                if not items:return None
                continue
            if key==27 or not search and key==ord("q"):return None
            if search and key in (8,127,curses.KEY_BACKSPACE):
                query=query[:-1]
                pos=0
                continue
            if search and (32<=key<127 or 0x400<=key<=0x4ff):
                query=(query+chr(key))[:80]
                pos=0
                continue
            if not visible:continue
            if key in (10,13,curses.KEY_ENTER):return visible[pos]
            if key in (curses.KEY_HOME,curses.KEY_END):
                pos=0 if key==curses.KEY_HOME else len(visible)-1
                continue
            if detailed and key in (curses.KEY_NPAGE,curses.KEY_PPAGE):
                pos=next_page if key==curses.KEY_NPAGE else prev_page
                continue
            pos=(pos+{curses.KEY_UP:-1,curses.KEY_DOWN:1,curses.KEY_NPAGE:count,curses.KEY_PPAGE:-count}.get(key,0))%len(visible)
    finally:
        screen.timeout(200)


PROTOCOLS = resources.VPN_PROTOCOLS | {"tor"}

def measured(stats,country=""):
    if not isinstance(stats,dict):return
    for code,values in stats.items():
        if code not in EXIT_COUNTRY_NAMES or (country and code!=country.upper()):continue
        if not isinstance(values,dict):continue
        for key,ms in values.items():
            if isinstance(key,str) and key.lower().removeprefix("_manual:") in PROTOCOLS and type(ms) is int and ms>0:
                yield code,key.lower(),ms

def accepts(mode,p):
    if (mode=="manual")!=p.startswith("_manual:"):return False
    p=p.removeprefix("_manual:")
    if mode=="mixed":return p in PROTOCOLS
    if mode in ("auto","manual"):return p in resources.VPN_PROTOCOLS
    return p in PROTOCOLS and p==mode

def mode_choices(stats,country):
    found={p for _,p,_ in measured(stats,country)}
    return [(key,label) for key,label in resources.MODE_LABELS.items()
            if any(accepts(key,p) for p in found)]

def connection_types(stats,country):
    keys=["tor","antidpi"]
    if not country:
        keys.append("auto")
    else:
        found=dict(mode_choices(stats,country))
        if "auto" in found:keys.append("auto")
        elif "manual" in found:keys.append("manual")
    return [(key,resources.type_label(key)) for key in keys]

def protocols(stats,country):
    choices=dict(mode_choices(stats,country))
    return ([("auto","По скорости")] if not country or "auto" in choices else [])+[
        (key,label) for key,label in choices.items() if key not in ("auto","tor")]

def countries(stats,mode,*,multiline=False):
    groups={code:[] for code in EXIT_COUNTRY_NAMES} if mode=="tor" else {}
    for code,p,ms in measured(stats):
        if not accepts(mode,p):continue
        speed=stats[code].get("_speed:"+p,0)
        speed=speed if type(speed) is int and speed>0 else 0
        groups.setdefault(code,[]).append((-speed,ms,p.removeprefix("_manual:").upper()))
    result=[]
    for code,pairs in groups.items():
        pairs.sort()
        speed,delay,_=pairs[0] if pairs else (0,float("inf"),"")
        separator="\n" if multiline else " · "
        def measurement(pair):
            neg_speed,ms,protocol=pair
            rate=f"{-neg_speed/1000:.2f} Мбит/с".replace(".",",") if neg_speed else ""
            label=f"{protocol} {ms} мс"
            if not rate:return label
            return label+" · "+rate if multiline else rate+" · "+label
        detail=separator.join(map(measurement,pairs)) or "Нет подтверждённого выхода"
        title=code+" "+EXIT_COUNTRY_NAMES[code]
        result.append((speed,delay,code.lower(),title+("\n" if multiline else " ")+detail))
    return [("","Авто")]+[(key,label) for _,_,key,label in sorted(result)]


def input_line(screen,hidden=False):
    """Read a URI or Unicode path without the curses getstr size limit."""
    chars=[]
    screen.timeout(-1)
    try:
        while True:
            width=max(1,screen.getmaxyx()[1]-2)
            if screen.getmaxyx()[0]>3:
                screen.addnstr(3,0,"Enter подтвердить · Esc отменить",width,curses.A_DIM)
            screen.move(1,0)
            screen.clrtoeol()
            text=("•"*min(width,len(chars)) if hidden else "".join(chars[-width:]))
            screen.addnstr(1,0,text,width)
            key=screen.get_wch()
            if key in ("\n","\r",curses.KEY_ENTER):return "".join(chars).strip()
            if key=="\x1b":return ""
            if key in ("\x7f","\b",curses.KEY_BACKSPACE):
                if chars:chars.pop()
            elif isinstance(key,str) and key.isprintable():
                if len(chars)>=16384:raise ValueError("Слишком длинная строка")
                chars.append(key)
    finally:
        screen.timeout(200)


def change_rule(rules, ident, action):
    if action not in ("pin","favorite","block","reset"):
        raise ValueError("Неизвестное действие")
    kept=[r for r in rules if not r.endswith(":"+ident) and not(action=="pin" and r.startswith("pin:"))]
    if action!="reset":kept.append(action+":"+ident)
    return kept


class Profiles:
    preview=None
    signature=None
    due=0
    checking=False
    url=""
    message=""
    tor_cancel=None
    tor_worker=None
    tor_due=0
    def __init__(self,binary,folder,tor_callback=None,*,portable_data=None):
        self.tor_callback=tor_callback
        self.binary=binary
        self.folder=folder
        self.resource_dir=(portable_data or folder.parent) / "resources"
        self.log_cleanup=plastun_logs.Maintenance(folder,self.resource_dir,
            portable_data / "journal.log" if portable_data else None)
        self.system=False
        self.system_updates=None
        self.system_checks=None
        self.policy={}

    def vpn_checks(self):
        if self.policy.get("strict_privacy"):
            return []
        rows = (self.system_checks or []) if self.system else check_records(self.folder)
        return plastun_logs.display(rows, limit=2000)

    def updates(self):
        rows=list(plastun_logs.recent(self.folder / "app-updates.log"))
        if not self.system:
            rows.extend(update_records(self.folder,self.resource_dir))
        elif self.system_updates is not None:
            rows.extend(self.system_updates)
        else:
            public=resources.read_state(Path("/run/plastun-updates"))
            for key, entry in public.items():
                if key in resources.NAMES and entry.get("attempt"):
                    rows.append((entry["attempt"], resources.update_message(key,entry.get("result")=="ok")))
        return plastun_logs.display(rows, limit=2000)

    def close(self):
        if self.tor_cancel:
            self.tor_cancel.set()
            self.tor_due=0
        if self.preview:
            if self.preview.poll() is None:
                self.preview.terminate()
                try: self.preview.wait(2)
                except subprocess.TimeoutExpired:
                    self.preview.kill()
                    self.preview.wait()
            self.preview=None

    def check(self,manual=False):
        import threading,time
        if self.checking:return
        self.checking=True
        self.due=time.monotonic()+86400
        def task():
            try:
                self.url=check_release(self.folder,manual=manual)
                self.message="Обновление "+self.url.split("/")[-1]+" [F8] Открыть [F9] Позже" if self.url else ""
            except Exception:
                self.message="Не удалось проверить обновления" if manual else ""
            finally:
                if manual and not self.message:self.message="Установлена актуальная версия"
                self.checking=False
        threading.Thread(target=task,daemon=True).start()

    def sync(self,path,active,system=False):
        import time,threading
        if not system:
            self.system_updates=None
            self.system_checks=None
        self.path,self.system,self.active=path,system,active
        if not system:
            try:prune_personal(path,self.folder)
            except (OSError,ValueError,AttributeError):pass
        if self.preview and self.preview.poll() is not None:
            self.close()
            self.retry=time.monotonic()+60
        if getattr(self,"retry",None) and time.monotonic()>=self.retry:
            self.retry=None
            self.signature=None
        sig=(path,active,None if system or not path.exists() else path.stat().st_mtime_ns)
        if sig!=self.signature:
            self.close()
            self.retry=None
            self.policy={} if system else resources.settings(path)
            self.signature=sig
            if system:
                self.next_authorized_check=0
            item=None if active else resources.profile_options(self.policy,self.folder,True)
            if item and self.binary.is_file():
                self.folder.mkdir(parents=True,exist_ok=True)
                (self.folder/"done").unlink(missing_ok=True)
                cfg=resources.preview_config(item)
                child=subprocess.Popen([str(self.binary),"run","-c","stdin"],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
                self.preview=child
                def send():
                    try:
                        with child.stdin as stream:stream.write(json.dumps(cfg).encode())
                    except OSError:pass
                threading.Thread(target=send,daemon=True).start()
        # Tor-only connections have no VPN profile writer. Continue expiring
        # inactive profile history while the user stays connected to Tor.
        vpn_writer = active and (system or resources.uses_vpn(self.policy))
        self.log_cleanup.tick(self.preview is not None or vpn_writer)
        if (not system and not active and self.binary.is_file() and resources.tor_preview_allowed(self.policy)
                and time.monotonic()>=self.tor_due and not (self.tor_worker and self.tor_worker.is_alive())):
            policy=self.policy
            self.tor_due=time.monotonic()+(1500 if policy.get("strategy")=="eco" else 900)
            self.tor_cancel=cancel=threading.Event()
            def probe():
                try:
                    if self.tor_callback:self.tor_callback(policy,self.folder,cancel)
                    else:
                        import runpy
                        runpy.run_path(str(self.binary.parent/"run"))["tor_preview"](policy,self.folder,path.with_name("bridges.txt"),cancel)
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):pass
            self.tor_worker=threading.Thread(target=probe,daemon=True)
            self.tor_worker.start()
        if system and time.monotonic()>=self.next_authorized_check:
            self.next_authorized_check=time.monotonic()+60
            try:
                result=subprocess.run(["/usr/bin/sudo","-n","/usr/bin/python3","/usr/lib/plastun/settings_ui.py","--system"],
                    input='["preview"]',text=True,capture_output=True,timeout=3,check=True)
                self.policy=json.loads(result.stdout)
            except (OSError,ValueError,subprocess.SubprocessError):
                self.policy={}
        if time.monotonic()>=self.due and self.policy.get("automatic_updates") and not self.policy["strict_privacy"]:self.check()

    def handle(self,screen,key):
        if key in (curses.KEY_F8,curses.KEY_F9) and self.url:
            if key==curses.KEY_F8:
                import webbrowser
                webbrowser.open(self.url)
            self.url=self.message=""
            return " "
        k=chr(key).lower() if 0<=key<128 else "-"
        if k=="?":
            choose(screen,"Сеть",[
                "Enter   Подключить или отключить",
                "N       Сменить сервер",
                "C / P   Страна / тип подключения",
                "D       Дополнительно · Протокол VPN",
                "T / S   Стратегия / рейтинг",
                "V       Источники",
                "I / E   Импорт / экспорт ZIP",
                "L / X   Добавить / удалить личный сервер",
                "R / F   Обновить списки / интервал",
                "B       Проверка до подключения",
                "M       Режим системы",
                "F8 / F9 Открыть обновление / отложить",
                "1–5     Разделы · 5 Обновления",
                "5 → K   Проверки VPN",
                "Q       Выход из приложения"])
            return " "
        if k=="r" and not self.system:
            if not resources.uses_vpn(self.policy):return "В этом режиме нет списка прокси"
            self.folder.mkdir(parents=True,exist_ok=True)
            (self.folder/"refresh").touch()
            return "Обновление списков запрошено"
        if k not in "cdptslxiebvfr":return ""
        try:
            if k=="r":
                system_settings(screen,["refresh"])
                return "Обновление списков запрошено"
            val=system_settings(screen,[]) if self.system else read_values(self.path)
            if val.get("strict_privacy") and k in "dpsve":
                return "Строгий режим · только Tor"
            def read(name):
                if val.get("strict_privacy"):return {}
                if self.system:return val.get("_"+name,{})
                if name=="routes.json":return read_report(self.folder)
                try:stats=json.loads((self.folder/name).read_text(encoding="utf-8"))
                except (OSError,ValueError):stats={}
                return merge_tor(stats,self.folder) if name=="countries.json" else stats
            def save(field,new):
                if self.system:system_settings(screen,[field,val[field],new])
                else:
                    write_value(self.path,field,val[field],new)
                    if field=="imported_links" and self.active:notify_import(self.folder,read_values(self.path))
                return "Сохранено · применяется при подключении"
            if k=="f":
                minutes=[5,15,30,60,180,360,720,1440]
                i=choose(screen,"Обновление списков",[f"{x} мин" for x in minutes],initial=minutes.index(val["refresh_minutes"]) if val["refresh_minutes"] in minutes else 0)
                if i is not None:return save("refresh_minutes",minutes[i])
            elif k in "cdpt":
                if k=="c" and resources.standalone(val):return "Anti-DPI использует вашу сеть"
                if k=="d" and val["profile_mode"] in ("tor","antidpi"):return "Сначала выберите VPN"
                field={"d":"profile_mode","c":"exit_country","p":"profile_mode","t":"strategy"}[k]
                def choices():
                    if k=="t":return list(resources.STRATEGY_LABELS.items())
                    stats=read("countries.json")
                    if k=="c":return countries(stats,"tor" if val["strict_privacy"] else val["profile_mode"],multiline=True)
                    return (connection_types if k=="p" else protocols)(stats,val["exit_country"])
                items=choices()
                if not items:return "Нет проверенных маршрутов · выберите страну Авто"
                title={"d":"Дополнительно · Протокол VPN","c":"Страна","p":"Тип подключения","t":"Стратегия"}[k]
                if k=="c" and val["profile_mode"]=="tor" and not val["strict_privacy"]:
                    title+=val.get("_progress","") if self.system else tor_progress(self.folder)
                refresh=None
                if k=="c" and not self.system and not val["strict_privacy"]:
                    def refresh():
                        items[:]=choices()
                        extra=tor_progress(self.folder) if val["profile_mode"]=="tor" else ""
                        return "Страна"+extra,[label for _,label in items]
                current=val[field]
                if k=="p" and current not in ("tor","antidpi"):current="manual" if "manual" in dict(items) else "auto"
                initial=next((n for n,(code,_) in enumerate(items) if code==current),0)
                i=choose(screen,title,[x[1] for x in items],refresh,initial=initial,search=k=="c")
                if i is not None:
                    if k=="p" and val[field] not in ("tor","antidpi"):
                        if items[i][0]=="auto" or items[i][0]==val[field]:return "VPN уже выбран"
                    return save(field,items[i][0])
            elif k=="b":return save("preview_enabled",not val["preview_enabled"])
            elif k=="x":
                if not val["proxy_links"]:return "Нет личных серверов"
                if choose(screen,"Удалить последний личный сервер?",["Нет","Да"])==1:return save("proxy_links",val["proxy_links"][:-1])
            elif k in "lie":
                screen.erase()
                screen.addstr(0,0,"Личная ссылка (скрыта)" if k=="l" else "Импорт ZIP · путь к архиву" if k=="i" else "Экспорт ZIP · путь к новому архиву")
                text=input_line(screen,k=="l")
                if not text:return " "
                if k=="l":return save("proxy_links",list(dict.fromkeys(val["proxy_links"]+[text])))
                path=Path(text).expanduser()
                if k=="i":
                    merged=resources.merge_import(val["imported_links"],path)
                    if merged==val["imported_links"]:return "Все серверы уже в списке"
                    return save("imported_links",merged)
                import base64
                data=base64.b64decode(system_settings(screen,["export"])) if self.system else resources.public_archive(self.folder,val).read_bytes()
                with path.open("xb") as out:out.write(data)
                return "ZIP сохранён"
            else:
                stats=read("routes.json")
                if k=="v":
                    choose(screen,"Источники",[f"{s} · {v}" for s,v in (stats.get("Sources") or {}).items()] or ["Нет результатов проверки"])
                else:
                    rows=stats.get("Servers") or []
                    labels=["Сбросить правила"]
                    for r in rows:
                        title=f"{r['Country'] or 'Без страны'} · {r['Protocol'].upper()} · {r['MS']} мс"
                        speed=r.get("SpeedKbps")
                        if type(speed) is int and speed>0:
                            title+=f"\n{speed} кбит/с"
                            if type(r.get("Stability")) is int:
                                title+=f" · {r['Stability']}%"
                        labels.append(title+"\n"+r["IP"])
                    i=choose(screen,"Рейтинг",labels,initial=1 if rows else 0)
                    if i==0 and choose(screen,"Сбросить все правила серверов?",["Нет","Да"])==1:
                        return save("route_rules",[])
                    if i:
                        ident=rows[i-1]["ID"]
                        j=choose(screen,"Сервер",["Закрепить","Избранное","Блокировать","Сбросить"])
                        if j is not None:
                            action=("pin","favorite","block","reset")[j]
                            return save("route_rules",change_rule(val["route_rules"],ident,action))
            return " "
        except (OSError,ValueError,KeyError,subprocess.SubprocessError,curses.error) as e:return str(e)
