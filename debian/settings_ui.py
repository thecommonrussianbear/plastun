"""Shared, nonblocking settings page for Debian, AppImage and Windows."""
import curses
import json
from pathlib import Path
import subprocess
import sys

import resources
from resources import PROBE_COUNT, PROBE_MINUTES
from shared_policy import EXIT_COUNTRY_NAMES

ROWS = {
    "mode": "Подключение",
    "fixed_exit": "Выход Tor",
    "exit_country": "Страна выхода",
    PROBE_MINUTES: "Интервал авто, мин",
    PROBE_COUNT: "Проверять нод",
    "bridges": "Личные мосты",
    "custom_only": "Только свои мосты",
    "obfuscated_only": "Только маскируемые",
    "adaptive_bridges": "Автоподбор мостов",
    "anti_dpi": "Анти-DPI",
    "whitelist": "Белые списки / VLESS",
    "strict_privacy": "Строгая приватность",
    "allow_direct_resource_bootstrap": "Загрузка без Tor",
    "strict_udp": "Блокировать UDP",
    "allow_lan": "Локальная сеть",
    "direct_domains": "Прямые домены",
    "applications": "Приложения TUN",
    "mirrors": "Зеркала ресурсов",
}
TOGGLES = set(ROWS) & resources.DEFAULTS.keys()
ACTIONS = {"tor": "Tor", "direct": "Напрямую", "block": "Блок"}
ENTER = (10, 13, curses.KEY_ENTER)
HOTKEYS = {"i": PROBE_MINUTES, "c": PROBE_COUNT, "b": "bridges", "o": "obfuscated_only"}
HINTS = {
    PROBE_MINUTES: "1–1440 мин · только авторежим",
    PROBE_COUNT: "3, 5 или 10 · со следующей проверки",
    "exit_country": "Код страны, напр. DE · пусто = авто",
    "fixed_exit": "Авто может менять IP при улучшении",
    "allow_direct_resource_bootstrap": "Разрешить загрузку ресурсов до Tor",
    "strict_privacy": "Строгий режим требует TUN",
    "applications": "Полный путь · пробел меняет маршрут",
    "bridges": "Один мост на строку",
    "direct_domains": "Домен без https:// и пути",
    "mirrors": "Пустой список вернёт встроенные URL",
}


def read_values(path):
    values = resources.settings(path)
    bridges = path.with_name("bridges.txt")
    values["bridges"] = bridges.read_text(encoding="utf-8").splitlines() if bridges.exists() else []
    values.setdefault("applications", {})
    values.setdefault("mirrors", {})
    return values


def write_value(path, key, previous, value):
    if key not in ROWS or key in ("mode", PROBE_COUNT, PROBE_MINUTES):
        raise ValueError("Недопустимое поле")
    target = path.with_name("bridges.txt") if key == "bridges" else path
    original = target.read_bytes() if target.exists() else None
    if read_values(path)[key] != previous:
        raise ValueError("Поле изменилось. Откройте настройки заново")
    if key == "bridges":
        if not isinstance(value, list) or not all(isinstance(line, str) and
                not any(c in line for c in "\r\n\0") for line in value):
            raise ValueError("Некорректные строки мостов")
        content = "".join(line + "\n" for line in value).encode()
    else:
        data = json.loads(original.decode("utf-8")) if original is not None else {}
        data[key] = value
        content = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
        resources.validate_settings(json.loads(content))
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
            label = "TUN" if self.mode == "vpn" else "System Proxy"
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

        line(start, f"{title}   {self.index+1}/{len(rows)}   ↑↓ Tab", style)
        for pos in range(self.top, min(self.top+capacity, len(rows))):
            y = start + 1 + pos - self.top
            self.targets[y] = pos
            key = rows[pos]
            active = pos == self.index
            if active and self.text is not None:
                name = ROWS[key] if not self.section else "Значение"
                space = max(3, width-len(name)-13)
                offset = max(0, self.cursor-space+1)
                visible = (self.text[:self.cursor] + "▏" + self.text[self.cursor:])[offset:offset+space]
                label = f"{name}  [ {visible:<{space}} ]"
            else:
                label = self.describe(key, width)
            line(y, ("› " if active else "  ") + label, selected if active else 0)
        key = self.section or rows[self.index]
        hint = HINTS.get(key, "")
        if key == "exit_country" and self.text is not None:
            hint = EXIT_COUNTRY_NAMES.get(self.text.upper(), hint)
        line(end, self.message or hint, style)
        if self.text is not None:
            help_text = "Enter сохранить · Esc отменить"
        elif self.section:
            help_text = ("Пробел маршрут · Del удалить · Esc назад" if self.section == "applications"
                         else "Enter правка · Del удалить · Esc назад")
        else:
            help_text = "Enter изменить · M режим · Q выход"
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
        if not self.section and key in map(ord, "iIcCoObB"):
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


if __name__ == "__main__":
    if sys.argv[1:] != ["--system"]:
        raise SystemExit(2)
    try:
        request = json.load(sys.stdin)
        config = Path("/etc/plastun/sources.json")
        if request == []:
            print(json.dumps(read_values(config)))
        elif isinstance(request, list) and len(request) == 3:
            write_value(config, *request)
            print("true")
        else:
            raise SystemExit(2)
    except (ValueError, OSError, TypeError) as error:
        raise SystemExit(str(error)) from None
