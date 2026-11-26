"""Portable entry point: the Windows EXE and the Linux AppImage."""

import argparse
import ctypes
import locale
import curses
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time

import core
import resources
from vless import outbound
if os.name == "nt":
    import msvcrt
    from platform_win import Job, Proxy, short_path
else:
    import fcntl
    from platform_linux import Job, Proxy

WINDOWS = os.name == "nt"
PROCESS_OPTIONS = {"creationflags": subprocess.CREATE_NO_WINDOW} if WINDOWS else {"start_new_session": True}


def native(name):
    return LIB / (name + ".exe" if WINDOWS else name)


def sing_box_command(config, action="run"):
    # Do not pass a non-ASCII configuration path through a Windows command line.
    if WINDOWS:
        return [native("sing-box"), action, "-c", config.name], config.parent
    return [native("sing-box"), action, "-c", config], LIB


def tor_command(config):
    if WINDOWS:
        if not str(config).isascii():
            # Tor expands torrc to an absolute ANSI path even when given a relative name.
            config = short_path(config)
            return [native("tor"), "--defaults-torrc", "NUL", "-f", config], config.parent
        return [native("tor"), "--defaults-torrc", "NUL", "-f", config.name], config.parent
    return [native("tor"), "--defaults-torrc", "/dev/null", "-f", config], LIB


def tor_layout(runtime, state, updated):
    lyrebird = native("lyrebird")
    ipv4 = resources.cache_file(updated, "tor/geoip")
    ipv6 = resources.cache_file(updated, "tor/geoip6")
    paths = (runtime, state, lyrebird, ipv4, ipv6)
    if not WINDOWS or all(str(path).isascii() for path in paths):
        return runtime, state, lyrebird, PACKAGED / "tor", updated, runtime / "control.authcookie"

    # Tor's Windows configuration parser is not reliably Unicode-aware. Stage
    # its few runtime dependencies under ASCII names and use only relative paths.
    support = runtime / "tor-support"
    support.mkdir(exist_ok=True)
    for source, name in ((lyrebird, "lyrebird.exe"), (ipv4, "geoip"), (ipv6, "geoip6")):
        shutil.copy2(source, support / name)
    return (Path("."), Path("../state"), Path("tor-support/lyrebird.exe"), Path("tor-support"),
            None, Path("control.authcookie"))


def administrator():
    return bool(ctypes.windll.shell32.IsUserAnAdmin()) if WINDOWS else os.geteuid() == 0

BUNDLE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
HOME = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if not WINDOWS and os.environ.get("APPIMAGE"):
    HOME = Path(os.environ["APPIMAGE"]).resolve().parent
DATA = HOME / ("plastun-system-data" if not WINDOWS and os.geteuid() == 0 else "plastun-data")
LIB = BUNDLE / "bin"
PACKAGED = BUNDLE / "resources"
PORT = 12334
TABS = ("СЕТЬ", "РЕСУРСЫ", "ЖУРНАЛ", "НАСТРОЙКИ")


def configure():
    DATA.mkdir(parents=True, exist_ok=True)
    resources.LIB, resources.PACKAGED = LIB, PACKAGED
    resources.CURL = str(Path(os.environ["SystemRoot"]) / "System32/curl.exe") if WINDOWS else str(native("curl"))
    config = DATA / "sources.json"
    if not config.exists():
        resources.save(config, (PACKAGED / "sources.json").read_bytes())
    return config


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def prepare(mode, config):
    policy = resources.settings(config)
    runtime = DATA / "runtime"
    runtime.mkdir(exist_ok=True)
    state = DATA / "state"
    state.mkdir(exist_ok=True)
    updated = DATA / "resources"
    tor_port, control_port = free_port(), free_port()
    # Keep Tor and its transports outside the TUN capture even when anti-DPI is off.
    transport = (free_port(), secrets.token_hex(16), secrets.token_hex(16))
    servers = []
    if policy["whitelist"]:
        source = resources.cache_file(updated, "whitelist-vless.txt")
        if source.is_file():
            for link in dict.fromkeys(source.read_text(encoding="utf-8").splitlines()):
                server = outbound(link, f"vless-{len(servers)}")
                if server:
                    servers.append(server)
                if len(servers) == 20:
                    break
        if not servers:
            raise ValueError("Нет VLESS-серверов. Сначала скачайте ресурсы клавишей U.")
    custom_file = DATA / "bridges.txt"
    custom = custom_file.read_text(encoding="utf-8") if custom_file.exists() else ""
    bundled = "" if policy.get("custom_only") else resources.cache_file(updated, "bridges.txt").read_text(encoding="utf-8")
    batches = core.bridge_batches(custom, bundled, policy)
    sb = core.sing_box_config(0, runtime, state, PACKAGED, proxy=mode == "proxy",
                              updated=updated, policy=policy, transport_proxy=transport, vless=servers)
    for inbound in sb["inbounds"]:
        inbound.pop("exclude_uid", None)
    for entry in sb["outbounds"]:
        if entry["tag"] == "tor":
            entry.clear()
            entry.update(type="socks", tag="tor", server="127.0.0.1", server_port=tor_port, version="5")
    for rule in sb["route"]["rules"]:
        if "tls_fragment" in rule:
            rule["tls_fragment"] = policy["anti_dpi"]
    config_file = runtime / "sing-box.json"
    config_file.write_text(json.dumps(sb), encoding="utf-8")
    tor_runtime, tor_state, lyrebird, geoip, tor_updated, cookie = tor_layout(runtime, state, updated)
    torrc = core.tor_config(tor_runtime, tor_state, batches[0], lyrebird, geoip, tor_updated, transport)
    torrc = "\n".join(line for line in torrc.splitlines()
                       if not line.startswith(("SocksPort ", "ControlSocket ", "CookieAuthFile ")))
    torrc += f'\nSocksPort 127.0.0.1:{tor_port} IsolateSOCKSAuth\nControlPort 127.0.0.1:{control_port}\n'
    torrc += f'CookieAuthFile {json.dumps(str(cookie))}\n'
    # Tor paths are portable across Windows and POSIX when using forward slashes.
    torrc = torrc.replace(str(lyrebird), '"' + lyrebird.as_posix() + '"')
    tor_file = runtime / "torrc"
    tor_file.write_text(torrc, encoding="utf-8")
    return config_file, tor_file, tor_port, control_port, batches, transport


class Application:
    def __init__(self, config):
        self.config = config
        self.proxy = Proxy(DATA)
        self.proxy.restore()
        self.mode = "vpn" if not WINDOWS and administrator() else "proxy"
        self.job = None
        self.children = []
        self.log = None
        self.message = ""
        self.progress = 0
        self.updater = None
        self.update_job = None
        self.next_update = 0
        self.control_port = None
        self.since = time.monotonic()
        self.index = 0
        self.last_sample = 0

    def spawn(self, args, cwd=LIB):
        child = subprocess.Popen([str(arg) for arg in args], cwd=cwd, stdout=self.log,
                                 stderr=subprocess.STDOUT, **PROCESS_OPTIONS)
        self.job.add(child)
        self.children.append(child)
        return child

    def start(self):
        if self.children:
            return
        if not WINDOWS and self.mode == "proxy" and administrator():
            raise RuntimeError("System Proxy запускается обычным пользователем. Для root используйте TUN.")
        if self.mode == "vpn" and not administrator():
            raise RuntimeError("Для VPN запустите EXE от администратора." if WINDOWS else
                               "Для VPN закройте приложение и запустите AppImage через sudo.")
        self.proxy.restore()
        if self.mode == "proxy":
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE if WINDOWS else socket.SO_REUSEADDR, 1)
                try:
                    listener.bind(("127.0.0.1", PORT))
                except OSError:
                    raise RuntimeError("Порт 12334 занят другим процессом") from None
        config, torrc, tor_port, control_port, self.batches, transport = prepare(self.mode, self.config)
        self.tor_port, self.control_port = tor_port, control_port
        self.job = Job()
        self.log = (DATA / "journal.log").open("w", encoding="utf-8")
        try:
            command, cwd = sing_box_command(config)
            self.spawn(command, cwd=cwd)
            if transport:
                self.wait_listener(transport[0])
            command, cwd = tor_command(torrc)
            self.spawn(command, cwd=cwd)
            if self.mode == "proxy":
                self.wait_listener(PORT)
                self.proxy.enable(PORT)
            self.progress, self.index = 0, 0
            self.since = time.monotonic()
            self.message = "Подключение Tor…"
        except Exception:
            self.stop()
            raise

    def wait_listener(self, port):
        for _ in range(100):
            if any(child.poll() is not None for child in self.children):
                raise RuntimeError("Компонент завершился. Откройте журнал.")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("Локальный прокси не запустился. Откройте журнал.")

    def stop(self):
        try:
            self.proxy.restore()
        finally:
            if self.job:
                self.job.close()
                self.job = None
            for child in self.children:
                child.wait(timeout=5)
            self.children.clear()
            if self.log:
                self.log.close()
                self.log = None
            self.progress = 0
            self.control_port = None

    def update(self, scheduled=False):
        if self.updater and self.updater.poll() is None:
            self.message = "Ресурсы уже скачиваются"
            return
        args = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, str(Path(__file__))]
        socks = f"socks5h://localhost:{self.tor_port}" if self.children else ""
        self.update_job = Job()
        try:
            self.updater = subprocess.Popen([*args, "--scheduled" if scheduled else "--update", socks], **PROCESS_OPTIONS)
            self.update_job.add(self.updater)
        except Exception:
            self.update_job.close()
            self.update_job = None
            self.updater = None
            raise
        self.message = "Скачивание запущено"

    def tick(self):
        if self.updater and self.updater.poll() is not None:
            self.message = "Ресурсы обновлены. Переподключитесь." if self.updater.returncode == 0 else "Часть ресурсов не обновилась"
            self.updater = None
            self.update_job.close()
            self.update_job = None
        if not self.children:
            return
        if any(child.poll() is not None for child in self.children):
            self.stop()
            self.message = "Компонент завершился. Откройте журнал."
            return
        now = time.monotonic()
        if now >= self.next_update:
            self.update(scheduled=True)
            self.next_update = now + 15 * 60
        if now - self.last_sample < 3:
            return
        self.last_sample = now
        try:
            cookie = (DATA / "runtime/control.authcookie").read_bytes()
            with socket.create_connection(("127.0.0.1", self.control_port), timeout=0.5) as conn:
                with conn.makefile("rb") as reader:
                    core.control_exchange(conn, reader, "AUTHENTICATE " + cookie.hex())
                    phase = core.control_exchange(conn, reader, "GETINFO status/bootstrap-phase")
                    match = re.search(r"\bPROGRESS=(\d+)", phase)
                    if not match:
                        return
                    progress = int(match[1])
                    if progress != self.progress:
                        self.progress, self.since = progress, now
                    if progress < 100 and now - self.since >= 90:
                        self.index = (self.index + 1) % len(self.batches)
                        bridges = " ".join("Bridge=" + json.dumps(line) for line in self.batches[self.index])
                        core.control_exchange(conn, reader, "SETCONF " + bridges)
                        self.since = now
        except (OSError, UnicodeError):
            pass

    def close(self):
        try:
            if self.update_job:
                self.update_job.close()
                self.update_job = None
            if self.updater:
                self.updater.wait(timeout=5)
        finally:
            self.stop()


def edit(screen, path, initial=""):
    if not path.exists():
        path.write_text(initial, encoding="utf-8")
    curses.def_prog_mode()
    curses.endwin()
    try:
        editor = ["notepad.exe"] if WINDOWS else shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "editor")
        subprocess.run([*editor, str(path)], check=True)
    finally:
        curses.reset_prog_mode()
        screen.clearok(True)


def log_tail(path):
    if not path.is_file():
        return ["Журнал пока пуст"]
    with path.open("rb") as stream:
        stream.seek(0, 2)
        start = max(0, stream.tell() - 128 * 1024)
        stream.seek(start)
        lines = stream.read().decode("utf-8", errors="replace").splitlines()
    if start and lines:
        lines = lines[1:]
    return lines[-300:]


def interface(screen, app):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    screen.timeout(200)
    colors = (curses.A_BOLD, curses.A_DIM, curses.A_REVERSE)
    if curses.has_colors():
        curses.start_color()
        curses.init_pair(1, curses.COLOR_CYAN, curses.COLOR_BLACK)
        curses.init_pair(2, curses.COLOR_GREEN, curses.COLOR_BLACK)
        colors = (curses.color_pair(1) | curses.A_BOLD, curses.A_DIM, curses.color_pair(2) | curses.A_BOLD)
    selected = curses.A_REVERSE | curses.A_BOLD
    tab, offset = 0, 0
    state, lines = {}, ["Журнал пока пуст"]
    options = {"anti_dpi": False, "whitelist": False}
    next_disk_read = 0.0
    while True:
        app.tick()
        height, width = screen.getmaxyx()
        screen.erase()

        def put(y, text, style=0, col=2):
            if 0 <= y < height and col < width - 2:
                clean = "".join(ch if ch.isprintable() else " " for ch in text)
                try:
                    screen.addnstr(y, col, clean, width - col - 2, style)
                except curses.error:
                    pass

        put(1, "PLASTUN   /   " + ("WINDOWS 11" if WINDOWS else "LINUX"), colors[0])
        column = 2
        for index, name in enumerate(TABS):
            title = name if width >= 55 else name[:4]
            label = f"[{index + 1} {title}]" if index == tab else f" {index + 1} {title} "
            put(3, label, selected if index == tab else colors[1], col=column)
            column += len(label) + 1
        put(4, "─" * max(0, width - 4), colors[1])
        if height < 18 or width < 50:
            put(6, "Увеличьте терминал до 50 × 18")
        elif tab == 0:
            put(6, ("● Подключено" if app.children else "○ Отключено") + f"   {'System Proxy' if app.mode == 'proxy' else 'VPN / TUN'}", colors[2])
            put(8, f"Tor  {'━' * (app.progress // 5)}{'┄' * (20 - app.progress // 5)}  {app.progress}%")
            put(10, "Россия → напрямую     Остальной TCP → Tor")
            put(12, "HTTP / SOCKS5  127.0.0.1:12334" if app.mode == "proxy" else "TUN  plastun0")
        elif tab == 1:
            now = time.monotonic()
            if now >= next_disk_read:
                state = resources.read_state(DATA / "resources")
                next_disk_read = now + 1
            for index, resource in enumerate(resources.RESOURCES):
                record = state.get(resource.name, {})
                when = time.strftime("%d.%m %H:%M", time.localtime(record["updated"])) if record.get("updated") else "из пакета"
                put(6 + index, f"{resource.name:34} {when}  {'!' if record.get('result') == 'failed' else ''}")
        elif tab == 2:
            now = time.monotonic()
            if now >= next_disk_read:
                lines = log_tail(DATA / "journal.log")
                next_disk_read = now + 1
            count = max(1, height - 10)
            offset = min(offset, max(0, len(lines) - count))
            end = len(lines) - offset
            for index, line in enumerate(lines[max(0, end - count):end]):
                put(6 + index, line)
        else:
            now = time.monotonic()
            if now >= next_disk_read:
                try:
                    options = resources.settings(app.config)
                except (OSError, ValueError) as error:
                    options = {"anti_dpi": False, "whitelist": False}
                    app.message = str(error)
                next_disk_read = now + 1
            put(6, "[E] Настройки и зеркала  ·  sources.json", colors[0])
            put(8, "[B] Личные мосты")
            put(10, f"Анти-DPI  {'да' if options['anti_dpi'] else 'нет'}")
            put(11, f"Белые списки / VLESS  {'да' if options['whitelist'] else 'нет'}")
            put(13, "Изменения применяются при переподключении")
        put(height - 4, app.message, colors[0])
        put(height - 2, "[Enter] Подключить/отключить  [M] Режим  [U] Скачать")
        put(height - 1, "[1–4] Разделы  [E] Настройки  [Q] Отключить и выйти", colors[1])
        screen.refresh()
        key = screen.getch()
        try:
            if key in (ord("q"), ord("Q"), 27):
                return
            if ord("1") <= key <= ord("4"):
                tab, offset = key - ord("1"), 0
                next_disk_read = 0.0
            elif key in (10, 13) and tab == 0:
                if app.children:
                    app.stop()
                    app.message = "Отключено"
                else:
                    app.start()
            elif key in (ord("m"), ord("M")):
                if app.children:
                    raise ValueError("Сначала отключите соединение")
                app.mode = "vpn" if app.mode == "proxy" else "proxy"
            elif key in (ord("u"), ord("U")):
                app.update()
            elif key in (ord("e"), ord("E")):
                edit(screen, app.config)
                resources.settings(app.config)
            elif key in (ord("b"), ord("B")) and tab == 3:
                edit(screen, DATA / "bridges.txt")
            elif tab == 2 and key == curses.KEY_UP:
                offset += 1
            elif tab == 2 and key == curses.KEY_DOWN:
                offset = max(0, offset - 1)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            app.message = str(error)


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Plastun portable x64")
    parser.add_argument("--update", nargs="?", const="", default=None, metavar="SOCKS")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--smoke", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--scheduled", nargs="?", const="", default=None, metavar="SOCKS")
    args = parser.parse_args()
    config = configure()
    if args.update is not None or args.scheduled is not None:
        force = args.update is not None
        socks = args.update if force else args.scheduled
        raise SystemExit(resources.update(DATA / "resources", config, socks, force))
    if args.check:
        for mode in ("proxy", "vpn"):
            cfg, torrc, *_ = prepare(mode, config)
            command, cwd = sing_box_command(cfg, "check")
            subprocess.run(command, cwd=cwd, check=True)
            command, cwd = tor_command(torrc)
            subprocess.run([*command, "--verify-config"], cwd=cwd, check=True)
        print("Конфигурации System Proxy и TUN проверены")
        return
    if args.smoke:
        if not WINDOWS:
            raise SystemExit("Use the Linux configuration and process-group tests")
        app = Application(config)
        try:
            for _ in range(3):
                app.start()
                time.sleep(2)
                if any(child.poll() is not None for child in app.children):
                    raise RuntimeError("A native component exited during the packaged smoke test")
                with socket.create_connection(("127.0.0.1", PORT), timeout=2) as connection:
                    connection.sendall(b"\x05\x01\x00")
                    if connection.recv(2) != b"\x05\x00":
                        raise RuntimeError("The packaged SOCKS proxy did not answer")
                app.stop()
            print("Three packaged connect/disconnect cycles passed")
        finally:
            app.close()
        return
    with (DATA / "instance.lock").open("a+b") as lock:
        lock.seek(0)
        if not lock.read(1):
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if WINDOWS:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit("Plastun уже запущен из этой папки")
        app = Application(config)
        try:
            if not WINDOWS:
                def terminate(*_):
                    raise SystemExit(0)
                signal.signal(signal.SIGTERM, terminate)
            locale.setlocale(locale.LC_ALL, "")
            curses.wrapper(interface, app)
        finally:
            app.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(str(error))
