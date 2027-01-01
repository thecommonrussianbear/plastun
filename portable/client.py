"""Portable entry point: the Windows EXE and the Linux AppImage."""

import argparse
import tempfile
from contextlib import contextmanager
import ctypes
import locale
import curses
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time

import settings_ui
from bridge_health import AdaptiveRoutes, BridgeChecks, downloaded_bridge_reader
import core
import resources
import plastun_logs
from threading import Event, Thread
if os.name == "nt":
    import msvcrt
    from platform_win import Job, Proxy, ascii_alias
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
        # prepare() places torrc on an ASCII drive when the installation path needs it.
        return [native("tor"), "--defaults-torrc", "NUL", "-f", config.name], config.parent
    return [native("tor"), "--defaults-torrc", "/dev/null", "-f", config], LIB


def tor_layout(runtime, state, updated):
    # tor_command runs with cwd=LIB on Linux, even for AppImage paths with spaces.
    lyrebird = native("lyrebird") if WINDOWS else "./lyrebird"
    ipv4 = resources.cache_file(updated, "tor/geoip")
    ipv6 = resources.cache_file(updated, "tor/geoip6")
    paths = (runtime, state, lyrebird, ipv4, ipv6)
    if not WINDOWS or all(str(path).isascii() for path in paths):
        return runtime, state, lyrebird, PACKAGED / "tor", updated, runtime / "control.authcookie"

    # Tor's Windows configuration parser is not reliably Unicode-aware. Expose
    # the existing data directory through an ASCII drive and stage its dependencies.
    alias = ascii_alias(runtime.parent)
    support = runtime / "tor-support"
    support.mkdir(exist_ok=True)
    for source, name in ((lyrebird, "lyrebird.exe"), (ipv4, "geoip"), (ipv6, "geoip6")):
        shutil.copy2(source, support / name)
    tor_runtime = alias / runtime.name
    return (tor_runtime, alias / state.name, tor_runtime / "tor-support/lyrebird.exe",
            tor_runtime / "tor-support", None, tor_runtime / "control.authcookie")


def administrator():
    return bool(ctypes.windll.shell32.IsUserAnAdmin()) if WINDOWS else os.geteuid() == 0

BUNDLE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
HOME = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if not WINDOWS and os.environ.get("APPIMAGE"):
    HOME = Path(os.environ["APPIMAGE"]).resolve().parent
if os.getenv("PLASTUN_PACKAGE") in ("host","flatpak"):HOME=Path(os.getenv("XDG_DATA_HOME") or Path.home()/".local/share")/"plastun"
DATA = HOME / ("plastun-system-data" if not WINDOWS and os.geteuid() == 0 else "plastun-data")
LIB = BUNDLE / "bin"
PACKAGED = BUNDLE / "resources"
PORT = 12334
TABS = settings_ui.TABS


def configure():
    DATA.mkdir(parents=True, exist_ok=True)
    resources.LIB, resources.PACKAGED = LIB, PACKAGED
    resources.CURL = str(Path(os.environ["SystemRoot"]) / "System32/curl.exe") if WINDOWS else str(native("curl"))
    config = DATA / "sources.json"
    if not config.exists():
        resources.save(config, (PACKAGED / "sources.json").read_bytes())
    return config


def local_ports():
    # Reserve all three together so the OS cannot return the same port twice.
    with socket.socket() as tor, socket.socket() as control, socket.socket() as transport:
        listeners = tor, control, transport
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return tuple(listener.getsockname()[1] for listener in listeners)


def configure_endpoints(sb, routes, tor_port):
    for inbound in sb["inbounds"]:
        inbound.pop("exclude_uid", None)
    for entry in sb["outbounds"]:
        if entry["tag"] == "tor" and WINDOWS:
            entry.clear()
            entry.update(type="tor-unix", tag="tor", loopback_port=tor_port, route_file=str(routes.link))
        elif entry["tag"] == "tor" and routes is not None:
            entry["path"] = str(routes.link)
        elif entry["tag"] == "tor":
            entry.clear()
            entry.update(type="socks", tag="tor", server="127.0.0.1", server_port=tor_port, version="5")


def prepare(mode, config, routes=None):
    policy = resources.settings(config)
    runtime = DATA / "runtime"
    runtime.mkdir(exist_ok=True)
    state = DATA / "state"
    state.mkdir(exist_ok=True)
    updated = DATA / "resources"
    pin = core.ExitPin(state, resources.cache_file(updated, "tor/geoip"), policy["exit_country"], policy["fixed_exit"])
    tor_port, control_port, transport_port = local_ports()
    # Keep Tor and its transports outside the TUN capture even when anti-DPI is off.
    transport = (transport_port, secrets.token_hex(16), secrets.token_hex(16))
    servers = []
    needs_tor=resources.requires_tor(policy)
    if needs_tor and policy["whitelist"]:
        source = resources.cache_file(updated, "whitelist-vless.txt")
        servers = resources.vless_candidates(source, private=policy["strict_privacy"])
        if not servers and resources.tor_optional(policy):needs_tor=False
        elif not servers:
            raise ValueError("Нет VLESS-серверов. Сначала скачайте ресурсы клавишей U.")
    custom_file = DATA / "bridges.txt"
    custom = custom_file.read_text(encoding="utf-8") if custom_file.exists() else ""
    bundled = "" if not needs_tor or policy.get("custom_only") else resources.cache_file(updated, "bridges.txt").read_text(encoding="utf-8")
    history = DATA / f"bridge-history-{mode}.json"
    batches, candidates = core.bridge_plan(custom, bundled, policy, history) if needs_tor else ([[]],[])
    needs_tor = needs_tor and bool(batches[0])
    vless_feed = (resources.publish_vless_feed(updated, private=policy["strict_privacy"])
                  if servers and not policy["custom_only"] else None)
    sb = core.sing_box_config(0, runtime, state, PACKAGED, proxy=mode == "proxy",
                              updated=updated, policy=policy, transport_proxy=transport, vless=servers, vless_feed=vless_feed)
    if WINDOWS:
        routes = AdaptiveRoutes(runtime, port=tor_port)
    configure_endpoints(sb, routes, tor_port)
    for rule in sb["route"]["rules"]:
        if "tls_fragment" in rule:
            rule["tls_fragment"] = policy["anti_dpi"] or policy["strict_privacy"]
    config_file = runtime / "sing-box.json"
    config_file.write_text(json.dumps(sb), encoding="utf-8")
    tor_runtime, tor_state, lyrebird, geoip, tor_updated, cookie = tor_layout(runtime, state, updated)
    torrc = core.tor_config(tor_runtime, tor_state, batches[0], lyrebird, geoip, tor_updated, transport,
                            exit_country=policy["exit_country"], pin=pin)
    torrc = "\n".join(line for line in torrc.splitlines()
                       if not line.startswith(("SocksPort ", "ControlSocket ", "CookieAuthFile ")))
    torrc += f'\nSocksPort 127.0.0.1:{tor_port} IsolateSOCKSAuth\nControlPort 127.0.0.1:{control_port}\n'
    torrc += f'CookieAuthFile {json.dumps(str(cookie))}\n'
    if routes is not None and not WINDOWS:
        torrc += "\n".join(routes.listeners()) + "\n"
    tor_file = tor_runtime / "torrc"
    tor_file.write_text(torrc, encoding="utf-8")

    def render_probe(work, bridge, listeners, initial=None):
        return core.tor_config(work, work, bridge if isinstance(bridge, tuple) else [bridge], lyrebird, geoip, tor_updated, transport, listeners,
                                 exit_country=policy["exit_country"], pin=pin, initial=initial)

    def probe(candidate, cancel, main_socks):
        return core.probe_bridge(candidate, cancel, tor_runtime, start_probe, render_probe,
                                 tcp_loopback=True, main_socks=main_socks)

    own = set(resources.bridge_lines(custom))
    refresh = downloaded_bridge_reader(updated, own, policy)
    checks = BridgeChecks(history, policy, candidates, f"socks5h://127.0.0.1:{tor_port}", probe,
                          custom=own, refresh=refresh, custom_path=custom_file,
                          reject_transport=(lambda: resources.reject_vless_trial(vless_feed)) if vless_feed else None)
    core.configure_exit_tests(pin, checks, tor_runtime, start_probe, render_probe, tcp=True)
    checks.tor_enabled=needs_tor
    return config_file, tor_file, tor_port, control_port, batches, transport, checks, pin, routes


@contextmanager
def start_probe(config):
    job = Job()
    child = None
    try:
        command, cwd = tor_command(config)
        child = subprocess.Popen([str(arg) for arg in command], cwd=cwd,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **PROCESS_OPTIONS)
        job.add(child)
        yield child
    finally:
        job.close()
        if child is not None:
            child.wait(timeout=5)


def preview_tor(policy,folder,cancel):
    def layout():
        runtime=DATA/"preview"
        runtime.mkdir(exist_ok=True)
        return tor_layout(runtime,DATA/"state",DATA/"resources")
    core.tor_preview(policy,folder,DATA/"bridges.txt",cancel,start=start_probe,layout=layout)


class Application:
    preview_tor=staticmethod(preview_tor)
    def __init__(self, config):
        self.routes = self.route_dir = self.rotation = None
        self.config = config
        self.proxy = Proxy(DATA)
        self.proxy.restore()
        self.mode = "vpn" if not WINDOWS and administrator() else "proxy"
        self.job = None
        self.children = []
        self.portable_data = DATA
        self.log_workers = []
        self.exit_label = ""
        self.exit_status = ""
        self.pin = None
        self.exit_history = []
        self.exit_worker = None
        self.exit_cancel = Event()
        self.message = ""
        self.progress = 0
        self.updater = None
        self.update_job = None
        self.next_update = 0
        self.control_port = None
        self.checks = None
        self.generation = 0
        self.reconnect_at = None
        self.restart_count = 0
        self.connected_at = 0
        self.since = time.monotonic()
        self.index = 0
        self.last_sample = 0

    def spawn(self, args, cwd=LIB):
        child = subprocess.Popen([str(arg) for arg in args], cwd=cwd, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, **PROCESS_OPTIONS)
        self.job.add(child)
        self.children.append(child)
        worker = Thread(target=plastun_logs.pump, args=(child.stdout, DATA / "journal.log"), daemon=True)
        worker.start()
        self.log_workers.append(worker)
        return child

    def start(self):
        if self.children:
            return
        if not WINDOWS and self.mode == "proxy" and administrator():
            raise RuntimeError("Системный прокси запускается обычным пользователем. Для root используйте TUN.")
        if os.getenv("PLASTUN_PACKAGE")=="flatpak" and self.mode=="vpn":raise RuntimeError("В Flatpak доступен локальный прокси")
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
        try:
            if not WINDOWS:
                self.route_dir = tempfile.TemporaryDirectory(prefix="plastun-", dir="/tmp")
                self.routes = AdaptiveRoutes(Path(self.route_dir.name))
            config, torrc, tor_port, control_port, self.batches, transport, self.checks, self.pin, self.routes = prepare(
                self.mode, self.config, self.routes)
        except Exception:
            self.close_routes()
            raise
        self.tor_port, self.control_port = tor_port, control_port
        self.exit_monitor = core.ExitMonitor(self.tor_control, self.checks.main_socks)
        try:
            self.job = Job()
            command, cwd = sing_box_command(config)
            self.spawn(command, cwd=cwd)
            if transport:
                self.wait_listener(transport[0])
            self.tor_child=None
            if self.checks.tor_enabled:
                command,cwd=tor_command(torrc)
                self.spawn(command,cwd=cwd)
                self.tor_child=self.children[-1]
            if self.mode == "proxy":
                self.wait_listener(PORT)
                if WINDOWS and getattr(self,"guard",None) is None:
                    self.guard=subprocess.Popen([sys.executable,"--proxy-guard"],stdin=subprocess.PIPE,
                        creationflags=subprocess.CREATE_NO_WINDOW,env=dict(os.environ,PYINSTALLER_RESET_ENVIRONMENT="1"))
                if os.getenv("PLASTUN_PACKAGE")!="flatpak":self.proxy.enable(PORT)
            self.progress, self.index, self.generation = 0, 0, 0
            self.since = self.connected_at = time.monotonic()
            self.message = "Запуск Anti-DPI…" if resources.standalone(self.checks.policy) else "Подключение Tor…" if self.checks.tor_enabled else "Подключение VPN…"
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

    def close_routes(self):
        if self.routes:
            self.routes.close()
            self.routes = None
        if self.route_dir:
            self.route_dir.cleanup()
            self.route_dir = None

    def stop(self):
        self.exit_cancel.set()
        if self.pin:
            self.pin.stopped = True
        self.exit_label = ""
        self.exit_status = ""
        self.exit_worker = None
        self.reconnect_at = None
        try:
            if self.checks:
                self.checks.close()
                self.checks = None
            self.proxy.restore()
        finally:
            if self.job:
                self.job.close()
                self.job = None
            for child in self.children:
                child.wait(timeout=5)
            self.children.clear()
            self.close_routes()
            self.rotation = None
            for worker in self.log_workers:
                worker.join(timeout=1)
            self.log_workers.clear()
            self.progress = 0
            self.control_port = None

    def update(self, scheduled=False, recovery=False):
        if self.updater and self.updater.poll() is None:
            self.message = "Ресурсы уже скачиваются"
            return
        args = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, str(Path(__file__))]
        socks = f"socks5h://localhost:{self.tor_port}" if self.children and getattr(self.checks,"tor_enabled",True) else ""
        self.update_job = Job()
        try:
            action = "--recover-resources" if recovery else "--scheduled" if scheduled else "--update"
            self.updater = subprocess.Popen([*args, action, socks], **PROCESS_OPTIONS)
            self.update_job.add(self.updater)
        except Exception:
            self.update_job.close()
            self.update_job = None
            self.updater = None
            raise
        self.message = "Скачивание запущено"

    def background_update(self, *, recovery=False):
        try:
            self.update(scheduled=not recovery, recovery=recovery)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            # A missing updater or failed job allocation must not tear down a working TUN.
            self.message = f"Не удалось запустить обновление: {error}"

    def schedule_restart(self):
        self.stop()
        if self.restart_count >= 3:
            self.message = "Не удалось восстановить соединение. Откройте журнал."
            return
        self.reconnect_at = time.monotonic() + 5 * 2 ** self.restart_count
        self.restart_count += 1
        self.message = "Восстанавливаем соединение…"

    def tor_control(self):
        return core.tor_control(DATA / "runtime/control.authcookie", ("127.0.0.1", self.control_port))

    def set_probe_option(self, option, value):
        resources.save_probe_option(self.config, option, value)
        if self.pin and not self.pin.stopped:
            self.pin.update_option(option, value)
            self.message = "Настройка применена"
        else:
            self.message = "Настройка сохранена"

    def change_exit(self):
        if self.control_port is None:
            raise RuntimeError("Сначала подключите Tor")
        if self.exit_worker and self.exit_worker.is_alive():
            return
        pin = self.pin
        if pin and (pin.fixed and pin.current == core.PENDING or pin.busy):
            raise RuntimeError("Дождитесь выбора выхода Tor")
        cancel = self.exit_cancel = Event()
        history = self.exit_history.copy()
        socks = f"socks5h://127.0.0.1:{self.tor_port}"
        port = self.control_port

        def control():
            return core.tor_control(DATA / "runtime/control.authcookie", ("127.0.0.1", port))

        def report(message):
            if not cancel.is_set():
                self.exit_status = message

        def rotate():
            result = core.rotate_exit(control, socks, history, report, cancel.wait, pin)
            if not cancel.is_set():
                self.exit_history = history
                report(result)

        self.exit_worker = Thread(target=rotate, daemon=True)
        self.exit_worker.start()

    def tick(self):
        if self.updater and self.updater.poll() is not None:
            self.message = "Проверка обновлений завершена" if self.updater.returncode == 0 else "Часть ресурсов не обновилась"
            self.updater = None
            self.update_job.close()
            self.update_job = None
        now = time.monotonic()
        if not self.children:
            if self.reconnect_at is not None and now >= self.reconnect_at:
                self.reconnect_at = None
                try:
                    self.start()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    self.schedule_restart()
            return
        if self.progress >= 100 and now - self.connected_at >= 120:
            self.restart_count = 0
        tor=getattr(self,"tor_child",None)
        if tor is not None and tor.poll() is not None and resources.tor_optional(self.checks.policy):
            if tor in self.children:self.children.remove(tor)
            self.tor_child=None
            self.checks.tor_enabled=False
        if any(child.poll() is not None for child in self.children):
            self.schedule_restart()
            return
        if not getattr(self.checks,"tor_enabled",True):
            dpi=resources.standalone(self.checks.policy)
            self.exit_label=resources.ANTI_STATUS if dpi else resources.profile_status(DATA/"state"/"profiles")
            self.progress=100 if dpi or " | IP " in self.exit_label else 0
            if now>=self.next_update and not self.updater:
                self.background_update()
                self.next_update=now+900
            return
        if self.checks.active_batch and self.pin.can_probe(self.progress):
            self.pin.tick(self.tor_control, now)
        unhealthy = self.checks.tick(self.progress >= 100 and not (self.pin.fixed and self.pin.current == core.PENDING), self.generation, self.batches[self.index])
        rotating = self.exit_worker and self.exit_worker.is_alive()
        ready = (self.progress >= 100 and self.checks.profile and not self.checks.failures
                 and self.checks.outage is None and not rotating)
        if self.routes.tick(bool(ready and self.checks.policy["adaptive_bridges"] and not unhealthy
                                 and not self.checks.activating and (not self.pin.fixed or self.pin.current != core.PENDING)),
                            (self.generation, self.exit_worker, self.pin.current), self.checks.profile, self.pin):
            self.message = "Выбран более быстрый маршрут Tor для новых соединений"
        self.exit_label = self.exit_monitor.tick((self.checks.epoch, self.exit_worker, self.pin.current, self.routes.active) if ready and not resources.uses_vpn(self.checks.policy) and (not self.pin.fixed or self.pin.current != core.PENDING) else None, now)
        if self.checks.resumed:
            self.next_update = now
        if not unhealthy and now >= self.next_update and self.updater is None:
            self.background_update()
            self.next_update = now + 15 * 60
        if unhealthy and self.checks.needs_reset():
            if resources.tor_optional(self.checks.policy):return
            if not self.checks.policy["strict_privacy"]:
                self.schedule_restart()
                return
            try:
                core.reset_tor_network(self.tor_control)
                self.checks.rounds = 0
                self.checks.outage = None
            except OSError:
                self.schedule_restart()
                return
        if unhealthy and self.updater is None:
            self.background_update(recovery=True)
        if self.checks.confirmed:
            self.message = "Новый маршрут Tor проверен"
        if self.checks.promotion is not None:
            try:
                promoted = core.promote_bridge(self.tor_control, self.batches, self.index, self.checks.promotion)
                if promoted is not None:
                    self.index = promoted
                    self.checks.promoted()
                    self.generation += 1
                    self.message = "Проверяем новый маршрут Tor…"
            except OSError as error:
                self.message = f"Не удалось применить более быстрый мост: {error}"
        if not unhealthy and now - self.last_sample < 3:
            return
        self.last_sample = now

        try:
            if unhealthy or self.progress < 100:
                self.checks.refresh_fallback(self.batches)
            index, self.progress, self.since = core.check_bridge_progress(
                self.tor_control, self.batches, self.index, self.progress, self.since, unhealthy,
                online=bool(self.checks.profile) and not (self.pin.busy and self.pin.current == core.PENDING))
            if index != self.index:
                self.generation += 1
                self.index = index
        except (OSError, UnicodeError):
            if unhealthy:
                self.schedule_restart()

    def close(self):
        try:
            if self.update_job:
                self.update_job.close()
                self.update_job = None
            if self.updater:
                self.updater.wait(timeout=5)
        finally:
            self.stop()
            if getattr(self,"guard",None):
                self.guard.stdin.close()
                self.guard=None


def log_tail(path):
    return plastun_logs.display(plastun_logs.recent(path)) or ["Журнал пока пуст"]


def interface(screen, app):
    profiles=settings_ui.Profiles(Path(native("sing-box")),DATA/"state"/"profiles",preview_tor,portable_data=DATA)
    try:return terminal(screen,app,profiles)
    finally:profiles.close()


def terminal(screen, app,profiles):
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
    checks = False
    next_disk_read = 0.0
    page = None
    settings_ui.enable_mouse()
    while True:
        app.tick()
        if tab != 3:
            page = None
        elif page is None or page.mode != app.mode:
            page = settings_ui.SettingsPage(app.config, app.mode, app.set_probe_option)
        profiles.sync(app.config,bool(app.children))
        checks_state = getattr(app, "checks", None) if app.children else None
        effective = getattr(checks_state, "policy", profiles.policy)
        using=resources.uses_vpn(effective)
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
            title = name if width >= 68 else name[:4]
            label = f"[{index + 1} {title}]" if index == tab else f" {index + 1} {title} "
            put(3, label, selected if index == tab else colors[1], col=column)
            column += len(label) + 1
        put(4, "─" * max(0, width - 4), colors[1])
        if height < 18 or width < 50:
            put(6, "Увеличьте терминал до 50 × 18")
        elif tab == 0:
            route = ""
            if using and app.children:
                route = resources.profile_status(profiles.folder) if getattr(checks_state,"tor_enabled",True) else app.exit_label
            ready=" | IP " in route if using else app.progress>=100
            status="○ Отключено"
            if app.children:status="● Подключено" if ready else "Подключение…"
            if route.startswith("Восстановление соединения"):status="Восстановление соединения"
            system="Системный прокси" if app.mode=="proxy" else "VPN / TUN"
            put(6,status+"   "+system,colors[2] if app.children and ready else colors[0])
            if resources.standalone(effective):
                put(8,resources.ANTI_STATUS)
                line=""
            elif using:
                put(8,resources.type_label(effective["profile_mode"])+" · "+(effective.get("exit_country","").upper() or "Авто"))
                line=route
                if not app.children and effective.get("preview_enabled",True):
                    line=resources.profile_progress(profiles.folder,True).removeprefix(" · ")
            else:
                put(8, f"Tor  {'━' * (app.progress // 5)}{'┄' * (20 - app.progress // 5)}  {app.progress}%")
                line = ("Фикс. · " if app.pin and app.pin.fixed else "Авто · ") + (app.exit_label or ("смена…" if app.exit_worker and app.exit_worker.is_alive() else "—"))
                if app.pin and app.children and app.pin.error:
                    line = (line + " · " if app.exit_label else "") + app.pin.error
            if using and "Проверено " in line:
                label,_,numbers=line.partition("Проверено ")
                numbers,_,unknown=numbers.partition(" · Без страны · ")
                put(9,label.rstrip(" ·"),colors[0])
                counts="Проверено "+numbers
                for row in range(2):
                    put(10+row,counts[row*(width-4):(row+1)*(width-4)],colors[0])
                put(12,"Без страны · "+unknown if unknown else settings_ui.route_summary(effective))
            else:
                for row in range(2):
                    put(9 + row, line[row * (width - 4):(row + 1) * (width - 4)], colors[0])
                if app.exit_status:
                    for i in range(2):
                        put(11+i,app.exit_status[i*(width-4):(i+1)*(width-4)])
                elif not resources.standalone(effective):
                    put(11,settings_ui.route_summary(effective))
            put(13, "HTTP / SOCKS5  127.0.0.1:12334" if app.mode == "proxy" else "TUN  plastun0")
        elif tab == 1:
            now = time.monotonic()
            if now >= next_disk_read:
                state = resources.read_state(DATA / "resources")
                next_disk_read = now + 1
            for index, (label,filename) in enumerate(settings_ui.RESOURCE_FILES):
                record = state.get(filename, {})
                when = time.strftime("%d.%m %H:%M", time.localtime(record["updated"])) if record.get("updated") else "из пакета"
                put(6 + index, f"{'!' if record.get('result') == 'failed' else '◆'}  {label:25} {when}")
        elif tab in (2, 4):
            now = time.monotonic()
            if now >= next_disk_read:
                if tab == 2:
                    lines = log_tail(DATA / "journal.log")
                elif checks:
                    lines = ["Проверки VPN скрыты в строгом режиме"] if effective.get("strict_privacy") else profiles.vpn_checks() or ["Проверок VPN пока нет"]
                else:
                    lines = profiles.updates() or ["За последние 12 часов обновлений нет"]
                next_disk_read = now + 1
            title = "Проверки VPN" if checks else "Обновления" if tab == 4 else "Журнал"
            put(5, title + " · последние 12 часов", colors[0])
            count = max(1, height - 10)
            visible = settings_ui.wrap_updates(tuple(lines), width)
            offset = min(offset, max(0, len(visible) - count))
            end = len(visible) - offset
            for index, line in enumerate(visible[max(0, end - count):end]):
                put(6 + index, line)
        else:
            page.draw(screen, 5, height-3, colors[0], selected)
        if tab != 3:
            put(height - 4, profiles.message or app.message, colors[0])
            hint=(settings_ui.network_keys(bool(app.children),width-4,resources.standalone(effective)) if tab==0 else
                  "U Скачать · E Зеркала · M Режим" if tab==1 else "↑/↓ Листать · End В конец")
            if tab == 4:
                hint = ("K Обновления" if checks else "K Проверки VPN") + " · " + hint
            put(height - 2,hint)
        put(height - 1,"[1–5] Разделы  [Q] Выход",colors[1])
        screen.refresh()
        key = settings_ui.keypress(screen)
        if tab==0:
            msg=profiles.handle(screen,key)
            if msg:
                app.message=msg
                continue
        try:
            if page is not None:
                result = page.feed(key)
                if result == "mode":
                    key = ord("m")
                elif result:
                    continue
            if key in (ord("q"), ord("Q"), 27):
                return
            if ord("1") <= key <= ord("5"):
                tab, offset = key - ord("1"), 0
                checks = False
                next_disk_read = 0.0
            elif tab == 4 and key in (ord("k"), ord("K")):
                checks, offset = not checks, 0
                next_disk_read = 0.0
            elif key in (10, 13) and tab == 0:
                if app.children or app.reconnect_at is not None:
                    app.stop()
                    app.message = "Отключено"
                else:
                    profiles.close()
                    profiles.signature=None
                    app.restart_count = 0
                    app.start()
            elif tab == 0 and key in (ord("n"), ord("N")):
                if resources.standalone(effective):continue
                if using and app.children:(profiles.folder/"next").touch()
                else:app.change_exit()
            elif key in (ord("m"), ord("M")):
                if app.children or app.reconnect_at is not None:
                    raise ValueError("Сначала отключите соединение")
                app.mode = "vpn" if app.mode == "proxy" else "proxy"
            elif key in (ord("u"), ord("U")):
                app.update()
            elif key in (ord("e"), ord("E")):
                tab = 3
                if page is None:
                    page = settings_ui.SettingsPage(app.config, app.mode, app.set_probe_option)
                page.shortcut("mirrors")
            elif tab in (2, 4) and key == curses.KEY_END:
                offset = 0
            elif tab in (2, 4) and key in (curses.KEY_UP, curses.KEY_PPAGE):
                offset += 1 if key == curses.KEY_UP else max(1, height - 10)
            elif tab in (2, 4) and key in (curses.KEY_DOWN, curses.KEY_NPAGE):
                offset = max(0, offset - (1 if key == curses.KEY_DOWN else max(1, height - 10)))
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            app.message = str(error)
            if page:
                page.message = app.message


def main():
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Plastun portable x64")
    parser.add_argument("--update", nargs="?", const="", default=None, metavar="SOCKS")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--smoke", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--scheduled", nargs="?", const="", default=None, metavar="SOCKS")
    parser.add_argument("--recover-resources", nargs="?", const="", default=None, metavar="SOCKS")
    for flag in ("--proxy-guard","--check-update"):
        parser.add_argument(flag,action="store_true")
    args = parser.parse_args()
    if args.check_update:
        print(settings_ui.check_release(DATA / "state" / "profiles") or "Установлена актуальная версия")
        return
    config = configure()
    if args.proxy_guard and WINDOWS:
        from platform_win import guard_proxy
        return guard_proxy(DATA,sys.stdin.buffer)
    recovery = args.recover_resources is not None
    if args.update is not None or args.scheduled is not None or recovery:
        force = args.update is not None
        socks = args.recover_resources if recovery else args.update if force else args.scheduled
        raise SystemExit(resources.update(DATA / "resources", config, socks, force, recovery=recovery))
    if args.check:
        modes = ("vpn",) if resources.settings(config)["strict_privacy"] else ("proxy", "vpn")
        for mode in modes:
            cfg, torrc, *_ = prepare(mode, config)
            command, cwd = sing_box_command(cfg, "check")
            subprocess.run(command, cwd=cwd, check=True)
            command, cwd = tor_command(torrc)
            subprocess.run([*command, "--verify-config"], cwd=cwd, check=True)
        print("Конфигурации проверены: " + ", ".join(modes))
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
        # Windows mandatory locks also reject reads of the locked byte.
        # Inspect the file size so duplicate launches reach the lock handler.
        if os.fstat(lock.fileno()).st_size == 0:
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
