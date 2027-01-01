#!/usr/bin/python3
"""Update the same bridge lists and routing data used by Android."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
import os
from contextlib import contextmanager

if os.name == "nt":
    import msvcrt
else:
    import fcntl
import ipaddress
from itertools import zip_longest
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import plastun_logs
from shared_policy import DEFAULTS, EXIT_COUNTRY_CODES, RESOURCES as RESOURCE_ROWS
from vless import outbound

LIB = Path("/usr/lib/plastun")
CURL = "/usr/bin/curl"
PACKAGED = Path("/usr/share/plastun")
TRANSPORTS = ("obfs4", "webtunnel", "snowflake", "meek_lite")
MAX_BYTES = 32 * 1024 * 1024
RETRY = 30 * 60

@dataclass(frozen=True)
class Resource:
    name: str
    interval: int
    min_bytes: int
    mirrors: tuple[tuple[str, ...], ...]


RESOURCES = tuple(Resource(*row) for row in RESOURCE_ROWS)
NAMES = {resource.name for resource in RESOURCES}
RESOURCE_FILES = (
    ("Мосты Tor", "bridges.txt"),
    ("Серверы VLESS", "whitelist-vless.txt"),
    ("Российские IP", "geoip-ru.srs"),
    ("Российские домены", "geosite-category-ru.srs"),
    ("Домены, доступные из РФ", "geosite-ru-available-only-inside.srs"),
    ("Tor GeoIP IPv4", "tor/geoip"),
    ("Tor GeoIP IPv6", "tor/geoip6"),
)


def resource_label(name):
    return next((label for label, key in RESOURCE_FILES if name == key), "Ресурс")


def update_message(name, ok):
    return resource_label(name) + (" · проверено и сохранено" if ok else " · не удалось обновить")


@dataclass
class UpdateTrace:
    """Each worker owns one trace. Only static labels, counts and timings are logged."""
    log: Path
    name: str
    started: float = field(default_factory=time.monotonic)
    group: int = 0
    attempts: int = 0
    failures: int = 0
    changed: bool | None = None
    size: int = 0

    def write(self, detail):
        plastun_logs.event(self.log, resource_label(self.name) + " · " + detail)


def curl_failure(error):
    if isinstance(error, subprocess.TimeoutExpired):
        return "таймаут"
    if isinstance(error, subprocess.CalledProcessError):
        reason = {
            5: "DNS прокси", 6: "DNS", 7: "нет соединения", 18: "неполная загрузка",
            22: "отказ HTTP", 23: "запись файла", 28: "таймаут", 35: "ошибка TLS",
            47: "слишком много перенаправлений", 52: "пустой ответ",
            55: "ошибка отправки", 56: "обрыв при получении", 60: "сертификат TLS",
            63: "превышен размер", 97: "ошибка прокси",
        }.get(error.returncode, "сбой загрузки")
        return f"{reason} (curl {error.returncode})"
    return "не удалось запустить загрузку"


def transfer_stats(output):
    # Never copy arbitrary process output, an error string or a mirror into a log.
    if not isinstance(output, bytes):
        return ""
    match = re.fullmatch(rb"(\d{3}) (\d{1,12})", output.strip())
    if not match:
        return ""
    code, count = map(int, match.groups())
    return (f"HTTP {code} · " if 100 <= code <= 599 else "") + f"получено {count} Б · "


def validation_failure(resource, error, size):
    if isinstance(error, subprocess.TimeoutExpired):
        return "таймаут проверки"
    if isinstance(error, OSError):
        return "ошибка чтения или запуска проверки"
    if not resource.min_bytes <= size <= MAX_BYTES:
        return "некорректный размер"
    if isinstance(error, UnicodeError):
        return "некорректная кодировка"
    return {"bridges.txt": "меньше пяти корректных мостов",
            "whitelist-vless.txt": "нет поддерживаемых серверов VLESS"}.get(
                resource.name, "неверная база GeoIP" if resource.name.startswith("tor/") else "неверный набор правил")


def proxy_config_dir():
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "plastun"


def proxy_state_dir():
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "plastun"


def normalize_direct_domains(values):
    if not isinstance(values, list):
        raise ValueError("direct_domains: укажите список доменов")
    domains = {}
    for value in values:
        if not isinstance(value, str):
            raise ValueError("direct_domains: каждое значение должно быть строкой")
        try:
            domain = value.strip().encode("idna").decode("ascii").lower().removesuffix(".")
        except UnicodeError:
            raise ValueError(f"direct_domains: некорректный домен {value[:80]!r}") from None
        labels = domain.split(".")
        if (len(domain) > 253 or len(labels) < 2 or not re.search("[a-z]", labels[-1])
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
            raise ValueError(f"direct_domains: некорректный домен {value[:80]!r}")
        domains[domain] = None
    return list(domains)


def normalize_exit_country(value):
    if not isinstance(value, str):
        raise ValueError("exit_country: укажите код страны или пустую строку")
    code = value.strip().lower()
    if code and code not in EXIT_COUNTRY_CODES:
        raise ValueError("exit_country: неизвестный код страны")
    return code


PROBE_MINUTES = "exit_probe_interval_minutes"
PROBE_COUNT = "exit_probe_count"


def validate_probe_option(key, value):
    if key == PROBE_MINUTES:
        if type(value) is not int or not 1 <= value <= 1440:
            raise ValueError("Введите целое число от 1 до 1440")
    elif key == PROBE_COUNT:
        if type(value) is not int or value not in (3, 5, 10):
            raise ValueError("Введите 3, 5 или 10")
    else:
        raise ValueError("Неизвестная настройка проверки")


def save_probe_option(path, key, value):
    validate_probe_option(key, value)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    original = path.read_bytes() if path.exists() else None
    settings(path)
    # Keep optional fields and credentials exactly as supplied, without adding defaults.
    data = json.loads(original.decode("utf-8")) if original is not None else {}
    data[key] = value
    if (path.read_bytes() if path.exists() else None) != original:
        raise RuntimeError("Настройки изменились. Повторите ввод.")
    save(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode())


def settings(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        value = {}
    return validate_settings(value)


DEFAULTS = {**DEFAULTS, "automatic_updates":True}
from shared_policy import MODE_LABELS, STRATEGY_LABELS, RU_DNS
def type_label(mode):
    return {"tor":"Tor", "antidpi":"Anti-DPI"}.get(mode,"VPN")

MODES = (*MODE_LABELS, "antidpi")
VPN_PROTOCOLS = frozenset(MODE_LABELS) - {"auto","manual","tor"}
ANTI_STATUS = "Anti-DPI · без внешнего VPN"

def standalone(policy):
    return not policy.get("strict_privacy") and policy.get("profile_mode") == "antidpi"


def stream_outbounds(profile, standalone_mode=False):
    if standalone_mode:
        return [{"type":"plastun-stream","tag":"plastun-stream","standalone":True}]
    if not profile:
        return []
    return [{"type":"plastun-stream","tag":"plastun-stream"}, profile]


def preview_config(profile):
    return {"log":{"disabled":True},
            "dns":{"servers":[{"type":"udp","tag":"dns-ru","server":RU_DNS}],"final":"dns-ru"},
            "route":{"default_domain_resolver":"dns-ru"},
            "outbounds":[{"type":"direct","tag":"direct"}, *stream_outbounds(profile)]}


STRATEGIES = tuple(STRATEGY_LABELS)
PROFILE_KEYS = {"profile_mode","strategy","preview_enabled","proxy_links","imported_links","route_rules","refresh_minutes","automatic_updates"}


def tor_optional(policy):
    return (policy.get("profile_mode")=="mixed" and not policy.get("strict_privacy")
            and "tor" not in policy.get("applications",{}).values() and "pin:tor" not in policy.get("route_rules",[]))


def requires_tor(policy):
    return policy.get("strict_privacy") or policy.get("profile_mode","tor") in ("mixed","tor") or "tor" in policy.get("applications",{}).values()


def tor_preview_allowed(policy):
    return (policy.get("profile_mode") in ("tor","auto") and policy.get("preview_enabled",True)
            and not policy.get("strict_privacy") and not policy.get("whitelist"))


def uses_vpn(policy):
    return not policy.get("strict_privacy") and policy.get("profile_mode","tor") not in ("tor","antidpi")


def profile_options(policy,folder,preview=False,*,packaged=None,updated=None):
    if not uses_vpn(policy) or (preview and not policy.get("preview_enabled",True)):
        return None
    mode = policy["profile_mode"]
    item=dict(type="plastun-profiles",tag="profiles",assist_tls=True,dir=str(folder.resolve()),mode=mode,
                country=policy.get("exit_country","").upper(),strategy=policy.get("strategy","auto"),
                links=policy.get("proxy_links",[]),imported=policy.get("imported_links",[]),
                rules=[r for r in policy.get("route_rules",[]) if r!="pin:tor"],interval=policy.get("refresh_minutes",60),preview=preview,watch=preview)
    if preview or packaged is not None:
        root=Path(packaged if packaged is not None else PACKAGED)
        cache=Path(updated) if updated is not None else folder.parent/"resources"
        if updated is None and folder.parent.name=="state":
            cache=folder.parent.parent/"resources"
        for name in ("geoip","geoip6"):
            local=cache/"tor"/name
            item[name]=str((local if local.is_file() else root/"tor"/name).resolve())
    if (preview or packaged is not None) and mode in ("mixed","auto","vless") and item["strategy"]!="private":
        starter=Path(packaged if packaged is not None else PACKAGED)/"whitelist-vless.txt"
        if starter.is_file():
            item["starter"]=str(starter.resolve())
    return item


def progress_text(data):
    text=(f"Проверено {data.get('Checked',0)}/{data.get('Total',0)} · Работают {data.get('Working',0)}"
          f" · Стран {data.get('Countries',0)} · Ошибок {data.get('Failed',0)}")
    if data.get("Unstable"): text+=f" · Перепроверка {data['Unstable']}"
    if data.get("Unknown"):
        text+=f" · Без страны · {data['Unknown']}"
    return text


def profile_progress(folder, connected=False):
    try:
        data=json.loads((folder/"progress.json").read_text(encoding="utf-8"))
        checked,total=data["Checked"],data["Total"]
        if type(total) is int and type(checked) is int and 0<=checked<=total and 0<=time.time()-data["At"]<120:
            counts=progress_text(data)
            if connected:
                return f" · Обход №{data.get('Pass',1)} · {counts}" if total else ""
            if data.get("Loading") and checked == total:
                return "Загрузка списков VPN…" if not total else counts+" · Загрузка списков VPN…"
            if not total:
                return "Нет серверов VPN. Обновите списки или добавьте сервер."
            if checked==total:
                return counts+" · Подходящий VPN не найден. Повторяем проверку…"
            return counts
    except (OSError,ValueError,KeyError,TypeError):
        pass
    return "" if connected else "Подключение…"


def profile_status(folder):
    try:
        row=json.loads((folder/"route.json").read_text(encoding="utf-8"))
        if row.get("Recovering"):
            return "Восстановление соединения"+profile_progress(folder,True)
        if str(row.get("Protocol")).lower() not in VPN_PROTOCOLS:
            return profile_progress(folder)
        prefix="Ограниченное соединение · " if row.get("Limited") else ""
        if not row.get("IP"):
            return prefix+f"{row['Protocol'].upper()} | IP уточняется…" + profile_progress(folder,True)
        return prefix+f"{row['Protocol'].upper()} · {row['Country'] or 'Без страны'} · {row['MS']} мс | IP {row['IP']}" + profile_progress(folder,True)
    except (OSError,ValueError,KeyError,AttributeError):
        return profile_progress(folder)


def public_archive(directory,policy):
    import hashlib
    if policy.get("strict_privacy"):
        raise ValueError("Экспорт отключён в строгом режиме")
    links=policy.get("proxy_links",[])
    suffix="-"+hashlib.sha256("\n".join(links).encode()).hexdigest()[:32] if links else ""
    return directory/f"public-lists{suffix}.zip"


def import_zip(path):
    import zipfile,zlib
    if path.stat().st_size > 96<<20:
        raise ValueError("Архив больше 96 МиБ")
    try:
        with zipfile.ZipFile(path) as z:
            entries=z.infolist()
            files=[x for x in entries if x.filename=="all.txt"]
            if len(entries)>32 or sum(x.file_size for x in entries)>96<<20 or len(files)!=1 or not 0<files[0].file_size<=64<<20:
                raise ValueError("Нужен ZIP с одним all.txt до 64 МиБ")
            unique={}
            with z.open(files[0]) as stream:
                while raw:=stream.readline(16387):
                    if len(raw)>16386:
                        raise ValueError("Слишком длинная строка")
                    line=raw.decode().rstrip("\r\n")
                    if line.strip():
                        unique[line]=None
    except (zipfile.BadZipFile,RuntimeError,EOFError,zlib.error) as e:
        raise ValueError("Повреждённый ZIP") from e
    if not unique:
        raise ValueError("Нет серверов")
    rows=validate_settings({"imported_links":list(unique)})["imported_links"]
    if not rows:raise ValueError("Нет поддерживаемых серверов")
    return rows


def merge_import(existing,path):
    from itertools import chain
    return list(dict.fromkeys(chain(existing,import_zip(path))))


def validate_profiles(value):
    if value.get("profile_mode") in ("mixed","proxy","shadowsocks","ss","vmess","trojan","tuic","http","socks"):
        value["profile_mode"]="auto"
        if isinstance(value.get("route_rules"),list):
            value["route_rules"]=[x for x in value["route_rules"] if not str(x).startswith("pin:")]
    if value.setdefault("profile_mode","auto") not in MODES or value.setdefault("strategy","auto") not in STRATEGIES:
        raise ValueError("Неверный режим")
    if type(value.setdefault("refresh_minutes",60)) is not int or not 5<=value["refresh_minutes"]<=1440:
        raise ValueError("Введите 5–1440 минут")
    if type(value.setdefault("preview_enabled",True)) is not bool:
        raise ValueError("Проверьте настройку")
    for key in ("proxy_links","imported_links","route_rules"):
        rows=value.setdefault(key,[])
        if not isinstance(rows,list) or any(not isinstance(x,str) or not 0<len(x.encode())<=16384 or any(c in x for c in "\r\n\0") for x in rows):
            raise ValueError("Неверный список")
        if key=="route_rules":
            if any(not re.fullmatch(r"(favorite|block|pin):([0-9a-f]{16}|tor)",x) for x in rows):
                raise ValueError("Неверное правило")
        else:
            value[key]=rows=[x for x in rows if not re.match(r"^(ss|vmess|trojan|tuic|socks5?|https?)://",x)]
        if key!="route_rules" and any(not re.match(r"^(vless|hy2|hysteria2)://.+",x)
                 and not (key=="proxy_links" and x.startswith("sub+https://") and urlsplit(x[4:]).hostname) for x in rows):
            raise ValueError("Проверьте формат ссылки")
    if sum(s.startswith("sub+") for s in value["proxy_links"])>8:
        raise ValueError("До восьми подписок")


def validate_settings(value):
    known_keys = {
        "mirrors", "obfuscated_only", "custom_only", "applications", "lan_proxy", "anti_dpi",
        "whitelist", "strict_udp", "allow_lan", "captive_portal", "adaptive_bridges",
        "exit_probe_interval_minutes", "direct_domains", "exit_probe_count", "fixed_exit", "exit_country", "strict_privacy", "allow_direct_resource_bootstrap",
    }
    if not isinstance(value, dict) or set(value) - known_keys - PROFILE_KEYS:
        raise ValueError("Неизвестное поле настроек")
    validate_profiles(value)
    for key, default in DEFAULTS.items():
        if not isinstance(value.get(key, default), bool):
            raise ValueError(f"{key} должен быть true или false")
        if key != "captive_portal":
            value.setdefault(key, default)
    validate_probe_option(PROBE_MINUTES, value.setdefault(PROBE_MINUTES, 15))
    validate_probe_option(PROBE_COUNT, value.setdefault(PROBE_COUNT, 5))
    value.pop("lan_proxy", None)
    value["direct_domains"] = normalize_direct_domains(value.get("direct_domains", []))
    value["exit_country"] = normalize_exit_country(value.get("exit_country", ""))
    applications = value.get("applications", {})
    if not isinstance(applications, dict) or any(
        not isinstance(path, str) or not Path(path).is_absolute() or mode not in ("tor", "direct", "block")
        for path, mode in applications.items()
    ):
        raise ValueError("applications: укажите абсолютные пути и режим tor, direct или block")
    mirrors = value.get("mirrors", {})
    if not isinstance(mirrors, dict) or set(mirrors) - NAMES:
        raise ValueError("Неизвестный ресурс в mirrors")
    for name, urls in mirrors.items():
        if not isinstance(urls, list) or not urls:
            raise ValueError(f"{name}: укажите непустой список URL")
        for url in urls:
            if not isinstance(url, str) or any(ch.isspace() for ch in url):
                raise ValueError(f"{name}: некорректный URL")
            try:
                parsed = urlsplit(url)
                port = parsed.port
            except ValueError:
                raise ValueError(f"{name}: некорректный адрес или порт") from None
            if port is not None and not 1 <= port <= 65535:
                raise ValueError(f"{name}: порт должен быть от 1 до 65535")
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
                raise ValueError(f"{name}: нужен HTTP(S) URL без учётных данных")
    return value


def bridge_lines(text, obfuscated_only=False):
    bridges = {}
    for raw in text.splitlines():
        line = raw.strip().removeprefix("Bridge ").strip()
        parts = line.split()
        if not parts or line.startswith("#") or "\\" in line:
            continue
        transport = parts[0] if parts[0] in TRANSPORTS else None
        if obfuscated_only and transport is None:
            continue
        parts = parts[1:] if transport else parts
        if not parts:
            continue
        host, sep, port = parts[0].rpartition(":")
        try:
            literal = host[1:-1] if host.startswith("[") and host.endswith("]") else host
            address = ipaddress.ip_address(literal)
            if (address.version == 6) != (literal != host) or "%" in literal:
                continue
            if not sep or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                continue
        except ValueError:
            continue
        if not transport and (len(parts) > 2 or len(parts) == 2 and not re.fullmatch(r"[a-fA-F0-9]{40}", parts[1])):
            continue
        bridges[line] = None
    return list(bridges)


def save(path, content):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        dest = Path(temporary.name)
        try:
            temporary.write(content)
            temporary.close()
            dest.replace(path)
        finally:
            dest.unlink(missing_ok=True)


def cache_file(directory, name):
    cached = directory / name
    bundled = PACKAGED / name
    if not cached.is_file():
        return bundled
    if name.startswith("tor/") or not bundled.is_file():
        return cached
    try:
        timestamp = datetime.fromisoformat((PACKAGED / "fetched-at").read_text().strip()).timestamp()
        return bundled if cached.stat().st_mtime < timestamp else cached
    except (OSError, ValueError):
        return cached


def vless_candidates(subscription, *, private=False):
    if not subscription.is_file():
        return []
    servers = []
    for link in dict.fromkeys(subscription.read_text(encoding="utf-8").splitlines()):
        value = outbound(link, f"vless-{len(servers)}")
        if value and (not private or value.get("tls", {}).get("enabled")):
            servers.append(value)
        if len(servers) == 20:
            break
    return servers


def publish_vless_feed(directory, *, private=False):
    """Publish parsed candidates for the native live outbound after validated downloads."""
    servers = vless_candidates(cache_file(directory, "whitelist-vless.txt"), private=private)
    if not servers:
        return None
    bridge_path = cache_file(directory, "bridges.txt")
    targets = []
    if bridge_path.is_file():
        for line in bridge_lines(bridge_path.read_text(encoding="utf-8")):
            if line.startswith("webtunnel "):
                targets.extend(word.removeprefix("url=") for word in line.split() if word.startswith("url=https://"))
    # Settings can be edited while the running TUN still uses its previous profile.
    path = directory / ("vless-bridge-pool-strict.json" if private else "vless-bridge-pool.json")
    payload = json.dumps({"servers": servers, "targets": list(dict.fromkeys(targets))[:16]}).encode()
    if not path.is_file() or path.read_bytes() != payload:
        save(path, payload)
    return path


def reject_vless_trial(feed):
    try:
        save(feed.with_suffix(".json.reject"), str(time.monotonic_ns()).encode())
    except OSError:
        pass


def runtime_rule_sets(directory, names):
    """Keep local rule-set paths stable so sing-box can watch atomic replacements."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with update_lock(directory / "updates.lock"):
        paths = {name: directory / f"{name}.srs" for name in names}
        for name, path in paths.items():
            source = cache_file(directory, f"{name}.srs")
            if source != path:
                save(path, source.read_bytes())
    return paths


def read_state(directory, *, strict=False):
    """Read update history; writers must not replace damaged JSON with defaults."""
    try:
        state = json.loads((directory / "updates.json").read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            raise ValueError("updates.json должен содержать объект")
        result = {}
        for key, entry in state.items():
            if key not in NAMES:
                # Unknown records belong to newer versions and are preserved on update.
                result[key] = entry
                continue
            valid = isinstance(entry, dict) and all(
                type(entry.get(field, 0)) is int and 0 <= entry.get(field, 0) <= 4_102_444_800
                for field in ("attempt", "updated")
            ) and entry.get("result", "ok") in ("ok", "failed") and isinstance(
                entry.get("mirrors", []), list
            ) and all(type(host) is str for host in entry.get("mirrors", []))
            if valid:
                result[key] = entry
            elif strict:
                raise ValueError(f"updates.json: повреждена запись {key}")
        return result
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}


def validate(resource, path):
    if not resource.min_bytes <= path.stat().st_size <= MAX_BYTES:
        raise ValueError("некорректный размер")
    if resource.name == "bridges.txt":
        lines = bridge_lines(path.read_text(encoding="utf-8"))
        if len(lines) < 5:
            raise ValueError("меньше пяти корректных мостов")
        return ("\n".join(lines) + "\n").encode()
    if resource.name == "whitelist-vless.txt":
        links = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if outbound(line, "check")]
        if not links:
            raise ValueError("нет поддерживаемых VLESS-серверов")
        return ("\n".join(links) + "\n").encode()
    if resource.name.endswith(".srs"):
        # os.devnull: "/dev/null" does not exist on Windows, so every rule-set update failed there.
        subprocess.run([LIB / ("sing-box.exe" if os.name == "nt" else "sing-box"), "rule-set", "decompile", path, "-o", os.devnull],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True)
    else:
        with path.open(encoding="ascii", errors="replace") as handle:
            samples = [line.strip() for _, line in zip(range(120), handle) if not line.startswith("#")]
        pattern = r"[\d]+,[\d]+,[A-Z?]{2}" if resource.name == "tor/geoip" else r"[0-9A-Fa-f:]+,[0-9A-Fa-f:]+,[A-Z?]{2}"
        if sum(bool(re.fullmatch(pattern, line)) for line in samples) < 3:
            raise ValueError("некорректная база Tor GeoIP")
    return path.read_bytes()


def download(resource, mirrors, socks, dest, *, private=False, allow_bootstrap=False, trace=None):
    # Tor GeoIP is ~10 MB: through Tor bridges it needs minutes, as on Android.
    timeout = 300 if resource.name.startswith("tor/") else 20
    if isinstance(socks, str):
        proxies = ("", socks) if socks else ("",)
    else:
        proxies = ("", f"socks5h://localhost{socks}") if socks.is_socket() else ("",)
    if private:
        proxies = proxies[1:] if len(proxies) > 1 else ("",) if allow_bootstrap else ()
    protocols = "=https" if private else "=http,https"
    for proxy in proxies:
        for number, url in enumerate(mirrors, 1):
            if trace:
                trace.attempts += 1
                route = "через Tor" if proxy else "напрямую"
                step = f"попытка {trace.attempts} · источник {trace.group} · зеркало {number}/{len(mirrors)} · {route}"
                trace.write(f"{step} · начало · таймаут {timeout} с")
            started = time.monotonic()
            result = None
            size = 0
            try:
                result = subprocess.run(
                    [CURL, "--disable", "--globoff", "--fail", "--silent", "--location",
                     "--proto", protocols, "--proto-redir", protocols,
                     "--connect-timeout", "6", "--max-time", str(timeout), "--max-filesize", str(MAX_BYTES),
                     "--proxy", proxy, "--noproxy", "" if proxy else "*", "--output", dest,
                     "--write-out", "%{http_code} %{size_download}", "--url", url],
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout + 2, check=True,
                )
                size = dest.stat().st_size
                data = validate(resource, dest)
                host = urlsplit(url).hostname
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                if trace:
                    trace.failures += 1
                    if result is None:
                        stats = transfer_stats(getattr(error, "stdout", None))
                        reason = curl_failure(error)
                    else:
                        stats = transfer_stats(result.stdout) or f"получено {size} Б · "
                        reason = "проверка не пройдена · " + validation_failure(resource, error, size)
                    fallback = number < len(mirrors) or proxy != proxies[-1]
                    action = "следующая попытка" if fallback else "источник недоступен"
                    trace.write(f"{step} · {stats}{reason} · {plastun_logs.elapsed(started)} · {action}")
                continue
            if trace:
                stats = transfer_stats(result.stdout) or f"получено {size} Б · "
                trace.write(f"{step} · {stats}проверка пройдена · {plastun_logs.elapsed(started)}")
            return data, host
    return None, None


def refresh(resource, sources, socks, directory, **download_policy):
    groups = resource.mirrors
    if resource.name in sources:
        urls = sources[resource.name]
        groups = [[url] for url in urls] if resource.name in ("bridges.txt", "whitelist-vless.txt") else [urls]
    trace = download_policy.get("trace")
    if trace:
        origin = "пользовательские" if resource.name in sources else "встроенные"
        trace.write(f"начало · источники {origin} · групп {len(groups)} · зеркал {sum(map(len, groups))}")
    payloads, hosts = [], []
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        dest = Path(temp) / "download"
        for group, mirrors in enumerate(groups, 1):
            if trace:
                trace.group = group
            data, host = download(resource, mirrors, socks, dest, **download_policy)
            if data is not None:
                payloads.append(data)
                hosts.append(host)
    if not payloads:
        return []
    content = payloads[0]
    if resource.name == "bridges.txt":
        content = ("\n".join(bridge_lines(b"".join(payloads).decode())) + "\n").encode()
    if resource.name == "whitelist-vless.txt":
        # Whitelist mode only probes the first 20 servers. Give each subscription a share.
        rows = [payload.splitlines() for payload in payloads]
        rounds = rows if resource.name in sources else zip_longest(*rows)
        content = b"\n".join(dict.fromkeys(line for row in rounds for line in row if line)) + b"\n"
    target = directory / resource.name
    previous = target.read_bytes() if target.is_file() else None
    if previous != content:
        if previous is not None:
            save(target.with_name(f"{target.name}.prev"), previous)
        save(target, content)
    elif cache_file(directory, resource.name) != target:
        # A newer package hid the cached copy. This download just revalidated it.
        os.utime(target, None)
    if trace:
        trace.changed = previous != content
        trace.size = len(content)
        result = "первая загрузка" if previous is None else "обновлено" if trace.changed else "без изменений"
        records = content.count(b"\n") if resource.name in ("bridges.txt", "whitelist-vless.txt") else None
        lines = f" · записей {records}" if records is not None else ""
        trace.write(f"{result} · источников принято {len(payloads)}/{len(groups)} · {len(content)} Б{lines}")
    return list(dict.fromkeys(hosts))


def publish_status(state):
    directory = os.environ.get("PLASTUN_PUBLIC_STATUS")
    if not directory:
        return
    summary = {
        name: {key: record[key] for key in ("attempt", "updated", "result") if key in record}
        for name, record in state.items() if name in NAMES
    }
    path = Path(directory) / "updates.json"
    # This summary contains timestamps and results only, with no mirror URLs.
    save(path, json.dumps(summary, indent=2).encode())
    path.chmod(0o644)


@contextmanager
def update_lock(path):
    with path.open("a+b") as lock:
        if os.name == "nt":
            if path.stat().st_size == 0:
                lock.write(b"0")
                lock.flush()
            while True:
                try:
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.1)
        else:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def update(directory, settings_path, socks, force, *, recovery=False, scope=None):
    log = directory / "updates.log"
    plastun_logs.event(log)
    reason = "восстановление связи" if recovery else "вручную" if force else "по расписанию"
    try:
        policy = settings(settings_path)
    except (ValueError, OSError):
        plastun_logs.event(log, f"Ресурсы · {reason} · не удалось прочитать настройки")
        raise
    sources = policy.get("mirrors", {})
    download_policy = {}
    if policy["strict_privacy"]:
        download_policy = {"private": True, "allow_bootstrap": policy["allow_direct_resource_bootstrap"]}
        if not policy["allow_direct_resource_bootstrap"]:
            if not (bool(socks) if isinstance(socks, str) else socks.is_socket()):
                if force:
                    plastun_logs.event(log, f"Ресурсы · {reason} · строгий режим · ждём подключения Tor")
                return force
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with update_lock(directory / "updates.lock"):
        try:
            state = read_state(directory, strict=True)
        except (ValueError, OSError):
            plastun_logs.event(log, f"Ресурсы · {reason} · ошибка чтения истории обновлений")
            raise
        now = int(time.time())
        due = []
        for resource in RESOURCES:
            if recovery and resource.name not in ("bridges.txt", "whitelist-vless.txt"):
                continue
            previous = state.get(resource.name, {})
            delay = 600 if recovery else RETRY if previous.get("result") == "failed" else resource.interval
            attempt = previous.get("attempt", 0)
            missing = not cache_file(directory, resource.name).is_file()
            if force or attempt > now or now - attempt >= delay or missing and previous.get("result") != "failed":
                due.append(resource)
        if not due:
            publish_status(state)
            return False
        started = time.monotonic()
        privacy = "строгий режим" if policy["strict_privacy"] else "обычный режим"
        target = {"proxy": "системный прокси", "vpn": "VPN / TUN"}.get(scope, "общие ресурсы")
        plastun_logs.event(log, f"Ресурсы · начало · {reason} · {target} · {privacy} · выбрано {len(due)}/{len(RESOURCES)}")
        traces = {item.name: UpdateTrace(log, item.name) for item in due}
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs = {pool.submit(refresh, item, sources, socks, directory,
                                trace=traces[item.name], **download_policy): item for item in due}
            for job in as_completed(jobs):
                item = jobs[job]
                trace = traces[item.name]
                try:
                    hosts = job.result()
                except OSError:
                    trace.write("ошибка доступа к файлам")
                    hosts = []
                entry = state.setdefault(item.name, {})
                entry.update(attempt=int(time.time()), result="ok" if hosts else "failed")
                if hosts:
                    entry.update(updated=int(time.time()), mirrors=hosts)
                try:
                    save(directory / "updates.json", json.dumps(state, indent=2).encode())
                    publish_status(state)
                except OSError:
                    trace.write("не удалось сохранить историю обновлений")
                    raise
                message = update_message(item.name, bool(hosts))
                plastun_logs.event(log, f"{message} · попыток {trace.attempts} · неудачных {trace.failures} · {plastun_logs.elapsed(trace.started)}")
                print(message, flush=True)
        if any(item.name in ("bridges.txt", "whitelist-vless.txt") and
               state[item.name]["result"] == "ok" for item in due):
            try:
                feed = publish_vless_feed(directory, private=policy["strict_privacy"])
                status = "список подготовлен" if feed else "нет подходящих серверов"
                plastun_logs.event(log, "Серверы VLESS · " + status)
            except (OSError, UnicodeError):
                message = "Серверы VLESS · не удалось применить список"
                plastun_logs.event(log, message)
                print(message, flush=True)
        failed = sum(state[item.name]["result"] == "failed" for item in due)
        changed = sum(trace.changed is True for trace in traces.values())
        unchanged = sum(trace.changed is False for trace in traces.values())
        size = sum(trace.size for trace in traces.values())
        attempts = sum(trace.attempts for trace in traces.values())
        plastun_logs.event(log, f"Ресурсы · итог · {reason} · успешно {len(due) - failed}/{len(due)}"
                           f" · обновлено {changed} · без изменений {unchanged} · ошибок {failed}"
                           f" · попыток {attempts} · принято {size} Б · {plastun_logs.elapsed(started)}")
        return bool(failed)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scope", choices=("proxy", "vpn"))
    parser.add_argument("action", choices=("scheduled", "force", "recover", "validate", "normalize"))
    parser.add_argument("file", nargs="?", type=Path)
    args = parser.parse_args()
    if args.action in ("validate", "normalize"):
        if args.file is None:
            parser.error("укажите файл настроек")
        value = settings(args.file)
        if args.action == "normalize":
            value.setdefault("mirrors", {})
            save(args.file, (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode())
        return
    if args.scope == "proxy":
        base = proxy_state_dir()
        config = proxy_config_dir() / "sources.json"
        runtime = Path(os.environ["XDG_RUNTIME_DIR"]) / "plastun-proxy"
    else:
        base = Path(os.environ["STATE_DIRECTORY"])
        config = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "sources.json"
        runtime = Path("/run/plastun")
    failed = update(base / "resources", config, runtime / "tor.sock", args.action == "force",
                    recovery=args.action == "recover", scope=args.scope)
    if failed and args.action == "force":
        raise SystemExit(1)


if __name__ == "__main__":
    main()

