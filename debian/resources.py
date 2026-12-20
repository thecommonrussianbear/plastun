#!/usr/bin/python3
"""Update the same bridge lists and routing data used by Android."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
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
import tempfile
import time
from urllib.parse import urlsplit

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


def validate_settings(value):
    known_keys = {
        "mirrors", "obfuscated_only", "custom_only", "applications", "lan_proxy", "anti_dpi",
        "whitelist", "strict_udp", "allow_lan", "captive_portal", "adaptive_bridges",
        "exit_probe_interval_minutes", "direct_domains", "exit_probe_count", "fixed_exit", "exit_country", "strict_privacy", "allow_direct_resource_bootstrap",
    }
    if not isinstance(value, dict) or set(value) - known_keys:
        raise ValueError("Неизвестное поле настроек")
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


def download(resource, mirrors, socks, dest, *, private=False, allow_bootstrap=False):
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
        for url in mirrors:
            try:
                subprocess.run(
                    [CURL, "--disable", "--globoff", "--fail", "--silent", "--location",
                     "--proto", protocols, "--proto-redir", protocols,
                     "--connect-timeout", "6", "--max-time", str(timeout), "--max-filesize", str(MAX_BYTES),
                     "--proxy", proxy, "--noproxy", "" if proxy else "*", "--output", dest, "--url", url],
                    timeout=timeout + 2, check=True,
                )
                return validate(resource, dest), urlsplit(url).hostname
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
    return None, None


def refresh(resource, sources, socks, directory, **download_policy):
    groups = resource.mirrors
    if resource.name in sources:
        urls = sources[resource.name]
        groups = [[url] for url in urls] if resource.name in ("bridges.txt", "whitelist-vless.txt") else [urls]
    payloads, hosts = [], []
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        dest = Path(temp) / "download"
        for mirrors in groups:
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


def update(directory, settings_path, socks, force, *, recovery=False):
    policy = settings(settings_path)
    sources = policy.get("mirrors", {})
    download_policy = {}
    if policy["strict_privacy"]:
        download_policy = {"private": True, "allow_bootstrap": policy["allow_direct_resource_bootstrap"]}
        if not policy["allow_direct_resource_bootstrap"]:
            if not (bool(socks) if isinstance(socks, str) else socks.is_socket()):
                return force
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with update_lock(directory / "updates.lock"):
        state = read_state(directory, strict=True)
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
        with ThreadPoolExecutor(max_workers=6) as pool:
            jobs = {pool.submit(refresh, item, sources, socks, directory, **download_policy): item for item in due}
            for job in as_completed(jobs):
                item = jobs[job]
                try:
                    hosts = job.result()
                except OSError:
                    hosts = []
                entry = state.setdefault(item.name, {})
                entry.update(attempt=int(time.time()), result="ok" if hosts else "failed")
                if hosts:
                    entry.update(updated=int(time.time()), mirrors=hosts)
                print(f"{item.name}: " + (", ".join(hosts) if hosts else "загрузка не удалась"), flush=True)
                save(directory / "updates.json", json.dumps(state, indent=2).encode())
                publish_status(state)
        if any(item.name in ("bridges.txt", "whitelist-vless.txt") and
               state[item.name]["result"] == "ok" for item in due):
            try:
                publish_vless_feed(directory, private=policy["strict_privacy"])
            except (OSError, UnicodeError):
                print("VLESS: не удалось подготовить список для активного подключения", flush=True)
        return any(state[item.name]["result"] == "failed" for item in due)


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
                    recovery=args.action == "recover")
    if failed and args.action == "force":
        raise SystemExit(1)


if __name__ == "__main__":
    main()

