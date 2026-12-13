"""Measure a bridge in its own Tor process and rank future connections."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
from threading import Event
import time

import resources
from shared_policy import BRIDGE_CHECKS

BOOTSTRAP_TIMEOUT = 75
REQUEST_TIMEOUT = 10


def linux_source_addresses():
    import fcntl

    addresses = []
    try:
        routes = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query:
            for row in routes:
                fields = row.split()
                if len(fields) >= 4 and fields[1] == "00000000" and fields[0] not in ("lo", "plastun0"):
                    try:
                        name = struct.pack("256s", fields[0].encode())
                        address = fcntl.ioctl(query, 0x8915, name)[20:24]  # SIOCGIFADDR
                        addresses.append(socket.inet_ntoa(address))
                    except OSError:
                        pass
        ipv6_default_interfaces = set()
        for row in Path("/proc/net/ipv6_route").read_text(encoding="ascii").splitlines():
            fields = row.split()
            if len(fields) >= 10 and fields[0] == "0" * 32 and fields[1] == "00" and int(fields[8], 16) & 1:
                ipv6_default_interfaces.add(fields[9])
        for row in Path("/proc/net/if_inet6").read_text(encoding="ascii").splitlines():
            address, _, _, scope, _, interface = row.split()
            if scope == "00" and interface in ipv6_default_interfaces and interface not in ("lo", "plastun0"):
                addresses.append(str(ipaddress.IPv6Address(int(address, 16))))
    except (OSError, ValueError):
        pass
    return addresses


def windows_source_addresses():
    # GetIpAddrTable keeps working while a TUN owns the default route.
    import ctypes

    api = ctypes.WinDLL("iphlpapi").GetIpAddrTable
    size = ctypes.c_ulong()
    if api(None, ctypes.byref(size), False) != 122:  # ERROR_INSUFFICIENT_BUFFER
        return []
    table = ctypes.create_string_buffer(size.value)
    if api(table, ctypes.byref(size), False) != 0:
        return []
    count, = struct.unpack_from("=I", table)
    addresses = []
    for index in range(min(count, (size.value - 4) // 24)):
        offset = 4 + index * 24
        flags, = struct.unpack_from("=H", table, offset + 22)
        if flags & 0x48 == 0:  # Neither MIB_IPADDR_DISCONNECTED nor MIB_IPADDR_DELETED.
            addresses.append(socket.inet_ntoa(table[offset:offset + 4]))
    return addresses


def network_profile(policy):
    addresses = windows_source_addresses() if os.name == "nt" else linux_source_addresses()
    addresses = {address for address in addresses if usable_source(address)}
    if not addresses:
        # UDP connect asks the kernel for the source address without sending a packet.
        for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as route:
                    route.connect((address, 443))
                    source = route.getsockname()[0]
                    if usable_source(source):
                        addresses.add(source)
            except OSError:
                continue
    if not addresses:
        return None
    profile = f"{sorted(addresses)}|{int(policy['whitelist'])}|{int(policy['anti_dpi'])}"
    country = policy.get("exit_country")
    return digest(f"{profile}|{country}" if country else profile)


def usable_source(address):
    ip = ipaddress.ip_address(address)
    return (not (ip.is_loopback or ip.is_unspecified or ip.is_link_local)
            and address not in ("172.19.0.1", "fdfe:dcba:9876::1"))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class BridgeHistory:
    def __init__(self, path, now=time.time):
        self.path = path
        self.now = now

    def read(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {}

    def fresh(self, entries):
        if not isinstance(entries, dict):
            return {}
        return {key: value for key, value in entries.items() if isinstance(value, list)
                and len(value) == 3 and all(type(n) is int and n >= 0 for n in value)
                and 0 <= self.now() - value[0] < BRIDGE_CHECKS["profile_timeout"]}

    def record(self, profile, bridge, elapsed):
        data = {key: self.fresh(entries) for key, entries in self.read().items()}
        entries = data.setdefault(profile, {})
        key = digest(bridge)
        _, old_ms, streak = entries.get(key, (0, 0, 0))
        if elapsed is None:
            entries[key] = [int(self.now()), 0, 0]
        else:
            ms = max(1, round(elapsed * 1000))
            entries[key] = [int(self.now()), (old_ms + ms) // 2 if streak else ms, min(streak + 1, 3)]
        try:
            recent = sorted(((key, values) for key, values in data.items() if values),
                            key=lambda item: max(row[0] for row in item[1].values()), reverse=True)
            resources.save(self.path, json.dumps(dict(recent[:16])).encode())
        except OSError:
            pass

    def rank(self, profile, bridges):
        entries = self.fresh(self.read().get(profile))
        measured = [(bridge, entries[digest(bridge)]) for bridge in bridges if digest(bridge) in entries]
        return [bridge for bridge, (_, _, streak) in sorted(measured, key=lambda item: (
            -min(item[1][2], 2), item[1][1])) if streak]

    def next_candidate(self, profile, bridges):
        entries = self.fresh(self.read().get(profile))
        # Warm candidates selected recently are rechecked after unmeasured candidates.
        return min(bridges, key=lambda bridge: entries.get(digest(bridge), (0,))[0], default=None)


def measure(socks, url, size, cancel):
    if cancel.is_set():
        return None
    try:
        args = [resources.CURL, "--disable", "--silent", "--fail", "--proto", "=https",
                "--noproxy", "", "--proxy", socks, "--proxy-user", "plastun-check:check",
                "--max-time", str(REQUEST_TIMEOUT), "--max-filesize", str(size or 16384),
                "--output", os.devnull, "--write-out", "%{http_code} %{size_download} %{time_total}", "--url", url]
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True, **options) as process:
            deadline = time.monotonic() + REQUEST_TIMEOUT + 1
            while True:
                if cancel.is_set() or time.monotonic() >= deadline:
                    process.kill()
                    return None
                try:
                    output, _ = process.communicate(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    pass
            if process.returncode:
                return None
        status, count, duration = output.split()
        if status == "200" and (not size or int(count) == size):
            return float(duration)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def healthy(socks, cancel):
    return any(measure(socks, url, 0, cancel) is not None for url in BRIDGE_CHECKS["health_urls"])


class BridgeChecks:
    """One worker. Its results are applied only to the network that started them."""

    def __init__(self, path, policy, candidates, main_socks, probe, clock=time.monotonic):
        self.history = BridgeHistory(path)
        self.policy = policy
        self.candidates = candidates if policy["adaptive_bridges"] else []
        self.main_socks = main_socks
        self.probe = probe
        self.clock = clock
        self.cancel = Event()
        self.executor = ThreadPoolExecutor(max_workers=1) if policy["adaptive_bridges"] else None
        self.pending = None
        self.profile = None
        self.next_health = 0
        self.next_probe = 0
        self.failures = 0
        self.generation = 0
        self.epoch = 0
        self.next_profile = 0

    def tick(self, ready, generation):
        if self.executor is None:
            return False
        now = self.clock()
        profile = self.profile
        if now >= self.next_profile:
            profile = network_profile(self.policy)
            self.next_profile = now + 2
        if self.profile != profile or self.generation != generation:
            self.cancel.set()
            self.cancel = Event()
            self.epoch += 1
            self.profile = profile
            self.generation = generation
            self.failures = 0
            self.next_health = now
            self.next_probe = now + BRIDGE_CHECKS["health_interval"]
        if self.pending is not None:
            if not self.pending.done():
                return False
            try:
                result = self.pending.result()
            except (OSError, ValueError, subprocess.SubprocessError):
                result = None
            self.pending = None
            if result is not None and ready and result[0:2] == (profile, self.epoch):
                _, _, candidate, value = result
                if candidate is None:
                    self.failures = 0 if value else self.failures + 1
                    if self.failures >= BRIDGE_CHECKS["failure_threshold"]:
                        self.failures = 0
                        return True
                else:
                    self.history.record(profile, candidate, value)
        if not ready or profile is None:
            return False
        epoch, cancel = self.epoch, self.cancel
        if now >= self.next_health:
            self.next_health = now + BRIDGE_CHECKS["health_interval"]
            self.pending = self.executor.submit(
                lambda: (profile, epoch, None, healthy(self.main_socks, cancel)))
        elif self.failures == 0 and self.candidates and now >= self.next_probe:
            candidate = self.history.next_candidate(profile, self.candidates)
            self.next_probe = now + BRIDGE_CHECKS["probe_interval"]
            self.pending = self.executor.submit(
                lambda: (profile, epoch, candidate, self.probe(candidate, cancel)))
        return False

    def close(self):
        self.cancel.set()
        if self.executor is not None:
            self.executor.shutdown(wait=True, cancel_futures=True)
