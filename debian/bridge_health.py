"""Measure a bridge in its own Tor process and rank future connections."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
from statistics import median
import uuid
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
    if policy.get("strict_privacy"):
        profile += "|private"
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
                and len(value) in (3,4) and all(type(n) is int and n >= 0 for n in value)
                and 0 <= self.now() - value[0] < BRIDGE_CHECKS["profile_timeout"]}

    def record(self, profile, bridge, elapsed):
        data = {key: self.fresh(entries) for key, entries in self.read().items()}
        entries = data.setdefault(profile, {})
        key = digest(bridge)
        prior=entries.get(key,(0,0,0))
        _,old_ms,streak=prior[:3]
        if elapsed is None:
            entries[key] = [int(self.now()), 0, 0, 2 if len(prior)==4 else 1]
        else:
            ms = max(1, round(elapsed * 1000))
            entries[key] = [int(self.now()), (old_ms + ms) // 2 if streak else ms, min(streak + 1, 3)]
        try:
            recent = sorted(((key, values) for key, values in data.items() if values),
                            key=lambda item: max(row[0] for row in item[1].values()), reverse=True)
            resources.save(self.path, json.dumps(dict(recent[:16])).encode())
        except OSError:
            pass

    def available(self,profile,bridges,personal=False):
        entries=self.fresh(self.read().get(profile))
        return [bridge for bridge in bridges if len(row:=entries.get(digest(bridge),()))!=4 or
                (personal and row[3]<2)]

    def rank(self, profile, bridges):
        entries = self.fresh(self.read().get(profile))
        measured = [(bridge, row) for bridge in bridges if (row := entries.get(digest(bridge)))]
        return [bridge for bridge, (_, _, streak) in sorted((pair for pair in measured if len(pair[1])==3), key=lambda item: (
            -min(item[1][2], 2), item[1][1])) if streak]

    def next_candidate(self, profile, bridges):
        entries = self.fresh(self.read().get(profile))
        # Warm candidates selected recently are rechecked after unmeasured candidates.
        return min(bridges, key=lambda bridge: entries.get(digest(bridge), (0,))[0], default=None)


def measure(socks, url, size, cancel, *, identity="plastun-check", password="check"):
    if cancel.is_set():
        return None
    try:
        args = [resources.CURL, "--disable", "--silent", "--fail", "--proto", "=https",
                "--noproxy", "", "--proxy", socks, "--proxy-user", f"{identity}:{password}",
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


def healthy(socks, cancel, *, fresh=False):
    identity = uuid.uuid4().hex if fresh else "plastun-check"
    return any(measure(socks, url, 0, cancel, identity=identity) is not None
               for url in BRIDGE_CHECKS["health_urls"])


@dataclass(frozen=True)
class ProbeSample:
    elapsed: float
    faster: bool


def measure_candidate(socks, main_socks, cancel):
    url = BRIDGE_CHECKS["download_url"]
    size = BRIDGE_CHECKS["download_bytes"]
    if main_socks is None:
        elapsed = measure(socks, url, size, cancel)
        return None if elapsed is None else ProbeSample(elapsed, False)
    samples, ratios = [], []
    for attempt in range(3):
        routes = (socks, main_socks) if attempt % 2 == 0 else (main_socks, socks)
        times = {route: measure(route, url, size, cancel) for route in routes}
        candidate, current = times[socks], times[main_socks]
        if candidate is None or candidate <= 0:
            return None
        samples.append(candidate)
        if current is None or current <= 0:
            return ProbeSample(median(samples), False)
        ratios.append(candidate / current)
    factor = (100 - BRIDGE_CHECKS["promotion_gain_percent"]) / 100
    return ProbeSample(median(samples), median(ratios) <= factor)


def downloaded_bridge_reader(directory, own, policy):
    """Re-read validated downloaded bridges for the next background probe."""
    obfuscated = any(policy.get(key, False) for key in ("obfuscated_only", "whitelist", "strict_privacy"))
    previous = None
    candidates = []

    def load():
        nonlocal previous, candidates
        if policy.get("custom_only", False):
            return []
        path = resources.cache_file(directory, "bridges.txt")
        try:
            stat = path.stat()
            revision = path, stat.st_mtime_ns, stat.st_size
            if revision != previous:
                lines = resources.bridge_lines(path.read_text(encoding="utf-8"), obfuscated)
                candidates = [line for line in lines if line not in own]
                previous = revision
        except (OSError, UnicodeError):
            pass
        return candidates

    return load


class BridgeChecks:
    """Health and candidate checks run independently and carry their connection generation."""

    def __init__(self, path, policy, candidates, main_socks, probe, clock=time.monotonic, *,
                 custom=(), refresh=None, reject_transport=None, custom_path=None):
        self.history = BridgeHistory(path)
        self.policy = policy
        self.candidates = candidates if policy["adaptive_bridges"] else []
        self.custom = set(custom)
        self.custom_path=custom_path
        self.refresh = refresh
        self.reject_transport = reject_transport
        self.promotion = None
        self.promoted_at = float("-inf")
        self.main_socks = main_socks
        self.probe = probe
        self.clock = clock
        self.cancel = Event()
        self.executor = ThreadPoolExecutor(max_workers=2 if policy["adaptive_bridges"] else 1)
        self.pending = None
        self.probing = None
        self.probe_cancel = Event()
        self.activating = False
        self.confirmed = False
        self.profile = None
        self.active_batch = ()
        self.testing_exits = False
        self.next_health = 0
        self.next_probe = 0
        self.failures = 0
        self.generation = 0
        self.epoch = 0
        self.next_profile = 0
        self.outage = None
        self.last_tick = time.time()
        self.rounds = 0
        self.fresh = False
        self.resumed = False

    def tick(self, ready, generation, active=()):
        self.active_batch = tuple(active)
        self.promotion = None
        self.confirmed = False
        now = self.clock()
        wall = time.time()
        self.resumed = wall - self.last_tick > 30
        self.last_tick = wall
        if self.resumed:
            self.next_profile = now
        profile = self.profile
        if now >= self.next_profile:
            profile = network_profile(self.policy)
            self.next_profile = now + 2
        if self.resumed or self.profile != profile:
            self.outage = None
            self.rounds = 0
            self.fresh = True
        if self.resumed or self.profile != profile or self.generation != generation:
            self.cancel.set()
            self.cancel = Event()
            self.cancel_probe()
            self.epoch += 1
            self.profile = profile
            self.generation = generation
            self.failures = 0
            self.next_health = now
            self.next_probe = now + BRIDGE_CHECKS["health_interval"]
        if self.pending is not None and self.pending.done():
            result = self.result(self.pending)
            self.pending = None
            if result is not None and ready and result[:2] == (profile, self.epoch):
                passed = result[2]
                self.fresh = not passed
                if passed:
                    self.rounds = 0
                    self.outage = None
                elif not self.activating and self.outage is None:
                    self.outage = now
                self.failures = 0 if passed else self.failures + 1
                if not passed:
                    if self.reject_transport is not None:
                        self.reject_transport()
                    self.cancel_probe()
                    self.next_health = min(self.next_health, now + 10)
                if self.activating or self.failures >= BRIDGE_CHECKS["failure_threshold"]:
                    fresh_trial = self.activating
                    self.confirmed = self.activating and passed
                    self.activating = False
                    self.failures = 0
                    if not passed:
                        if not fresh_trial:
                            self.rounds += 1
                        return True
        if self.probing is not None and self.probing.done():
            result = self.result(self.probing)
            self.probing = None
            if result is not None and ready and result[:2] == (profile, self.epoch):
                _, _, candidate, value = result
                self.history.record(profile, candidate, value.elapsed if value else None)
                if (value is None and candidate in self.custom and
                        not self.history.available(profile,[candidate],personal=True)):
                    self.custom.discard(candidate)
                    if self.custom_path:
                        try:
                            content=self.custom_path.read_bytes()
                            kept=[line for line in content.decode().splitlines(keepends=True)
                                  if line.strip().removeprefix("Bridge ").strip()!=candidate]
                            if self.custom_path.read_bytes()==content:resources.save(self.custom_path,"".join(kept).encode())
                        except (OSError,UnicodeError):pass
                if value and value.faster and self.failures == 0 and self.can_promote(now, active,candidate):
                    if self.refresh is not None:
                        self.candidates = self.refresh()
                    if candidate in self.candidates or candidate in self.custom:
                        self.promotion = candidate
        if self.testing_exits:
            self.promotion = None
        if not ready or profile is None:
            return False
        epoch, cancel = self.epoch, self.cancel
        if self.pending is None and now >= self.next_health:
            self.next_health = now + BRIDGE_CHECKS["health_interval"]
            fresh = self.activating or self.fresh
            self.pending = self.executor.submit(
                lambda: (profile, epoch, healthy(self.main_socks, cancel, fresh=True) if fresh
                        else healthy(self.main_socks, cancel)))
        elif (not self.testing_exits and self.policy["adaptive_bridges"] and self.pending is None and self.probing is None
              and not self.activating and self.failures == 0 and self.outage is None and now >= self.next_probe):
            self.next_probe = now + BRIDGE_CHECKS["probe_interval"]
            if self.refresh is not None:
                self.candidates = self.refresh()
            active_bridge = active[0] if len(active) == 1 else None
            candidates = [bridge for bridge in [*self.candidates,*sorted(self.custom)] if bridge != active_bridge]
            candidate = self.history.next_candidate(profile, candidates)
            if candidate is not None:
                main_socks = self.main_socks if self.can_promote(now, active,candidate) else None
                probe_cancel = self.probe_cancel
                def sample():
                    value = self.probe(candidate, probe_cancel, main_socks)
                    if value is None and not probe_cancel.is_set() and not healthy(self.main_socks,probe_cancel,fresh=True):
                        return None
                    return None if probe_cancel.is_set() else (profile, epoch, candidate, value)
                self.probing = self.executor.submit(sample)
        return False

    def needs_reset(self):
        return self.rounds >= 3 and self.outage is not None and self.clock() - self.outage >= 180

    def cancel_probe(self):
        self.probe_cancel.set()
        self.probe_cancel = Event()

    @staticmethod
    def result(future):
        try:
            return future.result()
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def refresh_fallback(self, batches):
        if self.refresh is None:
            return
        known = {bridge for batch in batches for bridge in batch}
        added = [bridge for bridge in self.history.available(self.profile,self.refresh()) if bridge not in known]
        batches.extend(added[index:index + 12] for index in range(0, len(added), 12))

    def can_promote(self, now, active, candidate=None):
        return (bool(active) and not self.activating and (not self.custom.intersection(active) or candidate in self.custom)
                and now - self.promoted_at >= BRIDGE_CHECKS["promotion_cooldown"])

    def promoted(self):
        self.promoted_at = self.clock()
        self.activating = True

    def close(self):
        self.cancel.set()
        self.cancel_probe()
        self.executor.shutdown(wait=True, cancel_futures=True)


class AdaptiveRoutes:
    """Choose Tor isolation groups by listener on Linux or SOCKS credentials on Windows."""

    def __init__(self, runtime, clock=time.monotonic, *, port=None):
        self.port = port
        self.clock = clock
        self.link = runtime / ("route.id" if port else "tor.sock")
        self.paths = [runtime / f"route{i}.sock" for i in range(3)]
        self.select(0)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.cancel = Event()
        self.pending = self.context = None
        self.reset()

    def listeners(self):
        return [f"SocksPort unix:{p} IsolateSOCKSAuth" for p in self.paths]

    def select(self, index):
        tmp = self.link.with_suffix(".next")
        tmp.unlink(missing_ok=True)
        if self.port:
            tmp.write_bytes(str(index).encode("ascii"))
        else:
            tmp.symlink_to(self.paths[index].name)
        tmp.replace(self.link)
        self.active = index

    def reset(self):
        self.cancel.set()
        self.cancel = Event()
        self.baseline = None
        self.slow = 0
        self.due = self.clock() + 30
        self.compare_at = 0

    def sample(self, index, cancel):
        if self.port:
            return measure(f"socks5h://127.0.0.1:{self.port}", BRIDGE_CHECKS["download_url"],
                           BRIDGE_CHECKS["download_bytes"], cancel,
                           identity=f"plastun-route-{index}", password="update")
        return measure(f"socks5h://localhost{self.paths[index]}", BRIDGE_CHECKS["download_url"],
                       BRIDGE_CHECKS["download_bytes"], cancel, identity="plastun", password="plastun")

    def check(self, active, cancel, compare):
        current = self.sample(active, cancel)
        if not compare or cancel.is_set():
            return current, None
        # Warm each alternative before timing it to avoid measuring circuit setup.
        candidates = [i for i in range(len(self.paths)) if i != active]
        viable = [i for i in candidates if self.sample(i, cancel) is not None]
        if not viable or cancel.is_set():
            return current, None
        times = {i: [] for i in [active] + viable}
        for n in range(3):
            for i in list(times)[n:] + list(times)[:n]:
                if cancel.is_set():
                    return None, None
                value = self.sample(i, cancel)
                times[i].append(value if value else float("inf"))
        best = min(viable, key=lambda i: median(times[i]))
        score = median(times[best])
        old = median(times[active])
        if score < float("inf") and score <= old * 0.75 and old - score >= 0.2:
            return score, best
        return current, None

    def tick(self, ready, generation, profile, pin=None):
        context = (ready, generation, profile)
        if self.context != context:
            self.context = context
            self.reset()
        now = self.clock()
        if self.pending is not None:
            if not self.pending.done():
                return False
            future, self.pending = self.pending, None
            if self.token is not self.cancel:
                return False
            self.due = now + 120
            try:
                value, winner = future.result()
                if self.comparing and winner is None and pin is not None and not pin.fixed:
                    # A congested exit may slow down every circuit in this group.
                    with pin.schedule_lock:
                        if not pin.busy:
                            pin.next_try = min(pin.next_try, now)
                if winner is not None:
                    self.select(winner)
                    self.baseline, self.slow = value, 0
                    self.compare_at = now + 900
                    return True
            except (OSError, ValueError):
                return False
            if value is None or value >= 3 or (self.baseline is not None and
                    value >= max(self.baseline * 1.6, self.baseline + 0.5)):
                self.slow += 1
                if self.slow == 1:
                    self.due = now + 30
                elif now >= self.compare_at:
                    self.due = now
            else:
                self.slow = 0
                self.baseline = value if self.baseline is None else 0.8*self.baseline + 0.2*value
        if ready and now >= self.due:
            compare = self.slow >= 2 and now >= self.compare_at
            if compare:
                self.compare_at = now + 300
            self.comparing = compare
            self.token = self.cancel
            self.pending = self.pool.submit(self.check, self.active, self.cancel, compare)
        return False

    def close(self):
        self.cancel.set()
        self.pool.shutdown(wait=True)
