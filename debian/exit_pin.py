"""Pin a single exit identity, independently of the bridge and SOCKS credentials."""
import base64
import ipaddress
import re
import secrets
import subprocess
import time
from threading import Lock, Thread

import resources
from shared_policy import DEFAULT_EXCLUDED_EXIT_COUNTRIES, DEFAULTS

# No usable exit before the first identity is selected from Tor's consensus.
PENDING = "0" * 40


def fingerprint(value):
    if not re.fullmatch("[A-F0-9]{40}", value):
        raise ValueError("Повреждён идентификатор выхода Tor")
    return value


def candidates(status, geoip, country, previous, locations=None):
    """Tor GETINFO ns/all has r,s records. Match its IPv4 addresses locally."""
    exits = {}
    ranks = {}
    eligible = None
    address = identity = None
    for line in status.splitlines():
        if line.startswith("r "):
            eligible = None
            address = identity = None
            row = line.split()
            try:
                identity = base64.b64decode(row[2] + "=", validate=True).hex().upper()
                address = int(ipaddress.IPv4Address(row[-3]))
            except (IndexError, ValueError):
                continue
        elif line.startswith("s ") and address is not None:
            flags = set(line.split())
            if ({"Exit", "Running", "Valid"} <= flags and not {"BadExit", "MiddleOnly"} & flags
                    and len(identity) == 40 and identity not in (previous, PENDING)):
                exits.setdefault(address, []).append(identity)
                eligible = identity
                ranks[identity] = ("Stable" in flags, "Fast" in flags, 0)
            address = None
        elif line.startswith("w ") and eligible is not None:
            fields = line.split()
            value = next((v[10:] for v in fields if v.startswith("Bandwidth=")), "")
            if "Unmeasured=1" not in fields and re.fullmatch("[0-9]{1,10}", value):
                ranks[eligible] = (*ranks[eligible][:2], int(value))
            eligible = None
    if not exits:
        return []
    result = []
    remaining = sorted(exits, reverse=True)
    with geoip.open(encoding="ascii", errors="replace") as ranges:
        for line in ranges:
            if not remaining:
                break
            fields = line.strip().split(",")
            if len(fields) != 3 or not all(item.isdecimal() for item in fields[:2]):
                continue
            start, end, code = int(fields[0]), int(fields[1]), fields[2].lower()
            while remaining and remaining[-1] <= end:
                ip = remaining.pop()
                if ip >= start and re.fullmatch("[a-z]{2}", code) and (
                        code == country if country else code not in DEFAULT_EXCLUDED_EXIT_COUNTRIES):
                    result.extend(exits[ip])
                    if locations is not None:
                        locations.update((relay,code.upper()) for relay in exits[ip])
    secrets.SystemRandom().shuffle(result)
    return sorted(result, key=ranks.__getitem__, reverse=True)


class ExitPin:
    def __init__(self, state, geoip, country, fixed=DEFAULTS["fixed_exit"]):
        self.scan_pending = False
        self.scan = {}
        self.locations = {}
        self.scan_folder = state / "profiles"
        self.fixed = fixed
        self.lock = Lock()
        self.stopped = False
        self.country = resources.normalize_exit_country(country)
        self.geoip = geoip
        self.path = state / f"exit-{self.country or 'any'}.id"
        try:
            self.current = fingerprint(self.path.read_text(encoding="ascii").strip()) if fixed else PENDING
        except FileNotFoundError:
            self.current = PENDING
        self.retry_file = self.path.with_suffix(".id.retry")
        self.needs_check = (fixed and self.current != PENDING and self.retry_file.is_file()
                            and self.retry_file.read_bytes() == self.current.encode("ascii"))
        self.fallback = False
        self.test = None
        self.count = 5
        self.interval_seconds = 15 * 60
        self.worker = None
        self.schedule_lock = Lock()
        self.last_finished = None
        self.next_try = 0
        self.error = ""

    def choices(self, control):
        with control() as command:
            status = command("GETINFO ns/all")
        self.locations={}
        return candidates(status, self.geoip, self.country, self.current,self.locations)

    def tested(self, control, report, compare=False):
        self.fallback = False
        verify = compare and self.needs_check
        self.scan={}
        choices=[] if verify else self.choices(control)
        if compare:self.scan_pending=False
        if compare and not self.fixed:
            for relay in choices:
                if relay in self.locations:
                    self.scan.setdefault(self.locations[relay],[]).append(relay)
        pool=list(choices)
        self.manual=not compare or self.fixed
        if not pool and not verify:
            return []
        if self.test is None:
            raise ValueError("Не настроена проверка нод")
        baseline = self.current if compare and self.current != PENDING else None
        if baseline:
            pool.append(baseline)
        measured = self.test(pool, report, baseline)
        if self.stopped:
            return []
        # None means startup failed. An empty list means rejected or cancelled.
        if measured is None:
            if baseline:
                return []
            self.fallback = True
            report("Тестовый Tor недоступен. Выбор по рейтингу Tor…")
            return pool[:1]
        if verify:
            if self.current not in measured:
                return []
            self.retry_file.unlink(missing_ok=True)
            self.needs_check = False
            return [self.current]
        return measured

    def install(self, control, selected, fallback=False):
        if self.stopped:
            raise OSError("Отключено")
        fingerprint(selected)
        previous = self.current
        with control() as command:
            command("SETCONF ExitNodes=$" + selected)
            try:
                if self.fixed:
                    if fallback:
                        resources.save(self.retry_file, selected.encode("ascii"))
                    resources.save(self.path, selected.encode("ascii"))
            except OSError:
                command("SETCONF ExitNodes=$" + previous)
                raise
            self.current = selected
            self.needs_check = self.fixed and fallback
            if self.fixed and not fallback:
                try:
                    self.retry_file.unlink(missing_ok=True)
                except OSError:
                    pass
            self.error = "Выход по рейтингу Tor · проверка в фоне" if fallback else ""
            self.schedule_next()
            command("SIGNAL NEWNYM")

    def schedule_next(self):
        with self.schedule_lock:
            self.last_finished = time.monotonic()
            self.next_try = self.last_finished + (15 if self.scan_pending and not self.fixed else 60 if self.current == PENDING or self.needs_check else self.interval_seconds)

    def update_option(self, key, value):
        resources.validate_probe_option(key, value)
        with self.schedule_lock:
            if key == resources.PROBE_COUNT:
                self.count = value
            else:
                self.interval_seconds = value * 60
                if not self.fixed and self.current != PENDING and self.last_finished is not None:
                    self.next_try = self.last_finished + self.interval_seconds

    def bootstrap(self, control):
        if not self.lock.acquire(blocking=False):
            return
        try:
            if self.stopped or self.fixed and self.current != PENDING and not self.needs_check:
                return
            pool = self.tested(control, lambda message: setattr(self, "error", message), compare=True)
            if not pool:
                self.error = "Нет проверенных выходов Tor. Повторим проверку." if self.current == PENDING else ""
            elif pool[0] != self.current:
                self.install(control, pool[0], self.fallback)
            else:
                self.error = ""
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            self.error = "Ожидание списка выходов Tor…" if self.current == PENDING else ""
        finally:
            self.schedule_next()
            self.lock.release()

    @property
    def busy(self):
        return self.lock.locked() or self.worker is not None and self.worker.is_alive()

    def can_probe(self, progress):
        if self.fixed:
            return (self.current == PENDING and progress >= 50) or (self.needs_check and progress >= 100)
        return progress >= 100

    def tick(self, control, now):
        if self.stopped or self.fixed and self.current != PENDING and not self.needs_check:
            return
        with self.schedule_lock:
            if now < self.next_try or self.busy:
                return
            self.next_try = now + 15
        self.worker = Thread(target=self.bootstrap, args=(control,), daemon=True)
        self.worker.start()
