"""Private desktop logs. Journalctl and update scheduling metadata are not modified."""
from datetime import datetime, timedelta
import os
import re
import stat
import threading
import time

RETENTION = 12 * 3600
CLEAN_INTERVAL = 300
MAX_BYTES = 512 * 1024
JOURNAL_LOCK = threading.Lock()


def _stamp(line, modified):
    # Go and the desktop event logs use RFC3339. Older VPN checks had local
    # time only. Reconstruct the previous day when a file crosses midnight.
    token, _, rest = line.partition(" ")
    try:
        if re.fullmatch(r"\d\d:\d\d:\d\d", token):
            clock = datetime.strptime(token, "%H:%M:%S").time()
            stamp = datetime.combine(datetime.fromtimestamp(modified).date(), clock)
            if stamp.timestamp() > modified + 1:
                stamp -= timedelta(days=1)
            return stamp.timestamp(), rest
        if "T" in token:
            return datetime.fromisoformat(token.replace("Z", "+00:00")).timestamp(), rest
        match = re.match(r"^(?:([+-]\d{4}) )?(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (.*)", line)
        if match:
            return datetime.fromisoformat(match[2] + (match[1] or "")).timestamp(), match[3]
    except (ValueError, OSError, OverflowError):
        pass
    return modified, line


def _read(path, *, strict=False):
    # Read only a bounded tail of regular files, including when the Debian
    # settings helper retrieves an update log from a service-owned directory.
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if os.name == "posix":
            parent = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
            try:
                fd = os.open(path.name, flags, dir_fd=parent)
            finally:
                os.close(parent)
        else:
            if path.is_symlink():
                return
            fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return
            if info.st_size > MAX_BYTES:
                stream.seek(-MAX_BYTES, 2)
                stream.readline(MAX_BYTES)
            lines = stream.read(MAX_BYTES).decode("utf-8", "replace").splitlines()
        # Walk backwards so legacy clock-only entries remain anchored to
        # the proper day even across multiple midnight boundaries.
        anchor = info.st_mtime
        rows = []
        for line in reversed(lines):
            anchor, message = _stamp(line, anchor)
            rows.append((anchor, message, line))
        yield from reversed(rows)
    except OSError:
        if strict:
            raise


def recent(path):
    cutoff = time.time() - RETENTION
    for file in (path.with_name(path.name + ".1"), path):
        for stamp, message, _ in _read(file):
            if stamp >= cutoff:
                yield stamp, message


def display(rows, limit=300):
    cutoff = time.time() - RETENTION
    ordered = sorted((row for row in rows if row[0] >= cutoff), key=lambda row: row[0])
    return [time.strftime("%H:%M:%S", time.localtime(stamp)) + "  " + message
            for stamp, message in ordered[-limit:]]


def _compact(path):
    from resources import save
    cutoff = time.time() - RETENTION
    current = []
    changed = False
    try:
        before = path.lstat()
    except FileNotFoundError:
        before = None
    if before is not None:
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            return
        changed = before.st_size > MAX_BYTES
        for stamp, text, line in _read(path, strict=True):
            if stamp < cutoff:
                changed = True
                continue
            # Migrate old clock-only and unmarked lines once, so rewriting
            # a mixed-age file cannot extend their life by another 12 h.
            if not re.match(r"^\d{4}-\d\d-\d\dT", line):
                line = datetime.fromtimestamp(stamp).astimezone().isoformat() + " " + text
                changed = True
            current.append(line)
    if not changed:
        return
    # Recheck the snapshot immediately before replacement. A different
    # process may have started the VPN or rotated a log during cleanup.
    if before is not None:
        after = path.lstat()
        if (not os.path.samestat(before, after) or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            return
    if current:
        save(path, ("\n".join(current) + "\n").encode("utf-8"))
    else:
        path.unlink(missing_ok=True)


def _entry(message):
    stamp = datetime.now().astimezone().isoformat(timespec="microseconds")
    return stamp + " " + message.rstrip("\r\n")


def elapsed(started):
    return f"{round((time.monotonic() - started) * 1000)} мс"


def _append(path, message):
    entry = (_entry(message) + "\n").encode("utf-8")
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return
        if info.st_size + len(entry) > MAX_BYTES:
            path.replace(path.with_name(path.name + ".1"))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND |
                 getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "ab") as output:
        output.write(entry)


def event(path, message=None):
    """Append under the updater lock. Keep full-file scans for maintenance."""
    from resources import update_lock
    try:
        if message is None and not path.is_file():
            return
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with update_lock(path.with_name(path.name.removesuffix(".1") + ".lock")):
            if message is None:
                _compact(path)
            else:
                _append(path, message)
    except OSError:
        pass  # Failed logging must not interrupt a download or a VPN.


def pump(stream, path):
    """Stamp child output and own the file here so no child holds a stale descriptor."""
    with stream:
        while raw := stream.readline(8192):
            try:
                with JOURNAL_LOCK:
                    _append(path, raw.decode("utf-8", "replace"))
            except OSError:
                continue  # Keep draining the pipe, even on a full disk.


class Maintenance:
    def __init__(self, profiles, resources, journal=None):
        self.profiles = profiles
        self.resources = resources
        self.journal = journal
        self.due = 0

    def tick(self, native_running):
        now = time.monotonic()
        if now < self.due:
            return
        self.due = now + CLEAN_INTERVAL
        for suffix in ("", ".1"):
            event(self.resources / ("updates.log" + suffix))
            event(self.profiles / ("app-updates.log" + suffix))
        if self.journal:
            with JOURNAL_LOCK:
                for path in (self.journal, self.journal.with_name(self.journal.name + ".1")):
                    try:
                        _compact(path)
                    except OSError:
                        pass
        if native_running:
            return  # Active profile logs are maintained by their Go writer.
        for name in ("vpn-checks.log", "switches.log", "updates.log"):
            for suffix in ("", ".1"):
                path = self.profiles / (name + suffix)
                try:
                    _compact(path)
                except OSError:
                    pass
