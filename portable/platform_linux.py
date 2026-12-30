"""Linux process groups and reversible GNOME proxy settings."""

import json
import os
from pathlib import Path
import signal
import subprocess
import time


class Job:
    def __init__(self):
        self.children = []

    def add(self, process):
        self.children.append(process)

    def close(self):
        for child in self.children:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 4
        for child in self.children:
            try:
                child.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
            # Tor's transports share its process group, even if Tor has exited.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=2)
        self.children.clear()


class Proxy:
    schema = "org.gnome.system.proxy"

    def __init__(self, state):
        self.path = Path(state) / "proxy-backup.json"

    @staticmethod
    def get(schema, key):
        return subprocess.check_output(["gsettings", "get", schema, key], text=True, timeout=3).strip()

    @staticmethod
    def set(schema, key, value):
        subprocess.run(["gsettings", "set", schema, key, value], check=True, timeout=3)

    def restore(self):
        if not self.path.exists():
            return
        entries = json.loads(self.path.read_text(encoding="utf-8"))
        for schema, key, previous, applied in entries:
            if self.get(schema, key) == applied:
                self.set(schema, key, previous)
        self.path.unlink()

    def enable(self, port):
        if os.geteuid() == 0:
            raise RuntimeError("Системный прокси запускается обычным пользователем. Для root используйте TUN.")
        self.restore()
        changes = [(f"{self.schema}.{protocol}", key, value)
                   for protocol in ("http", "https", "socks")
                   for key, value in (("host", "'127.0.0.1'"), ("port", str(port)))]
        changes.extend(((f"{self.schema}.http", "use-authentication", "false"),
                        (self.schema, "mode", "'manual'")))
        entries = [(schema, key, self.get(schema, key), value) for schema, key, value in changes]
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(entries), encoding="utf-8")
        temporary.chmod(0o600)
        temporary.replace(self.path)
        for schema, key, _, value in entries:
            self.set(schema, key, value)
