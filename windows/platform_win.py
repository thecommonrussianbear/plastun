"""Windows process ownership and reversible per-user proxy settings."""

import atexit
import ctypes
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import winreg


# A per-user DOS drive mapping works even when the volume has no 8.3 names.
_aliases = {}


def _dos_api():
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.DefineDosDeviceW.argtypes = [W.DWORD, W.LPCWSTR, W.LPCWSTR]
    api.DefineDosDeviceW.restype = W.BOOL
    api.GetLogicalDrives.restype = W.DWORD
    return api


def release_aliases():
    """Remove only the exact drive mappings created by this process."""
    api = _dos_api()
    for device, target in reversed(list(_aliases.values())):
        api.DefineDosDeviceW(0x0001 | 0x0002 | 0x0004 | 0x0008, device, target)
    _aliases.clear()


atexit.register(release_aliases)


def ascii_alias(path):
    """Map a directory to an ASCII drive for native ANSI-only path handling."""
    target = Path(path).resolve()
    if str(target).isascii():
        return target
    key = os.path.normcase(str(target))
    if key in _aliases:
        return Path(_aliases[key][0] + "/")
    text = str(target)
    native = "\\??\\UNC\\" + text[2:] if text.startswith("\\\\") else "\\??\\" + text
    api = _dos_api()
    drives = api.GetLogicalDrives()
    error = 0
    for index in range(25, 2, -1):
        if drives & (1 << index):
            continue
        device = f"{chr(ord('A') + index)}:"
        ctypes.set_last_error(0)
        if api.DefineDosDeviceW(0x0001 | 0x0008, device, native):
            _aliases[key] = (device, native)
            return Path(device + "/")
        error = ctypes.get_last_error()
    detail = f": {ctypes.WinError(error)}" if error else ""
    raise ValueError("Не удалось создать ASCII-диск для Tor" + detail)


class BasicLimits(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", W.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", W.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]


class IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                 "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class Job:
    def __init__(self):
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        self.api.CreateJobObjectW.argtypes = [ctypes.c_void_p, W.LPCWSTR]
        self.api.CreateJobObjectW.restype = W.HANDLE
        self.api.SetInformationJobObject.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD]
        self.api.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
        self.api.CloseHandle.argtypes = [W.HANDLE]
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        info = ExtendedLimits()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            self.close()
            raise ctypes.WinError(ctypes.get_last_error())

    def add(self, process):
        if not self.api.AssignProcessToJobObject(self.handle, W.HANDLE(int(process._handle))):
            process.kill()
            process.wait()
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None


class Proxy:
    key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def __init__(self, state):
        self.path = Path(state) / "proxy-backup.json"

    @staticmethod
    def notify():
        internet = ctypes.WinDLL("wininet", use_last_error=True)
        internet.InternetSetOptionW.argtypes = [W.HANDLE, W.DWORD, ctypes.c_void_p, W.DWORD]
        for option in (39, 37):
            if not internet.InternetSetOptionW(None, option, None, 0):
                raise ctypes.WinError(ctypes.get_last_error())

    def restore(self):
        if not self.path.exists():
            return
        entries = json.loads(self.path.read_text(encoding="utf-8"))
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key) as key:
            for name, previous, kind, applied in entries:
                try:
                    current = winreg.QueryValueEx(key, name)[0]
                except FileNotFoundError:
                    continue
                if current != applied:
                    continue
                if previous is None:
                    winreg.DeleteValue(key, name)
                else:
                    winreg.SetValueEx(key, name, 0, kind, previous)
        self.notify()
        self.path.unlink()

    def enable(self, port):
        self.restore()
        changes = {"AutoConfigURL": (winreg.REG_SZ, ""), "ProxyServer": (winreg.REG_SZ, f"http=127.0.0.1:{port};https=127.0.0.1:{port};socks=127.0.0.1:{port}"),
                   "ProxyOverride": (winreg.REG_SZ, "<local>"), "ProxyEnable": (winreg.REG_DWORD, 1)}
        entries = []
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key) as key:
            for name, (kind, value) in changes.items():
                try:
                    previous, previous_kind = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    previous, previous_kind = None, kind
                entries.append((name, previous, previous_kind, value))
            temp = self.path.with_suffix(".tmp")
            temp.write_text(json.dumps(entries), encoding="utf-8")
            temp.replace(self.path)
            for name, (kind, value) in changes.items():
                winreg.SetValueEx(key, name, 0, kind, value)
        self.notify()


def guard_proxy(state,pipe):
    import msvcrt,time
    pipe.read(1)
    proxy=Proxy(state)
    if not proxy.path.exists():return
    with (Path(state)/"instance.lock").open("a+b") as lock:
        for _ in range(100):
            lock.seek(0)
            try:msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            except OSError:
                time.sleep(.1)
                continue
            proxy.restore()
            return
        raise RuntimeError("Instance lock still held")
