"""Exercise the real Windows guard on parent death, isolated from Internet Settings."""
import os
import subprocess
import sys
import tempfile
import time
import uuid
import winreg
from pathlib import Path
from platform_win import Proxy, guard_proxy

def main():
    if len(sys.argv) > 1:
        mode, folder, token = sys.argv[1:]
        Proxy.key = r"Software\PlastunCITest-" + str(uuid.UUID(token))
        Proxy.notify = staticmethod(lambda: None)
        state = Path(folder)
        if mode=="interrupted":
            Proxy(state).enable(12334)
            os._exit(0)  # The guard and parent disappeared together.
        if mode=="restart":
            Proxy(state).restore()
            Proxy(state).restore()
            return
        if mode == "guard":
            (state / "guard-ready").touch()
            guard_proxy(state, sys.stdin.buffer)
            (state / "guard-done").touch()
            return
        if mode != "parent":
            raise ValueError(mode)
        import msvcrt
        with (state / "instance.lock").open("w+b") as lock:
            lock.write(b"0")
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            child = subprocess.Popen([sys.executable, __file__, "guard", folder, token], stdin=subprocess.PIPE)
            Proxy(state).enable(12334)
            (state / "parent-ready").touch()
            time.sleep(60)
            raise TimeoutError("Parent was not terminated")
    token = str(uuid.uuid4())
    key = r"Software\PlastunCITest-" + token
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        def wait(name):
            for _ in range(200):
                if (state / name).exists():
                    return
                time.sleep(.1)
            raise TimeoutError(name)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as h:
            winreg.SetValueEx(h, "ProxyServer", 0, winreg.REG_SZ, "original")
        parent = subprocess.Popen([sys.executable, __file__, "parent", tmp, token])
        try:
            wait("guard-ready")
            wait("parent-ready")
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as h:
                assert "127.0.0.1:12334" in winreg.QueryValueEx(h,"ProxyServer")[0]
                winreg.SetValueEx(h,"ProxyOverride",0,winreg.REG_SZ,"manual")
            parent.kill()
            parent.wait(10)
            wait("guard-done")
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as h:
                assert winreg.QueryValueEx(h,"ProxyServer")[0] == "original"
                assert winreg.QueryValueEx(h,"ProxyOverride")[0] == "manual"
            assert not (state / "proxy-backup.json").exists()
            print("Unexpected process termination and guard recovery passed")
            subprocess.run([sys.executable,__file__,"interrupted",tmp,token],timeout=20,check=True)
            assert (state/"proxy-backup.json").is_file()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as h:
                assert winreg.QueryValueEx(h,"ProxyEnable")[0]==1
            subprocess.run([sys.executable,__file__,"restart",tmp,token],timeout=20,check=True)
            assert not (state/"proxy-backup.json").exists()
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,key) as h:
                assert winreg.QueryValueEx(h,"ProxyServer")[0]=="original"
                assert winreg.QueryValueEx(h,"ProxyOverride")[0]=="manual"
                for field in ("AutoConfigURL","ProxyEnable"):
                    try:winreg.QueryValueEx(h,field)
                    except FileNotFoundError:continue
                    raise AssertionError("Leftover value "+field)
            print("Fresh process restored persistent settings after unclean shutdown")
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait(10)
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER,key)

if __name__ == "__main__":
    main()
