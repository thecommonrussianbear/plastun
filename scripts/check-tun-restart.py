"""Two real TUN lifecycles with a single TEST-NET route on a disposable runner."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
TARGET = "192.0.2.124"
NAME = "plci" + secrets.token_hex(3)


def configuration(port):
    return {"log":{"level":"error"},
            "inbounds":[dict(type="tun",tag="test",interface_name=NAME,stack="gvisor",
                             auto_route=True,dns_mode="disabled",address=["172.31.197.1/30"],
                             route_address=[TARGET+"/32"])],
            "route":{"final":"direct","rules":[dict(inbound=["test"],action="route",
                    outbound="direct",override_address=HOST,override_port=port)]},
            "outbounds":[dict(type="direct",tag="direct")]}


def exchange(proc, server):
    for _ in range(15):
        if proc.poll() is not None:
            raise RuntimeError("TUN process exited")
        try:
            with socket.create_connection((TARGET, 8443),timeout=1) as client:
                nonce = secrets.token_bytes(32)
                client.sendall(nonce)
                with server.accept()[0] as peer, peer.makefile("rb") as inbound:
                    peer.settimeout(3)
                    assert inbound.read(32) == nonce
                    peer.sendall(nonce[::-1])
                with client.makefile("rb") as response:
                    assert response.read(32) == nonce[::-1]
                return
        except OSError:
            time.sleep(.25)
    raise TimeoutError("No return traffic over TUN")


def removed():
    if os.name == "nt":
        command = ("if (Get-NetRoute -DestinationPrefix '" + TARGET +
                   "/32' -ErrorAction SilentlyContinue) {exit 1}; exit 0")
        return subprocess.run(["powershell.exe","-NoProfile","-Command",command],timeout=12).returncode == 0
    return NAME not in dict(socket.if_nameindex()).values()


def run(binary):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("CI runner only")
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        listener.bind((HOST,0))
        listener.listen()
        listener.settimeout(2)
        cfg=configuration(listener.getsockname()[1])
        Path(tmp,"tun.json").write_text(json.dumps(cfg),encoding="utf-8")
        assert removed(), "Test route already in use"
        for cycle in range(2):
            proc=subprocess.Popen([binary,"run","-c","tun.json"],cwd=tmp)
            try:
                exchange(proc,listener)
                exchange(proc,listener)
            finally:
                if cycle == 0:
                    proc.kill()
                else:
                    proc.terminate()
                try:
                    proc.wait(8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(5)
            for _ in range(10):
                if removed():
                    break
                time.sleep(.5)
            else:
                raise RuntimeError("Test interface or route leaked")
    print("TUN packet exchange, forced exit, cleanup and restart passed")


if __name__=="__main__":
    run(str(Path(sys.argv[1]).resolve()))
