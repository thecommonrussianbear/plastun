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


def wait_for_route(proc):
    # Interface creation precedes installation of the policy routing rules.
    # Query the actual TCP destination without sending a packet.
    deadline = time.monotonic() + 20
    last = "no route"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"TUN exited before route installation: {proc.returncode}")
        result = subprocess.run(
            ["ip", "-j", "-4", "route", "get", TARGET, "ipproto", "tcp", "dport", "8443"],
            capture_output=True, text=True, timeout=3,
        )
        last = (result.stdout or result.stderr).strip()
        if result.returncode == 0:
            routes = json.loads(result.stdout)
            if routes and routes[0].get("dev") == NAME:
                return
        time.sleep(.1)
    raise TimeoutError(f"TCP route to {TARGET} did not select {NAME}: {last}")


def exchange(proc, server):
    # Never reuse a listener for a retry after a connection has been made.
    # A delayed upstream connection could be mistaken for the next request.
    if sys.platform.startswith("linux"):
        wait_for_route(proc)
        client = socket.create_connection((TARGET, 8443), timeout=1)
    else:
        for _ in range(15):
            if proc.poll() is not None:
                raise RuntimeError("TUN process exited")
            try:
                client = socket.create_connection((TARGET, 8443), timeout=1)
                break
            except OSError:
                time.sleep(.25)
        else:
            raise TimeoutError("No TCP connection over TUN")

    with client:
        nonce = secrets.token_bytes(32)
        client.sendall(nonce)
        with server.accept()[0] as peer:
            peer.settimeout(3)
            with peer.makefile("rb") as inbound:
                received = inbound.read(32)
            if received != nonce:
                raise AssertionError(f"TUN request mismatch: received {len(received)}/32 bytes")
            peer.sendall(nonce[::-1])
        with client.makefile("rb") as response:
            received = response.read(32)
        if received != nonce[::-1]:
            raise AssertionError(f"TUN response mismatch: received {len(received)}/32 bytes")


def removed():
    if os.name == "nt":
        command = ("if (Get-NetRoute -DestinationPrefix '" + TARGET +
                   "/32' -ErrorAction SilentlyContinue) {exit 1}; exit 0")
        return subprocess.run(["powershell.exe","-NoProfile","-Command",command],timeout=12).returncode == 0
    return NAME not in dict(socket.if_nameindex()).values()


def run(binary):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("CI runner only")
    for cycle in range(2):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind((HOST,0))
            listener.listen()
            listener.settimeout(2)
            cfg=configuration(listener.getsockname()[1])
            Path(tmp,"tun.json").write_text(json.dumps(cfg),encoding="utf-8")
            if not removed():
                raise RuntimeError("Test route already in use")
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
