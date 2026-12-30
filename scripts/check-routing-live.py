"""Replay strict routing on loopback. Only the TUN and the Tor peer are fixtures."""
import contextlib
import ipaddress
import json
from pathlib import Path
import runpy
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LOCAL = "127.0.0.1"


def bound(udp=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    sock.bind((LOCAL, 0))
    sock.settimeout(3)
    return sock


def query(port, kind, expected):
    ident = secrets.token_bytes(2)
    q = ident + bytes.fromhex("01000001000000000000") + b"\x05probe\x07invalid\0" + struct.pack("!HH", kind, 1)
    with bound(True) as client:
        client.sendto(q, (LOCAL, port))
        reply, _ = client.recvfrom(2048)
    assert reply[:2] == ident and reply[3] & 15 == 0 and reply[6:8] == b"\0\1"
    size = 4 if kind == 1 else 16
    assert ipaddress.ip_address(reply[-size:]) in ipaddress.ip_network(expected)


def tcp(port, peer, expected, down):
    # A controlled SOCKS peer records the address selected for the Tor outbound.
    with socket.create_connection((LOCAL, port), timeout=5) as client:
        token = secrets.token_bytes(32)
        client.sendall(token)
        with peer.accept()[0] as stream, stream.makefile("rb") as reader:
            stream.settimeout(4)
            assert reader.read(3) == b"\x05\x01\x00"
            stream.sendall(b"\x05\x00")
            assert reader.read(3) == b"\x05\x01\x00"
            n = {1:4,4:16}[reader.read(1)[0]]
            assert ipaddress.ip_address(reader.read(n)) == ipaddress.ip_address(expected)
            assert reader.read(2) == struct.pack("!H", 8443)
            stream.sendall(bytes([5, 1 if down else 0, 0, 1]) + bytes(6))
            if not down:
                assert reader.read(len(token)) == token
                stream.sendall(token[::-1])
        try:
            answer = client.makefile("rb").read(len(token))
        except ConnectionResetError:
            if not down:
                raise
            answer = b""
        assert answer == (b"" if down else token[::-1])


def exercise(binary, assets, android=None):
    sys.path.insert(0, str(ROOT / "debian"))
    generate = runpy.run_path(str(ROOT / "debian/run"))["sing_box_config"]
    import resources
    with tempfile.TemporaryDirectory() as tmp, bound() as peer, bound(True) as sink:
        folder = Path(tmp)
        peer.listen()
        if android:
            cfg = json.loads(android.read_text(encoding="utf-8"))
            for ruleset in cfg["route"]["rule_set"]:
                ruleset["path"] = str(assets / Path(ruleset["path"]).name)
            cfg["experimental"]["cache_file"]["path"] = str(folder / "android.db")
        else:
            cfg = generate(999, folder, folder, assets, policy=resources.validate_settings({"strict_privacy": True}))
        assert cfg["route"]["final"] == "tor"
        assert cfg["dns"]["rules"][-1]["server"] == "dns-tor"
        assert next(s for s in cfg["dns"]["servers"] if s["tag"] == "dns-tor")["detour"] == "tor"
        tor = next(o for o in cfg["outbounds"] if o["tag"] == "tor")
        tor.clear()
        tor.update(type="socks", tag="tor", server=LOCAL, server_port=peer.getsockname()[1], version="5")
        cfg["inbounds"] = []
        cfg["route"]["auto_detect_interface"] = False
        cfg["log"] = {"level":"debug", "disabled":False, "output":str(folder/"engine.log")}
        targets = ["192.0.2.41", "2001:db8::41"]
        with contextlib.ExitStack() as stack:
            def add(tag, dest, port, udp):
                listener = stack.enter_context(bound(udp))
                number = listener.getsockname()[1]
                cfg["inbounds"].append(dict(type="direct", tag=tag, listen=LOCAL, listen_port=number,
                    network="udp" if udp else "tcp", override_address=dest, override_port=port))
                return number
            ports = [add(f"tcp-{i}", address, 8443, False) for i,address in enumerate(targets)]
            dns = add("dns-test", LOCAL, 53, True)
            control = add("control", LOCAL, sink.getsockname()[1], True)
            denied = add("denied", LOCAL, sink.getsockname()[1], True)
        cfg["route"]["rules"].insert(0, {"inbound":["control"],"outbound":"direct"})
        # No production DNS request may escape to the ordinary resolver.
        with bound(True) as resolver:
            next(s for s in cfg["dns"]["servers"] if s["tag"]=="dns-ru").update(
                server=LOCAL, server_port=resolver.getsockname()[1])
            (folder/"test.json").write_text(json.dumps(cfg), encoding="utf-8")
            proc = subprocess.Popen([str(binary),"run","-c","test.json"],cwd=folder)
            try:
                with bound(True) as client:
                    sink.settimeout(.25)
                    token=secrets.token_bytes(32)
                    for _ in range(40):
                        if proc.poll() is not None:
                            raise RuntimeError("Core stopped before routing test")
                        client.sendto(token,(LOCAL,control))
                        try:
                            if sink.recv(128)==token:
                                break
                        except TimeoutError:
                            pass
                    else:
                        raise TimeoutError("No UDP control packet")
                    for down in (False,True,False):
                        for port,addr in zip(ports,targets):
                            tcp(port,peer,addr,down)
                        query(dns,1,"198.18.0.0/15")
                        query(dns,28,"fc00::/18")
                        client.sendto(b"denied",(LOCAL,denied))
                        try:
                            assert sink.recv(128)!=b"denied", "UDP escaped strict routing"
                        except TimeoutError:
                            pass
                    resolver.settimeout(.2)
                    try:
                        resolver.recv(512)
                        raise AssertionError("Unexpected direct DNS")
                    except TimeoutError:
                        pass
                    assert proc.poll() is None
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        log = (folder/"engine.log").read_text(errors="replace")
        assert "inbound/direct[denied]: inbound packet connection" in log and "network=udp => reject" in log, "UDP rejection not observed"
        print("Strict DNS A/AAAA, TCP IPv4/IPv6, UDP rejection and peer outage/recovery passed")


if __name__ == "__main__":
    exercise(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(),
             Path(sys.argv[3]) if len(sys.argv) == 4 else None)
