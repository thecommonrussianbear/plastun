"""Check standalone UDP discovery and unchanged data on loopback."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    return sock


def main(binary):
    with tempfile.TemporaryDirectory() as folder, udp() as target:
        with udp() as reserved:
            address = reserved.getsockname()
        config = {
            "inbounds": [dict(type="direct", network="udp", listen=address[0],
                              listen_port=address[1], override_address=address[0],
                              override_port=target.getsockname()[1])],
            "outbounds": [dict(tag="direct", type="direct"),
                          dict(tag="plastun-stream", type="plastun-stream", standalone=True)],
            "route": {"final":"direct", "rules":[
                dict(action="sniff"),
                dict(network="udp", action="sniff", sniffer=["plastun-discovery"]),
                dict(network="udp", protocol=["stun","plastun-discovery"],
                     udp_connect=True, outbound="plastun-stream")]}}
        path = Path(folder)/"config.json"
        path.write_text(json.dumps(config))
        proc = subprocess.Popen([binary,"run","-c",str(path)])
        try:
            with udp() as client:
                for _ in range(60):
                    if proc.poll() is not None:
                        raise RuntimeError("listener failed")
                    client.sendto(b"ordinary",address)
                    target.settimeout(.1)
                    try:
                        assert target.recv(2048)==b"ordinary"
                        break
                    except TimeoutError:
                        time.sleep(.05)
                else:
                    raise TimeoutError("startup")
            target.settimeout(3)
            for request,reply in [
                (bytes.fromhex("000100002112a442")+bytes(12),bytes.fromhex("010100002112a442")+bytes(12)),
                (bytes.fromhex("00010046")+bytes(70),bytes.fromhex("00020046")+bytes(70))]:
                with udp() as client:
                    client.sendto(request,address)
                    assert target.recv(2048)==bytes(16)
                    assert target.recv(2048)==bytes(16)
                    original, peer = target.recvfrom(2048)
                    assert original==request
                    target.sendto(reply,peer)
                    assert client.recv(2048)==reply
                    client.sendto(request,address)
                    assert target.recv(2048)==request
            print("UDP passthrough, STUN and Discord discovery PASS")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
