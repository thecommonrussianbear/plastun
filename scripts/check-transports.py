"""Check transport options against the packaged core without dialing any peer."""
import json
from pathlib import Path
import subprocess
import sys
import uuid


def cases():
    ident = str(uuid.uuid4())
    tls = {"enabled": True, "server_name": "test.invalid"}
    for kind in ("vless", "vmess", "trojan"):
        auth = {"password": "local-test"} if kind == "trojan" else {"uuid": ident}
        if kind == "vmess":
            auth["security"] = "auto"
        for transport in (None,
                          {"type":"ws","path":"/test","headers":{"Host":"test.invalid"}},
                          {"type":"httpupgrade","host":"test.invalid","path":"/test"},
                          {"type":"http","host":["test.invalid"],"path":"/test"},
                          {"type":"grpc","service_name":"test"}):
            row = dict(type=kind, tls=tls, **auth)
            if transport:
                row["transport"] = transport
            yield row
    yield dict(type="tuic", uuid=ident, password="local-test",tls=tls,congestion_control="bbr")
    yield dict(type="hysteria2", password="local-test",tls=tls,
               obfs={"type":"salamander","password":"local-test"})
    yield dict(type="shadowsocks", method="aes-256-gcm",password="local-test")
    yield dict(type="socks",version="5")
    yield dict(type="http",tls=tls)


def check(binary):
    rows = list(cases())
    for i,row in enumerate(rows):
        row.update(tag="test-"+str(i), server="127.0.0.1", server_port=443)
    subprocess.run([str(Path(binary).resolve()),"check","-c","stdin"],
                   input=json.dumps({"outbounds": rows}),text=True,timeout=45,check=True)
    print("Transport configurations accepted:",len(rows))


if __name__=="__main__":
    check(sys.argv[1])
