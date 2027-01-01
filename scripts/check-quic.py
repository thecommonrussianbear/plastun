"""Exchange a random payload through paired local endpoints. No external hosts."""
import os
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid


def listen(transport):
    sock=socket.socket(socket.AF_INET,transport)
    sock.bind(("127.0.0.1",0))
    sock.settimeout(12)
    return sock


def check(binary,tmp,proto,transport=None,check_only=False,seconds=0):
    quic=proto=="hysteria2"
    with listen(socket.SOCK_DGRAM if quic else socket.SOCK_STREAM) as remote_sock,listen(socket.SOCK_STREAM) as tcp:
        remote=remote_sock.getsockname()[1]
        local=tcp.getsockname()[1]
    label=proto+" / "+(transport or ("QUIC" if quic else "TCP"))
    server=dict(type=proto,tag="server",listen="127.0.0.1",listen_port=remote)
    client=dict(type=proto,tag="client",server="127.0.0.1",server_port=remote)
    credentials={"password":secrets.token_hex(16)}
    if proto=="vless":
        credentials={"uuid":str(uuid.uuid4())}
    server["users"]=[credentials]
    client.update(credentials)
    if proto not in ("socks","http"):
        alpn="h3" if quic else "h2" if transport in ("grpc","http") else "http/1.1"
        common={"enabled":True,"alpn":[alpn]}
        server["tls"]=dict(**common,certificate_path="cert.pem",key_path="key.pem")
        client["tls"]=dict(**common,server_name="localhost",certificate_path="cert.pem")
    if transport and not quic:
        tr={"type":transport}
        if transport=="grpc":tr["service_name"]="test"
        else:tr["path"]="/test"
        if transport=="httpupgrade":tr["host"]="localhost"
        if transport=="http":tr["host"]=["localhost"]
        server["transport"]=client["transport"]=tr
    if quic:
        client.update(detour="plastun-stream",initial_packet_size=1200)
    config={"inbounds":[server,dict(type="socks",tag="entry",listen="127.0.0.1",listen_port=local)],
        "outbounds":[client,dict(type="direct",tag="direct"),dict(type="plastun-stream",tag="plastun-stream")],
        "route":{"rules":[{"inbound":"server","outbound":"direct"}],"final":"client"}}
    if quic and transport=="standalone":
        # Send the client's real QUIC handshake through a local UDP forwarder.
        with listen(socket.SOCK_DGRAM) as relay:
            port=relay.getsockname()[1]
        client.pop("detour")
        client["server_port"]=port
        config["outbounds"][-1]["standalone"]=True
        config["inbounds"].append(dict(type="direct",tag="relay",network="udp",
            listen="127.0.0.1",listen_port=port,override_address="127.0.0.1",override_port=remote))
        config["route"]["rules"].extend([
            dict(inbound="relay",action="sniff"),
            dict(inbound="relay",network="udp",protocol="quic",udp_connect=True,outbound="plastun-stream"),
            dict(inbound="relay",action="reject")])
    (tmp/"test.json").write_text(json.dumps(config))
    if check_only:
        subprocess.run([binary,"check","-c","test.json"],cwd=tmp,check=True,timeout=15)
        print(label,"config OK")
        return
    process=subprocess.Popen([binary,"run","-c","test.json"],cwd=tmp)
    try:
        for _ in range(100):
            if process.poll() is not None:raise RuntimeError("startup failed")
            try:
                stream=socket.create_connection(("127.0.0.1",local),timeout=12)
                break
            except ConnectionRefusedError:time.sleep(.1)
        else:raise TimeoutError("listener")
        if seconds:
            import psutil
            monitor=psutil.Process(process.pid)
            started=time.monotonic()
            peaks=(0,0)
            baseline=None
            rounds=0
        while True:
            with stream,listen(socket.SOCK_STREAM) as target,stream.makefile("rb") as reader:
                target.listen()
                stream.sendall(b"\x05\x01\x00")
                assert reader.read(2)==b"\x05\x00"
                stream.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"+struct.pack("!H",target.getsockname()[1]))
                assert reader.read(3)==b"\x05\x00\x00"
                addr=reader.read(1)
                reader.read({b"\x01":4,b"\x04":16}[addr]+2)
                nonce=secrets.token_bytes(32)
                stream.sendall(nonce)
                peer,_=target.accept()
                with peer:
                    peer.settimeout(12)
                    with peer.makefile("rb") as incoming:assert incoming.read(32)==nonce
                    peer.sendall(nonce[::-1])
                    assert reader.read(32)==nonce[::-1]
            if not seconds:
                break
            rounds+=1
            elapsed=time.monotonic()-started
            if rounds%15==0 or elapsed>=seconds:
                rss=monitor.memory_info().rss
                handles=monitor.num_handles() if sys.platform=="win32" else monitor.num_fds()
                print(f"{label} {elapsed:.1f}s rounds={rounds} rss={rss} handles={handles}",flush=True)
                peaks=max(peaks[0],rss),max(peaks[1],handles)
                if baseline is None:
                    baseline=rss,handles
                if rss>baseline[0]+128*1024*1024 or handles>baseline[1]+128:
                    raise RuntimeError("Excessive memory or handle growth")
            if elapsed>=seconds:
                if rounds<seconds//3:raise RuntimeError("Too few successful exchanges")
                break
            time.sleep(1)
            stream=socket.create_connection(("127.0.0.1",local),timeout=12)
        if seconds and os.getenv("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as out:
                print(f"### Ядро · {sys.platform} · {seconds//60} мин",file=out)
                print(f"Успешных обменов {rounds}, полезных данных {rounds*64} байт. "
                      f"Максимум за время замеров — {peaks[0]/2**20:.1f} МиБ RSS и {peaks[1]} открытых дескрипторов.",file=out)
        print(label,"PASS")
    finally:
        if process.poll() is None:process.terminate()
        try:process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as name:
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
            "-keyout","key.pem","-out","cert.pem"],cwd=name,check=True)
        if "--soak" in sys.argv:
            minutes=int(sys.argv[sys.argv.index("--soak")+1])
            if minutes not in (1,15,60,180):raise ValueError("Invalid duration")
            check(str(Path(sys.argv[1]).resolve()),Path(name),"vless",seconds=minutes*60)
            sys.exit(0)
        cases=[("hysteria2",None)]
        cases.append(("hysteria2","standalone"))
        cases.extend((p,t) for p in ("vless",)
                     for t in (None,"ws","httpupgrade","http","grpc"))
        failed=[]
        for proto,transport in cases:
            try:
                check(str(Path(sys.argv[1]).resolve()),Path(name),proto,transport,"--check-only" in sys.argv[2:])
            except Exception as error:
                failed.append((proto,transport))
                print("FAILED",proto,transport,type(error).__name__,str(error),file=sys.stderr)
        if failed:raise SystemExit("Failed local routes: "+str(failed))
