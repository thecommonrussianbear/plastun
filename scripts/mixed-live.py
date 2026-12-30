"""Use bundled public feeds, a dead Tor endpoint and a single anonymous HTTPS request."""
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

def main(binary):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as offline:
        offline.bind(("127.0.0.1",0))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            port=listener.getsockname()[1]
        root=Path(tmp)
        config={
            "log":{"disabled":True},
            "inbounds":[{"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":port}],
            "outbounds":[{"type":"direct","tag":"direct"},
                         {"type":"socks","tag":"tor","server":"127.0.0.1","server_port":offline.getsockname()[1],"version":"5"},
                         {"type":"plastun-profiles","tag":"profiles","dir":tmp,"mode":"mixed","strategy":"eco"}],
            "route":{"final":"profiles"}}
        (root/"cfg.json").write_text(json.dumps(config),encoding="utf-8")
        proc=subprocess.Popen([str(binary),"run","-c","cfg.json"],cwd=tmp,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            end=time.monotonic()+150
            while time.monotonic()<end:
                if proc.poll() is not None:
                    raise RuntimeError("Engine stopped during MIXED startup")
                time.sleep(3)
                try:
                    route=json.loads((root/"route.json").read_text(encoding="utf-8"))
                    if route.get("Protocol") not in {"vless","vmess","trojan","shadowsocks","hysteria2","tuic"}:
                        continue
                    if not ipaddress.ip_address(route["IP"]).is_global:
                        continue
                    for url in ("https://www.cloudflare.com/cdn-cgi/trace","https://api.myip.com/"):
                        reply=subprocess.run(["curl","-q","-fsS","--max-time","8","--max-filesize","8192","--noproxy","","--proxy",f"http://127.0.0.1:{port}",url],capture_output=True,timeout=12)
                        if reply.returncode!=0:continue
                        try:
                            if url.endswith("/trace"):
                                fields=dict(row.split("=",1) for row in reply.stdout.decode().splitlines() if "=" in row)
                                country=fields["loc"]
                            else:
                                fields=json.loads(reply.stdout)
                                country=fields["cc"]
                            if ipaddress.ip_address(fields["ip"]).is_global and len(country)==2:
                                print("MIXED passed with unreachable Tor:",route["Protocol"])
                                return
                        except (ValueError,KeyError,TypeError):continue
                except (OSError,ValueError,KeyError,subprocess.TimeoutExpired):
                    continue
            raise RuntimeError("No successful external MIXED route in 150 seconds")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
