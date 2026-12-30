"""Use bundled public feeds, a dead Tor endpoint and two independent HTTPS connections."""
import ipaddress
import json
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
            start=time.monotonic()
            end=start+150
            first=None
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
                    for url in ("https://ident.me/json","https://ipwho.is/"):
                        reply=subprocess.run(["curl","-q","-fsS","--max-time","8","--max-filesize","8192","--noproxy","","--proxy",f"http://127.0.0.1:{port}",url],capture_output=True,timeout=12)
                        if reply.returncode!=0:continue
                        try:
                            fields=json.loads(reply.stdout)
                            country=fields.get("cc") or fields["country_code"]
                            if not (ipaddress.ip_address(fields["ip"]).is_global and isinstance(country,str)
                                    and len(country)==2 and country.isascii() and country.isalpha()):
                                continue
                            now=time.monotonic()
                            if now>end:
                                break
                            if first is None:
                                first=now
                                print(f"First public VPN HTTPS in {first-start:.1f}s",flush=True)
                                end=first+50
                                time.sleep(15)
                                break
                            print(f"MIXED repeat HTTPS after {now-first:.1f}s:",route["Protocol"])
                            return
                        except (ValueError,KeyError,TypeError):continue
                except (OSError,ValueError,KeyError,subprocess.TimeoutExpired):
                    continue
            if first is not None:
                raise RuntimeError("Public VPN failed repeat HTTPS after initial success")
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
