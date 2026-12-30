"""Check the public catalog from this runner without connecting to listed nodes."""
import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"native/patches/sing-box/protocol/torunix/profiles.go"
LIMIT=4<<20
SCHEME=re.compile(rb"^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|https?|socks5?)://\S+$")


def catalog():
    raw=SOURCE.read_text(encoding="utf-8").split("var feeds = []string{",1)[1].split("}",1)[0]
    urls=re.findall(r'"(https://[^"]+)"',raw)
    if not urls or len(set(urls))!=len(urls):
        raise ValueError("Missing or duplicate feeds")
    return urls


def count(body):
    if not body or len(body)>LIMIT:
        return 0
    if b"://" not in body:
        compact=b"".join(body.split())
        try:body=base64.b64decode(compact+b"="*(-len(compact)%4),altchars=b"-_",validate=True)
        except ValueError:return 0
    return sum(bool(SCHEME.fullmatch(item)) for line in body.splitlines()
               if len(line)<=16384 and (item:=line.partition(b"#")[0].strip()))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None


def probe(url):
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Go-http-client/1.1"})
        with urllib.request.build_opener(NoRedirect).open(req,timeout=12) as response:
            return count(response.read(LIMIT+1)) if response.status==200 else 0
    except OSError:
        return 0


if __name__=="__main__":
    urls=catalog()
    with ThreadPoolExecutor(max_workers=3) as pool:
        results=list(pool.map(probe,urls))
    for url,n in zip(urls,results):
        print(f"{'OK' if n else 'FAIL'} {url} links={n}")
    if not all(results):raise SystemExit(1)
