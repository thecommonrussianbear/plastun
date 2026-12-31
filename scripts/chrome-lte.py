"""Observe HTTPS through Plastun on an authorized Android device. Requires websockets."""
import argparse
import asyncio
import json
import re
import subprocess
import time
import urllib.request
from urllib.parse import urlsplit

import websockets
from websockets.exceptions import WebSocketException

PROFILES = "files/sing-box/profiles/"
SITES = [("https://example.com/", "Example Domain"),
         ("https://www.iana.org/domains/reserved", "IANA-managed Reserved Domains"),
         ("https://example.org/", "Example Domain")]
PROTOCOLS = {"vless", "shadowsocks", "hysteria2"}


def adb(*args):
    return subprocess.check_output(["adb", *args], text=True, timeout=10).strip()


def read(path):
    return adb("shell", "run-as", "app.plastun.debug", "cat", path)


def route():
    data = json.loads(read(PROFILES + "route.json"))
    return data.get("Protocol"), data.get("ID")


def active_network():
    state = adb("shell", "dumpsys", "connectivity")
    default = re.search(r"Active default network: (\d+)", state)
    if default:
        for line in state.splitlines():
            if "network{" + default[1] + "}" not in line:
                continue
            if "MOBILE[LTE] CONNECTED" in line:
                return "lte"
            if re.search(r"WIFI(?:\[[^]]*\])? CONNECTED", line):
                return "wifi"
    return None


def lte():
    return active_network() == "lte"


def vpn_selected():
    config = json.loads(read("files/sing-box/configuration.json"))
    return config.get("route", {}).get("final") == "profiles" and any(
        item.get("tag") == "profiles" and item.get("assist_tls") is True
        for item in config.get("outbounds", []))


def evidence(lines, host, protocol=None):
    streams = {}
    for line in lines:
        match = re.search(r"\[(\d+) [^]]+\] (.*)", line)
        if not match:
            continue
        events = streams.setdefault(match[1], set())
        msg = match[2]
        if "inbound/tun[" in msg and "inbound connection to " in msg:
            if re.search(r"\[fc00:[0-9a-f:]+\]:443$", msg):
                events.add("v6")
            elif re.search(r"198\.1[89]\.\d+\.\d+:443$", msg):
                events.add("v4")
        if msg.endswith("found package name: com.android.chrome"):
            events.add("chrome")
        if "outbound/direct[" in msg and msg.endswith("connection to " + host + ":443"):
            return None
        if "outbound/plastun-profiles[" in msg and msg.endswith("connection to " + host + ":443"):
            events.add("vpn")
        if protocol == "shadowsocks":
            if "stream Shadowsocks TCP " in msg:
                events.add("dial")
            if "outbound/plastun-stream[plastun-ss]" in msg and re.search(r"stream rx bytes=[1-9]", msg):
                events.add("reply")
    for stream, events in streams.items():
        if protocol == "shadowsocks" and not {"dial", "reply"} <= events:
            continue
        if {"chrome", "vpn"} <= events and events & {"v4", "v6"}:
            return stream, sorted(events & {"v4", "v6"})
    return None


async def navigate(ws, url, title, initial=False):
    wire = {}
    async def call(method, **params):
        await ws.send(json.dumps(dict(id=1, method=method, params=params)))
        while True:
            reply = json.loads(await ws.recv())
            if reply.get("method") == "Network.responseReceived":
                event = reply["params"]
                response = event["response"]
                if event.get("type") == "Document" and response["url"] == url:
                    wire.update(connection=response.get("connectionId"),
                                reused=response.get("connectionReused"),
                                cached=bool(response.get("fromDiskCache") or
                                            response.get("fromServiceWorker") or
                                            response.get("fromPrefetchCache")))
            if reply.get("id") == 1:
                return reply.get("result", {})

    await call("Network.enable")
    await call("Network.setCacheDisabled", cacheDisabled=True)
    reply = {} if initial else await call("Page.navigate", url=url)
    if reply.get("errorText"):
        return {"error": reply["errorText"]}
    expression = """(()=>{const n=performance.getEntriesByType('navigation')[0];
    return [location.href,document.readyState,document.title,n?.responseStatus,
    n?.transferSize,n?.decodedBodySize,n?.nextHopProtocol]})()"""
    for _ in range(65 if initial else 20):
        result = await call("Runtime.evaluate", expression=expression, returnByValue=True)
        values = result.get("result", {}).get("value")
        if values and values[:2] == [url, "complete"]:
            return dict(expected=values[2] == title, status=values[3], transfer=values[4],
                        decoded=values[5], transport=values[6], **wire)
        await asyncio.sleep(.3)
    return {"error": "incomplete"}


async def sample(endpoint, target, url, title, start, connections, network="lte"):
    prior = set(read("files/logs/sing-box.log").splitlines())
    switches = read(PROFILES + "switches.log").splitlines()
    initial = target is None
    if initial:
        adb("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", url,
            "-p", "com.android.chrome", "--ez", "create_new_tab", "true")
        for _ in range(20):
            await asyncio.sleep(.15)
            target = next((t for t in tabs(endpoint) if t["url"] == url), None)
            if target:
                break
        if not target:
            return None, {"pass": False, "error": "tab not found"}
    try:
        async with websockets.connect(target["webSocketDebuggerUrl"], open_timeout=3) as ws:
            result = await asyncio.wait_for(navigate(ws, url, title, initial), 21)
    except (TimeoutError, OSError, WebSocketException) as exc:
        result = {"error": type(exc).__name__}
    fresh = set(read("files/logs/sing-box.log").splitlines()) - prior
    host = urlsplit(url).hostname
    result["direct"] = any("outbound/direct[" in line and line.endswith("connection to " + host + ":443")
                           for line in fresh)
    result["tun"] = evidence(fresh, host, start[0])
    changed = set(read(PROFILES + "switches.log").splitlines()) - set(switches)
    result["stable"] = route() == start and active_network() == network and vpn_selected() and not any(" → " in s for s in changed)
    key = (start, urlsplit(url).hostname, result.get("connection"))
    if result.get("reused") and key not in connections:
        # A parallel socket in this navigation does not prove that Chrome
        # used that socket for the document on a pre-existing connection.
        result["tun"] = None
    if not result["stable"] or result["direct"]:
        connections.clear()
    elif key[-1] and not result.get("cached") and result.get("status") == 200:
        if result.get("reused") is False and result["tun"]:
            connections[key] = result["tun"]
        elif result.get("reused") and key in connections:
            result["tun"] = connections[key]
            result["prior_stream"] = True
    result["pass"] = bool(not result["direct"] and not result.get("cached") and result["stable"] and result["tun"] and result.get("expected")
                          and result.get("status") == 200 and result.get("transfer")
                          and result.get("decoded"))
    return target, result


def tabs(endpoint):
    with urllib.request.urlopen(endpoint + "/json", timeout=3) as response:
        return json.load(response)


async def run(endpoint, expected, network="lte", count=60, interval=30):
    start = route()
    if start[0] != expected or not start[1] or active_network() != network or not vpn_selected():
        print("No eligible VPN route", flush=True)
        return
    if "showing=false" not in adb("shell", "dumpsys", "window", "policy"):
        print("Screen locked", flush=True)
        return
    # Create one explicitly marked test tab. Never navigate a user's other tabs.
    nonce = str(time.time_ns())
    connections = {}
    target, previous = None, None
    for i in range(count):
        began = time.monotonic()
        current = route()
        if current[0] != start[0] or not current[1] or active_network() != network or not vpn_selected():
            print("VPN route lost or protocol changed", flush=True)
            break
        if target and not any(t["id"] == target["id"] and t["url"] == previous for t in tabs(endpoint)):
            break
        site, title = SITES[i % len(SITES)]
        previous = site + "?plastun=" + nonce + "-" + str(i)
        target, result = await sample(endpoint, target, previous, title, current, connections, network)
        print(json.dumps(dict(time=time.time(), index=i, network=network, protocol=current[0],
                              host=urlsplit(site).hostname, **result)), flush=True)
        if i + 1 == count or not target or route()[0] != start[0]:
            break
        await asyncio.sleep(max(0, interval - time.monotonic() + began))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wait", type=int, default=0, help="Seconds to wait for a verified VPN route")
    parser.add_argument("--protocol", choices=sorted(PROTOCOLS))
    parser.add_argument("--network", choices=["lte", "wifi"], default="lte")
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument("--interval", type=int, default=30)
    args = parser.parse_args()
    if args.count < 1 or args.interval < 0:
        parser.error("count must be positive and interval non-negative")
    deadline = time.monotonic() + args.wait
    while True:
        protocol, identity = route()
        if (identity and protocol in PROTOCOLS and
                (not args.protocol or protocol == args.protocol) and active_network() == args.network and vpn_selected()):
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SystemExit("No eligible VPN route")
        time.sleep(min(2, remaining))
    port = adb("forward", "tcp:0", "localabstract:chrome_devtools_remote")
    try:
        asyncio.run(run("http://127.0.0.1:" + port, protocol, args.network, args.count, args.interval))
    finally:
        adb("forward", "--remove", "tcp:" + port)
