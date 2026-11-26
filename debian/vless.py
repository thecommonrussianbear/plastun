"""Convert supported VLESS subscription links to sing-box outbounds."""

import re
import uuid
from urllib.parse import parse_qsl, unquote, urlsplit


def outbound(link, tag):
    try:
        uri = urlsplit(link.strip())
        if uri.scheme != "vless" or not uri.hostname or not uri.port:
            return None
        ident = str(uuid.UUID(unquote(uri.username or "")))
        query = dict(parse_qsl(uri.query, keep_blank_values=True))
    except ValueError:
        return None
    result = {"type": "vless", "tag": tag, "server": uri.hostname,
              "server_port": uri.port, "uuid": ident, "packet_encoding": "xudp"}
    if query.get("flow") == "xtls-rprx-vision":
        result["flow"] = query["flow"]
    security = query.get("security", "none")
    if security in ("tls", "reality"):
        fingerprint = query.get("fp", "").lower()
        if fingerprint not in {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}:
            fingerprint = "chrome"
        tls = {"enabled": True, "server_name": query.get("sni") or query.get("host") or uri.hostname,
               "utls": {"enabled": True, "fingerprint": fingerprint}}
        if query.get("alpn"):
            tls["alpn"] = query["alpn"].split(",")
        if security == "reality":
            if not query.get("pbk"):
                return None
            tls["reality"] = {"enabled": True, "public_key": query["pbk"], "short_id": query.get("sid", "")}
        result["tls"] = tls
    elif security not in ("none", ""):
        return None
    transport = query.get("type", "tcp")
    if transport in ("tcp", "raw"):
        return result if query.get("headerType", "none") == "none" else None
    if transport == "grpc":
        result["transport"] = {"type": "grpc", "service_name": query.get("serviceName", "")}
    elif transport in ("ws", "httpupgrade"):
        options = {"type": transport, "path": query.get("path") or "/"}
        if transport == "ws":
            match = re.search(r"([?&])ed=([0-9]{1,5})(?=&|$)", options["path"])
            if match:
                before, after = options["path"][:match.start()], options["path"][match.end():]
                separator = "?" if match[1] == "?" and after else ""
                options["path"] = (before + separator + (after[1:] if separator else after)) or "/"
                options["max_early_data"] = int(match[2])
                options["early_data_header_name"] = "Sec-WebSocket-Protocol"
        if query.get("host"):
            if transport == "ws":
                options["headers"] = {"Host": query["host"]}
            else:
                options["host"] = query["host"]
        result["transport"] = options
    else:
        return None
    return result
