"""INetSim service.log parser (PMA ch.3 "Using INetSim").

Only the lines written during the run are fetched from REMnux. Typical lines:
[2026-12-21 10:50:01] [8789] [dns_53_tcp_udp 8791] [192.168.80.50:51234] recv: Query Type A, Class IN, Name evil.com
[2026-12-21 10:50:02] [8789] [http_80_tcp 8792] [192.168.80.50:49711] info: Request URL: http://evil.com/a.php
"""
import os
import re

from .util import read_text

_LINE = re.compile(r"^\[(?P<ts>[^\]]+)\]\s+\[\d+\]\s+\[(?P<svc>[a-z0-9]+)_(?P<port>\d+)_[a-z_]+(?:\s+\d+)?\]\s+"
                   r"\[(?P<client>[^\]]+)\]\s+(?P<kind>recv|send|info|stat|connect|disconnect)\b:?\s*(?P<msg>.*)$")
_DNS_Q = re.compile(r"Query Type (\w+), Class \w+, Name (\S+)", re.I)
_URL = re.compile(r"Request URL:\s*(\S+)", re.I)


def parse(path):
    out = {"available": False, "dns": [], "urls": [], "user_agents": [], "services": {}, "events": []}
    if not path or not os.path.isfile(path):
        return out
    out["available"] = True
    seen = set()
    current_method = {}
    for line in read_text(path).splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        svc, client, kind, msg = m.group("svc"), m.group("client"), m.group("kind"), m.group("msg")
        out["services"][svc] = out["services"].get(svc, 0) + 1
        if svc == "dns" and kind == "recv":
            q = _DNS_Q.search(msg)
            if q and ("dns", q.group(2).lower(), q.group(1)) not in seen:
                seen.add(("dns", q.group(2).lower(), q.group(1)))
                out["dns"].append({"query": q.group(2).lower().rstrip("."), "type": q.group(1),
                                   "client": client, "ts": m.group("ts")})
        elif svc in ("http", "https"):
            if kind == "recv":
                first = msg.split(" ", 1)[0]
                if first in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"):
                    current_method[client] = first
                if msg.lower().startswith("user-agent:"):
                    ua = msg.split(":", 1)[1].strip()
                    if ua and ("ua", ua) not in seen:
                        seen.add(("ua", ua))
                        out["user_agents"].append(ua)
            elif kind == "info":
                u = _URL.search(msg)
                if u and ("url", u.group(1)) not in seen:
                    seen.add(("url", u.group(1)))
                    out["urls"].append({"url": u.group(1), "method": current_method.get(client, ""),
                                        "client": client, "ts": m.group("ts")})
        if kind in ("recv", "info") and len(out["events"]) < 500:
            out["events"].append({"ts": m.group("ts"), "service": svc, "port": int(m.group("port")),
                                  "client": client, "kind": kind, "message": msg[:300]})
    return out
