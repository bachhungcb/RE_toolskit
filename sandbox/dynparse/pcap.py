"""Minimal pcap reader (stdlib only) for the capture taken on REMnux.

Extracts what PMA ch.3/ch.14 asks an analyst to look at in Wireshark:
DNS queries, HTTP requests (method, host, URI, User-Agent), TLS SNI and the
list of conversations. Classic pcap only (what `tcpdump -w` writes).
"""
import ipaddress
import struct

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ")
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


def _packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError("not a classic pcap file (pcapng is not supported)")
        linktype = struct.unpack(endian + "I", hdr[20:24])[0] & 0x0FFFFFFF
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            ts, _us, incl, _orig = struct.unpack(endian + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts, linktype, data


def _l3(linktype, data):
    """(ethertype, payload) of the network layer."""
    if linktype == 1 and len(data) >= 14:            # Ethernet
        etype = struct.unpack("!H", data[12:14])[0]
        off = 14
        while etype == 0x8100 and len(data) >= off + 4:   # VLAN
            etype = struct.unpack("!H", data[off + 2:off + 4])[0]
            off += 4
        return etype, data[off:]
    if linktype == 113 and len(data) >= 16:          # Linux cooked v1
        return struct.unpack("!H", data[14:16])[0], data[16:]
    if linktype == 276 and len(data) >= 20:          # Linux cooked v2
        return struct.unpack("!H", data[0:2])[0], data[20:]
    if linktype in (101, 12, 14):                     # raw IP
        return (0x0800 if data and data[0] >> 4 == 4 else 0x86DD), data
    if linktype == 0 and len(data) >= 5:             # BSD loopback
        return (0x0800 if data[4] >> 4 == 4 else 0x86DD), data[4:]
    return None, b""


def _l4(etype, pkt):
    """(src, dst, proto, sport, dport, payload, tcp_flags)."""
    if etype == 0x0800 and len(pkt) >= 20:
        ihl = (pkt[0] & 0x0F) * 4
        total = struct.unpack("!H", pkt[2:4])[0] or len(pkt)
        proto = pkt[9]
        src, dst = str(ipaddress.IPv4Address(pkt[12:16])), str(ipaddress.IPv4Address(pkt[16:20]))
        body = pkt[ihl:total]
    elif etype == 0x86DD and len(pkt) >= 40:
        proto = pkt[6]
        src, dst = str(ipaddress.IPv6Address(pkt[8:24])), str(ipaddress.IPv6Address(pkt[24:40]))
        body = pkt[40:]
    else:
        return None
    if proto == 6 and len(body) >= 20:
        sport, dport = struct.unpack("!HH", body[:4])
        off = (body[12] >> 4) * 4
        return src, dst, "TCP", sport, dport, body[off:], body[13]
    if proto == 17 and len(body) >= 8:
        sport, dport = struct.unpack("!HH", body[:4])
        return src, dst, "UDP", sport, dport, body[8:], 0
    if proto == 1:
        return src, dst, "ICMP", 0, 0, b"", 0
    return src, dst, str(proto), 0, 0, b"", 0


def _dns_name(buf, off, depth=0):
    labels = []
    while off < len(buf) and depth < 10:
        n = buf[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", buf[off:off + 2])[0] & 0x3FFF
            name, _ = _dns_name(buf, ptr, depth + 1)
            labels.append(name)
            return ".".join(labels), off + 2
        labels.append(buf[off + 1:off + 1 + n].decode("ascii", errors="replace"))
        off += 1 + n
    return ".".join(labels), off


def _dns(payload):
    """(is_response, [(qname, qtype)], [answers])."""
    if len(payload) < 12:
        return None
    flags, qd, an = struct.unpack("!HHH", payload[2:8])
    off = 12
    qs, answers = [], []
    try:
        for _ in range(min(qd, 10)):
            name, off = _dns_name(payload, off)
            qtype = struct.unpack("!H", payload[off:off + 2])[0]
            off += 4
            qs.append((name.lower(), DNS_TYPES.get(qtype, str(qtype))))
        for _ in range(min(an, 20)):
            name, off = _dns_name(payload, off)
            atype, _cls, _ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
            off += 10
            rdata = payload[off:off + rdlen]
            off += rdlen
            if atype == 1 and rdlen == 4:
                answers.append(str(ipaddress.IPv4Address(rdata)))
            elif atype == 28 and rdlen == 16:
                answers.append(str(ipaddress.IPv6Address(rdata)))
    except (struct.error, IndexError, ValueError):
        pass
    return bool(flags & 0x8000), qs, answers


def _http(payload):
    head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), v.strip())
    return {"method": parts[0], "uri": parts[1], "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""), "content_type": headers.get("content-type", ""),
            "content_length": headers.get("content-length", ""),
            "headers": [line for line in lines[1:20]]}


def _sni(payload):
    """Server name from a TLS ClientHello, or None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        off = 43
        off += 1 + payload[off]                                   # session id
        off += 2 + struct.unpack("!H", payload[off:off + 2])[0]   # cipher suites
        off += 1 + payload[off]                                   # compression
        end = off + 2 + struct.unpack("!H", payload[off:off + 2])[0]
        off += 2
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[off:off + 4])
            if etype == 0:
                nlen = struct.unpack("!H", payload[off + 7:off + 9])[0]
                return payload[off + 9:off + 9 + nlen].decode("ascii", errors="replace").lower()
            off += 4 + elen
    except (struct.error, IndexError):
        return None
    return None


def parse(path, guest_ip=None, limit=2000):
    out = {"available": False, "packets": 0, "dns": [], "http": [], "tls": [], "conversations": [],
           "error": ""}
    convs = {}
    seen_dns, seen_http, seen_tls = set(), set(), set()
    dns_answers = {}
    try:
        for ts, lt, data in _packets(path):
            out["packets"] += 1
            etype, l3 = _l3(lt, data)
            if etype is None:
                continue
            r = _l4(etype, l3)
            if not r:
                continue
            src, dst, proto, sport, dport, payload, flags = r
            if guest_ip and guest_ip not in (src, dst):
                continue
            # Conversation keyed on the client side (lower port is the service).
            if dport <= sport or proto not in ("TCP", "UDP"):
                ck = (src, dst, proto, dport)
            else:
                ck = (dst, src, proto, sport)
            c = convs.setdefault(ck, {"client": ck[0], "server": ck[1], "proto": proto, "port": ck[3],
                                      "packets": 0, "bytes": 0, "first_ts": ts})
            c["packets"] += 1
            c["bytes"] += len(payload)
            if proto == "UDP" and 53 in (sport, dport):
                d = _dns(payload)
                if d:
                    is_resp, qs, ans = d
                    for q, qt in qs:
                        if is_resp:
                            dns_answers.setdefault(q, set()).update(ans)
                        elif (q, qt) not in seen_dns:
                            seen_dns.add((q, qt))
                            out["dns"].append({"query": q, "type": qt, "client": src, "ts": ts})
            elif proto == "TCP" and payload:
                if payload.startswith(HTTP_METHODS):
                    h = _http(payload)
                    if h:
                        k = (h["method"], h["host"], h["uri"], h["user_agent"])
                        if k not in seen_http and len(out["http"]) < limit:
                            seen_http.add(k)
                            h.update({"server": dst, "port": dport, "ts": ts})
                            out["http"].append(h)
                elif payload[0] == 0x16:
                    s = _sni(payload)
                    if s and (s, dst, dport) not in seen_tls:
                        seen_tls.add((s, dst, dport))
                        out["tls"].append({"sni": s, "server": dst, "port": dport, "ts": ts})
        out["available"] = True
    except (OSError, ValueError) as e:
        out["error"] = str(e)
    for d in out["dns"]:
        d["answers"] = sorted(dns_answers.get(d["query"], []))
    out["conversations"] = sorted(convs.values(), key=lambda c: c["first_ts"])[:limit]
    return out
