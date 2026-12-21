"""Draft network signatures from observed traffic (PMA ch.14).

Ch.14 warns against signatures built on values the attacker changes freely
(full URLs with random parameters, IPs) and against generic strings that
match normal traffic. So each rule keys on stable elements only: the domain,
the URI *path* (query string dropped), and the User-Agent when it is not a
common browser string. Rules are Suricata syntax and are drafts to review.
"""
import re
from urllib.parse import urlsplit

COMMON_UA = re.compile(r"^(Mozilla/5\.0 \(Windows NT [\d.]+; (Win64; x64|WOW64)\) AppleWebKit/[\d.]+ "
                       r"\(KHTML, like Gecko\) Chrome/[\d.]+ Safari/[\d.]+( Edg/[\d.]+)?|"
                       r"Microsoft-CryptoAPI/[\d.]+|Microsoft-Delivery-Optimization/[\d.]+|"
                       r"Microsoft NCSI|Windows-Update-Agent.*|MSDW)$")


def _esc(s):
    """Escape a value for a Suricata content:"..." keyword."""
    out = []
    for ch in s:
        if ch in '";\\|' or ord(ch) < 0x20 or ord(ch) > 0x7e:
            out.append("|%02X|" % (ord(ch) & 0xFF))
        else:
            out.append(ch)
    return "".join(out)


def build(net, sid_base=9100000):
    rules = []
    sid = sid_base
    seen = set()
    for d in net.get("domains", []):
        if d["noise"] or d["name"] in seen:
            continue
        seen.add(d["name"])
        sid += 1
        rules.append(f'alert dns $HOME_NET any -> any any (msg:"RE_toolskit DYN DNS query {_esc(d["name"])}"; '
                     f'dns.query; content:"{_esc(d["name"])}"; nocase; endswith; '
                     f'classtype:trojan-activity; sid:{sid}; rev:1;)')
    seen_http = set()
    for u in net.get("urls", []):
        if u["noise"]:
            continue
        parts = urlsplit(u["url"])
        path = parts.path or "/"
        ua = u.get("user_agent") or ""
        k = (u["method"], parts.hostname, path, ua)
        if k in seen_http:
            continue
        seen_http.add(k)
        sid += 1
        opts = [f'msg:"RE_toolskit DYN HTTP {_esc(u["method"] or "")} {_esc(parts.hostname or "")}{_esc(path)}"',
                "flow:established,to_server"]
        if u["method"]:
            opts.append(f'http.method; content:"{_esc(u["method"])}"')
        if parts.hostname and not re.fullmatch(r"[\d.]+", parts.hostname):
            opts.append(f'http.host; content:"{_esc(parts.hostname)}"; nocase')
        if path not in ("/", ""):
            opts.append(f'http.uri; content:"{_esc(path)}"; startswith')
        if ua and not COMMON_UA.match(ua):
            opts.append(f'http.user_agent; content:"{_esc(ua)}"')
        opts += ["classtype:trojan-activity", f"sid:{sid}", "rev:1"]
        rules.append("alert http $HOME_NET any -> $EXTERNAL_NET any (" + "; ".join(opts) + ";)")
    seen_tls = set()
    for t in net.get("tls", []):
        if t["sni"] in seen_tls or _noise(net, t["sni"]):
            continue
        seen_tls.add(t["sni"])
        sid += 1
        rules.append(f'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"RE_toolskit DYN TLS SNI {_esc(t["sni"])}"; '
                     f'tls.sni; content:"{_esc(t["sni"])}"; nocase; endswith; '
                     f'classtype:trojan-activity; sid:{sid}; rev:1;)')
    for d in net.get("direct_ips", []):
        sid += 1
        ports = "[" + ",".join(str(p) for p in d["ports"]) + "]" if len(d["ports"]) > 1 else str(d["ports"][0])
        proto = "tcp" if d.get("proto", "TCP").upper() == "TCP" else "udp"
        rules.append(f'alert {proto} $HOME_NET any -> {d["ip"]} {ports} (msg:"RE_toolskit DYN direct IP {d["ip"]}"; '
                     f'classtype:trojan-activity; sid:{sid}; rev:1;)')
    return rules


def _noise(net, name):
    for d in net.get("domains", []):
        if d["name"] == name:
            return d["noise"]
    return False
