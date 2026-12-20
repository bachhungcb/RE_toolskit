"""Intel sources. Every function returns a plain dict and never raises:
{"ok": bool, "error": str?, ...data}. Keys come from the environment; a source
without its key is reported as not configured."""

import ipaddress
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlparse

import dns.exception
import dns.resolver
import dns.reversename
import requests

from .net import RateLimiter, get_json, resolves_public_only, session

VT_API_KEY = os.environ.get("VT_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")
ABUSECH_AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "")
# VirusTotal public API: 4 requests/minute. Raise for a premium key.
VT_RATE = RateLimiter(int(os.environ.get("VT_RATE_PER_MIN", "4")))

_resolver = dns.resolver.Resolver()
_resolver.lifetime = 6
_resolver.timeout = 3


def configured():
    """Which sources this worker can use (shown in the UI)."""
    return {
        "virustotal": bool(VT_API_KEY),
        "otx": True,  # works without a key (lower rate limit); key used when set
        "otx_key": bool(OTX_API_KEY),
        "abuseipdb": bool(ABUSEIPDB_API_KEY),
        "urlhaus": bool(ABUSECH_AUTH_KEY),
        "threatfox": bool(ABUSECH_AUTH_KEY),
        "internetdb": True,
        "rdap": True,
        "dns": True,
        "vt_rate_per_min": VT_RATE.per_minute,
    }


def _ts(v):
    try:
        return datetime.fromtimestamp(int(v), timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return None


# ---------------------------------------------------------------- VirusTotal

def virustotal(value, kind, deadline=None):
    if not VT_API_KEY:
        return {"ok": False, "error": "chưa cấu hình VT_API_KEY"}
    if not VT_RATE.wait(deadline):
        return {"ok": False, "error": "bỏ qua: hết thời gian chờ giới hạn 4 lượt/phút"}
    path = "ip_addresses" if kind == "ip" else "domains"
    data, err = get_json(f"https://www.virustotal.com/api/v3/{path}/{quote(value)}",
                         headers={"x-apikey": VT_API_KEY, "Accept": "application/json"})
    if err:
        return {"ok": False, "error": err}
    a = (data or {}).get("data", {}).get("attributes")
    if not a:
        return {"ok": True, "found": False}
    st = a.get("last_analysis_stats", {})
    results = a.get("last_analysis_results", {}) or {}
    flagged = sorted({f"{k}: {v.get('result')}" for k, v in results.items()
                      if v.get("category") in ("malicious", "suspicious")})
    ranks = {k: v.get("rank") for k, v in (a.get("popularity_ranks") or {}).items() if v.get("rank")}
    return {
        "ok": True, "found": True,
        "malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0),
        "harmless": st.get("harmless", 0), "undetected": st.get("undetected", 0),
        "total": sum(st.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected", "timeout")),
        "reputation": a.get("reputation"),
        "tags": a.get("tags", []),
        "categories": sorted(set((a.get("categories") or {}).values())),
        "flagged_by": flagged[:15],
        "creation_date": _ts(a.get("creation_date")),
        "registrar": a.get("registrar"),
        "whois": (a.get("whois") or "")[:6000],
        "popularity_ranks": ranks,
        "asn": a.get("asn"), "as_owner": a.get("as_owner"), "country": a.get("country"),
        "network": a.get("network"),
        "last_analysis_date": _ts(a.get("last_analysis_date")),
        "link": f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'domain'}/{value}",
    }


# ---------------------------------------------------------------- AlienVault OTX

def otx(value, kind):
    section = "IPv6" if kind == "ip" and ":" in value else "IPv4" if kind == "ip" else "domain"
    headers = {"X-OTX-API-KEY": OTX_API_KEY} if OTX_API_KEY else None
    data, err = get_json(f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value)}/general",
                         headers=headers, timeout=20)
    if err:
        return {"ok": False, "error": err}
    pi = (data or {}).get("pulse_info", {}) or {}
    pulses = []
    families, adversaries, tags, refs = set(), set(), set(), []
    for p in pi.get("pulses", [])[:50]:
        pulses.append({"name": p.get("name"), "id": p.get("id"), "created": (p.get("created") or "")[:10],
                       "author": (p.get("author") or {}).get("username")})
        for m in p.get("malware_families", []) or []:
            families.add(m.get("display_name") if isinstance(m, dict) else str(m))
        if p.get("adversary"):
            adversaries.add(p["adversary"])
        tags.update(t for t in (p.get("tags") or [])[:10])
        refs.extend(r for r in (p.get("references") or [])[:3] if isinstance(r, str) and r.startswith("http"))
    related = pi.get("related", {}) or {}
    for src in related.values():
        families.update(x for x in (src.get("malware_families") or []) if x)
        adversaries.update(x for x in (src.get("adversary") or []) if x)
    return {
        "ok": True,
        "pulse_count": pi.get("count", 0),
        "pulses": pulses[:10],
        "malware_families": sorted(f for f in families if f)[:15],
        "adversaries": sorted(adversaries)[:10],
        "tags": sorted(tags)[:20],
        "references": list(dict.fromkeys(refs))[:10],
        "whitelisted": bool((data or {}).get("validation")),
        "validation": [v.get("message") or v.get("name") for v in (data or {}).get("validation", []) or []][:5],
        "link": f"https://otx.alienvault.com/indicator/{'ip' if kind == 'ip' else 'domain'}/{value}",
    }


# ---------------------------------------------------------------- AbuseIPDB

def abuseipdb(ip):
    if not ABUSEIPDB_API_KEY:
        return {"ok": False, "error": "chưa cấu hình ABUSEIPDB_API_KEY"}
    data, err = get_json("https://api.abuseipdb.com/api/v2/check",
                         headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90})
    if err:
        return {"ok": False, "error": err}
    d = (data or {}).get("data", {}) or {}
    return {
        "ok": True, "ip": ip,
        "score": d.get("abuseConfidenceScore", 0),
        "reports": d.get("totalReports", 0),
        "distinct_users": d.get("numDistinctUsers", 0),
        "last_reported": (d.get("lastReportedAt") or "")[:10] or None,
        "isp": d.get("isp"), "usage": d.get("usageType"), "domain": d.get("domain"),
        "country": d.get("countryCode"), "is_tor": d.get("isTor"), "whitelisted": d.get("isWhitelisted"),
        "link": f"https://www.abuseipdb.com/check/{ip}",
    }


# ---------------------------------------------------------------- abuse.ch

def urlhaus(host):
    if not ABUSECH_AUTH_KEY:
        return {"ok": False, "error": "chưa cấu hình ABUSECH_AUTH_KEY"}
    data, err = get_json("https://urlhaus-api.abuse.ch/v1/host/", method="POST", data={"host": host},
                         headers={"Auth-Key": ABUSECH_AUTH_KEY})
    if err:
        return {"ok": False, "error": err}
    data = data or {}
    if data.get("query_status") != "ok":
        return {"ok": True, "found": False}
    urls = data.get("urls", []) or []
    tags = sorted({t for u in urls for t in (u.get("tags") or []) if t})
    threats = sorted({u.get("threat") for u in urls if u.get("threat")})
    return {
        "ok": True, "found": True,
        "url_count": int(data.get("url_count") or len(urls)),
        "online": sum(1 for u in urls if u.get("url_status") == "online"),
        "first_seen": (data.get("firstseen") or "")[:10],
        "tags": tags[:15], "threats": threats,
        "blacklists": {k: v for k, v in (data.get("blacklists") or {}).items() if v and v != "not listed"},
        "link": data.get("urlhaus_reference") or f"https://urlhaus.abuse.ch/host/{host}/",
    }


def threatfox(value):
    if not ABUSECH_AUTH_KEY:
        return {"ok": False, "error": "chưa cấu hình ABUSECH_AUTH_KEY"}
    data, err = get_json("https://threatfox-api.abuse.ch/api/v1/", method="POST",
                         json_body={"query": "search_ioc", "search_term": value, "exact_match": True},
                         headers={"Auth-Key": ABUSECH_AUTH_KEY})
    if err:
        return {"ok": False, "error": err}
    data = data or {}
    rows = data.get("data") if data.get("query_status") == "ok" and isinstance(data.get("data"), list) else []
    iocs = [{
        "ioc": r.get("ioc"), "threat_type": r.get("threat_type_desc") or r.get("threat_type"),
        "malware": r.get("malware_printable"), "confidence": r.get("confidence_level"),
        "first_seen": (r.get("first_seen") or "")[:10], "tags": r.get("tags") or [],
        "link": f"https://threatfox.abuse.ch/ioc/{r.get('id')}/",
    } for r in rows[:10]]
    return {"ok": True, "found": bool(iocs), "iocs": iocs}


# ---------------------------------------------------------------- Shodan InternetDB (free, no key)

def internetdb(ip):
    data, err = get_json(f"https://internetdb.shodan.io/{ip}")
    if err:
        return {"ok": False, "error": err}
    data = data or {}
    if not data or data.get("detail"):
        return {"ok": True, "found": False}
    return {
        "ok": True, "found": True,
        "ports": data.get("ports", []), "hostnames": data.get("hostnames", [])[:10],
        "tags": data.get("tags", []), "cpes": data.get("cpes", [])[:10], "vulns": data.get("vulns", [])[:15],
        "link": f"https://www.shodan.io/host/{ip}",
    }


# ---------------------------------------------------------------- RDAP / WHOIS

def _vcard(entity, field):
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == field:
            v = item[3]
            return " ".join(x for x in v if x) if isinstance(v, list) else str(v)
    return ""


def _entities(obj, out=None):
    out = [] if out is None else out
    for e in obj.get("entities", []) or []:
        out.append(e)
        _entities(e, out)
    return out


def rdap_domain(domain):
    data, err = get_json(f"https://rdap.org/domain/{quote(domain)}", timeout=15)
    if err:
        return {"ok": False, "error": err}
    if not data:
        return {"ok": True, "found": False}
    ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", []) or []}
    registrar = registrant = ""
    abuse = ""
    for e in _entities(data):
        roles = e.get("roles") or []
        name = _vcard(e, "org") or _vcard(e, "fn")
        if "registrar" in roles and not registrar:
            registrar = name
        if "registrant" in roles and not registrant:
            registrant = name or ", ".join(r.get("description", [""])[0] for r in e.get("remarks", []) or [] if r)
        if "abuse" in roles and not abuse:
            abuse = _vcard(e, "email")
    return {
        "ok": True, "found": True,
        "registrar": registrar, "registrant": registrant, "abuse_email": abuse,
        "created": ev.get("registration"), "expires": ev.get("expiration"), "updated": ev.get("last changed"),
        "status": data.get("status", []),
        "nameservers": sorted({(n.get("ldhName") or "").lower() for n in data.get("nameservers", []) or []} - {""}),
    }


def rdap_ip(ip):
    data, err = get_json(f"https://rdap.org/ip/{ip}", timeout=15)
    if err:
        return {"ok": False, "error": err}
    if not data:
        return {"ok": True, "found": False}
    org = ""
    abuse = ""
    for e in _entities(data):
        roles = e.get("roles") or []
        if "registrant" in roles and not org:
            org = _vcard(e, "org") or _vcard(e, "fn")
        if "abuse" in roles and not abuse:
            abuse = _vcard(e, "email")
    cidr = ", ".join(f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
                     for c in data.get("cidr0_cidrs", []) or [])
    ev = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", []) or []}
    return {
        "ok": True, "found": True,
        "name": data.get("name"), "org": org, "country": data.get("country"),
        "range": cidr or f"{data.get('startAddress')} - {data.get('endAddress')}",
        "abuse_email": abuse, "registered": ev.get("registration"), "updated": ev.get("last changed"),
    }


_WHOIS_FIELDS = {
    "registrant": r"Registrant (?:Organi[sz]ation|Org|Name)\s*:\s*(.+)",
    "registrar": r"Registrar\s*:\s*(.+)",
    "created": r"(?:Creation Date|Created(?: On)?|Registered on|Registration Time|created)\s*:\s*(\S+)",
    "expires": r"(?:Registry Expiry Date|Expir\w+ Date|Expiration Time|paid-till)\s*:\s*(\S+)",
}


def parse_whois_text(text):
    out = {}
    for k, rx in _WHOIS_FIELDS.items():
        m = re.search(rx, text or "", re.I)
        if m:
            out[k] = m.group(1).strip()[:120]
    if "created" in out:
        out["created"] = out["created"][:10]
    return out


# ---------------------------------------------------------------- DNS & ASN

def _q(name, rtype):
    try:
        return [r.to_text().strip('"').rstrip(".") for r in _resolver.resolve(name, rtype)]
    except (dns.exception.DNSException, ValueError):
        return []


def dns_records(domain):
    rec = {t: _q(domain, t) for t in ("A", "AAAA", "CNAME", "NS", "MX")}
    txt = _q(domain, "TXT")
    rec["TXT"] = [t for t in txt if t.lower().startswith(("v=spf1", "v=dmarc"))][:3]
    try:
        _resolver.resolve(domain, "A")
        rec["nxdomain"] = False
    except dns.resolver.NXDOMAIN:
        rec["nxdomain"] = True
    except dns.exception.DNSException:
        rec["nxdomain"] = None
    return rec


def ptr(ip):
    try:
        return _q(dns.reversename.from_address(ip).to_text(), "PTR")[:3]
    except (dns.exception.DNSException, ValueError):
        return []


def asn(ip):
    """Team Cymru IP-to-ASN over DNS: {'asn','prefix','country','as_name'}."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if addr.version == 4:
        q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        q = ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    rows = _q(q, "TXT")
    if not rows:
        return {}
    parts = [p.strip() for p in rows[0].split("|")]
    out = {"asn": parts[0].split()[0] if parts else "", "prefix": parts[1] if len(parts) > 1 else "",
           "country": parts[2] if len(parts) > 2 else ""}
    if out["asn"]:
        names = _q(f"AS{out['asn']}.asn.cymru.com", "TXT")
        if names:
            out["as_name"] = names[0].split("|")[-1].strip()
    return out


# ---------------------------------------------------------------- HTTP probe

PARKED_MARKERS = ("domain is for sale", "buy this domain", "this domain is parked", "parked free",
                  "domain may be for sale", "sedoparking", "parkingcrew", "bodis.com", "dan.com", "afternic",
                  "hugedomains", "domain has expired", "this domain has been registered", "is for sale!",
                  "godaddy.com/domainsearch", "parked domain")
PARKING_NS = ("sedoparking", "parkingcrew", "bodis", "above.com", "dan.com", "afternic", "parklogic",
              "domaincontrol.com/park", "ztomy", "namebrightdns", "uniregistrymarket", "hugedomains")


def _title(html):
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:150] if m else ""


def http_probe(host):
    """GET https:// then http://, following up to 5 redirects by hand so every
    hop is checked to be a public address. Reads at most 64 KB."""
    if not resolves_public_only(host):
        return {"ok": False, "error": "không phân giải ra IP công khai — không truy cập"}
    result = {"ok": True, "attempts": []}
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        chain = []
        tls_error = None
        verify = True
        for _ in range(6):
            h = urlparse(url).hostname or ""
            if not resolves_public_only(h):
                chain.append({"url": url, "error": "chuyển hướng tới địa chỉ không công khai — dừng"})
                break
            try:
                r = session().get(url, timeout=10, allow_redirects=False, stream=True, verify=verify,
                                  headers={"Accept": "text/html,*/*"})
            except requests.exceptions.SSLError as e:
                if verify:
                    tls_error = str(e.__context__ or e)[:160]
                    verify = False
                    continue
                chain.append({"url": url, "error": "lỗi TLS"})
                break
            except requests.RequestException as e:
                chain.append({"url": url, "error": type(e).__name__})
                break
            body = b""
            try:
                for chunk in r.iter_content(8192):
                    body += chunk
                    if len(body) >= 65536:
                        break
            except requests.RequestException:
                pass
            finally:
                r.close()
            hop = {"url": url, "status": r.status_code, "server": r.headers.get("Server", "")[:80],
                   "powered_by": r.headers.get("X-Powered-By", "")[:60]}
            if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location", "")
                hop["location"] = loc[:300]
                chain.append(hop)
                if not loc:
                    break
                url = urljoin(url, loc)
                continue
            text = body.decode(r.encoding or "utf-8", "replace") if body else ""
            hop["title"] = _title(text)
            low = text.lower()
            hop["parked"] = any(m in low for m in PARKED_MARKERS)
            hop["bytes"] = len(body)
            chain.append(hop)
            break
        attempt = {"scheme": scheme, "chain": chain}
        if tls_error:
            attempt["tls_error"] = tls_error
        result["attempts"].append(attempt)
        if chain and "status" in chain[-1]:
            result["final"] = chain[-1]
            result["final_url"] = chain[-1]["url"]
            if scheme == "https":
                result["tls_valid"] = tls_error is None
                if tls_error is None:
                    result["cert"] = tls_cert(host)
            break
    return result


def tls_cert(host, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                c = s.getpeercert()
    except (OSError, ssl.SSLError, ValueError):
        return None
    issuer = dict(x[0] for x in c.get("issuer", ()))
    sans = [v for k, v in c.get("subjectAltName", ()) if k == "DNS"]
    return {"issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "not_before": c.get("notBefore"), "not_after": c.get("notAfter"), "san_count": len(sans),
            "san_sample": sans[:5]}


# ---------------------------------------------------------------- manual links (no free API)

def manual_links(value, kind):
    q = quote(value)
    links = {
        "VirusTotal": f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'domain'}/{q}",
        "AlienVault OTX": f"https://otx.alienvault.com/indicator/{'ip' if kind == 'ip' else 'domain'}/{q}",
        "Fortinet": f"https://www.fortiguard.com/search?q={q}&engine=1",
        "urlscan.io": f"https://urlscan.io/search/#{'ip' if kind == 'ip' else 'domain'}:{q}",
        "Google": "https://www.google.com/search?q=" + quote(f'"{value}" malware OR phishing OR C2 OR APT OR campaign'),
    }
    if kind == "ip":
        links["AbuseIPDB"] = f"https://www.abuseipdb.com/check/{q}"
        links["Shodan"] = f"https://www.shodan.io/host/{q}"
    else:
        links["URLVoid"] = f"https://www.urlvoid.com/scan/{q}/"
        links["AbuseIPDB"] = f"https://www.abuseipdb.com/check/{q}"
    return links
