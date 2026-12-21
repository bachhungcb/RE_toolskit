"""Merge the network views of a run: pcap (REMnux), INetSim log, the guest DNS
cache and Procmon network events of the sample's process tree."""
import ipaddress
from urllib.parse import urlsplit

# Traffic Windows 10 makes on its own; kept in the report but not as IOCs.
WINDOWS_NOISE = (
    "msftncsi.com", "msftconnecttest.com", "windowsupdate.com", "windowsupdate.microsoft.com",
    "update.microsoft.com", "microsoft.com", "windows.com", "windows.net", "live.com", "live.net",
    "bing.com", "bing.net", "msn.com", "msedge.net", "office.com", "office.net", "office365.com",
    "skype.com", "xboxlive.com", "digicert.com", "verisign.com", "symcd.com", "symcb.com",
    "globalsign.com", "lencr.org", "akamaitechnologies.com", "akamaiedge.net", "akamai.net",
    "trafficmanager.net", "azureedge.net", "aka.ms", "msocsp.com", "wpad", "isatap", "localhost",
    "in-addr.arpa", "ip6.arpa", "local", "windows.com.edgesuite.net", "events.data.microsoft.com",
    "smartscreen.microsoft.com", "sfx.ms", "onedrive.com", "gvt1.com", "msauth.net", "msftauth.net",
)


def is_noise_domain(name):
    n = (name or "").lower().rstrip(".")
    if "." not in n:
        return True          # single-label names (NetBIOS/LLMNR lookups)
    return any(n == d or n.endswith("." + d) for d in WINDOWS_NOISE)


def _special_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_multicast or a.is_link_local or a.is_loopback or a.is_unspecified or \
        str(a).endswith(".255") or str(a) == "255.255.255.255"


def merge(pcap, inetsim, dns_cache, procmon_net, sinkhole_ip=None, guest_ip=None):
    domains = {}

    def dom(name, source, answers=()):
        n = (name or "").lower().rstrip(".")
        if not n:
            return
        d = domains.setdefault(n, {"name": n, "sources": [], "answers": [], "noise": is_noise_domain(n)})
        if source not in d["sources"]:
            d["sources"].append(source)
        for a in answers:
            if a and a not in d["answers"]:
                d["answers"].append(a)

    for q in pcap.get("dns", []):
        dom(q["query"], "pcap", q.get("answers", []))
    for q in inetsim.get("dns", []):
        dom(q["query"], "inetsim")
    for q in dns_cache:
        dom(q["name"], "dns_cache", [q.get("data", "")])

    urls = {}

    def url(u, method, ua, source):
        k = u
        e = urls.setdefault(k, {"url": u, "method": method, "user_agent": ua, "sources": []})
        e["method"] = e["method"] or method
        e["user_agent"] = e["user_agent"] or ua
        if source not in e["sources"]:
            e["sources"].append(source)

    for h in pcap.get("http", []):
        host = h["host"] or h["server"]
        scheme = "https" if h["port"] == 443 else "http"
        port = "" if h["port"] in (80, 443) else f":{h['port']}"
        url(f"{scheme}://{host}{port}{h['uri']}", h["method"], h["user_agent"], "pcap")
        if h["host"]:
            dom(h["host"].split(":")[0], "http_host")
    for u in inetsim.get("urls", []):
        ua = inetsim["user_agents"][0] if len(inetsim.get("user_agents", [])) == 1 else ""
        url(u["url"], u["method"], ua, "inetsim")
        host = urlsplit(u["url"]).hostname
        if host:
            dom(host, "http_host")
    for t in pcap.get("tls", []):
        dom(t["sni"], "tls_sni")

    url_list = []
    for e in urls.values():
        host = urlsplit(e["url"]).hostname or ""
        e["host"] = host
        e["noise"] = is_noise_domain(host) if host and not host.replace(".", "").isdigit() else False
        url_list.append(e)

    # Direct-IP contacts: destinations never handed out by DNS (with INetSim
    # every name resolves to the sinkhole, so any other IP was hard-coded).
    resolved = {a for d in domains.values() for a in d["answers"]}
    direct = {}
    for c in pcap.get("conversations", []):
        ip = c["server"]
        if ip in (sinkhole_ip, guest_ip) or ip in resolved or _special_ip(ip):
            continue
        if c["client"] != guest_ip and guest_ip:
            continue
        d = direct.setdefault(ip, {"ip": ip, "ports": [], "proto": c["proto"], "sources": ["pcap"]})
        if c["port"] not in d["ports"]:
            d["ports"].append(c["port"])
    for n in procmon_net:
        ip = n["remote"]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            dom(ip, "procmon")      # Procmon showed a resolved name
            continue
        if ip in (sinkhole_ip, guest_ip) or _special_ip(ip) or ip in resolved:
            continue
        d = direct.setdefault(ip, {"ip": ip, "ports": [], "proto": n["proto"], "sources": []})
        if n["port"] not in d["ports"]:
            d["ports"].append(n["port"])
        if "procmon" not in d["sources"]:
            d["sources"].append("procmon")

    return {
        "domains": sorted(domains.values(), key=lambda d: (d["noise"], d["name"])),
        "urls": url_list,
        "tls": pcap.get("tls", []),
        "direct_ips": list(direct.values()),
        "procmon": procmon_net,
        "conversations": pcap.get("conversations", []),
        "inetsim_services": inetsim.get("services", {}),
    }
