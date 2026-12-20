"""Offline heuristics for step 3 (hidden risks): DGA patterns, brand / VPS / CDN
impersonation, risky TLDs, dynamic DNS and tunnels, abused registrars and
hosting providers. Pure Python, no network."""

import math
import re

import tldextract

# Bundled Public Suffix List snapshot only: the worker never downloads it.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)


def split_domain(domain):
    """(subdomain, name, suffix, registered_domain) e.g. a.b.evil.co.uk ->
    ('a.b', 'evil', 'co.uk', 'evil.co.uk')."""
    e = _extract(domain)
    reg = f"{e.domain}.{e.suffix}" if e.domain and e.suffix else domain
    return e.subdomain, e.domain or domain, e.suffix, reg


# ---------------------------------------------------------------- DGA

VOWELS = set("aeiouy")


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def dga_check(label):
    """Return (suspect, reasons) for one DNS label (no dots). Hyphenated labels
    are judged part by part (login-secure-update is words, not DGA)."""
    parts = [p for p in label.lower().split("-") if p]
    if len(parts) > 1:
        for p in parts:
            sus, why = dga_check(p)
            if sus:
                return sus, why
        return False, []
    s = re.sub(r"[^a-z0-9]", "", label.lower())
    reasons = []
    if len(s) < 7:
        return False, reasons
    ent = entropy(s)
    letters = [c for c in s if c.isalpha()]
    digits = sum(c.isdigit() for c in s)
    vowel_ratio = sum(c in VOWELS for c in letters) / max(1, len(letters))
    longest_cons = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", s)), default=0)
    if ent >= 3.5 and len(s) >= 10:
        reasons.append(f"entropy cao ({ent:.2f})")
    if longest_cons >= 5:
        reasons.append(f"chuỗi {longest_cons} phụ âm liên tiếp")
    if letters and vowel_ratio < 0.2 and len(s) >= 8:
        reasons.append(f"tỉ lệ nguyên âm thấp ({vowel_ratio:.0%})")
    if 0.25 <= digits / len(s) < 1 and len(s) >= 8:
        reasons.append(f"trộn nhiều chữ số ({digits}/{len(s)})")
    if len(s) >= 20:
        reasons.append(f"nhãn rất dài ({len(s)} ký tự)")
    suspect = (ent >= 3.5 and len(s) >= 10 and len(reasons) >= 2) or len(reasons) >= 3 \
        or (ent >= 3.8 and len(s) >= 12) or (len(reasons) >= 2 and len(s) >= 10)
    return suspect, reasons


def naming_patterns(subdomain):
    """Odd subdomain shapes listed in the checklist."""
    notes = []
    for lab in [x for x in subdomain.split(".") if x]:
        if len(lab) == 1:
            notes.append(f"subdomain 1 ký tự ('{lab}')")
        elif re.fullmatch(r"[a-z]{2}\d{1,3}", lab):
            notes.append(f"subdomain dạng mã quốc gia + số ('{lab}')")
        elif re.fullmatch(r"[0-9a-f]{12,}", lab):
            notes.append(f"subdomain là chuỗi hex ngẫu nhiên ('{lab[:24]}')")
    return notes


# ---------------------------------------------------------------- impersonation

# brand keyword -> official registered domains
BRANDS = {
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "windows.net", "azure.com",
                  "microsoftonline.com", "outlook.com", "msn.com", "bing.com", "azureedge.net", "sharepoint.com",
                  "onmicrosoft.com", "windowsupdate.com", "msftconnecttest.com", "skype.com", "xbox.com"},
    "office365": {"office365.com", "office.com", "microsoft.com"},
    "outlook": {"outlook.com", "microsoft.com", "live.com"},
    "onedrive": {"onedrive.com", "live.com", "microsoft.com"},
    "windows": {"windows.com", "windows.net", "microsoft.com", "windowsupdate.com"},
    "azure": {"azure.com", "azure.net", "windows.net", "azureedge.net", "azurewebsites.net", "microsoft.com"},
    "google": {"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
               "youtube.com", "gmail.com", "google.com.vn", "googlesyndication.com", "doubleclick.net", "goo.gl",
               "withgoogle.com", "googletagmanager.com"},
    "gmail": {"gmail.com", "google.com"},
    "youtube": {"youtube.com", "youtu.be", "ytimg.com", "google.com"},
    "apple": {"apple.com", "icloud.com", "apple-cloudkit.com", "mzstatic.com", "cdn-apple.com"},
    "icloud": {"icloud.com", "apple.com"},
    "amazon": {"amazon.com", "amazonaws.com", "amazon.co.jp", "amazon.de", "amazon.co.uk", "media-amazon.com",
               "a2z.com", "cloudfront.net"},
    "amazonaws": {"amazonaws.com"},
    "aws": {"amazonaws.com", "aws.amazon.com", "amazon.com", "awsstatic.com", "aws.dev"},
    "cloudfront": {"cloudfront.net"},
    "cloudflare": {"cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "cloudflareinsights.com",
                   "workers.dev", "pages.dev", "trycloudflare.com"},
    "akamai": {"akamai.com", "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "edgekey.net",
               "edgesuite.net"},
    "fastly": {"fastly.com", "fastly.net", "fastlylb.net"},
    "digitalocean": {"digitalocean.com", "digitaloceanspaces.com", "ondigitalocean.app"},
    "linode": {"linode.com", "akamai.com"},
    "vultr": {"vultr.com"},
    "hetzner": {"hetzner.com", "hetzner.de", "your-server.de"},
    "ovh": {"ovh.com", "ovh.net", "ovhcloud.com"},
    "github": {"github.com", "github.io", "githubusercontent.com", "githubassets.com"},
    "paypal": {"paypal.com", "paypalobjects.com"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net", "facebook.net", "meta.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "telegram": {"telegram.org", "t.me", "telegram.me"},
    "netflix": {"netflix.com", "nflxvideo.net", "nflximg.net"},
    "adobe": {"adobe.com", "adobelogin.com", "typekit.net"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "zoom": {"zoom.us", "zoom.com"},
    "okta": {"okta.com", "oktacdn.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "vietcombank": {"vietcombank.com.vn"},
    "techcombank": {"techcombank.com.vn", "techcombank.com"},
    "vietinbank": {"vietinbank.vn"},
    "bidv": {"bidv.com.vn"},
    "agribank": {"agribank.com.vn"},
    "mbbank": {"mbbank.com.vn"},
    "momo": {"momo.vn"},
    "zalo": {"zalo.me", "zaloapp.com", "zadn.vn"},
    "viettel": {"viettel.vn", "viettel.com.vn"},
    "vnpt": {"vnpt.vn", "vnpt.com.vn"},
    "shopee": {"shopee.vn", "shopee.com"},
}

# Infrastructure-looking words used to pose as a CDN / cloud / VPS endpoint.
INFRA_WORDS = ("cdn", "cloud", "vps", "edge", "static", "update", "api", "host", "server", "node", "storage",
               "s3", "blob", "assets")
PHISH_WORDS = ("login", "signin", "secure", "verify", "account", "update", "support", "auth", "wallet",
               "billing", "recovery", "unlock", "confirm", "webmail", "portal")

# CDN / cloud providers recognised in ASN names (for the "fake CDN" test and 4b).
CDN_ASN = {
    "cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly", "amazon": "Amazon (AWS/CloudFront)",
    "google": "Google", "microsoft": "Microsoft (Azure)", "edgecast": "Edgecast", "stackpath": "StackPath",
    "incapsula": "Imperva Incapsula", "imperva": "Imperva", "bunny": "BunnyCDN", "cdn77": "CDN77",
    "limelight": "Limelight/Edgio", "edgio": "Edgio", "vercel": "Vercel", "netlify": "Netlify",
}

# Hosting / VPS providers (ASN name keywords) -> label.
VPS_ASN = {
    "digitalocean": "DigitalOcean", "ovh": "OVH", "hetzner": "Hetzner", "linode": "Linode/Akamai",
    "choopa": "Vultr (Choopa)", "vultr": "Vultr", "constant": "Vultr (Constant)", "contabo": "Contabo",
    "leaseweb": "Leaseweb", "m247": "M247", "hostinger": "Hostinger", "alibaba": "Alibaba Cloud",
    "tencent": "Tencent Cloud", "oracle": "Oracle Cloud", "frantech": "BuyVM (FranTech)",
    "psychz": "Psychz", "colocrossing": "ColoCrossing", "hostwinds": "Hostwinds", "ionos": "IONOS",
    "scaleway": "Scaleway", "online s.a.s": "Scaleway", "kamatera": "Kamatera", "datacamp": "DataCamp/CDN77",
    "servers.com": "Servers.com", "hivelocity": "Hivelocity", "quadranet": "QuadraNet", "upcloud": "UpCloud",
    "timeweb": "Timeweb", "selectel": "Selectel", "vdsina": "VDSina", "hostkey": "HOSTKEY",
}

# Providers repeatedly named in abuse / bulletproof hosting reports.
ABUSED_ASN = {
    "stark industries": "Stark Industries Solutions", "aeza": "AEZA Group", "proton66": "Proton66",
    "prospero": "Prospero OOO", "pq hosting": "PQ Hosting", "chang way": "Chang Way Technologies",
    "global-data system": "Global-Data System IT", "ufo network": "UFO Network", "bl networks": "BL Networks",
    "partner hosting": "Partner Hosting", "4vendeta": "4Vendeta", "railnet": "Railnet",
}

RISKY_TLDS = {
    "top", "xyz", "icu", "cyou", "sbs", "cfd", "bond", "buzz", "click", "link", "rest", "monster", "quest", "lol",
    "online", "site", "fun", "space", "pw", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "work", "support", "cam",
    "uno", "beauty", "hair", "skin", "makeup", "autos", "boats", "mom", "ws", "su", "today", "loan", "win",
    "bid", "date", "racing", "download", "stream", "gdn", "men", "kim", "country", "science", "party", "review",
}

# Dynamic DNS / tunnel services (registered domain) -> label. Frequent C2 hosts.
DDNS = {
    "duckdns.org": "DuckDNS", "ddns.net": "No-IP", "no-ip.org": "No-IP", "no-ip.biz": "No-IP",
    "no-ip.info": "No-IP", "hopto.org": "No-IP", "zapto.org": "No-IP", "sytes.net": "No-IP",
    "serveftp.com": "No-IP", "servehttp.com": "No-IP", "myftp.biz": "No-IP", "myftp.org": "No-IP",
    "redirectme.net": "No-IP", "servebeer.com": "No-IP", "ddns.me": "DDNS", "dynu.net": "Dynu",
    "dynu.com": "Dynu", "mooo.com": "FreeDNS", "chickenkiller.com": "FreeDNS", "afraid.org": "FreeDNS",
    "dyndns.org": "DynDNS", "dynv6.net": "dynv6", "linkpc.net": "LinkPC", "kozow.com": "Dynu",
    "ngrok.io": "ngrok", "ngrok-free.app": "ngrok", "ngrok.app": "ngrok", "ngrok-free.dev": "ngrok",
    "trycloudflare.com": "Cloudflare Tunnel", "serveo.net": "Serveo", "loca.lt": "localtunnel",
    "portmap.io": "portmap.io", "portmap.host": "portmap.io", "pagekite.me": "PageKite",
    "bore.pub": "bore", "localhost.run": "localhost.run", "lhr.life": "localhost.run",
}

# Free hosting / serverless platforms: legitimate but often abused for phishing.
FREE_HOSTING = {
    "workers.dev": "Cloudflare Workers", "pages.dev": "Cloudflare Pages", "000webhostapp.com": "000webhost",
    "glitch.me": "Glitch", "repl.co": "Replit", "replit.app": "Replit", "web.app": "Firebase Hosting",
    "firebaseapp.com": "Firebase Hosting", "netlify.app": "Netlify", "vercel.app": "Vercel",
    "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages", "herokuapp.com": "Heroku",
    "azurewebsites.net": "Azure App Service", "blogspot.com": "Blogger", "weebly.com": "Weebly",
    "wixsite.com": "Wix", "square.site": "Square", "webflow.io": "Webflow", "framer.app": "Framer",
    "onrender.com": "Render", "fly.dev": "Fly.io", "surge.sh": "Surge", "ipfs.io": "IPFS gateway",
    "dweb.link": "IPFS gateway", "r2.dev": "Cloudflare R2", "translate.goog": "Google Translate proxy",
}

ABUSED_REGISTRARS = ("namecheap", "namesilo", "nicenic", "gname", "web commerce communications", "webnic",
                     "dominet", "sav.com", "pdr ltd", "publicdomainregistry", "hostinger", "porkbun",
                     "alibaba cloud computing", "hichina", "eranet", "regru", "r01")

PRIVACY_MARKERS = ("redacted", "privacy", "private", "proxy", "whoisguard", "withheld", "data protected",
                   "domains by proxy", "contact privacy", "perfect privacy", "gdpr", "not disclosed",
                   "statutory masking")


def lev(a, b):
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


HOMO = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})


def impersonation(domain):
    """List of (severity, note). severity 'high' = brand abuse, 'medium' = infra look-alike."""
    sub, name, suffix, reg = split_domain(domain)
    out = []
    if reg in OFFICIAL:
        return out  # the brand's own domain
    tokens = re.split(r"[.\-_]", domain.lower())
    flat = domain.lower().replace("-", "").replace(".", "")
    for brand, official in BRANDS.items():
        if len(brand) < 4:
            continue
        hit_token = brand in tokens or any(t.startswith(brand) or t.endswith(brand) for t in tokens if len(t) > len(brand))
        if hit_token or (len(brand) >= 6 and brand in flat):
            out.append(("high", f"chứa thương hiệu '{brand}' nhưng domain đăng ký là {reg}, "
                                f"không thuộc {', '.join(sorted(official, key=lambda d: (brand not in d, len(d)))[:3])}"))
            break
        squat = next((p for p in {name, *name.split("-"), *[x for x in sub.split(".") if x]}
                      if len(brand) >= 5 and len(p) >= 5 and (p.translate(HOMO) == brand or lev(p, brand) == 1
                                                              or (len(brand) >= 8 and lev(p, brand) == 2))), None)
        if squat:
            out.append(("high", f"typosquatting: '{squat}' gần giống thương hiệu '{brand}'"))
            break
    if domain.startswith("xn--") or ".xn--" in domain:
        out.append(("medium", "dùng punycode (IDN) — có thể là homoglyph"))
    words = [w for w in PHISH_WORDS if w in flat]
    if out and words:
        out.append(("high", f"kết hợp từ khoá lừa đảo: {', '.join(words[:4])}"))
    return out


OFFICIAL = {d for ds in BRANDS.values() for d in ds}


def infra_lookalike(domain):
    """Infra words in the name (cdn/cloud/vps...) — checked later against the real hosting."""
    sub, name, suffix, reg = split_domain(domain)
    if reg in OFFICIAL or reg in FREE_HOSTING or reg in DDNS:
        return []
    toks = re.split(r"[.\-_0-9]", f"{sub}.{name}".lower())
    return [w for w in INFRA_WORDS if any(t == w or (t.startswith(w) and len(w) >= 3) for t in toks)]


def lookup(table, text):
    t = (text or "").lower()
    for k, v in table.items():
        if k in t:
            return v
    return None


def registrar_abused(registrar):
    r = (registrar or "").lower()
    return next((x for x in ABUSED_REGISTRARS if x in r), None)


def is_privacy(text):
    t = (text or "").lower()
    return any(m in t for m in PRIVACY_MARKERS)
