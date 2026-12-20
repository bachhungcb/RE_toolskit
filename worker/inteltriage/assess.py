"""Assess one domain / IP: run the checklist (steps 1-5), score the evidence and
classify it. Output = dict with the template columns plus the raw source data."""

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime

from . import heuristics as H
from . import sources as S
from .net import ip_note, is_public_ip

LEVELS = ("Độc hại", "Nghi ngờ", "Rủi ro thấp", "An toàn")
RECOMMEND = {
    "Độc hại": "CHẶN ngay trên DNS/proxy/firewall/EDR; đưa vào blocklist IOC; truy vết log DNS/proxy 30–90 ngày "
               "để tìm máy đã kết nối và cô lập, điều tra các máy đó.",
    "Nghi ngờ": "Giám sát chặt và điều tra thêm (sandbox URL, log truy cập, người dùng liên quan); "
                "cân nhắc chặn tạm thời nếu không có nhu cầu nghiệp vụ.",
    "Rủi ro thấp": "Cho phép, theo dõi định kỳ; đánh giá lại nếu có cảnh báo mới.",
    "An toàn": "Cho phép.",
}
# Popular domains (Tranco / Umbrella / Majestic rank from VirusTotal) count as known services.
POPULAR_RANK = 100_000


class Evidence:
    def __init__(self):
        self.points = 0
        self.strong = []   # confirmed malicious activity
        self.risks = []    # (points, text)
        self.good = []     # legitimacy signals

    def add(self, pts, text):
        self.points += pts
        self.risks.append((pts, text))

    def confirm(self, text):
        self.strong.append(text)

    def legit(self, pts, text):
        self.points -= pts
        self.good.append(text)


def _age_days(created):
    if not created:
        return None
    for fmt in ("%Y-%m-%d", "%Y.%m.%d", "%d-%b-%Y", "%Y/%m/%d", "%d.%m.%Y"):
        try:
            return (date.today() - datetime.strptime(created[:11].strip(), fmt).date()).days
        except ValueError:
            continue
    return None


def _fmt_err(name, r):
    return f"{name}: không có dữ liệu ({r.get('error')})" if r and r.get("error") else f"{name}: No data"


def assess(target, use_vt=True, probe=True, deadline=None):
    value, kind = target["value"], target["kind"]
    started = time.time()
    raw = {}
    ev = Evidence()

    if kind == "ip" and not is_public_ip(value):
        note = ip_note(value)
        cols = {k: "Không áp dụng" for k in ("reputation", "campaigns", "hidden", "whois", "hosting", "active",
                                              "services")}
        cols["hidden"] = f"{note}: không tra cứu nguồn công khai."
        return _row(target, "Rủi ro thấp", f"Địa chỉ {note}, không định tuyến ra Internet.",
                    "Không áp dụng chặn ngoài biên; kiểm tra trong mạng nội bộ nếu xuất hiện trong IOC.",
                    cols, raw, ev, started)

    # ---- collect (network calls in parallel; VT waits on its own rate limit)
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {"otx": pool.submit(S.otx, value, kind),
                "urlhaus": pool.submit(S.urlhaus, value),
                "threatfox": pool.submit(S.threatfox, value)}
        if use_vt:
            futs["vt"] = pool.submit(S.virustotal, value, kind, deadline)
        if kind == "ip":
            futs["rdap"] = pool.submit(S.rdap_ip, value)
            futs["asn"] = pool.submit(S.asn, value)
            futs["ptr"] = pool.submit(S.ptr, value)
            futs["internetdb"] = pool.submit(S.internetdb, value)
            futs["abuseipdb"] = pool.submit(S.abuseipdb, value)
        else:
            futs["rdap"] = pool.submit(S.rdap_domain, value)
            futs["dns"] = pool.submit(S.dns_records, value)
        raw = {k: f.result() for k, f in futs.items()}

        if kind == "domain":
            ips = [i for i in (raw["dns"].get("A", []) + raw["dns"].get("AAAA", [])) if is_public_ip(i)]
            raw["ips"] = ips
            if ips:
                first = ips[0]
                sub = {"asn": pool.submit(S.asn, first), "internetdb": pool.submit(S.internetdb, first),
                       "abuseipdb": pool.submit(S.abuseipdb, first)}
                if probe:
                    sub["http"] = pool.submit(S.http_probe, value)
                for k, f in sub.items():
                    raw[k] = f.result()
                raw["asn_all"] = {ip: S.asn(ip) for ip in ips[1:4]}
        elif probe and kind == "ip":
            raw["http"] = S.http_probe(value)

    vt = raw.get("vt") or {}
    otx = raw.get("otx") or {}
    uh = raw.get("urlhaus") or {}
    tf = raw.get("threatfox") or {}
    abuse = raw.get("abuseipdb") or {}
    idb = raw.get("internetdb") or {}
    rd = raw.get("rdap") or {}
    asn = raw.get("asn") or {}
    http = raw.get("http") or {}
    dnsr = raw.get("dns") or {}

    popular = None  # (ranking list, rank)
    if vt.get("popularity_ranks"):
        best = min(vt["popularity_ranks"].items(), key=lambda kv: kv[1])
        if best[1] <= POPULAR_RANK:
            popular = best

    # ================================================= 1. reputation
    rep = []
    if vt.get("found"):
        line = f"VirusTotal: {vt['malicious']}/{vt['total']} vendor đánh dấu độc hại, {vt['suspicious']} nghi ngờ"
        extra = []
        if vt.get("reputation") is not None:
            extra.append(f"reputation {vt['reputation']}")
        if vt.get("categories"):
            extra.append("phân loại: " + ", ".join(vt["categories"][:4]))
        if vt.get("tags"):
            extra.append("tags: " + ", ".join(vt["tags"][:6]))
        if popular:
            extra.append(f"xếp hạng {popular[0]} #{popular[1]:,}")
        rep.append(line + (f" ({'; '.join(extra)})" if extra else ""))
        if vt.get("flagged_by"):
            rep.append("   ↳ " + "; ".join(vt["flagged_by"][:6]))
        m, s_ = vt["malicious"], vt["suspicious"]
        if m >= 5:
            ev.confirm(f"VirusTotal {m}/{vt['total']} vendor đánh dấu độc hại")
        elif m >= 2:
            ev.add(3, f"VirusTotal {m} vendor đánh dấu độc hại")
        elif m == 1:
            ev.add(1, "VirusTotal 1 vendor đánh dấu độc hại")
        if s_ >= 2:
            ev.add(1, f"VirusTotal {s_} vendor nghi ngờ")
        if isinstance(vt.get("reputation"), int) and vt["reputation"] <= -10:
            ev.add(1, f"VirusTotal reputation âm ({vt['reputation']})")
        bad_cats = [c for c in vt.get("categories", []) if any(
            w in c.lower() for w in ("malware", "phishing", "malicious", "spyware", "command and control", "botnet",
                                     "c2", "scam", "fraud"))]
        if bad_cats:
            ev.add(2, "VirusTotal phân loại: " + ", ".join(bad_cats[:3]))
    elif vt.get("ok"):
        rep.append("VirusTotal: chưa có trong cơ sở dữ liệu")
    elif use_vt:
        rep.append(_fmt_err("VirusTotal", vt))
    else:
        rep.append("VirusTotal: không tra (đã tắt cho job này)")

    if otx.get("ok"):
        if otx["pulse_count"]:
            fam = f"; malware: {', '.join(otx['malware_families'][:5])}" if otx["malware_families"] else ""
            adv = f"; nhóm: {', '.join(otx['adversaries'][:3])}" if otx["adversaries"] else ""
            rep.append(f"AlienVault OTX: {otx['pulse_count']} pulse{fam}{adv}")
        else:
            rep.append("AlienVault OTX: 0 pulse")
        if otx.get("whitelisted"):
            rep.append("   ↳ OTX whitelist: " + "; ".join(x for x in otx["validation"] if x))
    else:
        rep.append(_fmt_err("AlienVault OTX", otx))

    if abuse.get("ok"):
        who = "" if kind == "ip" else f" (IP {abuse['ip']})"
        rep.append(f"AbuseIPDB{who}: độ tin cậy lạm dụng {abuse['score']}%, {abuse['reports']} báo cáo / 90 ngày"
                   f" từ {abuse['distinct_users']} người dùng; ISP {abuse.get('isp') or '?'}; {abuse.get('usage') or ''}")
        sc = abuse["score"]
        if kind == "ip":
            if sc >= 75:
                ev.confirm(f"AbuseIPDB {sc}% ({abuse['reports']} báo cáo)")
            elif sc >= 25:
                ev.add(2, f"AbuseIPDB {sc}%")
            elif abuse["reports"] >= 5:
                ev.add(1, f"AbuseIPDB {abuse['reports']} báo cáo")
        elif sc >= 50 and not _is_cdn(asn):
            ev.add(2, f"IP hosting có điểm AbuseIPDB {sc}%")
    else:
        rep.append(_fmt_err("AbuseIPDB", abuse))

    if uh.get("found"):
        rep.append(f"URLhaus: {uh['url_count']} URL phát tán malware ({uh['online']} đang online)"
                   + (f"; threat: {', '.join(uh['threats'])}" if uh["threats"] else "")
                   + (f"; tags: {', '.join(uh['tags'][:6])}" if uh["tags"] else ""))
        if not popular:
            ev.confirm(f"URLhaus ghi nhận {uh['url_count']} URL malware")
        else:
            ev.add(2, f"URLhaus ghi nhận {uh['url_count']} URL malware trên host phổ biến")
    elif uh.get("ok"):
        rep.append("URLhaus: không có")
    else:
        rep.append(_fmt_err("URLhaus", uh))

    if tf.get("found"):
        mal = sorted({i["malware"] for i in tf["iocs"] if i.get("malware")})
        rep.append(f"ThreatFox: {len(tf['iocs'])} IOC — {', '.join(mal[:4])}")
        ev.confirm(f"ThreatFox IOC ({', '.join(mal[:3]) or 'malware'})")
    elif tf.get("ok"):
        rep.append("ThreatFox: không có")
    else:
        rep.append(_fmt_err("ThreatFox", tf))

    if idb.get("found"):
        tags = idb.get("tags", [])
        rep.append(f"Shodan InternetDB: port {', '.join(map(str, idb['ports'][:12])) or '—'}"
                   + (f"; tags: {', '.join(tags)}" if tags else "")
                   + (f"; {len(idb['vulns'])} CVE" if idb.get("vulns") else ""))
        if "c2" in tags or "malware" in tags:
            ev.confirm("Shodan gắn tag C2/malware")
        if kind == "ip" and ({"tor", "proxy", "vpn"} & set(tags)):
            ev.add(1, "IP là " + "/".join(sorted({"tor", "proxy", "vpn"} & set(tags))))
        if kind == "ip" and len(idb.get("vulns", [])) >= 5:
            ev.add(1, f"{len(idb['vulns'])} CVE trên dịch vụ lộ ra Internet")

    links = S.manual_links(value, kind)
    rep.append(f"URLVoid / Fortinet: tra thủ công — {links.get('URLVoid', links['Fortinet'])} | {links['Fortinet']}")

    if otx.get("pulse_count"):
        n = otx["pulse_count"]
        if otx.get("whitelisted") or popular:
            pass  # pulses on well-known services are usually just "seen in traffic"
        elif otx["malware_families"] or otx["adversaries"]:
            ev.add(3 if n >= 3 else 2, f"OTX: {n} pulse liên quan malware/nhóm tấn công")
        else:
            ev.add(2 if n >= 3 else 1, f"OTX: {n} pulse")

    # ================================================= 2. campaigns
    camp = []
    if otx.get("pulses"):
        for p in otx["pulses"][:5]:
            camp.append(f"• OTX pulse: {p['name']} ({p['created']}) https://otx.alienvault.com/pulse/{p['id']}")
    if otx.get("malware_families"):
        camp.append("• Họ malware (OTX): " + ", ".join(otx["malware_families"][:8]))
    if otx.get("adversaries"):
        camp.append("• Nhóm tấn công (OTX): " + ", ".join(otx["adversaries"][:5]))
    for i in (tf.get("iocs") or [])[:5]:
        camp.append(f"• ThreatFox: {i['malware']} — {i['threat_type']} (tin cậy {i['confidence']}%, "
                    f"{i['first_seen']}) {i['link']}")
    if uh.get("found"):
        camp.append(f"• URLhaus: {uh['url_count']} URL malware {uh['link']}")
    if vt.get("tags"):
        camp.append("• VirusTotal tags: " + ", ".join(vt["tags"][:8]))
    for r in (otx.get("references") or [])[:5]:
        camp.append(f"• Báo cáo: {r}")
    if not camp:
        camp.append("Không tìm thấy liên kết tới chiến dịch tấn công trong OTX/ThreatFox/URLhaus.")
    camp.append(f"Tìm thêm (Google): {links['Google']}")

    # ================================================= 3. hidden risks
    hid = []
    reg_domain = value
    if kind == "domain":
        sub, name, suffix, reg_domain = H.split_domain(value)
        for sev, note in H.impersonation(value):
            hid.append(f"Giả mạo: {note}")
            ev.add(3 if sev == "high" else 1, f"Giả mạo: {note}")
        dga_hits = []
        own = reg_domain not in H.DDNS and reg_domain not in H.FREE_HOSTING
        for label in ([name] if own else []) + [x for x in sub.split(".") if x]:
            sus, why = H.dga_check(label)
            if sus:
                dga_hits.append(f"'{label}' ({', '.join(why)})")
        if dga_hits:
            hid.append("Dấu hiệu DGA: " + "; ".join(dga_hits))
            ev.add(2, "Tên miền có dấu hiệu DGA")
        pats = H.naming_patterns(sub)
        if pats:
            hid.append("Mẫu đặt tên bất thường: " + "; ".join(pats))
            ev.add(1, "Mẫu subdomain bất thường")
        tld = suffix.split(".")[-1] if suffix else ""
        if tld in H.RISKY_TLDS:
            hid.append(f"TLD .{tld} có lịch sử bị lạm dụng cao")
            ev.add(1, f"TLD rủi ro .{tld}")
        if reg_domain in H.DDNS:
            hid.append(f"Dynamic DNS / tunnel ({H.DDNS[reg_domain]}) — thường dùng cho C2")
            ev.add(2, f"Dùng {H.DDNS[reg_domain]}")
        elif reg_domain in H.FREE_HOSTING:
            hid.append(f"Hosting miễn phí / serverless ({H.FREE_HOSTING[reg_domain]}) — hay bị lợi dụng cho phishing")
            ev.add(1, f"Hosting miễn phí {H.FREE_HOSTING[reg_domain]}")
        infra = H.infra_lookalike(value)
        provider = _is_cdn(asn)
        if infra and not provider:
            hid.append(f"Tên mang dáng hạ tầng ({', '.join(infra[:4])}) nhưng không thuộc CDN/cloud lớn"
                       + (f" (AS {asn.get('as_name')})" if asn.get("as_name") else ""))
            ev.add(1, "Tên giả dạng dịch vụ hạ tầng (CDN/cloud/VPS)")
    vps = H.lookup(H.VPS_ASN, asn.get("as_name") or vt.get("as_owner"))
    bad_host = H.lookup(H.ABUSED_ASN, asn.get("as_name") or vt.get("as_owner"))
    if bad_host:
        hid.append(f"Hosting {bad_host} — thường xuất hiện trong báo cáo bulletproof/lạm dụng")
        ev.add(2, f"Hosting {bad_host}")
    elif vps:
        hid.append(f"Chạy trên VPS thuê ({vps}) — rẻ, dễ dựng hạ tầng tạm")
        if kind == "ip":
            ev.add(1, f"IP thuộc VPS {vps}")

    # ================================================= 4a. WHOIS
    who = []
    registrar = rd.get("registrar") or vt.get("registrar") or ""
    created = rd.get("created") or vt.get("creation_date")
    registrant = rd.get("registrant") or ""
    if kind == "domain":
        if not created or not registrant:
            wt = S.parse_whois_text(vt.get("whois", ""))
            created = created or wt.get("created")
            registrant = registrant or wt.get("registrant", "")
            registrar = registrar or wt.get("registrar", "")
        have_whois = rd.get("found") or bool(vt.get("whois"))
        if registrant:
            who.append(f"Tổ chức đăng ký: {registrant}"
                       + (" (WHOIS privacy / ẩn thông tin)" if H.is_privacy(registrant) else ""))
        elif have_whois:
            who.append("Tổ chức đăng ký: không công khai (WHOIS privacy / GDPR redaction)")
        else:
            who.append("Tổ chức đăng ký: " + (_fmt_err("RDAP", rd).split(": ", 1)[1] if rd.get("error") else "No data"))
        who.append(f"Nhà đăng ký: {registrar or 'không rõ'}")
        age = _age_days(created)
        who.append(f"Ngày đăng ký: {created or 'không rõ'}" + (f" ({age} ngày tuổi)" if age is not None else ""))
        if rd.get("expires"):
            who.append(f"Hết hạn: {rd['expires']}")
        if age is not None:
            if age < 30:
                ev.add(3, f"Domain mới đăng ký ({age} ngày)")
            elif age < 180:
                ev.add(1, f"Domain còn mới ({age} ngày)")
            elif age > 3 * 365:
                ev.legit(1, f"Domain lâu năm ({age // 365} năm)")
        ab = H.registrar_abused(registrar)
        if ab:
            hid.append(f"Nhà đăng ký '{registrar}' thường bị lạm dụng cho domain độc hại (chỉ là ngữ cảnh)")
            if ev.points >= 2:
                ev.add(1, "Nhà đăng ký hay bị lạm dụng")
        if rd.get("status"):
            hold = [s for s in rd["status"] if "hold" in s.lower()]
            if hold:
                who.append("Trạng thái registry: " + ", ".join(hold) + " (có thể bị tạm khoá do lạm dụng)")
                ev.add(2, "Domain bị registry đặt trạng thái hold")
    else:
        if rd.get("found"):
            who.append(f"Tổ chức: {rd.get('org') or rd.get('name') or 'không rõ'}")
            who.append(f"Netname: {rd.get('name') or '?'}; quốc gia: {rd.get('country') or asn.get('country') or '?'}")
            who.append(f"Dải IP: {rd.get('range')}")
            if rd.get("abuse_email"):
                who.append(f"Abuse contact: {rd['abuse_email']}")
        else:
            who.append(_fmt_err("RDAP", rd))
    if not hid:
        hid.append("Không phát hiện dấu hiệu giả mạo, DGA hay hạ tầng rủi ro.")

    # ================================================= 4b. hosting
    host = []
    if kind == "domain":
        ips = raw.get("ips", [])
        if dnsr.get("CNAME"):
            host.append("CNAME: " + ", ".join(dnsr["CNAME"][:3]))
        if ips:
            host.append("IP: " + ", ".join(ips[:6]) + (" …" if len(ips) > 6 else ""))
        else:
            host.append("Không phân giải ra IP công khai" + (" (NXDOMAIN)" if dnsr.get("nxdomain") else ""))
        if asn:
            cdn = _is_cdn(asn)
            host.append(f"AS{asn.get('asn')} {asn.get('as_name', '')} ({asn.get('prefix')}, {asn.get('country')})"
                        + (f" — CDN/cloud: {cdn}" if cdn else (" — hosting riêng" if not vps else f" — VPS {vps}")))
        others = {a.get("as_name") for a in (raw.get("asn_all") or {}).values() if a} - {asn.get("as_name")}
        if others:
            host.append("ASN khác: " + "; ".join(sorted(o for o in others if o)[:3]))
        if dnsr.get("NS"):
            host.append("NS: " + ", ".join(dnsr["NS"][:4]))
            if any(p in ns.lower() for ns in dnsr["NS"] for p in S.PARKING_NS):
                host.append("NS thuộc dịch vụ parking")
        if dnsr.get("MX"):
            host.append("MX: " + ", ".join(dnsr["MX"][:3]))
    else:
        if asn:
            host.append(f"AS{asn.get('asn')} {asn.get('as_name', '')} ({asn.get('prefix')}, {asn.get('country')})"
                        + (f" — CDN/cloud: {_is_cdn(asn)}" if _is_cdn(asn) else (f" — VPS {vps}" if vps else "")))
        ptrs = raw.get("ptr") or []
        host.append("PTR: " + (", ".join(ptrs) if ptrs else "không có"))
        if idb.get("hostnames"):
            host.append("Hostname (Shodan): " + ", ".join(idb["hostnames"][:5]))

    # ================================================= 4c. active
    act = []
    active = False
    parked = False
    final = http.get("final") or {}
    if kind == "domain" and dnsr.get("nxdomain"):
        act.append("Không hoạt động: NXDOMAIN (domain không tồn tại hoặc đã bị gỡ)")
    elif not probe:
        act.append("Không truy cập trực tiếp (đã tắt HTTP probe cho job này)")
        if kind == "domain" and raw.get("ips"):
            active = True
            act.append("DNS còn phân giải → có thể đang hoạt động")
    elif http.get("error"):
        act.append(f"HTTP: {http['error']}")
    elif final:
        active = True
        parked = bool(final.get("parked")) or any("NS thuộc dịch vụ parking" in h for h in host)
        chain = [h for a in http.get("attempts", []) for h in a.get("chain", [])]
        hops = [f"{h.get('status', h.get('error'))} {h['url']}" for h in chain[:5]]
        act.append(f"Đang hoạt động — HTTP {final['status']} tại {final['url']}")
        if len(hops) > 1:
            act.append("Chuỗi: " + " → ".join(hops))
        if final.get("title"):
            act.append(f"Tiêu đề: {final['title']}")
        if http.get("tls_valid") is False:
            err = next((a.get("tls_error") for a in http["attempts"] if a.get("tls_error")), "")
            act.append(f"TLS không hợp lệ: {err[:100]}")
            ev.add(1, "Chứng chỉ TLS không hợp lệ")
        elif http.get("cert"):
            c = http["cert"]
            act.append(f"TLS: {c.get('issuer')} (từ {c.get('not_before')}, {c.get('san_count')} SAN)")
        if parked:
            act.append("Trang parking / rao bán domain")
            ev.add(1, "Domain parked")
    elif http.get("attempts"):
        errs = [h.get("error") for a in http["attempts"] for h in a.get("chain", []) if h.get("error")]
        act.append("Không phản hồi HTTP/HTTPS" + (f" ({', '.join(sorted(set(errs)))})" if errs else ""))
    if kind == "ip" and idb.get("ports") and not active:
        active = True
        act.append(f"Có port mở (Shodan): {', '.join(map(str, idb['ports'][:10]))}")

    # ================================================= 5. services
    svc = []
    if final.get("title") and not parked:
        svc.append(f"Web: {final['title']}" + (f" (server {final['server']})" if final.get("server") else ""))
    elif final.get("server"):
        svc.append(f"Web server {final['server']}, không có tiêu đề trang")
    if vt.get("categories"):
        svc.append("Phân loại (VirusTotal): " + ", ".join(vt["categories"][:5]))
    if kind == "domain" and dnsr.get("MX"):
        svc.append("Có dịch vụ email (MX)")
    if idb.get("cpes"):
        svc.append("Phần mềm (Shodan): " + ", ".join(c.replace("cpe:/", "") for c in idb["cpes"][:6]))
    if popular:
        svc.append(f"Dịch vụ phổ biến: {popular[0]} rank #{popular[1]:,}")
        ev.legit(3, f"Domain phổ biến ({popular[0]} #{popular[1]:,})")
    legit_service = bool(svc) and not parked
    if not svc:
        svc.append("Không xác định được dịch vụ hợp pháp đang chạy.")
    if legit_service and active and final.get("status", 0) < 400:
        ev.legit(1, "Có dịch vụ web hoạt động")
    elif kind == "domain" and not legit_service and (probe or dnsr.get("nxdomain")):
        ev.add(1, "Không có dịch vụ hợp pháp")

    # ================================================= classify
    risky = sorted(ev.risks, key=lambda x: -x[0])
    if ev.strong:
        level = "Độc hại"
    elif ev.points >= 4:
        level = "Nghi ngờ"
    elif ev.points >= 2 and not (legit_service and active):
        level = "Nghi ngờ"
    elif ev.points >= 1 or risky:
        level = "Rủi ro thấp"
    elif active and legit_service:
        level = "An toàn"
    else:
        level = "Rủi ro thấp"

    if ev.strong:
        desc = "Xác nhận độc hại: " + "; ".join(ev.strong[:4])
        if risky:
            desc += ". Thêm: " + "; ".join(t for _, t in risky[:3])
    elif risky:
        desc = "; ".join(t for _, t in risky[:5])
        if ev.good:
            desc += ". Điểm hợp lệ: " + "; ".join(ev.good[:2])
    elif ev.good:
        desc = "Sạch trên các nguồn đã tra. " + "; ".join(ev.good[:3])
    else:
        desc = "Không phát hiện rủi ro trên các nguồn đã tra (dữ liệu hạn chế)."

    cols = {
        "reputation": "\n".join(rep), "campaigns": "\n".join(camp), "hidden": "\n".join(hid),
        "whois": "\n".join(who) if who else "—", "hosting": "\n".join(host) if host else "—",
        "active": "\n".join(act) if act else "—", "services": "\n".join(svc),
    }
    out = _row(target, level, desc, RECOMMEND[level], cols, raw, ev, started)
    out["registered_domain"] = reg_domain
    out["links"] = links
    return out


def _is_cdn(asn):
    return H.lookup(H.CDN_ASN, (asn or {}).get("as_name"))


def _row(target, level, desc, rec, cols, raw, ev, started):
    for k in ("vt",):
        if raw.get(k, {}).get("whois"):
            raw[k] = {**raw[k], "whois": raw[k]["whois"][:1500]}
    return {
        "value": target["value"], "kind": target["kind"], "input": target.get("input") or target["value"],
        "level": level, "points": ev.points, "description": desc, "recommendation": rec,
        "evidence": {"strong": ev.strong, "risks": [{"points": p, "text": t} for p, t in ev.risks], "good": ev.good},
        "columns": cols, "sources": raw, "duration": round(time.time() - started, 1),
    }
