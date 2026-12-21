"""Behaviour findings from what was observed at run time.

The categories follow PMA ch.3 (what to look for in Procmon/Regshot/
INetSim) and ch.11 (persistence: Run keys, services, AppInit_DLLs, Winlogon,
SvcHost DLLs, trojanized system binaries). Rule ids start with DYN- so they
never collide with the static PMA11-* rules.
"""
import re

SEV_POINTS = {"high": 3, "medium": 2, "low": 1}

PERSIST_KEYS = (
    ("DYN-PERSIST-RUN", r"\\currentversion\\(run|runonce|runonceex|runservices|runservicesonce)(\\|$)",
     "Ghi khoá Run/RunOnce (tự khởi động khi đăng nhập)", "high", "PMA ch.11 Registry persistence"),
    ("DYN-PERSIST-POLICY-RUN", r"\\policies\\explorer\\run(\\|$)",
     "Ghi khoá Policies\\Explorer\\Run", "high", "PMA ch.11"),
    ("DYN-PERSIST-APPINIT", r"\\windows nt\\currentversion\\windows\\(appinit_dlls|loadappinit_dlls)$",
     "Đặt AppInit_DLLs (DLL nạp vào mọi tiến trình dùng user32)", "high", "PMA ch.11 AppInit_DLLs"),
    ("DYN-PERSIST-WINLOGON", r"\\winlogon\\(shell|userinit|notify|ginadll|taskman)(\\|$)",
     "Sửa Winlogon (Shell/Userinit/Notify/GinaDLL)", "high", "PMA ch.11 Winlogon Notify / GINA"),
    ("DYN-PERSIST-IFEO", r"\\image file execution options\\[^\\]+\\(debugger|globalflag)$",
     "Image File Execution Options Debugger (chiếm quyền khởi chạy chương trình)", "high", "PMA ch.11"),
    ("DYN-PERSIST-SVCHOST", r"\\windows nt\\currentversion\\svchost\\",
     "Thêm nhóm/dịch vụ vào SvcHost", "high", "PMA ch.11 SvcHost DLLs"),
    ("DYN-PERSIST-SERVICE", r"\\currentcontrolset\\services\\[^\\]+\\(imagepath|parameters\\servicedll)$",
     "Tạo/sửa dịch vụ Windows (ImagePath/ServiceDll)", "high", "PMA ch.11 Services"),
    ("DYN-PERSIST-SECPKG", r"\\control\\lsa\\(security packages|authentication packages|notification packages)$|\\control\\securityproviders\\",
     "Đăng ký gói bảo mật LSA/SSP (nạp vào lsass)", "high", "PMA ch.11 (credential stealers)"),
    ("DYN-PERSIST-COM", r"\\clsid\\\{[0-9a-f-]+\}\\(inprocserver32|localserver32)(\\|$)",
     "Đăng ký/chiếm COM server (InprocServer32)", "medium", "COM hijacking"),
    ("DYN-PERSIST-ACTIVESETUP", r"\\active setup\\installed components\\[^\\]+\\stubpath$",
     "Active Setup StubPath", "medium", "persistence"),
    ("DYN-PERSIST-SHELLEXT", r"\\(shellserviceobjectdelayload|browser helper objects|shellexecutehooks)\\",
     "Shell extension / BHO", "medium", "PMA ch.11"),
)

OTHER_KEYS = (
    ("DYN-DEFENSE-DEFENDER", r"\\policies\\microsoft\\windows defender\\|\\windows defender\\exclusions\\",
     "Thay đổi cấu hình/exclusion của Windows Defender", "high", "defense evasion"),
    ("DYN-DEFENSE-FIREWALL", r"\\sharedaccess\\parameters\\firewallpolicy\\",
     "Sửa chính sách Windows Firewall", "medium", "defense evasion"),
    ("DYN-DEFENSE-UAC", r"\\policies\\system\\(enablelua|consentpromptbehavioradmin)$",
     "Tắt/giảm UAC", "high", "defense evasion"),
    ("DYN-NET-PROXY", r"\\internet settings\\(proxyserver|proxyenable|autoconfigurl)$",
     "Đặt proxy/PAC hệ thống", "medium", "PMA ch.14 (traffic redirection)"),
    ("DYN-SAFEBOOT", r"\\control\\safeboot\\",
     "Sửa cấu hình Safe Boot", "medium", "persistence/defense evasion"),
)

SUSPICIOUS_CHILDREN = {
    "cmd.exe": "low", "powershell.exe": "medium", "pwsh.exe": "medium", "wscript.exe": "medium",
    "cscript.exe": "medium", "mshta.exe": "high", "regsvr32.exe": "medium", "rundll32.exe": "medium",
    "schtasks.exe": "high", "at.exe": "high", "sc.exe": "high", "reg.exe": "medium", "net.exe": "medium",
    "net1.exe": "medium", "netsh.exe": "medium", "vssadmin.exe": "high", "wmic.exe": "medium",
    "bcdedit.exe": "high", "wevtutil.exe": "high", "certutil.exe": "medium", "bitsadmin.exe": "medium",
    "taskkill.exe": "low", "attrib.exe": "low", "icacls.exe": "low", "whoami.exe": "low",
    "systeminfo.exe": "low", "ipconfig.exe": "low", "tasklist.exe": "low", "nltest.exe": "medium",
}

CMD_PATTERNS = (
    ("DYN-IMPACT-SHADOWS", r"vssadmin.*delete\s+shadows|shadowcopy\s+delete|wbadmin.*delete\s+catalog",
     "Xoá shadow copy / bản sao lưu (dấu hiệu ransomware)", "high"),
    ("DYN-IMPACT-BOOT", r"bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)",
     "Tắt chế độ phục hồi khởi động", "high"),
    ("DYN-DEFENSE-LOGCLEAR", r"wevtutil\s+(cl|clear-log)|clear-eventlog",
     "Xoá Event Log", "high"),
    ("DYN-PERSIST-SCHTASK", r"schtasks.*/create|register-scheduledtask",
     "Tạo Scheduled Task", "high"),
    ("DYN-PERSIST-SCCREATE", r"\bsc(\.exe)?\s+(create|config)\b|new-service",
     "Tạo/sửa dịch vụ qua sc.exe", "high"),
    ("DYN-DEFENSE-FWCMD", r"netsh.*(firewall|advfirewall)",
     "Thay đổi firewall qua netsh", "medium"),
    ("DYN-DEFENSE-MPPREF", r"set-mppreference|add-mppreference",
     "Tắt Defender qua PowerShell", "high"),
    ("DYN-SELF-DELETE-CMD", r"(cmd.*/c.*(del|erase)\s|ping\s+-n\s+\d+.*&\s*del)",
     "Lệnh tự xoá (cmd /c del sau ping)", "medium"),
    ("DYN-DISCOVERY", r"\b(whoami|systeminfo|ipconfig\s+/all|net\s+(user|group|localgroup|view)|nltest|tasklist)\b",
     "Thu thập thông tin hệ thống/mạng", "low"),
    ("DYN-DOWNLOAD-LOLBIN", r"certutil.*-urlcache|bitsadmin.*/transfer|downloadstring|downloadfile|invoke-webrequest|\biwr\b",
     "Dùng LOLBin/PowerShell để tải file", "high"),
)

EXEC_EXT = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".lnk")


def _add(findings, fid, title, severity, ref, evidence):
    for f in findings:
        if f["id"] == fid:
            if evidence not in f["evidence"] and len(f["evidence"]) < 15:
                f["evidence"].append(evidence)
            if SEV_POINTS[severity] > SEV_POINTS[f["severity"]]:
                f["severity"] = severity
            return
    findings.append({"id": fid, "title": title, "severity": severity, "reference": ref, "evidence": [evidence]})


def detect(pm, reg, autoruns, files, services, net, meta):
    findings = []
    sample_path = (meta.get("sample_guest_path") or "").lower()

    # Registry: Procmon RegSetValue/RegCreateKey of the tree + Regshot-style diff.
    reg_events = [(e["key"], e.get("data", ""), "procmon") for e in pm.get("reg_set", [])]
    reg_events += [(e["key"], "", "procmon") for e in pm.get("reg_created", [])]
    reg_events += [(v["key"] + "\\" + v["value"], v["data"], "regdiff")
                   for v in reg.get("values_added", []) + reg.get("values_modified", [])]
    reg_events += [(k, "", "regdiff") for k in reg.get("keys_added", [])]
    for key, data, src in reg_events:
        low = key.lower()
        for fid, rx, title, sev, ref in PERSIST_KEYS + OTHER_KEYS:
            if re.search(rx, low):
                _add(findings, fid, title, sev, ref, f"{key} = {data}"[:300] if data else f"{key} ({src})")

    for a in autoruns.get("added", []):
        _add(findings, "DYN-PERSIST-AUTORUNS", "Autoruns có mục khởi động mới", "high", "PMA ch.3 / Autoruns",
             f"[{a['category']}] {a['location']} → {a['entry']} {a['launch'] or a['image_path']}"[:300])
    for s in services.get("added", []):
        _add(findings, "DYN-PERSIST-SERVICE", "Tạo/sửa dịch vụ Windows (ImagePath/ServiceDll)", "high",
             "PMA ch.11 Services", f"dịch vụ mới {s['name']} ({s['start']}, {s['state']}): {s['path']}")
    for s in services.get("changed", []):
        _add(findings, "DYN-SERVICE-CHANGED", "Thay đổi trạng thái/cấu hình dịch vụ có sẵn", "medium",
             "PMA ch.11", f"{s['name']}: {s['old']['state']}/{s['old']['start']} → {s['state']}/{s['start']}")

    # Files.
    written = {e["path"].lower(): e for e in pm.get("files_created", []) + pm.get("files_written", [])}
    for d in files.get("dropped", []):
        written.setdefault(d["path"].lower(), {"path": d["path"], "process": "snapshot"})
    for low, e in written.items():
        path = e["path"]
        if "\\start menu\\programs\\startup\\" in low:
            _add(findings, "DYN-PERSIST-STARTUP", "Thả file vào thư mục Startup", "high", "PMA ch.11", path)
        elif "\\windows\\system32\\tasks\\" in low or "\\windows\\tasks\\" in low:
            _add(findings, "DYN-PERSIST-SCHTASK", "Tạo Scheduled Task", "high", "PMA ch.11", path)
        elif low.endswith("\\drivers\\etc\\hosts"):
            _add(findings, "DYN-NET-HOSTS", "Sửa file hosts (chuyển hướng DNS)", "high", "PMA ch.14", path)
        elif low.endswith(EXEC_EXT) and low != sample_path:
            if low.startswith("c:\\windows\\"):
                _add(findings, "DYN-DROP-SYSDIR", "Ghi file thực thi vào thư mục Windows", "high",
                     "PMA ch.11 (trojanized/replaced system binaries)", path)
            else:
                _add(findings, "DYN-DROP-EXEC", "Thả file thực thi/script mới", "medium", "PMA ch.3", path)
    for d in files.get("dropped", []):
        if d["is_pe"] and not d["path"].lower().endswith(EXEC_EXT):
            _add(findings, "DYN-DROP-HIDDEN-PE", "Thả PE với phần mở rộng giả (không phải .exe/.dll)", "high",
                 "PMA ch.3", f"{d['path']} (sha256 {d['sha256'][:16]}…)")

    for e in pm.get("files_deleted", []):
        if sample_path and e["path"].lower() == sample_path:
            _add(findings, "DYN-SELF-DELETE", "Tự xoá file mẫu sau khi chạy", "medium", "PMA ch.3", e["path"])
    if sample_path and any(p.lower() == sample_path for p in files.get("deleted", [])):
        _add(findings, "DYN-SELF-DELETE", "Tự xoá file mẫu sau khi chạy", "medium", "PMA ch.3", meta.get("sample_guest_path"))
    for e in pm.get("files_renamed", []):
        if sample_path and e["path"].lower() == sample_path:
            _add(findings, "DYN-SELF-MOVE", "Tự di chuyển/đổi tên file mẫu", "medium", "PMA ch.3",
                 f"{e['path']} → {e['new_path']}")
    deleted_count = len(pm.get("files_deleted", []))
    renamed_count = len(pm.get("files_renamed", []))
    if renamed_count >= 50 or deleted_count >= 100:
        _add(findings, "DYN-IMPACT-MASSFILE", "Đổi tên/xoá hàng loạt file (dấu hiệu ransomware/wiper)", "high",
             "impact", f"{renamed_count} lần đổi tên, {deleted_count} lần xoá")

    # Processes.
    root = pm.get("root_pid")
    for p in pm.get("processes", []):
        if p["pid"] == root:
            continue
        name = (p["name"] or "").lower()
        if name in SUSPICIOUS_CHILDREN:
            _add(findings, "DYN-PROC-LOLBIN", "Sinh tiến trình con là công cụ hệ thống (LOLBin/shell)",
                 SUSPICIOUS_CHILDREN[name], "PMA ch.3 Process Explorer", f"[{p['pid']}] {p['command_line'] or name}"[:300])
        img = (p.get("image") or "").lower()
        if img and (img in written or "\\appdata\\" in img or "\\temp\\" in img or "\\programdata\\" in img):
            _add(findings, "DYN-PROC-DROPPED", "Chạy file vừa thả / chạy từ thư mục người dùng/Temp", "high",
                 "PMA ch.3", f"[{p['pid']}] {p['image']}")
        cmd = (p.get("command_line") or "").lower()
        for fid, rx, title, sev in CMD_PATTERNS:
            if re.search(rx, cmd):
                _add(findings, fid, title, sev, "PMA ch.3 / command line", p["command_line"][:300])

    # Network.
    real_domains = [d for d in net.get("domains", []) if not d["noise"]]
    if real_domains:
        _add(findings, "DYN-NET-DNS", "Truy vấn DNS tới tên miền không phải của Windows", "medium",
             "PMA ch.3 INetSim/ApateDNS, ch.14", ", ".join(d["name"] for d in real_domains[:10]))
    for u in net.get("urls", []):
        if not u["noise"]:
            _add(findings, "DYN-NET-HTTP", "Gửi yêu cầu HTTP (có thể là beacon C2)", "high", "PMA ch.14",
                 f"{u['method']} {u['url']} UA={u['user_agent'] or '-'}"[:300])
    for d in net.get("direct_ips", []):
        _add(findings, "DYN-NET-DIRECTIP", "Kết nối thẳng tới IP cứng (không qua DNS)", "high", "PMA ch.14",
             f"{d['ip']} cổng {', '.join(str(p) for p in d['ports'])} ({', '.join(d['sources'])})")
    listen = [t for t in net.get("tcp_listen", [])]
    for t in listen:
        _add(findings, "DYN-NET-LISTEN", "Mở cổng lắng nghe (bind shell/backdoor)", "high", "PMA ch.11",
             f"pid {t['pid']} lắng nghe cổng {t['local_port']}")

    for e in pm.get("images_loaded", []):
        low = e["path"].lower()
        if low in written:
            _add(findings, "DYN-LOAD-DROPPED", "Nạp DLL vừa thả", "high", "PMA ch.3", f"{e['process']} ← {e['path']}")

    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["id"]))
    return findings


def score(findings):
    """0-10 dynamic score, same scale as the static triage score."""
    pts = sum(SEV_POINTS[f["severity"]] for f in findings)
    return min(10, pts)


def verdict(points, findings):
    if any(f["severity"] == "high" for f in findings) and points >= 6:
        return "MALICIOUS (dynamic)"
    if points >= 3:
        return "SUSPICIOUS (dynamic)"
    if points > 0:
        return "LOW ACTIVITY (dynamic)"
    return "NO NOTABLE ACTIVITY (dynamic) — mẫu có thể cần tham số, môi trường khác hoặc phát hiện VM"
