"""
memtriage.analyzer — Windows memory dump triage with Volatility 3.

Pipeline (each step prints a PHASE banner, streamed live to the web UI):
  1. OS identification            windows.info  (fails fast if no matching symbols)
  2. Processes                    windows.pslist, windows.psscan, windows.pstree, windows.cmdline
  3. Injection & modules          windows.malfind, windows.dlllist
  4. Network, services, handles   windows.netscan, windows.svcscan, windows.handles
  5. Heuristics, scoring
  6. Suspicious process files     windows.filescan (on-disk path), pslist --dump and
                                  dumpfiles (MD5/SHA-1/SHA-256 of each flagged process)

Every finding carries points; the total is capped at 10 and mapped to the same
verdict scale as the static `triage` engine.
"""

import base64
import hashlib
import ipaddress
import os
import re
import shutil
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

from memtriage.vol import PluginError, run_plugin

# Plugins run at the same time (each is one Volatility process on one core).
PARALLEL = int(os.environ.get("VOL_PARALLEL", "3"))
# Flagged processes whose files are located and hashed (phase 6).
MAX_PROC_FILES = int(os.environ.get("VOL_MAX_PROC_FILES", "15"))
# Keep the extracted executables in <results>/extracted (default: hash, then delete,
# so live malware is never served back by the web UI).
KEEP_EXTRACTED = os.environ.get("VOL_KEEP_EXTRACTED", "0") == "1"

# ── Knowledge tables ─────────────────────────────────────────

SYSTEM_NAMES = [
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "explorer.exe", "spoolsv.exe",
    "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "searchindexer.exe",
    "dwm.exe", "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe",
]
# child -> allowed parents (only checked when the parent is still in the process list)
EXPECTED_PARENT = {
    "svchost.exe": {"services.exe", "msmpeng.exe"},
    "lsass.exe": {"wininit.exe"},
    "lsaiso.exe": {"wininit.exe"},
    "services.exe": {"wininit.exe"},
    "wininit.exe": {"smss.exe"},
    "winlogon.exe": {"smss.exe"},
    "csrss.exe": {"smss.exe"},
    "smss.exe": {"system", "smss.exe"},
    "spoolsv.exe": {"services.exe"},
    "taskhostw.exe": {"svchost.exe"},
    "runtimebroker.exe": {"svchost.exe"},
}
SINGLETONS = {"lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe"}

DOC_APPS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe",
    "onenote.exe", "acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe",
    "wordpad.exe", "hwp.exe", "iexplore.exe", "msedge.exe", "chrome.exe", "firefox.exe",
}
SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
    "schtasks.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
}
NET_LOLBINS = SHELLS | {"notepad.exe", "calc.exe", "werfault.exe", "dllhost.exe"}

USER_WRITABLE = re.compile(
    r"\\(appdata\\(local\\temp|roaming)|windows\\temp|temp|users\\public|"
    r"programdata\\(?!microsoft\\)|\$recycle\.bin|perflogs)\\", re.I)

CMDLINE_RULES = [
    # (category, points, mitre id, mitre name, regex)
    ("Encoded PowerShell", 3, "T1059.001", "PowerShell",
     r"(?:^|\s)-e(?:nc(?:odedcommand)?|c)?\s+[A-Za-z0-9+/=]{24,}"),
    ("Download cradle", 3, "T1105", "Ingress Tool Transfer",
     r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|"
     r"start-bitstransfer|bitsadmin.+/transfer|\bwget\b|\bcurl\b.+http"),
    ("In-memory execution (IEX)", 2, "T1059.001", "PowerShell",
     r"\biex\b|invoke-expression|frombase64string|reflection\.assembly"),
    ("Certutil abuse", 3, "T1140", "Deobfuscate/Decode Files or Information",
     r"certutil.+(-urlcache|-decode|-encode)"),
    ("Mshta proxy execution", 3, "T1218.005", "Mshta",
     r"mshta(\.exe)?\s+.*(https?:|javascript:|vbscript:)"),
    ("Regsvr32 proxy execution", 3, "T1218.010", "Regsvr32",
     r"regsvr32.+(/i:\s*https?|scrobj)"),
    ("Rundll32 proxy execution", 3, "T1218.011", "Rundll32",
     r"rundll32(\.exe)?\s+.*(javascript:|https?:|\\\\[^\\]+\\|,\s*#\d+)"),
    ("Inhibit system recovery", 4, "T1490", "Inhibit System Recovery",
     r"vssadmin.+delete\s+shadows|wbadmin.+delete|bcdedit.+(recoveryenabled|bootstatuspolicy)|"
     r"wmic.+shadowcopy.+delete"),
    ("Credential dumping", 4, "T1003.001", "LSASS Memory",
     r"mimikatz|sekurlsa|procdump.+lsass|comsvcs(\.dll)?.+minidump|nanodump"),
    ("Scheduled task creation", 1, "T1053.005", "Scheduled Task",
     r"schtasks(\.exe)?\s+/create"),
    ("Run key persistence", 2, "T1547.001", "Registry Run Keys",
     r"reg(\.exe)?\s+add\s+.+\\(currentversion\\run|run(once)?)\b"),
    ("Hidden / policy-bypass PowerShell", 1, "T1059.001", "PowerShell",
     r"-w(indowstyle)?\s+h(idden)?|-(nop|noprofile)\b.+-(ep|exec|executionpolicy)\s+bypass|"
     r"-executionpolicy\s+bypass"),
    ("WMI process creation", 2, "T1047", "Windows Management Instrumentation",
     r"wmic.+process\s+call\s+create"),
]

# Maximum points one category may contribute to the total.
CATEGORY_CAP = {
    "Injected code (malfind)": 4,
    "Suspicious memory region (malfind)": 2,
    "Executable in user-writable path": 2,
    "DLL from user-writable path": 2,
    "Scheduled task creation": 1,
    "Hidden / policy-bypass PowerShell": 1,
}

URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>|]+", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def lev1(a, b):
    """True if a and b differ by exactly one edit (insert/delete/substitute/transpose)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if len(a) > len(b):
        a, b = b, a
    for i in range(len(b)):
        if a == b[:i] + b[i + 1:]:
            return True
    return False


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(str(ip).strip("[]"))
    except ValueError:
        return False
    return addr.is_global


def defang(s):
    return str(s).replace("http", "hxxp").replace(".", "[.]")


def val(row, *keys, default=None):
    for k in keys:
        if k in row and row[k] not in (None, "", "N/A", "-"):
            return row[k]
    return default


def _norm_path(p):
    """'\\Device\\HarddiskVolume3\\Windows\\x.exe' and 'C:\\Windows\\x.exe' -> '\\windows\\x.exe'."""
    p = str(p or "").strip().strip('"').replace("/", "\\").lower()
    p = re.sub(r"^\\+[?.]+\\", "", p)  # \\?\  \??\  \\.\ prefixes
    p = re.sub(r"^\\device\\[^\\]+", "", p)
    p = re.sub(r"^\\systemroot", r"\\windows", p)
    p = re.sub(r"^[a-z]:", "", p)
    return p


def _exe_from_cmdline(cmd):
    cmd = (cmd or "").strip()
    exe = cmd[1:].split('"')[0] if cmd.startswith('"') else cmd.split(" ")[0]
    return exe if re.match(r"^[a-z]:\\", exe, re.I) else None


def as_int(v, default=-1):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class MemoryTriage:
    def __init__(self, dump_path, output_dir, display_name):
        self.dump = dump_path
        self.outdir = output_dir
        self.name = display_name
        self.os_info = {}
        self.procs = {}             # pid -> dict
        self.cmdlines = {}          # pid -> str
        self.findings = []          # dicts
        self.network = []
        self.services = []
        self.mutexes = []
        self.suspicious_paths = []
        self.plugin_status = {}     # plugin -> "ok (12s, 345 rows)" | "failed: ..."
        self.malfind_rows = []
        self.image_paths = {}       # pid -> full image path (first module in dlllist)
        self.proc_files = {}        # pid -> {"image_path", "file_objects", "hashes"}
        self.score = 0
        self._futures = {}
        self._pool = None

    # ── helpers ──
    def prefetch(self, plugins):
        """Start independent plugins in parallel. Volatility is single-threaded
        Python, so one plugin keeps one core busy; running several at once uses
        the other cores. Results are picked up in order by _run()."""
        workers = max(1, min(PARALLEL, len(plugins)))
        self._pool = ThreadPoolExecutor(max_workers=workers)
        for p in plugins:
            self._futures[p] = self._pool.submit(run_plugin, self.dump, p, self.outdir, ())
        print(f"  {len(plugins)} plugins started, {workers} at a time (VOL_PARALLEL)")

    def _run(self, plugin, required=False, extra=(), label=None, out_name=None, files_dir=None):
        label = label or plugin
        fut = None if extra else self._futures.pop(plugin, None)
        print(f"  ▶ {label} …" + (" (running in parallel)" if fut else ""))
        try:
            rows, took = fut.result() if fut else run_plugin(
                self.dump, plugin, self.outdir, extra, out_name=out_name, files_dir=files_dir)
        except PluginError as e:
            self.plugin_status[label] = f"failed: {str(e).splitlines()[0]}"
            print(f"  ⚠ {e}")
            if required:
                raise
            return []
        self.plugin_status[label] = f"ok ({took:.0f}s, {len(rows)} rows)"
        print(f"  ✓ {label}: {len(rows)} rows in {took:.0f}s")
        return rows

    def _add(self, category, points, title, detail="", pid=None, mitre=None):
        self.findings.append({
            "category": category, "points": points, "title": title, "detail": detail,
            "pid": pid, "process": self.procs.get(pid, {}).get("name") if pid is not None else None,
            "mitre": mitre,
        })

    def _pname(self, pid):
        return self.procs.get(pid, {}).get("name", "?")

    @staticmethod
    def _phase(n, title):
        print(f"\n{'─' * 60}\n  PHASE {n}: {title}\n{'─' * 60}")

    # ── phases ──
    def phase1_identify(self):
        self._phase(1, "OS IDENTIFICATION (windows.info)")
        try:
            rows = self._run("windows.info", required=True)
        except PluginError as e:
            raise RuntimeError(
                "Volatility could not identify this dump. Either it is not a Windows memory image, "
                "or the bundled symbol pack has no symbols for this Windows build. Either enable "
                "docker-compose.symbols.yml (downloads the kernel PDB from Microsoft once, then cached) "
                "or put the ISF for that build in data/symbols (see README), then re-run.\n" + str(e))
        for r in rows:
            k, v = r.get("Variable"), r.get("Value")
            if k:
                self.os_info[k] = v
        for k in ("NtBuildLab", "NtMajorVersion", "NtMinorVersion", "Is64Bit", "SystemTime",
                  "KeNumberProcessors", "NtProductType"):
            if k in self.os_info:
                print(f"  {k:20s}: {self.os_info[k]}")

    def phase2_processes(self):
        self._phase(2, "PROCESSES (pslist, psscan, pstree, cmdline)")
        for r in self._run("windows.pslist"):
            pid = as_int(val(r, "PID"))
            self.procs[pid] = {
                "pid": pid, "ppid": as_int(val(r, "PPID")), "name": str(val(r, "ImageFileName", default="?")),
                "create": val(r, "CreateTime"), "exit": val(r, "ExitTime"),
                "threads": val(r, "Threads"), "wow64": val(r, "Wow64"), "source": "pslist",
            }
        listed = set(self.procs)
        for r in self._run("windows.psscan"):
            pid = as_int(val(r, "PID"))
            if pid in listed or pid < 0:
                continue
            p = {
                "pid": pid, "ppid": as_int(val(r, "PPID")), "name": str(val(r, "ImageFileName", default="?")),
                "create": val(r, "CreateTime"), "exit": val(r, "ExitTime"), "source": "psscan",
            }
            self.procs.setdefault(pid, p)
            if not p["exit"]:
                self._add("Hidden process", 3, f"{p['name']} (PID {pid}) found by psscan but not in the active process list",
                          "Unlinked from the EPROCESS list while still running: typical of DKOM rootkits.",
                          pid, ("T1014", "Rootkit"))
        self._run("windows.pstree")  # saved for the analyst; tree is rebuilt from pslist
        for r in self._run("windows.cmdline"):
            pid = as_int(val(r, "PID"))
            args = val(r, "Args")
            if args and isinstance(args, str) and not args.startswith("Required memory"):
                self.cmdlines[pid] = args
                if pid in self.procs:
                    self.procs[pid]["cmdline"] = args
        print(f"  Processes: {len(listed)} active, {len(self.procs) - len(listed)} only in psscan")

    def phase3_injection(self):
        self._phase(3, "CODE INJECTION & MODULES (malfind, dlllist)")
        self.malfind_rows = self._run("windows.malfind")
        by_pid = defaultdict(list)
        for r in self.malfind_rows:
            by_pid[as_int(val(r, "PID"))].append(r)
        for pid, regions in by_pid.items():
            name = str(val(regions[0], "Process", default=self._pname(pid)))
            pe = [g for g in regions if str(val(g, "Hexdump", default="")).lower().lstrip().startswith("4d 5a")]
            if pe:
                starts = ", ".join(hex(as_int(val(g, "Start VPN"), 0)) for g in pe[:4])
                self._add("Injected code (malfind)", 3, f"PE image in private RWX memory of {name} (PID {pid})",
                          f"{len(pe)} region(s) starting with MZ at {starts}", pid,
                          ("T1055", "Process Injection"))
            else:
                prot = val(regions[0], "Protection", default="")
                self._add("Suspicious memory region (malfind)", 1,
                          f"{len(regions)} executable private region(s) in {name} (PID {pid})",
                          f"Protection {prot}. JIT engines (.NET, browsers) can trigger this; check the disassembly.",
                          pid, ("T1055", "Process Injection"))

        seen = set()
        for r in self._run("windows.dlllist"):
            path = str(val(r, "Path", default="") or "")
            pid = as_int(val(r, "PID"))
            # The first module of every process is its own executable.
            if path and pid not in self.image_paths:
                self.image_paths[pid] = path
            if path and USER_WRITABLE.search(path) and path.lower() not in seen:
                seen.add(path.lower())
                self.suspicious_paths.append({"path": path, "behavior": f"DLL loaded by {self._pname(pid)} (PID {pid})"})
                self._add("DLL from user-writable path", 1, f"{self._pname(pid)} (PID {pid}) loaded {path}",
                          "", pid, ("T1574.002", "DLL Side-Loading"))

    def phase4_network(self):
        self._phase(4, "NETWORK & SERVICES (netscan, svcscan)")
        flagged_net = set()
        for r in self._run("windows.netscan"):
            fa, fp = val(r, "ForeignAddr"), val(r, "ForeignPort")
            pid = as_int(val(r, "PID"))
            owner = str(val(r, "Owner", default=self._pname(pid)))
            if not fa or not is_public_ip(fa):
                continue
            entry = {
                "type": "ipv4" if ":" not in str(fa) else "ipv6", "value": str(fa), "defanged": defang(fa),
                "port": fp, "proto": val(r, "Proto"), "state": val(r, "State"),
                "pid": pid, "process": owner, "local": f"{val(r, 'LocalAddr')}:{val(r, 'LocalPort')}",
                "created": val(r, "Created"), "status": "observed in memory (netscan)",
            }
            self.network.append(entry)
            if owner.lower() in NET_LOLBINS and (pid, str(fa)) not in flagged_net:
                flagged_net.add((pid, str(fa)))
                self._add("Network from scripting/LOLBin process", 3,
                          f"{owner} (PID {pid}) connected to {fa}:{fp}", f"State {entry['state']}",
                          pid, ("T1071", "Application Layer Protocol"))

        for r in self._run("windows.svcscan"):
            binary = str(val(r, "Binary", "Binary (Registry)", default="") or "")
            dll = str(val(r, "Dll", default="") or "")
            name = val(r, "Name", default="?")
            svc = {"name": name, "display": val(r, "Display"), "state": val(r, "State"),
                   "start": val(r, "Start"), "binary": binary, "dll": dll, "pid": as_int(val(r, "PID"))}
            bad = [p for p in (binary, dll) if p and (USER_WRITABLE.search(p) or
                   re.search(r"cmd(\.exe)?\s+/c|powershell|mshta|rundll32.+,", p, re.I))]
            if bad:
                svc["suspicious"] = True
                self.services.append(svc)
                self._add("Suspicious service", 2, f"Service {name} runs {bad[0]}", "", None,
                          ("T1543.003", "Windows Service"))

    def collect_mutexes(self):
        """Mutex names held by flagged processes (handles of every process would be huge and noisy)."""
        pids = sorted({f["pid"] for f in self.findings if f["pid"] is not None and f["pid"] >= 0})[:50]
        if not pids:
            print("  (handles skipped: no suspicious process to inspect)")
            self.plugin_status["windows.handles"] = "skipped (no suspicious process)"
            return
        for r in self._run("windows.handles", extra=["--pid", *map(str, pids)]):
            if str(val(r, "Type", default="")) == "Mutant" and val(r, "Name"):
                pid = as_int(val(r, "PID"))
                self.mutexes.append({"value": str(val(r, "Name")), "pid": pid, "process": self._pname(pid)})

    def phase5_heuristics(self):
        self._phase(5, "HEURISTICS, MUTEXES & SCORING")
        names = Counter(p["name"].lower() for p in self.procs.values() if not p.get("exit"))
        for single in SINGLETONS:
            if names.get(single, 0) > 1:
                self._add("Process masquerading", 3, f"{names[single]} instances of {single} (expected 1)", "",
                          None, ("T1036.005", "Match Legitimate Name or Location"))

        for pid, p in self.procs.items():
            name = p["name"].lower()
            parent = self.procs.get(p["ppid"])
            pname = parent["name"].lower() if parent else None
            # Look-alike names (svch0st.exe, lsasss.exe …)
            for sysname in SYSTEM_NAMES:
                if name != sysname and lev1(name, sysname):
                    self._add("Process masquerading", 3, f"{p['name']} (PID {pid}) imitates {sysname}", "",
                              pid, ("T1036.005", "Match Legitimate Name or Location"))
                    break
            # Wrong parent for core system processes
            if name in EXPECTED_PARENT and pname and pname not in EXPECTED_PARENT[name]:
                self._add("Unexpected parent process", 3,
                          f"{p['name']} (PID {pid}) started by {parent['name']} (PID {p['ppid']})",
                          f"Expected parent: {', '.join(sorted(EXPECTED_PARENT[name]))}", pid,
                          ("T1036.005", "Match Legitimate Name or Location"))
            # Documents / browsers spawning shells
            if pname in DOC_APPS and name in SHELLS:
                self._add("Document/browser spawned a shell", 3,
                          f"{parent['name']} (PID {p['ppid']}) → {p['name']} (PID {pid})",
                          self.cmdlines.get(pid, ""), pid, ("T1204.002", "Malicious File"))
            if pname == "wmiprvse.exe" and name in SHELLS:
                self._add("WMI spawned a shell", 2, f"WmiPrvSE → {p['name']} (PID {pid})",
                          self.cmdlines.get(pid, ""), pid, ("T1047", "Windows Management Instrumentation"))

        for pid, cmd in self.cmdlines.items():
            exe = cmd.strip().strip('"').split('"')[0] if cmd.strip().startswith('"') else cmd.split(" ")[0]
            if USER_WRITABLE.search(exe):
                self.suspicious_paths.append({"path": exe, "behavior": f"process image of PID {pid}"})
                self._add("Executable in user-writable path", 1, f"{self._pname(pid)} (PID {pid}) runs from {exe}",
                          "", pid, ("T1204.002", "Malicious File"))
            for cat, pts, tid, tname, rx in CMDLINE_RULES:
                if re.search(rx, cmd, re.I):
                    self._add(cat, pts, f"{self._pname(pid)} (PID {pid})", self._decode_hint(cmd), pid, (tid, tname))
            for url in URL_RE.findall(cmd):
                self.network.append({"type": "url", "value": url, "defanged": defang(url), "pid": pid,
                                     "process": self._pname(pid), "status": "seen in command line; not contacted"})
            for ip in IPV4_RE.findall(cmd):
                if is_public_ip(ip):
                    self.network.append({"type": "ipv4", "value": ip, "defanged": defang(ip), "pid": pid,
                                         "process": self._pname(pid), "status": "seen in command line"})

        self.collect_mutexes()

        # Score with per-category caps.
        per_cat = defaultdict(int)
        for f in self.findings:
            per_cat[f["category"]] += f["points"]
        total = sum(min(v, CATEGORY_CAP.get(c, 6)) for c, v in per_cat.items())
        self.score = min(10, total)
        print(f"\n  Findings: {len(self.findings)} — score {self.score}/10 — {self.verdict()}")
        for c, v in sorted(per_cat.items(), key=lambda x: -x[1]):
            print(f"    +{min(v, CATEGORY_CAP.get(c, 6))}: {c}")

    def _flagged_pids(self):
        """Processes with findings, most points first (System/Idle excluded)."""
        pts = defaultdict(int)
        for f in self.findings:
            if f["pid"] is not None and f["pid"] > 4:
                pts[f["pid"]] += f["points"]
        return sorted(pts, key=lambda p: (-pts[p], p))

    def phase6_process_files(self):
        self._phase(6, "SUSPICIOUS PROCESS FILES (filescan, pslist --dump, dumpfiles)")
        pids = self._flagged_pids()
        if not pids:
            print("  (no suspicious process: nothing to locate or hash)")
            for k in ("windows.filescan", "windows.pslist --dump", "windows.dumpfiles"):
                self.plugin_status.setdefault(k, "skipped (no suspicious process)")
            fut = self._futures.pop("windows.filescan", None)
            if fut:
                fut.cancel()  # not needed; skip it if it has not started yet
            return
        if len(pids) > MAX_PROC_FILES:
            print(f"  {len(pids)} flagged processes; only the top {MAX_PROC_FILES} by score (VOL_MAX_PROC_FILES)")
            pids = pids[:MAX_PROC_FILES]

        # 1. Where is each process image on disk? filescan lists every FILE_OBJECT
        #    in memory; match the image path from dlllist (or the name) against it.
        by_path, by_base = defaultdict(list), defaultdict(list)
        for r in self._run("windows.filescan"):
            name = str(val(r, "Name", default="") or "")
            off = as_int(val(r, "Offset"), None)
            if not name or off is None:
                continue
            key = _norm_path(name)
            by_path[key].append((off, name))
            by_base[key.rsplit("\\", 1)[-1]].append((off, name))

        for pid in pids:
            p = self.procs.get(pid, {})
            image = self.image_paths.get(pid) or _exe_from_cmdline(self.cmdlines.get(pid, ""))
            hits = by_path.get(_norm_path(image), []) if image else []
            if not hits:
                # pslist truncates ImageFileName to 14 characters.
                pname = str(p.get("name", "")).lower()
                hits = [h for base, hs in by_base.items()
                        if base == pname or (len(pname) >= 14 and base.startswith(pname)) for h in hs]
            seen, objs = set(), []
            for off, name in hits:
                if off not in seen:
                    seen.add(off)
                    objs.append({"offset": hex(off), "path": name})
            self.proc_files[pid] = {"image_path": image or (objs[0]["path"] if objs else None),
                                    "file_objects": objs[:3], "hashes": []}
            where = objs[0]["path"] if objs else "not found by filescan"
            print(f"  {self._pname(pid)} ({pid}): {image or '?'} → {where}")

        # 2. Hash what memory still holds: the image as mapped in the process
        #    (pslist --dump) and the file cached by the OS (dumpfiles).
        work = os.path.join(self.outdir, "_extract")
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        offsets = {int(o["offset"], 16): (pid, o["path"])
                   for pid, f in self.proc_files.items() for o in f["file_objects"]}
        with ThreadPoolExecutor(max_workers=2) as pool:
            mem = pool.submit(self._run, "windows.pslist", extra=["--pid", *map(str, pids), "--dump"],
                              label="windows.pslist --dump", out_name="vol_windows.pslist.dump.json",
                              files_dir=work)
            disk = pool.submit(self._run, "windows.dumpfiles", extra=["--virtaddr", *map(str, offsets)],
                               files_dir=work) if offsets else None
            mem_rows = mem.result()
            disk_rows = disk.result() if disk else []

        for r in mem_rows:
            pid, out = as_int(val(r, "PID")), val(r, "File output")
            if pid in self.proc_files:
                self._hash_into(pid, work, out, "process image in memory (pslist --dump)", None)
        for r in disk_rows:
            off = as_int(val(r, "FileObject"), None)
            if off in offsets:
                pid, path = offsets[off]
                cache = str(val(r, "Cache", default="") or "")
                self._hash_into(pid, work, val(r, "Result"), f"file cache: {cache} (dumpfiles)", path)

        if KEEP_EXTRACTED:
            keep = os.path.join(self.outdir, "extracted")
            shutil.rmtree(keep, ignore_errors=True)
            os.rename(work, keep)
            print(f"  extracted files kept in {keep} (VOL_KEEP_EXTRACTED=1)")
        else:
            shutil.rmtree(work, ignore_errors=True)
        n = sum(len(f["hashes"]) for f in self.proc_files.values())
        print(f"  {n} hash(es) for {len(self.proc_files)} suspicious process(es)")

    def _hash_into(self, pid, folder, filename, source, path):
        if not filename or not isinstance(filename, str):
            return
        fp = os.path.join(folder, os.path.basename(filename))
        if not os.path.isfile(fp):
            return  # "Error outputting file" and similar
        h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
        size, nonzero = 0, False
        with open(fp, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                size += len(block)
                nonzero = nonzero or block.strip(b"\0") != b""
                for x in h.values():
                    x.update(block)
        if not size or not nonzero:
            return  # nothing of the file was resident in memory
        self.proc_files[pid]["hashes"].append({
            "source": source, "path": path or self.proc_files[pid]["image_path"], "size": size,
            **{k: v.hexdigest() for k, v in h.items()},
        })

    @staticmethod
    def _decode_hint(cmd):
        m = re.search(r"-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/=]{24,})", cmd, re.I)
        if m:
            try:
                txt = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le", "replace")
                return f"{cmd[:300]}\nDecoded: {txt[:500]}"
            except Exception:
                pass
        return cmd[:500]

    def verdict(self):
        s = self.score
        if s <= 2:
            return "LOW — no strong indicators in memory"
        if s <= 4:
            return "MODERATE — some suspicious indicators"
        if s <= 6:
            return "HIGH — likely compromised"
        if s <= 8:
            return "CRITICAL — strong compromise indicators"
        return "CRITICAL — confirmed malicious activity"

    def run(self):
        print(f"\n{'=' * 60}\n  MEMORY TRIAGE — Volatility 3\n  {self.name}\n{'=' * 60}")
        self.phase1_identify()
        # windows.info has resolved and cached the kernel symbols; the rest only read them.
        self.prefetch(["windows.pslist", "windows.psscan", "windows.cmdline", "windows.malfind",
                       "windows.netscan", "windows.svcscan", "windows.dlllist", "windows.pstree",
                       "windows.filescan"])
        self.phase2_processes()
        self.phase3_injection()
        self.phase4_network()
        self.phase5_heuristics()
        self.phase6_process_files()
        self._pool.shutdown(wait=True)
