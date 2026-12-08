"""memtriage.report — Markdown report + IOCs JSON for a memory triage run.

File names match the static engine (malware_report_<name>.md, IOCs_<name>.json)
so the web UI shows them the same way.
"""

import datetime
import json
import os
import re
from collections import defaultdict

from memtriage import VERSION


def _safe(name):
    return re.sub(r"[^\w\-.]", "_", name)


def _md(s):
    """Escape table-breaking characters in untrusted text."""
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def _tree_lines(t):
    children = defaultdict(list)
    for p in t.procs.values():
        children[p["ppid"]].append(p)
    flagged = {f["pid"] for f in t.findings}
    roots = [p for p in t.procs.values() if p["ppid"] not in t.procs or p["ppid"] == p["pid"]]
    lines, seen = [], set()

    def walk(p, depth):
        if p["pid"] in seen or depth > 40:
            return
        seen.add(p["pid"])
        mark = "  ⚠" if p["pid"] in flagged else ""
        state = " (exited)" if p.get("exit") else ""
        hidden = " [psscan only]" if p.get("source") == "psscan" else ""
        lines.append(f"{'  ' * depth}{p['name']} ({p['pid']}){state}{hidden}{mark}")
        for c in sorted(children.get(p["pid"], []), key=lambda x: x["pid"]):
            walk(c, depth + 1)

    for r in sorted(roots, key=lambda x: x["pid"]):
        walk(r, 0)
    return lines


def write_reports(t, sha256, md5, sha1, size):
    safe = _safe(t.name)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    flagged = sorted({f["pid"] for f in t.findings if f["pid"] is not None})
    mitre = {}
    for f in t.findings:
        if f["mitre"]:
            mitre.setdefault(f["mitre"][0], {"technique_id": f["mitre"][0], "technique_name": f["mitre"][1],
                                             "evidence": f["title"]})

    # ── Markdown ──
    L = []
    L += [f"# Memory Analysis Report — {_md(t.name)}", "",
          "| Field | Value |", "|---|---|",
          f"| Date | {now} |",
          f"| Tool | memtriage v{VERSION} (Volatility 3) |",
          f"| SHA-256 | `{sha256}` |",
          f"| Size | {size:,} bytes |",
          f"| OS build | {_md(t.os_info.get('NtBuildLab', '?'))} |",
          f"| 64-bit | {_md(t.os_info.get('Is64Bit', '?'))} |",
          f"| System time | {_md(t.os_info.get('SystemTime', '?'))} |",
          f"| Score | **{t.score}/10 — {t.verdict()}** |", ""]

    L += ["## 1. Summary", ""]
    if t.findings:
        for f in sorted(t.findings, key=lambda x: -x["points"])[:15]:
            L.append(f"- **{_md(f['category'])}** (+{f['points']}): {_md(f['title'])}")
    else:
        L.append("- No suspicious indicator found by the automated checks.")
    L += ["", "Static memory analysis only: indicators reflect state at capture time and need analyst review.", ""]

    L += ["## 2. Findings", ""]
    if t.findings:
        L += ["| + | Category | Finding | Detail | ATT&CK |", "|---|---|---|---|---|"]
        for f in sorted(t.findings, key=lambda x: -x["points"]):
            att = f"{f['mitre'][0]}" if f["mitre"] else ""
            L.append(f"| {f['points']} | {_md(f['category'])} | {_md(f['title'])} | {_md(f['detail'])[:300]} | {att} |")
    else:
        L.append("None.")
    L.append("")

    L += ["## 3. Process tree", "", "Processes marked ⚠ have findings.", "", "```text"]
    L += _tree_lines(t) or ["(pslist unavailable)"]
    L += ["```", ""]

    L += ["## 4. Command lines of flagged processes", ""]
    rows = [(pid, t.cmdlines.get(pid)) for pid in flagged if t.cmdlines.get(pid)]
    if rows:
        L += ["| PID | Process | Command line |", "|---|---|---|"]
        for pid, cmd in rows:
            L.append(f"| {pid} | {_md(t._pname(pid))} | `{_md(cmd)[:600]}` |")
    else:
        L.append("None.")
    L.append("")

    L += ["## 5. Files and hashes of flagged processes", "",
          "Image path from `dlllist`, matched against `filescan` (FILE_OBJECTs still in memory). "
          "Hashes come from what memory holds: the image as mapped in the process (`pslist --dump`, "
          "rebuilt from memory pages, so it rarely matches the file on disk) and the OS file cache "
          "(`dumpfiles`; a complete DataSectionObject usually matches the original file).", ""]
    if t.proc_files:
        L += ["| PID | Process | Image path | FILE_OBJECT (filescan) |", "|---|---|---|---|"]
        for pid, f in t.proc_files.items():
            objs = "<br>".join(f"`{o['offset']}` {_md(o['path'])}" for o in f["file_objects"]) or "not found"
            L.append(f"| {pid} | {_md(t._pname(pid))} | `{_md(f['image_path'] or '?')}` | {objs} |")
        hashes = [(pid, h) for pid, f in t.proc_files.items() for h in f["hashes"]]
        L.append("")
        if hashes:
            L += ["| PID | Source | Size | MD5 | SHA-1 | SHA-256 |", "|---|---|---|---|---|---|"]
            for pid, h in hashes:
                L.append(f"| {pid} | {_md(h['source'])} | {h['size']:,} | `{h['md5']}` | `{h['sha1']}` | `{h['sha256']}` |")
        else:
            L.append("No file content of these processes was resident in memory, so nothing could be hashed.")
    else:
        L.append("No flagged process to inspect.")
    L.append("")

    L += ["## 6. Network (public endpoints)", ""]
    net = [n for n in t.network if n.get("port") is not None]
    if net:
        L += ["| Proto | Local | Remote | State | PID | Process |", "|---|---|---|---|---|---|"]
        for n in net[:200]:
            L.append(f"| {_md(n.get('proto'))} | {_md(n.get('local'))} | {_md(n['defanged'])}:{_md(n.get('port'))} | "
                     f"{_md(n.get('state'))} | {n.get('pid')} | {_md(n.get('process'))} |")
    else:
        L.append("No connection to a public address in netscan output.")
    L.append("")

    L += ["## 7. Injected / suspicious memory (malfind)", ""]
    if t.malfind_rows:
        L += ["| PID | Process | Start | Protection | First bytes |", "|---|---|---|---|---|"]
        for r in t.malfind_rows[:60]:
            start = r.get("Start VPN")
            start = hex(start) if isinstance(start, int) else _md(start)
            hexd = " ".join(str(r.get("Hexdump", "")).split()[:16])
            L.append(f"| {r.get('PID')} | {_md(r.get('Process'))} | {start} | {_md(r.get('Protection'))} | `{_md(hexd)}` |")
        L += ["", "Full hexdump/disassembly: `vol_windows.malfind.json` in the result files."]
    else:
        L.append("No malfind hits.")
    L.append("")

    L += ["## 8. Services, files and mutexes", ""]
    if t.services:
        L += ["**Suspicious services**", "", "| Name | State | Binary / DLL |", "|---|---|---|"]
        for s in t.services:
            L.append(f"| {_md(s['name'])} | {_md(s.get('state'))} | `{_md(s.get('binary') or s.get('dll'))}` |")
        L.append("")
    if t.suspicious_paths:
        L += ["**Files in user-writable locations**", ""]
        L += [f"- `{_md(p['path'])}` — {_md(p['behavior'])}" for p in t.suspicious_paths[:100]]
        L.append("")
    if t.mutexes:
        L += ["**Mutexes held by flagged processes**", ""]
        L += [f"- `{_md(m['value'])}` — {_md(m['process'])} ({m['pid']})" for m in t.mutexes[:100]]
        L.append("")
    if not (t.services or t.suspicious_paths or t.mutexes):
        L += ["None.", ""]

    L += ["## 9. MITRE ATT&CK", ""]
    if mitre:
        L += ["| ID | Technique | Evidence |", "|---|---|---|"]
        L += [f"| {m['technique_id']} | {m['technique_name']} | {_md(m['evidence'])} |" for m in mitre.values()]
    else:
        L.append("None mapped.")
    L.append("")

    L += ["## 10. Plugins run", "", "| Plugin | Result |", "|---|---|"]
    L += [f"| {k} | {_md(v)} |" for k, v in t.plugin_status.items()]
    L += ["", "Raw plugin output is available as `vol_<plugin>.json` in the result files.", ""]

    report_path = os.path.join(t.outdir, f"malware_report_{safe}.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))

    # ── IOCs JSON ──
    per_cat = defaultdict(int)
    for f in t.findings:
        per_cat[f["category"]] += f["points"]
    seen_net, network = set(), []
    for n in t.network:
        key = (n["type"], n["value"], n.get("port"))
        if key not in seen_net:
            seen_net.add(key)
            network.append(n)
    processes = []
    for pid in flagged:
        p = t.procs.get(pid, {})
        processes.append({
            "pid": pid, "ppid": p.get("ppid"), "name": p.get("name"), "cmdline": t.cmdlines.get(pid),
            "create_time": p.get("create"),
            "reasons": [f["title"] for f in t.findings if f["pid"] == pid],
            **({"image_path": t.proc_files[pid]["image_path"],
                "file_objects": t.proc_files[pid]["file_objects"],
                "hashes": t.proc_files[pid]["hashes"]} if pid in t.proc_files else {}),
        })
    file_hashes = [{"pid": pid, "process": t._pname(pid), **h}
                   for pid, f in t.proc_files.items() for h in f["hashes"]]
    iocs = {
        "analysis": "memory forensics (Volatility 3); static, no execution",
        "tool": f"memtriage v{VERSION}",
        "timestamp": datetime.datetime.now().isoformat(),
        "sample_info": {"filename": t.name, "size": size, "file_type": "memory",
                        "os_build": t.os_info.get("NtBuildLab"), "system_time": t.os_info.get("SystemTime")},
        "sha256": sha256, "md5": md5, "sha1": sha1,
        "suspicion_score": t.score, "verdict": t.verdict(),
        "network": network,
        "processes": processes,
        "hashes": file_hashes,
        "filesystem": [{"path": p["path"], "behavior": p["behavior"], "confidence": "medium memory"}
                       for p in t.suspicious_paths],
        "registry": [],
        "services": t.services,
        "mutexes": [{"value": m["value"], "process": m["process"], "pid": m["pid"], "confidence": "medium memory"}
                    for m in t.mutexes],
        "mitre_attck": list(mitre.values()),
        "scoring": {
            "total": t.score, "max": 10, "verdict": t.verdict(),
            "breakdown": [{"points": v, "reason": c} for c, v in sorted(per_cat.items(), key=lambda x: -x[1])],
            "trust_reductions": [],
        },
        "plugins": t.plugin_status,
    }
    with open(os.path.join(t.outdir, f"IOCs_{safe}.json"), "w", encoding="utf-8") as f:
        json.dump(iocs, f, indent=2, ensure_ascii=False, default=str)
    return report_path
