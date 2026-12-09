"""Turn IDA's JSON export into evidence for the sample's report and IOCs.

Adds to the files the main engine already wrote (same names, so the web UI
picks them up): a section appended to malware_report_<name>.md, and to
IOCs_<name>.json: network / file / registry / mutex indicators found in
strings that CODE references (higher confidence than a raw string dump),
MITRE techniques backed by call sites, an "IDA Pro" alert list and an `ida`
summary block. The full export stays in ida_analysis.json.
"""

import json
import os
import re

from behaviors import PERSISTENCE_REGISTRY_HINTS, canon_api, collect_evidence, evaluate, process_context
from idatriage import VERSION
from idatriage.apis import CATEGORIES, SPECIAL_INSNS

TOOL = "IDA Pro"

FP_DOMAINS = ("microsoft.com", "windows.com", "w3.org", "xmlsoap.org", "openxmlformats.org", "verisign.com",
              "digicert.com", "symantec.com", "globalsign.com", "sectigo.com", "usertrust.com", "comodoca.com",
              "thawte.com", "entrust.net", "godaddy.com", "example.com", "msftncsi.com", "gnu.org", "python.org")
PRIVATE = re.compile(r"^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|22[4-9]\.|2[3-5]\d\.)")
URL_RE = re.compile(r"https?://[^\s\x00-\x1f'\"<>\[\]{}|\\^`]{3,200}", re.I)
IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|xyz|top|tk|ml|ga|cf|"
                       r"ru|cn|cc|pw|ws|su|co|me|tv|pro|onion|site|online|club|live|shop)\b", re.I)
REG_RE = re.compile(r"(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)"
                    r"\\[^\x00-\x1f]{4,200}|^(?:SOFTWARE|SYSTEM)\\[^\x00-\x1f]{4,200}", re.I)
WINPATH_RE = re.compile(r"(?:[A-Za-z]:\\|%(?:TEMP|APPDATA|LOCALAPPDATA|PROGRAMDATA|USERPROFILE|WINDIR|SYSTEMROOT|"
                        r"PROGRAMFILES)%\\?)[^\x00-\x1f*?\"<>|]{2,200}", re.I)
UNIXPATH_RE = re.compile(r"(?:^|\s)(/(?:tmp|var|etc|usr|home|opt|dev/shm|proc|root|lib/systemd)/[^\s\x00]{2,150})")
MUTEX_RE = re.compile(r"(?:Global|Local)\\[A-Za-z0-9_\-{}.]{4,}|\\BaseNamedObjects\\[^\s\x00]+")
PIPE_RE = re.compile(r"\\\\\.\\pipe\\[^\s\x00]{2,100}", re.I)
PERSIST_HINTS = PERSISTENCE_REGISTRY_HINTS
DLL_LIKE = (".dll", ".exe", ".sys", ".pdb", ".h", ".cpp", ".c", ".lib")


def defang(v):
    v = v.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return re.sub(r"\.(\w{2,})", r"[.]\1", v)


def _valid_ip(ip):
    try:
        return all(0 <= int(p) <= 255 for p in ip.split("."))
    except ValueError:
        return False


def _md(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def _src(s):
    refs = s.get("xrefs") or []
    shown = ", ".join(refs[:3]) + (f" +{len(refs) - 3}" if len(refs) > 3 else "")
    return f"IDA: string @{s['ea']} referenced by {shown}"


def extract_iocs(data):
    """Indicators from strings that have at least one code/data xref."""
    net, files, reg, mutex = [], [], [], []
    seen = set()

    def add(lst, key, item):
        if key not in seen:
            seen.add(key)
            lst.append(item)

    for s in data.get("strings", []):
        if not s.get("xref_count"):
            continue
        v = s.get("value", "")
        src = _src(s)
        url_hosts = set()
        for m in URL_RE.finditer(v):
            u = m.group().rstrip(".,;:!?)")
            host = u.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            url_hosts.add(host)
            if any(host == d or host.endswith("." + d) for d in FP_DOMAINS):
                continue
            add(net, ("url", u), {"type": "url", "value": u, "defanged": defang(u),
                                  "confidence": "high static (code xref)", "source": src})
        for m in IP_RE.finditer(v):
            ip, port = m.group(1), m.group(2)
            if _valid_ip(ip) and not PRIVATE.match(ip) and ip not in url_hosts:
                # Version strings like 1.2.3.4 inside longer text are common: only bare IPs / ip:port.
                if not re.fullmatch(r"\s*\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\s*", v) and "://" not in v:
                    continue
                add(net, ("ipv4", ip), {"type": "ipv4", "value": ip, "defanged": ip.replace(".", "[.]"),
                                        "port": int(port) if port else None,
                                        "confidence": "high static (code xref)", "source": src})
        for m in DOMAIN_RE.finditer(v):
            d = m.group().lower()
            if d in url_hosts or d.endswith(DLL_LIKE) or any(d == f or d.endswith("." + f) for f in FP_DOMAINS):
                continue
            add(net, ("domain", d), {"type": "domain", "value": d, "defanged": defang(d),
                                     "confidence": "medium static (code xref)", "source": src})
        for m in REG_RE.finditer(v):
            k = m.group().strip()
            persist = any(h in k.lower() for h in PERSIST_HINTS)
            add(reg, ("reg", k.lower()), {"key": k, "behavior": ("persistence location" if persist else
                                                                  "registry key used by code") + f" ({src})",
                                          "standalone_ioc": persist})
        for m in WINPATH_RE.finditer(v):
            p = m.group().strip()
            if len(p) > 6:
                add(files, ("path", p.lower()), {"path": p, "behavior": f"path used by code ({src})",
                                                 "confidence": "high static (code xref)"})
        for m in UNIXPATH_RE.finditer(v):
            p = m.group(1)
            add(files, ("path", p.lower()), {"path": p, "behavior": f"path used by code ({src})",
                                             "confidence": "medium static (code xref)"})
        for m in MUTEX_RE.finditer(v):
            add(mutex, ("mutex", m.group()), {"value": m.group(), "confidence": "high static (code xref)",
                                              "process": src})
        for m in PIPE_RE.finditer(v):
            add(files, ("pipe", m.group().lower()), {"path": m.group(), "behavior": f"named pipe ({src})",
                                                     "confidence": "high static (code xref)"})
    return net, files, reg, mutex


def capabilities(data):
    """Group suspicious API call sites by category."""
    caps = {}
    for a in data.get("suspicious_apis", []):
        cat = a.get("category")
        if not cat or not a.get("callers"):
            continue  # imported but never referenced by code
        c = caps.setdefault(cat, {"category": cat, "apis": set(), "functions": set(), "dynamic": set()})
        c["apis"].add(a["api"])
        c["functions"].update(x["func"] for x in a["callers"] if x.get("func"))
    for d in data.get("dynamic_apis", []):
        c = caps.setdefault(d["category"], {"category": d["category"], "apis": set(), "functions": set(),
                                            "dynamic": set()})
        c["dynamic"].add(d["api"])
        c["functions"].update(d.get("xrefs") or [])
    out = []
    for cat, c in caps.items():
        info = CATEGORIES.get(cat, {})
        mitre = info.get("mitre")
        out.append({"category": cat, "apis": sorted(c["apis"]), "dynamic_apis": sorted(c["dynamic"]),
                    "functions": sorted(c["functions"])[:20], "function_count": len(c["functions"]),
                    "mitre": list(mitre) if mitre else None, "high_risk": bool(info.get("high_risk"))})
    out.sort(key=lambda c: (-c["high_risk"], -CATEGORIES.get(c["category"], {}).get("weight", 0),
                            -c["function_count"]))
    return out


def anti_analysis(data):
    """[(label, mitre, evidence)] from special instructions, PEB access and strings."""
    found = {}
    for f in data.get("anti_analysis", {}).get("instructions", []):
        for mnem, n in f.get("special", {}).items():
            label, _cat, mitre = SPECIAL_INSNS.get(mnem, (mnem, "", None))
            found.setdefault(label, {"label": label, "mitre": list(mitre) if mitre else None, "functions": []})
            found[label]["functions"].append(f"{f['func']} ({n}×)")
        if f.get("peb"):
            label = "PEB access (BeingDebugged / NtGlobalFlag)"
            found.setdefault(label, {"label": label, "mitre": ["T1622", "Debugger Evasion"], "functions": []})
            found[label]["functions"].append(f"{f['func']} ({f['peb']}×)")
    strs = data.get("anti_analysis", {}).get("strings", [])
    if strs:
        found["VM / sandbox / analysis-tool strings"] = {
            "label": "VM / sandbox / analysis-tool strings", "mitre": ["T1497.001", "System Checks"],
            "functions": [f"'{s['value'][:60]}'" + (f" ← {', '.join(s['xrefs'][:2])}" if s.get("xrefs") else "")
                          for s in strs[:15]]}
    return list(found.values())


def behaviors(data, iocs):
    """Behavior rules (PMA ch. 11, shared `behaviors` package) on code-level
    evidence: imports that code references, APIs resolved at runtime,
    strings with xrefs and exports; each hit names the functions involved."""
    iocs = iocs or {}
    called = [i["name"] for i in data.get("imports", []) if i.get("refs")]
    called += [a["api"] for a in data.get("suspicious_apis", []) if a.get("callers")]
    strs = [s for s in data.get("strings", []) if s.get("xref_count")]
    values = [s["value"] for s in strs]
    exports = [e.get("name") for e in data.get("entry_points", []) if e.get("name")]
    facts = set()
    pe_type = (iocs.get("pe_metadata") or {}).get("type", "")
    if pe_type.endswith("DLL") or "dll" in (data.get("meta", {}).get("file_format") or "").lower():
        facts.add("is_dll")
    sig = iocs.get("digital_signature") or {}
    trusted = bool(sig.get("valid") and sig.get("trusted_publisher"))
    if not trusted:
        facts.add("untrusted")
    if data.get("hook_patches"):
        facts.add("hook_patch_bytes")
    # Entry-point facts come from the main engine (pefile) when it fired them.
    for b in iocs.get("behaviors", []):
        if b.get("id") == "PMA11-TROJANIZED":
            facts.update(("ep_jmp_pusha", "ep_jmp_other_section"))
    filename = (iocs.get("sample_info") or {}).get("filename", "")
    ev = collect_evidence(called, values, exports, facts, filename)
    hits = evaluate(ev, trusted=trusted)

    rows = data.get("functions", [])
    for h in hits:
        want = {canon_api(a) for a in h["apis"]}
        funcs = []
        if want:
            need = min(2, len(want))
            scored = []
            for r in rows:
                got = want & {canon_api(a) for a in r.get("apis", [])}
                if len(got) >= need:
                    scored.append((-len(got), r["name"]))
            funcs = [n for _, n in sorted(scored)[:6]]
        quoted = [e.strip("'") for e in h["evidence"] if e.startswith("'")]
        for q in quoted:
            for s in strs:
                if q and q.lower() in s["value"].lower():
                    funcs += [x for x in s.get("xrefs", []) if x not in funcs]
                    break
        if "hook_patch_bytes" in ev["facts"] and h["id"] in ("PMA11-INLINE-HOOK", "PMA11-ROOTKIT-HIDE"):
            funcs += [p["func"] for p in data["hook_patches"][:5] if p["func"] not in funcs]
        h["functions"] = funcs[:10]
    return hits, process_context(hits, values)


def build_alerts(caps, anti, data, behavior_hits=(), known_behaviors=()):
    """Alerts in the toolrunner shape so the web UI's alert table shows them.
    Points: +1 per high-risk capability only reachable through dynamic
    resolution (invisible to the import-table scoring), +1 for anti-analysis
    instruction evidence. Capped by the caller (IDA_MAX_POINTS)."""
    alerts = []
    # Behavior rules first: +1 for a behavior the main engine did not see
    # (e.g. found only through runtime-resolved APIs or code-referenced strings).
    for h in behavior_hits:
        new = h["id"] not in known_behaviors
        alerts.append({"tool": TOOL, "title": f"Behavior ({h['family']}): {h['title']}",
                       "points": 1 if (new and h["points"]) else 0, "count": len(h["functions"]) or 1,
                       "mitre": h["mitre"],
                       "examples": [{"function": f} for f in h["functions"][:5]] or
                                   [{"function": "—", "evidence": "; ".join(h["evidence"][:3])}]})
    for c in caps:
        dyn_only = c["dynamic_apis"] and not c["apis"]
        pts = 1 if (c["high_risk"] and c["dynamic_apis"]) else 0
        title = f"{c['category']}: " + ", ".join((c["apis"] + [f"{d} (resolved at runtime)" for d in c["dynamic_apis"]])[:6])
        alerts.append({"tool": TOOL, "title": title, "points": pts, "count": c["function_count"] or 1,
                       "mitre": c["mitre"],
                       "examples": [{"function": f} for f in c["functions"][:5]] or
                                   [{"function": "(dynamic only)" if dyn_only else "—"}]})
    for i, a in enumerate(anti):
        alerts.append({"tool": TOOL, "title": f"Anti-analysis: {a['label']}",
                       "points": 1 if i == 0 and a["label"] != "VM / sandbox / analysis-tool strings" else 0,
                       "count": len(a["functions"]), "mitre": a["mitre"],
                       "examples": [{"function": f} for f in a["functions"][:5]]})
    if data.get("hook_patches"):
        hp = data["hook_patches"]
        alerts.append({"tool": TOOL, "title": "Inline hook patch: JMP opcode written to memory", "points": 0,
                       "count": len(hp), "mitre": ["T1014", "Rootkit"],
                       "examples": [{"function": f"{x['func']} ({x['count']}×)"} for x in hp[:5]]})
    if data.get("xor_functions"):
        top = data["xor_functions"][:5]
        alerts.append({"tool": TOOL, "title": "Possible XOR encoding loops", "points": 0,
                       "count": len(data["xor_functions"]), "mitre": ["T1027", "Obfuscated Files or Information"],
                       "examples": [{"function": f"{x['func']} ({x['xor']} XOR)"} for x in top]})
    return alerts


def summarize(data, caps, anti, beh=()):
    m = data.get("meta", {})
    return {
        "version": VERSION,
        "ida_version": m.get("ida_version"),
        "processor": m.get("processor"), "bits": m.get("bits"), "file_format": m.get("file_format"),
        "decompiler": bool(data.get("decompiler")),
        "stats": data.get("stats", {}),
        "capabilities": caps,
        "anti_analysis": anti,
        "behaviors": [{k: h.get(k) for k in ("id", "family", "title", "mitre", "evidence", "functions")} for h in beh],
        "hook_patches": data.get("hook_patches", [])[:30],
        "dynamic_apis": data.get("dynamic_apis", [])[:100],
        "key_functions": [{k: f[k] for k in ("ea", "name", "score", "reasons", "kind")}
                          for f in data.get("key_functions", [])],
        "details_file": "ida_analysis.json",
    }


def markdown(data, caps, anti, net, files, reg, mutex, added, base_score, score, beh=(), known=()):
    m = data.get("meta", {})
    st = data.get("stats", {})
    L = ["", "---", "", "## IDA Pro — advanced static analysis", "",
         f"IDA {_md(m.get('ida_version'))} headless (batch mode, no execution), "
         f"{_md(m.get('file_format'))}, {_md(m.get('processor'))} {m.get('bits', '')}-bit, "
         f"image base {_md(m.get('imagebase'))}. Decompiler: {'yes' if data.get('decompiler') else 'no (disassembly shown)'}.",
         "",
         f"Functions: {st.get('functions', 0):,} ({st.get('library_functions', 0):,} library, "
         f"{st.get('thunks', 0):,} thunks) · imports: {st.get('imports', 0):,} · strings: {st.get('strings_total', 0):,} · "
         f"auto-analysis {data.get('timing', {}).get('auto_analysis_s', '?')} s", ""]
    if added:
        L += [f"> Score raised from {base_score} to {score}/10 by IDA evidence (APIs resolved at runtime, "
              "anti-analysis code).", ""]

    L += ["### Behavior rules (PMA ch. 11) on code evidence", ""]
    if beh:
        L += ["| Behavior | Rule | Functions | Evidence | ATT&CK |", "|---|---|---|---|---|"]
        for h in beh:
            mt = f"{h['mitre'][0]} {h['mitre'][1]}" if h.get("mitre") else "—"
            tag = "" if h["id"] in known else " **(new: not seen by the import scan)**"
            L.append(f"| {_md(h['family'])}: {_md(h['title'])}{tag} | `{h['id']}` "
                     f"| {_md(', '.join(h.get('functions', [])[:5])) or '—'} | {_md('; '.join(h['evidence'][:4]))} | {_md(mt)} |")
    else:
        L.append("No behavior rule matched on code-referenced APIs and strings.")
    L.append("")
    if data.get("hook_patches"):
        L += ["Functions writing a JMP opcode to memory (inline hook patch): " +
              ", ".join(f"`{_md(x['func'])}` ({x['count']}×)" for x in data["hook_patches"][:8]), ""]

    L += ["### Capabilities backed by call sites", ""]
    if caps:
        L += ["| Capability | APIs (imported) | Resolved at runtime | Functions | ATT&CK |", "|---|---|---|---|---|"]
        for c in caps:
            mt = f"{c['mitre'][0]} {c['mitre'][1]}" if c["mitre"] else "—"
            L.append(f"| {_md(c['category'])} | {_md(', '.join(c['apis'][:8]))} | {_md(', '.join(c['dynamic_apis'][:8])) or '—'} "
                     f"| {c['function_count']} ({_md(', '.join(c['functions'][:4]))}) | {_md(mt)} |")
    else:
        L.append("No suspicious API is referenced by code.")
    L.append("")

    if anti:
        L += ["### Anti-analysis", ""]
        for a in anti:
            L.append(f"- **{_md(a['label'])}** — {_md(', '.join(a['functions'][:6]))}")
        L.append("")
    if data.get("xor_functions"):
        L += ["### Possible encoding loops (XOR with distinct operands)", ""]
        L += [f"- `{_md(x['func'])}` @{x['ea']}: {x['xor']} XOR, {x['size']} bytes" for x in data["xor_functions"][:10]]
        L.append("")

    if net or files or reg or mutex:
        L += ["### IOCs from code-referenced strings", ""]
        L += [f"- {n['type']} `{_md(n['defanged'])}` — {_md(n['source'])}" for n in net[:100]]
        L += [f"- path `{_md(f['path'])}` — {_md(f['behavior'])}" for f in files[:100]]
        L += [f"- registry `{_md(r['key'])}` — {_md(r['behavior'])}" for r in reg[:100]]
        L += [f"- mutex `{_md(x['value'])}` — {_md(x['process'])}" for x in mutex[:50]]
        L.append("")

    keyf = data.get("key_functions", [])
    if keyf:
        L += ["### Key functions", "",
              "Ranked by suspicious API calls, IOC-like strings, XOR loops and anti-analysis instructions. "
              "Full code in `ida_pseudocode.c` and the IDA tab.", ""]
        for f in keyf[:8]:
            L += [f"#### `{_md(f['name'])}` @{f['ea']} (score {f['score']})", "",
                  "- " + _md("; ".join(f.get("reasons") or [])), ""]
            lines = (f.get("code") or "").splitlines()[:40]
            L += ["```c" if f.get("kind") == "pseudocode" else "```asm"] + [ln[:200] for ln in lines] + \
                 (["// … (truncated, see ida_pseudocode.c)"] if len(lines) == 40 or f.get("truncated") else []) + ["```", ""]
    if data.get("errors"):
        L += ["<details><summary>IDA script warnings</summary>", ""] + \
             [f"- {_md(e)[:300]}" for e in data["errors"][:20]] + ["", "</details>", ""]
    return L


def write_pseudocode(data, path):
    parts = []
    for f in data.get("key_functions", []):
        parts.append(f"// ===== {f['name']} @ {f['ea']}  (score {f['score']}, {f['kind']})\n"
                     f"// {'; '.join(f.get('reasons') or [])}\n{f.get('code') or ''}\n"
                     + ("// … truncated\n" if f.get("truncated") else ""))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts) or "// no key function selected\n")


def _atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _find(outdir, prefix, suffix):
    for n in sorted(os.listdir(outdir)):
        if n.startswith(prefix) and n.endswith(suffix):
            return os.path.join(outdir, n)
    return None


def merge(outdir, data, base_score, max_points, outputs):
    """Append IDA evidence to the report and IOCs. Returns (score, added)."""
    net, files, reg, mutex = extract_iocs(data)
    caps = capabilities(data)
    anti = anti_analysis(data)
    js = _find(outdir, "IOCs_", ".json")
    iocs = None
    if js:
        with open(js, encoding="utf-8") as f:
            iocs = json.load(f)
    known = {b.get("id") for b in (iocs or {}).get("behaviors", [])}
    beh, proc_ctx = behaviors(data, iocs)
    alerts = build_alerts(caps, anti, data, beh, known)
    # Cap the points IDA may add; alerts past the cap show 0 so the table adds up.
    left = max(0, max_points)
    for a in alerts:
        a["points"], left = (1, left - 1) if a["points"] and left > 0 else (0, left)
    added = sum(a["points"] for a in alerts)
    score = min(10, base_score + added)

    if iocs is not None:
        # Behaviors: annotate the main engine's hits with IDA functions, append new ones.
        by_id = {b.get("id"): b for b in iocs.get("behaviors", [])}
        for h in beh:
            if h["id"] in by_id:
                by_id[h["id"]]["ida_functions"] = h["functions"]
            else:
                iocs.setdefault("behaviors", []).append({
                    "id": h["id"], "family": h["family"], "title": h["title"], "detail": h["detail"],
                    "mitre": h["mitre"], "points": h["points"], "evidence": h["evidence"], "apis": h["apis"],
                    "ida_functions": h["functions"], "source": TOOL})
        names = {p.get("name") for p in iocs.get("process_context", [])}
        iocs.setdefault("process_context", []).extend(p for p in proc_ctx if p["name"] not in names)
        if not iocs["process_context"]:
            iocs.pop("process_context")
        # Existing indicators referenced by code get the xref noted; new ones are appended.
        by_val = {(n.get("type"), n.get("value")): n for n in iocs.get("network", [])}
        for n in net:
            old = by_val.get((n["type"], n["value"]))
            if old is not None:
                old["code_xref"] = n["source"]
            else:
                iocs.setdefault("network", []).append(n)
        paths = {x.get("path", "").lower() for x in iocs.get("filesystem", [])}
        iocs.setdefault("filesystem", []).extend(x for x in files if x["path"].lower() not in paths)
        keys = {x.get("key", "").lower() for x in iocs.get("registry", [])}
        iocs.setdefault("registry", []).extend(x for x in reg if x["key"].lower() not in keys)
        mx = {x.get("value") for x in iocs.get("mutexes", [])}
        iocs.setdefault("mutexes", []).extend(x for x in mutex if x["value"] not in mx)
        iocs["alerts"] = [a for a in iocs.get("alerts", []) if a.get("tool") != TOOL] + alerts
        iocs["tools"] = [t for t in iocs.get("tools", []) if t.get("tool") != TOOL] + [{
            "tool": TOOL, "inputs": 1, "status": "ok", "rows": data.get("stats", {}).get("functions", 0),
            "alerts": len(alerts), "outputs": outputs, "runs": 1}]
        known_t = {x.get("technique_id") for x in iocs.get("mitre_attck", [])}
        for c in caps:
            if c["mitre"] and c["mitre"][0] not in known_t:
                known_t.add(c["mitre"][0])
                iocs.setdefault("mitre_attck", []).append({
                    "technique_id": c["mitre"][0], "technique_name": c["mitre"][1],
                    "evidence": f"IDA: {', '.join((c['apis'] + c['dynamic_apis'])[:5])} called from "
                                f"{', '.join(c['functions'][:3]) or 'code'}"})
        for h in beh:
            if h["mitre"] and h["mitre"][0] not in known_t:
                known_t.add(h["mitre"][0])
                iocs.setdefault("mitre_attck", []).append({
                    "technique_id": h["mitre"][0], "technique_name": h["mitre"][1],
                    "evidence": f"IDA {h['id']}: {'; '.join(h['evidence'][:3])}"
                                + (f" in {', '.join(h['functions'][:3])}" if h["functions"] else "")})
        for a in anti:
            if a["mitre"] and a["mitre"][0] not in known_t:
                known_t.add(a["mitre"][0])
                iocs.setdefault("mitre_attck", []).append({
                    "technique_id": a["mitre"][0], "technique_name": a["mitre"][1],
                    "evidence": f"IDA: {a['label']} in {', '.join(a['functions'][:3])}"})
        iocs["ida"] = summarize(data, caps, anti, beh)
        if added:
            sc = iocs.setdefault("scoring", {"breakdown": [], "trust_reductions": [], "max": 10})
            sc.setdefault("breakdown", []).extend({"points": a["points"], "reason": f"IDA: {a['title'][:120]}"}
                                                  for a in alerts if a["points"])
            sc["total"] = score
            iocs["suspicion_score"] = score
        _atomic_write(js, json.dumps(iocs, indent=2, ensure_ascii=False, default=str))

    md = _find(outdir, "malware_report_", ".md")
    if md:
        with open(md, encoding="utf-8") as f:
            text = f.read()
        _atomic_write(md, text + "\n".join(markdown(data, caps, anti, net, files, reg, mutex, added, base_score, score,
                                                    beh, known)))
    print(f"  IDA evidence: {len(beh)} behavior rule(s), {len(caps)} capability group(s), "
          f"{len(anti)} anti-analysis finding(s), "
          f"{len(net)} network / {len(files)} file / {len(reg)} registry / {len(mutex)} mutex IOC(s) from code xrefs")
    return score, added
