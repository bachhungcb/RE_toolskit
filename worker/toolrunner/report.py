"""Markdown report + IOCs JSON for an artifact (external tools) run.

Same file names as the other engines (malware_report_<name>.md,
IOCs_<name>.json), so the web UI shows them the same way.
"""

import datetime
import json
import os
import re
from collections import Counter

from toolrunner import VERSION


def _safe(name):
    return re.sub(r"[^\w\-.]", "_", name)


def _md(s):
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def write_reports(run, sha256, md5, sha1, size, staged):
    safe = _safe(run.name)
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alerts = sorted(run.alerts, key=lambda a: (-a["points"], -a["count"]))
    mitre = {}
    for a in alerts:
        if a["mitre"]:
            mitre.setdefault(a["mitre"][0], {"technique_id": a["mitre"][0], "technique_name": a["mitre"][1],
                                             "evidence": f"{a['tool']}: {a['title']} ({a['count']}×)"})

    L = [f"# Artifact Analysis Report — {_md(run.name)}", "",
         "| Field | Value |", "|---|---|",
         f"| Date | {now} |",
         f"| Tool | toolrunner v{VERSION} (external tools) |",
         f"| SHA-256 | `{sha256}` |",
         f"| Size | {size:,} bytes |",
         f"| Content | {_md(staged)} |",
         f"| Score | **{run.score}/10 — {run.verdict()}** |", ""]

    L += ["## 1. Summary", ""]
    if alerts:
        for a in alerts[:15]:
            L.append(f"- **{_md(a['tool'])}** (+{a['points']}): {_md(a['title'])} — {a['count']:,} hit(s)")
    else:
        L.append("- No alert rule fired on the tool output.")
    L += ["", "Alerts come from the rules in tools.yml applied to the tools' CSV/JSON output; "
          "they point to activity worth an analyst's review, not proof by themselves.", ""]

    L += ["## 2. Artifacts found", ""]
    if run.inventory:
        L += ["| Type | Files |", "|---|---|"]
        L += [f"| {_md(k)} | {v:,} |" for k, v in sorted(run.inventory.items(), key=lambda x: -x[1])]
    else:
        L.append("No file matched any configured tool.")
    L.append("")

    L += ["## 3. Tools run", "", "| Tool | Inputs | Status | Rows | Alerts | Output |", "|---|---|---|---|---|---|"]
    for r in run.results:
        outs = ", ".join(f"`{_md(o['name'])}`" for o in r["outputs"][:5]) or "—"
        L.append(f"| {_md(r['tool'])} | {r['inputs']} | {_md(r['status'])} | {r['rows']:,} | {r['alerts']} | {outs} |")
    errs = [r for r in run.results if r["status"] not in ("ok",) and r.get("log_tail")]
    for r in errs:
        L += ["", f"**{_md(r['tool'])}** — last log lines:", "", "```text"]
        L += [ln[:300] for ln in r["log_tail"]]
        L.append("```")
    warns = [r for r in run.results if r.get("warning")]
    for r in warns:
        L += ["", f"> {_md(r['tool'])}: {_md(r['warning'])}"]
    L.append("")

    L += ["## 4. Alerts", ""]
    if not alerts:
        L += ["None.", ""]
    for a in alerts:
        att = f" — {a['mitre'][0]} {a['mitre'][1]}" if a["mitre"] else ""
        L += [f"### {_md(a['title'])} (+{a['points']}, {a['count']:,} hit(s)){_md(att)}", "",
              f"Source: {_md(a['tool'])}", ""]
        if a["examples"]:
            cols = list(a["examples"][0].keys())
            L += ["| " + " | ".join(_md(c) for c in cols) + " |", "|" + "---|" * len(cols)]
            for ex in a["examples"]:
                L.append("| " + " | ".join(_md(ex.get(c, ""))[:250] for c in cols) + " |")
            if a["count"] > len(a["examples"]):
                L += ["", f"First {len(a['examples'])} of {a['count']:,} rows; full data in the tool's CSV."]
        L.append("")

    L += ["## 5. IOCs", ""]
    if run.network:
        L += ["**Network**", "", "| Type | Value (defanged) | Source |", "|---|---|---|"]
        L += [f"| {n['type']} | `{_md(n['defanged'])}` | {_md(n['source'])} |" for n in run.network[:300]]
        L.append("")
    if run.filesystem:
        L += ["**Files**", ""] + [f"- `{_md(f['path'])}` — {_md(f['behavior'])}" for f in run.filesystem[:200]] + [""]
    if run.registry:
        L += ["**Registry**", ""] + [f"- `{_md(r['key'])}` — {_md(r['behavior'])}" for r in run.registry[:200]] + [""]
    if not (run.network or run.filesystem or run.registry):
        L += ["None extracted.", ""]

    L += ["## 6. MITRE ATT&CK", ""]
    if mitre:
        L += ["| ID | Technique | Evidence |", "|---|---|---|"]
        L += [f"| {m['technique_id']} | {_md(m['technique_name'])} | {_md(m['evidence'])} |" for m in mitre.values()]
    else:
        L.append("None mapped.")
    L += ["", "Full tool output: the `tool_<name>_*.csv` files and `tool_<name>.log` in the result files.", ""]

    report_path = os.path.join(run.outdir, f"malware_report_{safe}.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))

    per_tool = Counter()
    for a in alerts:
        per_tool[f"{a['tool']}: {a['title']}"] += a["points"]
    iocs = {
        "analysis": "forensic artifacts processed by external tools; static, no execution of the evidence",
        "tool": f"toolrunner v{VERSION}",
        "timestamp": datetime.datetime.now().isoformat(),
        "sample_info": {"filename": run.name, "size": size, "file_type": "artifact", "content": staged},
        "sha256": sha256, "md5": md5, "sha1": sha1,
        "suspicion_score": run.score, "verdict": run.verdict(),
        "network": run.network,
        "filesystem": run.filesystem,
        "registry": run.registry,
        "mutexes": [],
        "alerts": [{k: a[k] for k in ("tool", "title", "points", "count", "mitre")} | {"examples": a["examples"][:5]}
                   for a in alerts],
        "tools": [{k: r[k] for k in ("tool", "inputs", "status", "rows", "alerts", "outputs", "runs")} for r in run.results],
        "mitre_attck": list(mitre.values()),
        "scoring": {
            "total": run.score, "max": 10, "verdict": run.verdict(),
            "breakdown": [{"points": v, "reason": k} for k, v in per_tool.most_common()],
            "trust_reductions": [],
        },
    }
    with open(os.path.join(run.outdir, f"IOCs_{safe}.json"), "w", encoding="utf-8") as f:
        json.dump(iocs, f, indent=2, ensure_ascii=False, default=str)
    return report_path


# ── "extend" stage: tools run after the main engine on a file sample or a dump ──

def _ext_markdown(run):
    alerts = sorted(run.alerts, key=lambda a: (-a["points"], -a["count"]))
    L = ["", "---", "", "## External tools", "",
         f"Tools declared in tools.yml for this kind of sample (toolrunner v{VERSION}).", "",
         "| Tool | Status | Rows | Alerts | Output |", "|---|---|---|---|---|"]
    for r in run.results:
        outs = ", ".join(f"`{_md(o['name'])}`" for o in r["outputs"][:5]) or "—"
        L.append(f"| {_md(r['tool'])} | {_md(r['status'])} | {r['rows']:,} | {r['alerts']} | {outs} |")
    for r in run.results:
        if r["status"] != "ok" and r.get("log_tail"):
            L += ["", f"**{_md(r['tool'])}** — last log lines:", "", "```text"] + [ln[:300] for ln in r["log_tail"]] + ["```"]
    L.append("")
    for a in alerts:
        att = f" — {a['mitre'][0]} {a['mitre'][1]}" if a["mitre"] else ""
        L += [f"### {_md(a['tool'])}: {_md(a['title'])} (+{a['points']}, {a['count']:,} hit(s)){_md(att)}", ""]
        if a["examples"]:
            cols = list(a["examples"][0].keys())
            L += ["| " + " | ".join(_md(c) for c in cols) + " |", "|" + "---|" * len(cols)]
            L += ["| " + " | ".join(_md(ex.get(c, ""))[:250] for c in cols) + " |" for ex in a["examples"]]
        L.append("")
    if run.network or run.filesystem or run.registry:
        L += ["**IOCs from tools**", ""]
        L += [f"- {n['type']} `{_md(n['defanged'])}` — {_md(n['source'])}" for n in run.network[:200]]
        L += [f"- path `{_md(f['path'])}` — {_md(f['behavior'])}" for f in run.filesystem[:200]]
        L += [f"- registry `{_md(r['key'])}` — {_md(r['behavior'])}" for r in run.registry[:200]]
        L.append("")
    return L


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


def merge_reports(run, base_score):
    """Append the tools' results to the main engine's report and IOCs, and
    raise the score by the points of fired alerts (capped at 10).
    Returns (new_score, points_added)."""
    added = sum(a["points"] for a in run.alerts)
    score = min(10, base_score + added)
    md = _find(run.outdir, "malware_report_", ".md")
    if md:
        with open(md, encoding="utf-8") as f:
            text = f.read()
        if added:
            text += f"\n\n> Score raised from {base_score} to {score}/10 by external tool alerts.\n"
        _atomic_write(md, text + "\n".join(_ext_markdown(run)))

    js = _find(run.outdir, "IOCs_", ".json")
    if js:
        with open(js, encoding="utf-8") as f:
            iocs = json.load(f)
        seen = {(n.get("type"), n.get("value")) for n in iocs.get("network", [])}
        iocs.setdefault("network", []).extend(n for n in run.network if (n["type"], n["value"]) not in seen)
        paths = {f.get("path", "").lower() for f in iocs.get("filesystem", [])}
        iocs.setdefault("filesystem", []).extend(f for f in run.filesystem if f["path"].lower() not in paths)
        keys = {r.get("key", "").lower() for r in iocs.get("registry", [])}
        iocs.setdefault("registry", []).extend(r for r in run.registry if r["key"].lower() not in keys)
        # Keep entries written by earlier stages (e.g. the IDA Pro stage).
        mine = {r["tool"] for r in run.results}
        iocs["alerts"] = [a for a in iocs.get("alerts", []) if a.get("tool") not in mine] + [
            {k: a[k] for k in ("tool", "title", "points", "count", "mitre")} | {"examples": a["examples"][:5]}
            for a in run.alerts]
        iocs["tools"] = [t for t in iocs.get("tools", []) if t.get("tool") not in mine] + [
            {k: r[k] for k in ("tool", "inputs", "status", "rows", "alerts", "outputs", "runs")}
            for r in run.results]
        known = {m.get("technique_id") for m in iocs.get("mitre_attck", [])}
        for a in run.alerts:
            if a["mitre"] and a["mitre"][0] not in known:
                known.add(a["mitre"][0])
                iocs.setdefault("mitre_attck", []).append({"technique_id": a["mitre"][0], "technique_name": a["mitre"][1],
                                                           "evidence": f"{a['tool']}: {a['title']}"})
        if added:
            sc = iocs.setdefault("scoring", {"breakdown": [], "trust_reductions": [], "max": 10})
            sc.setdefault("breakdown", []).extend({"points": a["points"], "reason": f"{a['tool']}: {a['title']}"}
                                                  for a in run.alerts if a["points"])
            sc["total"] = score
            iocs["suspicion_score"] = score
        _atomic_write(js, json.dumps(iocs, indent=2, ensure_ascii=False, default=str))
    return score, added
