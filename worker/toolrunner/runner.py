"""Run the configured tools on a staged artifact and digest their output."""

import csv
import fnmatch
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict

from toolrunner.config import TOOLS_DIR

csv.field_size_limit(sys.maxsize)

IP_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>|,;]{4,300}", re.I)
MAX_HITS_KEPT = 25      # example rows kept per alert
MAX_IOCS = 2000
LOG_TAIL = 15


def defang(v):
    return v.replace("http", "hxxp", 1).replace(".", "[.]")


def public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global


class _Fmt(dict):
    def __missing__(self, k):
        return ""


class ToolRun:
    """Everything one artifact analysis produced, consumed by report.py."""

    def __init__(self, root, outdir, name):
        self.root, self.outdir, self.name = root, outdir, name
        self.results = []                 # one dict per tool
        self.alerts = []                  # fired alerts (aggregated)
        self.network = []                 # {type, value, defanged, source}
        self.filesystem, self.registry = [], []
        self._seen = set()
        self.score = 0
        self.inventory = {}

    # ── IOC helpers ──
    def _add(self, bucket, key, item):
        if key in self._seen or len(self._seen) >= MAX_IOCS:
            return
        self._seen.add(key)
        bucket.append(item)

    def add_network(self, kind, value, source):
        self._add(self.network, (kind, value), {"type": kind, "value": value, "defanged": defang(value),
                                                "source": source, "confidence": "medium artifact"})

    def scan_text(self, text, source):
        if not text:
            return
        for u in URL_RE.findall(text):
            u = u.rstrip(").]")
            self.add_network("url", u, source)
        for ip in IP_RE.findall(text):
            if public_ip(ip):
                self.add_network("ip", ip, source)

    def add_ioc(self, spec, row, source):
        value = str(spec.get("value", "")).format_map(_Fmt(row)).strip()
        if not value or value in ("\\", "/"):
            return
        kind = spec["type"]
        if kind in ("url", "ip", "domain"):
            if kind != "ip" or public_ip(value):
                self.add_network(kind, value, source)
        elif kind == "path":
            self._add(self.filesystem, ("path", value.lower()), {"path": value, "behavior": source, "confidence": "medium artifact"})
        elif kind == "registry":
            self._add(self.registry, ("reg", value.lower()), {"key": value, "behavior": source, "standalone_ioc": False})

    # ── scoring ──
    def compute_score(self):
        self.score = min(10, sum(a["points"] for a in self.alerts))
        return self.score

    def verdict(self):
        s = self.score
        if s <= 2:
            return "LOW — no strong indicators in the artifacts"
        if s <= 4:
            return "MODERATE — some suspicious activity"
        if s <= 6:
            return "HIGH — likely compromise"
        if s <= 8:
            return "CRITICAL — strong compromise indicators"
        return "CRITICAL — confirmed malicious activity"


def match_files(tool, files, file_type=None):
    if tool["match_type"] and not tool["match_type"].search(file_type or ""):
        return []
    out = []
    for rel, path in files:
        base = rel.rsplit("/", 1)[-1].lower()
        if not any(fnmatch.fnmatchcase(base, g) for g in tool["match"]):
            continue
        if tool["match_path"] and not tool["match_path"].search(rel):
            continue
        out.append((rel, path))
    return out


def _env():
    home = "/tmp/toolhome"
    os.makedirs(home, exist_ok=True)
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/share/dotnet",
        "HOME": home,
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
        "DOTNET_ROOT": "/usr/share/dotnet",
        # Tools built for .NET 6/8/9 run on the newer runtime in the image.
        "DOTNET_ROLL_FORWARD": "Major",
    }


def _execute(tool, values, log_path):
    argv = [a.format_map(values) for a in tool["command"]]
    started = time.time()
    stdout_path = None
    if tool["stdout"]:
        stdout_path = os.path.join(values["out"], os.path.basename(tool["stdout"].format_map(values)))
    with open(log_path, "ab") as lf:
        lf.write(("$ " + " ".join(argv) + "\n").encode("utf-8", "replace"))
        lf.flush()
        try:
            # stdout goes to the declared output file if any, otherwise to the log.
            so = open(stdout_path, "wb") if stdout_path else lf
            try:
                p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=so,
                                   stderr=subprocess.STDOUT if so is lf else lf,
                                   cwd=values["out"], env=_env(), timeout=tool["timeout"])
            finally:
                if so is not lf:
                    so.close()
            code = p.returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        except FileNotFoundError:
            code = "not found"
    return code, time.time() - started


def _tail(path, n=LOG_TAIL):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.rstrip() for ln in f.readlines()[-n:]]
    except OSError:
        return []


def _flat(v, prefix="", depth=0, out=None):
    """Flatten nested JSON into {"a.b": "value"} so alert rules can address any field."""
    out = {} if out is None else out
    if isinstance(v, dict) and depth < 4:
        for k, x in v.items():
            _flat(x, f"{prefix}.{k}" if prefix else str(k), depth + 1, out)
    elif isinstance(v, list):
        out[prefix or "value"] = json.dumps(v, ensure_ascii=False, default=str)[:4000]
    else:
        out[prefix or "value"] = "" if v is None else str(v)
    return out


def _rows_at(data, rows_path):
    for part in (rows_path or "").split("."):
        if part:
            data = data.get(part) if isinstance(data, dict) else None
    if isinstance(data, list):
        for row in data:
            yield _flat(row)
    elif isinstance(data, dict):
        for k, v in data.items():
            yield {"key": str(k), **_flat(v)}


def _iter_rows(path, fmt, rows_path=None):
    if fmt == "csv":
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
            yield from csv.DictReader(f)
    elif fmt == "json":
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            head = f.read(1)
            f.seek(0)
            if rows_path or head == "[":
                yield from _rows_at(json.load(f), rows_path)
            elif head == "{" and _single_doc(path):
                yield _flat(json.load(f))  # one document = one row (use rows_path to split it)
            else:  # JSON lines
                for line in f:
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            yield _flat(json.loads(line))
                        except ValueError:
                            continue


def _single_doc(path):
    """True if the file is one JSON document (not JSON lines)."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            json.load(f)
        return True
    except ValueError:
        return False


def _digest(run, tool, files):
    """Stream every output row through the alert rules and IOC extraction."""
    counts = defaultdict(int)
    examples = defaultdict(list)
    rows_total = 0
    columns = set()
    for path in files:
        try:
            for row in _iter_rows(path, tool["parse"], tool["rows_path"]):
                rows_total += 1
                row = {k: ("" if v is None else str(v)) for k, v in row.items() if k}
                if rows_total == 1:
                    columns.update(row.keys())
                for c in tool["ioc_columns"]:
                    if row.get(c):
                        run.scan_text(row[c], f"{tool['name']}:{c}")
                for i, a in enumerate(tool["alerts"]):
                    if all(rx.search(row.get(col, "")) for col, rx in a["where"].items()):
                        counts[i] += 1
                        if len(examples[i]) < MAX_HITS_KEPT:
                            cols = a["show"] or list(row.keys())[:6]
                            examples[i].append({c: row.get(c, "")[:400] for c in cols})
                        if a["ioc"] and counts[i] <= 500:
                            run.add_ioc(a["ioc"], row, f"{tool['name']}: {a['title']}")
        except (OSError, csv.Error, ValueError) as e:
            print(f"    ! could not parse {os.path.basename(path)}: {e}")

    fired = []
    for i, a in enumerate(tool["alerts"]):
        if counts[i] >= a["min_count"]:
            fired.append({
                "tool": tool["name"], "title": a["title"], "points": a["points"], "count": counts[i],
                "mitre": a["mitre"], "examples": examples[i],
            })
    missing = sorted({c for a in tool["alerts"] for c in a["where"]} - columns) if rows_total else []
    return rows_total, fired, missing


def run_tool(run, tool, files):
    """Run one tool over the files it matches; returns its result dict."""
    res = {"tool": tool["name"], "description": tool["description"], "inputs": len(files),
           "runs": [], "outputs": [], "rows": 0, "alerts": 0, "status": "ok"}
    # The tool's own file (program, or the script/DLL given to an interpreter) must exist.
    cmd = tool["command"]
    entry = cmd[1] if cmd[0] in ("dotnet", "python3") and len(cmd) > 1 else cmd[0]
    entry = entry.replace("{tools}", TOOLS_DIR)
    if "{" not in entry and not os.path.isfile(entry):
        print(f"    ! {entry} not found: copy the tool into the tools folder on the server")
        res["status"] = "tool missing"
        res["log_tail"] = []
        return res

    work = os.path.join(run.outdir, ".work", tool["name"])
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    log_path = os.path.join(run.outdir, f"tool_{tool['name']}.log")

    if tool["run"] == "once":
        jobs = [{"tools": TOOLS_DIR, "root": run.root, "out": work, "n": "0"}]
    else:
        if len(files) > tool["max_files"]:
            print(f"    {len(files)} matches, only the first {tool['max_files']} are processed (max_files)")
        jobs = []
        for n, (rel, path) in enumerate(files[: tool["max_files"]]):
            stem = re.sub(r"[^\w.-]", "_", rel)[-80:]
            jobs.append({"tools": TOOLS_DIR, "root": run.root, "out": work, "input": path, "stem": stem, "n": str(n)})

    for values in jobs:
        label = values.get("input", run.root)
        code, secs = _execute(tool, _Fmt(values), log_path)
        rel = os.path.relpath(label, run.root) if label != run.root else "(all files)"
        print(f"    {rel}: exit {code} in {secs:.0f}s")
        res["runs"].append({"input": rel, "exit": code, "seconds": round(secs, 1)})
        if code != 0:
            res["status"] = "error"
            for ln in _tail(log_path, 6):
                print(f"      | {ln[:300]}")

    # Keep the declared outputs, flattened into the results folder.
    kept = []
    for pattern in tool["outputs"]:
        for p in glob.glob(os.path.join(work, "**", pattern), recursive=True):
            if not os.path.isfile(p) or p in kept:
                continue
            kept.append(p)
    final = []
    for p in kept:
        dst = os.path.join(run.outdir, f"tool_{tool['name']}_{os.path.basename(p)}")
        k = 1
        while os.path.exists(dst):
            root, ext = os.path.splitext(dst)
            dst = f"{root}_{k}{ext}"
            k += 1
        shutil.move(p, dst)
        final.append(dst)
    shutil.rmtree(work, ignore_errors=True)
    res["outputs"] = [{"name": os.path.basename(p), "size": os.path.getsize(p)} for p in final]

    if tool["parse"] in ("csv", "json"):
        parse_files = [p for p in final if p.lower().endswith("." + tool["parse"])]
        rows, fired, missing = _digest(run, tool, parse_files)
        res["rows"], res["alerts"] = rows, len(fired)
        run.alerts.extend(fired)
        if missing:
            res["warning"] = f"columns not in output: {', '.join(missing)} (check alert rules / tool version)"
            print(f"    ! {res['warning']}")
        print(f"    {rows:,} rows, {len(fired)} alert rule(s) fired")
    if res["status"] == "ok" and not final:
        res["status"] = "no output"
    if not res["runs"] or all(r["exit"] == "not found" for r in res["runs"]):
        res["status"] = "tool missing"
    res["log_tail"] = _tail(log_path)
    return res
