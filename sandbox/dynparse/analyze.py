"""Turn the raw artefacts of one run into summary, IOCs and report.

Run folder layout (written by the controller):
  run.json              host-side metadata (hashes, config, screenshots, timings)
  guest/                everything guest_run.ps1 produced (meta.json, procmon.csv, ...)
  network.pcap          capture from REMnux (optional)
  inetsim_service.log   INetSim lines written during the run (optional)
  screenshots/*.png
"""
import datetime
import json
import os
import re

from . import VERSION, behaviors, inetsim, network, pcap, procmon, regdiff, signatures, snapshots
from .report import render_report
from .util import defang, env_path


def _load_json(path):
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8-sig") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def analyze(run_dir):
    run = _load_json(os.path.join(run_dir, "run.json"))
    guest_dir = os.path.join(run_dir, "guest")
    meta = _load_json(os.path.join(guest_dir, "meta.json"))

    pm = procmon.parse(os.path.join(guest_dir, "procmon.csv"), root_pid=meta.get("launcher_pid"),
                       sample_name=meta.get("sample_name"), workdir=meta.get("workdir"))
    reg = regdiff.diff_dir(guest_dir)
    auto = snapshots.autoruns(guest_dir)
    fs = snapshots.files(guest_dir)
    procs = snapshots.processes(guest_dir)
    svcs = snapshots.services(guest_dir)
    # Procmon "Process Start" lines carry no image path: take it from the process snapshot.
    alive_paths = {p["pid"]: p["path"] for p in procs["new_alive"] if p["path"]}
    for p in pm["processes"]:
        if not p["image"] and p["pid"] in alive_paths:
            p["image"] = alive_paths[p["pid"]]
    tree_pids = {p["pid"] for p in pm["processes"]} | ({meta["launcher_pid"]} if meta.get("launcher_pid") else set())
    tcp = snapshots.tcp(guest_dir, tree_pids)
    dnsc = snapshots.dns_cache(guest_dir)

    pcap_path = os.path.join(run_dir, "network.pcap")
    cap = pcap.parse(pcap_path, guest_ip=run.get("guest_ip") or None) if os.path.isfile(pcap_path) else \
        {"available": False, "dns": [], "http": [], "tls": [], "conversations": [], "packets": 0, "error": ""}
    ins = inetsim.parse(os.path.join(run_dir, "inetsim_service.log"))

    net = network.merge(cap, ins, dnsc, pm["network"], sinkhole_ip=run.get("sinkhole_ip"),
                        guest_ip=run.get("guest_ip"))
    net["tcp"] = [t for t in tcp if t["state"] != "Listen"]
    net["tcp_listen"] = [t for t in tcp if t["state"] == "Listen"]

    findings = behaviors.detect(pm, reg, auto, fs, svcs, net, meta)
    points = behaviors.score(findings)
    rules = signatures.build(net)

    summary = {
        "tool": f"dynsandbox v{VERSION}",
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "run": run, "guest": meta,
        "score": points, "verdict": behaviors.verdict(points, findings),
        "behaviors": findings,
        "procmon": pm, "registry_diff": reg, "autoruns": auto, "files": fs,
        "processes_alive": procs, "services": svcs, "network": net,
        "pcap": {k: cap.get(k) for k in ("available", "packets", "error")},
        "inetsim": {"available": ins["available"], "events": ins["events"]},
        "suricata": rules,
    }

    name = re.sub(r"[^\w\-.]", "_", run.get("filename") or meta.get("sample_name") or "sample")
    paths = {
        "summary": os.path.join(run_dir, "dynamic_summary.json"),
        "iocs": os.path.join(run_dir, f"IOCs_dynamic_{name}.json"),
        "report": os.path.join(run_dir, f"report_dynamic_{name}.md"),
        "rules": os.path.join(run_dir, "suricata_dynamic.rules"),
    }
    with open(paths["summary"], "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False, default=list)
    with open(paths["iocs"], "w", encoding="utf-8") as f:
        json.dump(build_iocs(summary), f, indent=2, ensure_ascii=False)
    with open(paths["report"], "w", encoding="utf-8") as f:
        f.write(render_report(summary))
    with open(paths["rules"], "w", encoding="utf-8") as f:
        f.write("# Draft Suricata rules generated from a sandbox run (PMA ch.14). Review before use.\n")
        f.write("\n".join(rules) + ("\n" if rules else ""))
    return paths, summary


PERSIST_IDS = re.compile(r"^DYN-PERSIST-")


def build_iocs(s):
    run, meta, pm, net, fs = s["run"], s["guest"], s["procmon"], s["network"], s["files"]
    persist_keys = set()
    for f in s["behaviors"]:
        if PERSIST_IDS.match(f["id"]):
            for e in f["evidence"]:
                persist_keys.add(e.split(" = ")[0].split(" (")[0].lower())

    out = {
        "analysis": "dynamic; sample executed in isolated VMware sandbox (host-only network, INetSim)",
        "tool": s["tool"],
        "timestamp": s["generated"],
        "sample_info": {"filename": run.get("filename", ""), "size": run.get("size", 0),
                        "guest_path": meta.get("sample_guest_path", "")},
        "sha256": run.get("sha256", ""), "md5": run.get("md5", ""), "sha1": run.get("sha1", ""),
        "dynamic_score": s["score"], "verdict": s["verdict"],
        "run": {"start_utc": meta.get("start_utc"), "end_utc": meta.get("end_utc"),
                "duration_s": meta.get("duration"), "launcher": meta.get("launch_command"),
                "snapshot": run.get("snapshot"), "network": "host-only + INetSim (no real internet)"},
    }

    network_iocs = []
    for d in net["domains"]:
        if d["noise"]:
            continue
        queried = any(src in d["sources"] for src in ("pcap", "inetsim", "dns_cache"))
        network_iocs.append({"type": "domain", "value": d["name"], "defanged": defang(d["name"]),
                             "status": "queried during run; answered by INetSim (sinkhole)" if queried
                             else "seen in HTTP Host / TLS SNI / Procmon during run",
                             "confidence": "medium dynamic", "evidence": ", ".join(d["sources"])})
    for u in net["urls"]:
        if u["noise"]:
            continue
        network_iocs.append({"type": "url", "value": u["url"], "defanged": defang(u["url"]),
                             "method": u["method"], "user_agent": u["user_agent"],
                             "status": "requested during run; served by INetSim",
                             "confidence": "high dynamic", "evidence": ", ".join(u["sources"])})
    for t in net["tls"]:
        if network.is_noise_domain(t["sni"]):
            continue
        network_iocs.append({"type": "tls_sni", "value": t["sni"], "defanged": defang(t["sni"]),
                             "port": t["port"], "confidence": "medium dynamic", "evidence": "pcap ClientHello"})
    for d in net["direct_ips"]:
        network_iocs.append({"type": "ipv4", "value": d["ip"], "defanged": defang(d["ip"]),
                             "ports": d["ports"], "status": "contacted directly (hard-coded IP)",
                             "confidence": "high dynamic", "evidence": ", ".join(d["sources"])})
    out["network"] = network_iocs

    filesystem = []
    dropped_by_path = {d["path"].lower(): d for d in fs["dropped"]}
    seen = set()
    for e in pm["files_created"] + pm["files_written"]:
        low = e["path"].lower()
        if low in seen or low == (meta.get("sample_guest_path") or "").lower():
            continue
        seen.add(low)
        d = dropped_by_path.get(low, {})
        filesystem.append({"path": env_path(e["path"]), "raw_path": e["path"],
                           "behavior": "created" if e.get("result") else "written",
                           "process": f"{e['process']} ({e['pid']})",
                           "sha256": d.get("sha256", ""), "size": d.get("size"),
                           "confidence": "high dynamic", "evidence": "procmon"})
    for low, d in dropped_by_path.items():
        if low not in seen:
            filesystem.append({"path": env_path(d["path"]), "raw_path": d["path"], "behavior": d["status"],
                               "sha256": d["sha256"], "size": d["size"], "confidence": "medium dynamic",
                               "evidence": "file snapshot diff (process not attributed)"})
    for e in pm["files_deleted"]:
        filesystem.append({"path": env_path(e["path"]), "raw_path": e["path"], "behavior": "deleted",
                           "process": f"{e['process']} ({e['pid']})", "confidence": "high dynamic",
                           "evidence": "procmon"})
    for e in pm["files_renamed"]:
        filesystem.append({"path": env_path(e["path"]), "raw_path": e["path"], "behavior": "renamed",
                           "new_path": env_path(e["new_path"]), "process": f"{e['process']} ({e['pid']})",
                           "confidence": "high dynamic", "evidence": "procmon"})
    out["filesystem"] = filesystem[:500]

    registry = []
    for e in pm["reg_set"]:
        registry.append({"key": e["key"], "data": e["data"][:500], "type": e["type"], "behavior": "set value",
                         "process": f"{e['process']} ({e['pid']})",
                         "persistence": e["key"].lower() in persist_keys,
                         "confidence": "high dynamic", "evidence": "procmon RegSetValue"})
    for e in pm["reg_created"]:
        registry.append({"key": e["key"], "behavior": "created key", "process": f"{e['process']} ({e['pid']})",
                         "persistence": e["key"].lower() in persist_keys,
                         "confidence": "high dynamic", "evidence": "procmon RegCreateKey"})
    for e in pm["reg_deleted"]:
        registry.append({"key": e["key"], "behavior": e["op"], "process": f"{e['process']} ({e['pid']})",
                         "confidence": "high dynamic", "evidence": "procmon"})
    out["registry"] = registry[:500]

    out["process_context"] = [{"name": p["name"], "pid": p["pid"], "parent_pid": p["parent_pid"],
                               "image": env_path(p["image"]), "command_line": p["command_line"],
                               "behavior": "sample process tree"}
                              for p in pm["processes"]]
    out["dropped_files"] = [{"path": env_path(d["path"]), "sha256": d["sha256"], "size": d["size"],
                             "is_pe": d["is_pe"]} for d in fs["dropped"] if d["sha256"]]
    out["persistence"] = [{"type": a["category"], "location": a["location"], "entry": a["entry"],
                           "launch": a["launch"] or a["image_path"]} for a in s["autoruns"]["added"]]
    out["behaviors"] = s["behaviors"]
    out["alerts"] = [{"tool": "Dynamic sandbox (PMA ch.3/ch.11/ch.14)", "rule": f["id"], "severity": f["severity"],
                      "title": f["title"], "evidence": f["evidence"][:5]} for f in s["behaviors"]]
    out["signatures"] = {"suricata": s["suricata"]}
    out["screenshots"] = run.get("screenshots", [])
    return out
