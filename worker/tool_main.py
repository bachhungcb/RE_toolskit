"""
RE Toolkit tool worker: pulls jobs from `tools:queue` and processes forensic
artifacts (KAPE packages, .evtx, $MFT, registry hives) with the external tools
declared in /tools/tools.yml (Eric Zimmerman's tools and others).

One job at a time by default: the EZ tools are CPU and memory hungry on big
packages, and the VPS is shared with the other workers.
"""

import os
import shutil
import time
from collections import Counter

from common import results_dir, sample_path, serve, write_summary

CONCURRENCY = int(os.environ.get("TOOLS_CONCURRENCY", "1"))
JOB_TIMEOUT = int(os.environ.get("TOOLS_JOB_TIMEOUT", "7200"))
WORK_DIR = os.environ.get("TOOLS_WORK_DIR", "/work")

from toolrunner.config import ConfigError, load_tools  # noqa: E402
from toolrunner.report import write_reports  # noqa: E402
from toolrunner.runner import ToolRun, match_files, run_tool  # noqa: E402
from toolrunner.unpack import stage, walk  # noqa: E402


def banner(text):
    print(f"\n{'─' * 60}\n  {text}\n{'─' * 60}")


def run_artifact(job):
    os.nice(5)
    sha = job["sha256"]
    name = job.get("filename") or sha
    sample = sample_path(sha)
    outdir = results_dir(sha)
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)
    root = os.path.join(WORK_DIR, sha)
    # A job killed on timeout cannot clean up after itself: drop old leftovers.
    for d in os.listdir(WORK_DIR) if os.path.isdir(WORK_DIR) else []:
        p = os.path.join(WORK_DIR, d)
        if p == root or time.time() - os.path.getmtime(p) > JOB_TIMEOUT:
            shutil.rmtree(p, ignore_errors=True)

    print(f"\n{'=' * 60}\n  ARTIFACT TRIAGE — external tools\n  {name}\n{'=' * 60}")
    try:
        tools = load_tools()
    except ConfigError as e:
        raise RuntimeError(f"tool configuration error: {e}")
    print(f"  {len(tools)} tool(s) enabled: {', '.join(t['name'] for t in tools) or 'none'}")

    try:
        banner("PHASE 1: STAGING")
        staged = stage(sample, name, root)
        print(f"  {staged}")
        files = list(walk(root))
        run = ToolRun(root, outdir, name)

        banner("PHASE 2: MATCHING")
        plan = []
        for t in tools:
            m = match_files(t, files)
            if m:
                plan.append((t, m))
                run.inventory[t["name"] + " input"] = len(m)
            print(f"  {t['name']:<16} {len(m):>6} file(s)")
        exts = Counter((rel.rsplit('.', 1)[-1].lower() if '.' in rel.rsplit('/', 1)[-1] else '(none)') for rel, _ in files)
        if any(e in ("vhdx", "vhd", "e01", "vmdk") for e in exts):
            print("  ! disk images (.vhdx/.e01/…) are not opened: export KAPE output as files/zip instead")
        if not plan:
            print("  No file matches a configured tool.")

        for i, (t, m) in enumerate(plan, 1):
            banner(f"PHASE 3.{i}: {t['name']} ({len(m)} input file(s))")
            run.results.append(run_tool(run, t, m))

        banner("PHASE 4: SCORING & REPORT")
        run.compute_score()
        for a in sorted(run.alerts, key=lambda a: -a["points"]):
            print(f"  +{a['points']} {a['tool']}: {a['title']} ({a['count']} hit(s))")
        print(f"  Score: {run.score}/10 — {run.verdict()}")
        path = write_reports(run, sha, job.get("md5", ""), job.get("sha1", ""), os.path.getsize(sample), staged)
        print(f"  Report : {os.path.basename(path)}")
        write_summary(sha, run.score, run.verdict(), "artifact")
    finally:
        shutil.rmtree(root, ignore_errors=True)
        shutil.rmtree(os.path.join(outdir, ".work"), ignore_errors=True)


if __name__ == "__main__":
    serve("tools:queue", run_artifact, CONCURRENCY, JOB_TIMEOUT, "tool worker (external tools)")
