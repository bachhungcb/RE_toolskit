"""
RE Toolkit IDA worker: pulls jobs from `ida:queue` (stage "ida", queued by
the file worker after its own analysis of a PE/ELF sample) and runs IDA Pro
headless on the sample.

Static only: IDA builds its database from the file and an IDAPython script
exports functions, imports, strings with xrefs, suspicious API call sites and
decompiled key functions. No debugger, no Appcall, nothing is executed.

One job at a time (IDA_CONCURRENCY=1) with a timeout: auto-analysis of a big
binary can take several GB of RAM on an 8 GB VPS. When IDA is not installed,
the stage logs a notice and the main results are kept unchanged.
"""

import json
import os
import shutil
import time

from common import results_dir, sample_path, serve, write_summary

CONCURRENCY = int(os.environ.get("IDA_CONCURRENCY", "1"))
IDA_TIMEOUT = int(os.environ.get("IDA_TIMEOUT", "1200"))
# The serve() watchdog kills the whole job a bit after IDA's own timeout.
JOB_TIMEOUT = int(os.environ.get("IDA_JOB_TIMEOUT", str(IDA_TIMEOUT + 300)))
IDA_MAX_MB = int(os.environ.get("IDA_MAX_MB", "64"))
IDA_DECOMPILE_TOP = int(os.environ.get("IDA_DECOMPILE_TOP", "15"))
IDA_MAX_POINTS = int(os.environ.get("IDA_MAX_POINTS", "2"))
IDA_KEEP_DB = os.environ.get("IDA_KEEP_DB", "1") == "1"
IDA_DB_MAX_MB = int(os.environ.get("IDA_DB_MAX_MB", "300"))
WORK_DIR = os.environ.get("IDA_WORK_DIR", "/work")
FILE_TYPES = {"pe", "elf"}

from idatriage import VERSION  # noqa: E402
from idatriage.apis import script_config  # noqa: E402
from idatriage.report import merge, write_pseudocode  # noqa: E402
from idatriage.runner import cleanup, find_idat, run_ida, selfcheck, tail  # noqa: E402


def _level(score):
    return "LOW" if score <= 2 else "MODERATE" if score <= 4 else "HIGH" if score <= 6 else "CRITICAL"


def banner(text):
    print(f"\n{'─' * 60}\n  {text}\n{'─' * 60}")


def run_ida_stage(job):
    os.nice(5)
    sha = job["sha256"]
    outdir = results_dir(sha)
    with open(os.path.join(outdir, "summary.json"), encoding="utf-8") as f:
        summary = json.load(f)
    file_type = summary.get("file_type", "")

    banner(f"PHASE IDA: IDA Pro headless analysis (idatriage v{VERSION})")
    if file_type not in FILE_TYPES:
        print(f"  (skipped: IDA stage only runs on PE/ELF, this sample is '{file_type}')")
        return
    idat = find_idat()
    if not idat:
        print("  ! IDA Pro is not installed on this server (IDA_HOST_DIR) -> stage skipped, main results kept")
        return
    sample = sample_path(sha)
    size_mb = os.path.getsize(sample) / (1 << 20)
    if size_mb > IDA_MAX_MB:
        print(f"  ! sample is {size_mb:.1f} MB > IDA_MAX_MB={IDA_MAX_MB} -> stage skipped")
        return

    workdir = os.path.join(WORK_DIR, sha)
    # Leftovers from jobs killed on timeout.
    for d in os.listdir(WORK_DIR) if os.path.isdir(WORK_DIR) else []:
        p = os.path.join(WORK_DIR, d)
        if p != workdir and time.time() - os.path.getmtime(p) > JOB_TIMEOUT:
            shutil.rmtree(p, ignore_errors=True)
    cleanup(workdir)
    os.makedirs(workdir)
    try:
        cfg_path = os.path.join(workdir, "cfg.json")
        out_path = os.path.join(workdir, "out.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(script_config(IDA_DECOMPILE_TOP, 5000, 5, 200, 3000), f)

        print(f"  {os.path.basename(idat)} -A (timeout {IDA_TIMEOUT}s, {size_mb:.1f} MB, type {file_type})")
        code, secs, log, db = run_ida(idat, sample, workdir, out_path, cfg_path, IDA_TIMEOUT)
        # IDA's own log goes to the result files for troubleshooting.
        if os.path.isfile(log):
            shutil.copyfile(log, os.path.join(outdir, "ida.log"))
        if code is None:
            raise RuntimeError(f"IDA timed out after {IDA_TIMEOUT}s (raise IDA_TIMEOUT for big binaries)")
        if not os.path.isfile(out_path):
            lines = tail(log)
            print("  IDA log (last lines):")
            for ln in lines:
                print(f"    {ln}")
            if any("license not yet accepted" in ln.lower() for ln in lines):
                raise RuntimeError(
                    "IDA EULA not accepted yet for this IDA user dir (data/idausr). Accept it once on the VPS: "
                    f"docker compose run --rm -it -e TERM=xterm-256color idaworker /opt/ida/{os.path.basename(idat)} "
                    "-> accept the license, then quit (README: IDA Pro, step 5)")
            raise RuntimeError(f"IDA exited with code {code} without output "
                               "(license, EULA not accepted, or missing libraries: see ida.log and the worker log)")
        with open(out_path, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("fatal"):
            print(data["fatal"])
            raise RuntimeError("IDA export script failed (see log)")
        st = data.get("stats", {})
        print(f"  done in {secs:.0f}s: {st.get('functions', 0)} functions, {st.get('imports', 0)} imports, "
              f"{st.get('strings_total', 0)} strings, decompiler={'yes' if data.get('decompiler') else 'no'}")

        with open(os.path.join(outdir, "ida_analysis.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        write_pseudocode(data, os.path.join(outdir, "ida_pseudocode.c"))
        outputs = [{"name": n, "size": os.path.getsize(os.path.join(outdir, n))}
                   for n in ("ida_analysis.json", "ida_pseudocode.c", "ida.log") if os.path.isfile(os.path.join(outdir, n))]
        # The database lets the analyst continue in their own IDA (it holds no executable file).
        if IDA_KEEP_DB and os.path.isfile(db) and os.path.getsize(db) <= IDA_DB_MAX_MB << 20:
            shutil.copyfile(db, os.path.join(outdir, "ida_database.i64"))
            outputs.append({"name": "ida_database.i64", "size": os.path.getsize(db)})

        base = int(summary.get("score", 0))
        score, added = merge(outdir, data, base, IDA_MAX_POINTS, outputs)
        if added:
            print(f"  Score {base} -> {score}/10 (+{added} from IDA evidence)")
            write_summary(sha, score, f"{_level(score)} — raised by IDA analysis (was {summary.get('verdict', '')})",
                          file_type)
    finally:
        cleanup(workdir)


if __name__ == "__main__":
    os.makedirs(WORK_DIR, exist_ok=True)
    selfcheck()
    serve("ida:queue", run_ida_stage, CONCURRENCY, JOB_TIMEOUT, "IDA worker (IDA Pro headless, static only)")
