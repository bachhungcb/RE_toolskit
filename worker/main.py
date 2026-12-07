"""
RE Toolkit file worker: pulls jobs from `triage:queue` and runs the static
`triage` engine on them. The sample is never executed.

Heavy modules (pefile, oletools, capstone, yara and the compiled YARA rules)
are loaded once here, so fork() makes each job start almost instantly.
"""

import os
import resource
import shutil

from common import results_dir, sample_path, serve, write_summary

CONCURRENCY = int(os.environ.get("WORKER_CONCURRENCY", "3"))
JOB_TIMEOUT = int(os.environ.get("JOB_TIMEOUT", "600"))
JOB_MEM_MB = int(os.environ.get("JOB_MEM_MB", "2048"))
YARA_RULES = os.environ.get("YARA_RULES", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")

from triage.core import MalwareTriage  # noqa: E402
from triage.deep_analyzer import load_yara_rules  # noqa: E402


def run_triage(job):
    try:
        resource.setrlimit(resource.RLIMIT_AS, (JOB_MEM_MB << 20, JOB_MEM_MB << 20))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass
    os.nice(5)

    sha = job["sha256"]
    outdir = results_dir(sha)
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)

    t = MalwareTriage(
        sample_path=sample_path(sha),
        output_dir=outdir,
        yara_rules_path=YARA_RULES if load_yara_rules(YARA_RULES) else None,
        vt_api_key=VT_API_KEY if job.get("vt") else "",
    )
    if not job.get("vt"):
        t.vt_api_key = ""  # engine falls back to the VT_API_KEY env otherwise
    # Show the uploaded name in reports instead of the hash-named file.
    t.filename = job.get("filename") or sha
    result = t.run()
    write_summary(sha, result.get("score", 0), result.get("verdict", ""), t.file_type)


if __name__ == "__main__":
    if YARA_RULES:
        # Compile once here; forked jobs inherit the compiled rules.
        print(f"YARA: {len(load_yara_rules(YARA_RULES))} rule file(s) loaded from {YARA_RULES}", flush=True)
    serve("triage:queue", run_triage, CONCURRENCY, JOB_TIMEOUT,
          f"file worker (mem cap {JOB_MEM_MB} MB/job)")
