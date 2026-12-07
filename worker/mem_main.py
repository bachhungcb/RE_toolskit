"""
RE Toolkit memory worker: pulls jobs from `mem:queue` and triages Windows
memory dumps with Volatility 3 (offline, bundled symbol pack).

One job at a time by default: a dump analysis reads many GB and needs a lot of
RAM; running several would starve the VPS.
"""

import os
import shutil

from common import results_dir, sample_path, serve, write_summary

CONCURRENCY = int(os.environ.get("MEM_CONCURRENCY", "1"))
JOB_TIMEOUT = int(os.environ.get("MEM_JOB_TIMEOUT", "7200"))

from memtriage.analyzer import MemoryTriage  # noqa: E402
from memtriage.report import write_reports  # noqa: E402


def run_memory(job):
    os.nice(5)
    sha = job["sha256"]
    dump = sample_path(sha)
    outdir = results_dir(sha)
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)

    name = job.get("filename") or sha
    t = MemoryTriage(dump, outdir, name)
    t.run()
    # MD5/SHA-1 come from the API (hashed during upload) so the dump is not re-read.
    path = write_reports(t, sha, job.get("md5", ""), job.get("sha1", ""), os.path.getsize(dump))
    print(f"  Report : {os.path.basename(path)}")
    write_summary(sha, t.score, t.verdict(), "memory")


if __name__ == "__main__":
    serve("mem:queue", run_memory, CONCURRENCY, JOB_TIMEOUT, "memory worker (Volatility 3)")
