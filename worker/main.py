"""
RE Toolkit worker: pulls triage jobs from Redis and runs the `triage` engine.

Each job runs in its own forked child process so a crash, hang or memory
blow-up in a parser only kills that job. Heavy modules (pefile, oletools,
capstone, yara) are imported once in the parent so fork() makes job start-up
nearly free. Console output of the engine is streamed line by line to Redis
(list `log:<sha>` for replay + pub/sub `chan:<sha>` for live SSE).

The sample is never executed: the engine is static-only.
"""

import io
import json
import multiprocessing as mp
import os
import re
import resource
import shutil
import signal
import sys
import time
import traceback

import redis

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
CONCURRENCY = int(os.environ.get("WORKER_CONCURRENCY", "3"))
JOB_TIMEOUT = int(os.environ.get("JOB_TIMEOUT", "600"))
JOB_MEM_MB = int(os.environ.get("JOB_MEM_MB", "2048"))
YARA_RULES = os.environ.get("YARA_RULES", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")

QUEUE_KEY = "triage:queue"
EVENTS_KEY = "triage:events"
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Pre-import the engine and its optional libraries before forking.
from triage.core import MalwareTriage  # noqa: E402
from triage.deep_analyzer import load_yara_rules  # noqa: E402


class RedisLog(io.TextIOBase):
    """File-like object that ships each printed line to Redis."""

    def __init__(self, r, sha, start_seq=0):
        self.r, self.sha, self.seq, self.buf = r, sha, start_seq, ""

    def writable(self):
        return True

    def write(self, s):
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.emit(line)
        return len(s)

    def flush(self):
        if self.buf:
            self.emit(self.buf)
            self.buf = ""

    def emit(self, line):
        line = ANSI_RE.sub("", line)[:2000]
        msg = json.dumps({"type": "log", "seq": self.seq, "line": line}, ensure_ascii=False)
        self.seq += 1
        p = self.r.pipeline(transaction=False)
        p.rpush(f"log:{self.sha}", msg)
        p.expire(f"log:{self.sha}", 86400)
        p.publish(f"chan:{self.sha}", msg)
        p.execute()


def run_job(job):
    """Child process body. Exit code 0 = success, summary.json written."""
    sha = job["sha256"]
    try:
        resource.setrlimit(resource.RLIMIT_AS, (JOB_MEM_MB << 20, JOB_MEM_MB << 20))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass
    os.nice(5)

    r = redis.Redis.from_url(REDIS_URL)
    out = RedisLog(r, sha)
    sys.stdout = sys.stderr = out
    try:
        sample = os.path.join(DATA_DIR, "samples", sha)
        outdir = os.path.join(DATA_DIR, "results", sha)
        shutil.rmtree(outdir, ignore_errors=True)
        os.makedirs(outdir, exist_ok=True)

        t = MalwareTriage(
            sample_path=sample,
            output_dir=outdir,
            yara_rules_path=YARA_RULES if load_yara_rules(YARA_RULES) else None,
            vt_api_key=VT_API_KEY if job.get("vt") else "",
        )
        if not job.get("vt"):
            t.vt_api_key = ""  # engine falls back to VT_API_KEY env otherwise
        # Show the uploaded name in reports instead of the hash-named file.
        t.filename = job.get("filename") or sha
        result = t.run()

        summary = {
            "score": int(result.get("score", 0)),
            "verdict": str(result.get("verdict", "")),
            "file_type": t.file_type,
        }
        with open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f)
        out.flush()
        os._exit(0)
    except SystemExit as e:
        print(f"[worker] engine exited early (code {e.code})")
    except MemoryError:
        print(f"[worker] memory limit ({JOB_MEM_MB} MB) exceeded")
    except Exception:
        print("[worker] engine crashed:")
        print(traceback.format_exc())
    out.flush()
    os._exit(1)


def push_event(r, sha, status, **kw):
    r.lpush(EVENTS_KEY, json.dumps({"sha256": sha, "status": status, **kw}))


def finish(r, job, exitcode, reason=None):
    sha = job["sha256"]
    summary_path = os.path.join(DATA_DIR, "results", sha, "summary.json")
    if exitcode == 0 and os.path.isfile(summary_path):
        with open(summary_path, encoding="utf-8") as f:
            push_event(r, sha, "done", summary=json.load(f))
        print(f"[done] {sha}", flush=True)
        return
    if reason is None:
        reason = f"engine failed (exit code {exitcode}); see log"
    seq = r.llen(f"log:{sha}")
    RedisLog(r, sha, seq).emit(f"[worker] {reason}")
    push_event(r, sha, "error", error=reason)
    print(f"[error] {sha}: {reason}", flush=True)


def main():
    r = redis.Redis.from_url(REDIS_URL)
    ctx = mp.get_context("fork")
    running = {}  # sha -> (process, start_time, job)
    stopping = False

    def on_term(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    if YARA_RULES:
        # Compile once here; forked jobs inherit the compiled rules.
        print(f"YARA: {len(load_yara_rules(YARA_RULES))} rule file(s) loaded from {YARA_RULES}", flush=True)
    print(f"worker ready: concurrency={CONCURRENCY} timeout={JOB_TIMEOUT}s mem={JOB_MEM_MB}MB", flush=True)

    while not (stopping and not running):
        for sha, (p, started, job) in list(running.items()):
            if not p.is_alive():
                p.join()
                finish(r, job, p.exitcode)
                del running[sha]
            elif time.time() - started > JOB_TIMEOUT:
                p.kill()
                p.join()
                finish(r, job, None, f"timeout after {JOB_TIMEOUT}s")
                del running[sha]

        if stopping or len(running) >= CONCURRENCY:
            time.sleep(0.2)
            continue
        try:
            item = r.brpop(QUEUE_KEY, timeout=1)
        except redis.ConnectionError:
            time.sleep(1)
            continue
        if not item:
            continue
        try:
            job = json.loads(item[1])
            sha = job["sha256"]
            assert SHA_RE.match(sha)
        except Exception:
            continue
        if sha in running:
            continue  # duplicate submission while already running
        if not os.path.isfile(os.path.join(DATA_DIR, "samples", sha)):
            push_event(r, sha, "error", error="sample file missing")
            continue
        push_event(r, sha, "running")
        p = ctx.Process(target=run_job, args=(job,), daemon=True)
        p.start()
        running[sha] = (p, time.time(), job)
        print(f"[start] {sha} ({job.get('filename')})", flush=True)

    # Graceful stop: put back anything still unfinished is unnecessary, the
    # API requeues queued/running samples on start-up.


if __name__ == "__main__":
    main()
