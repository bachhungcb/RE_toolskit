"""
Shared plumbing for the RE Toolkit workers (file triage and memory analysis).

Protocol with the Go API (all through Redis):
  * jobs arrive as JSON on a list (BRPOP)              {"sha256", "filename", "kind", "vt"}
  * status changes go to `triage:events` (LPUSH)       {"sha256", "status": running|done|error, ...}
  * every console line goes to `log:<sha>` (replay) and `chan:<sha>` (live SSE)

Each job runs in a forked child placed in its own process group, so a timeout
kills the job together with any tool it spawned (e.g. Volatility plugins).
"""

import io
import json
import multiprocessing as mp
import os
import re
import signal
import sys
import time
import traceback

import redis

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
EVENTS_KEY = "triage:events"
TOOLS_QUEUE = "tools:queue"
# After the main engine succeeds, hand the sample to the tool worker so the
# external tools declared for this kind in tools.yml run on it too ("extend"
# stage). The sample stays "running" until that stage reports done.
TOOLS_EXTEND = os.environ.get("TOOLS_EXTEND", "0") == "1"
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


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


def sample_path(sha):
    return os.path.join(DATA_DIR, "samples", sha)


def results_dir(sha):
    return os.path.join(DATA_DIR, "results", sha)


def push_event(r, sha, status, **kw):
    r.lpush(EVENTS_KEY, json.dumps({"sha256": sha, "status": status, **kw}))


def write_summary(sha, score, verdict, file_type):
    with open(os.path.join(results_dir(sha), "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"score": int(score), "verdict": str(verdict), "file_type": file_type}, f)


def _child(target, job):
    """Forked child: own process group, stdout/stderr to Redis, exit 0 on success."""
    os.setpgrp()
    sha = job["sha256"]
    r = redis.Redis.from_url(REDIS_URL)
    # Continue the sample's log (a later stage appends to the same log).
    out = RedisLog(r, sha, r.llen(f"log:{sha}"))
    sys.stdout = sys.stderr = out
    code = 1
    try:
        target(job)
        code = 0
    except SystemExit as e:
        print(f"[worker] engine exited early (code {e.code})")
    except MemoryError:
        print("[worker] memory limit exceeded")
    except Exception:
        print("[worker] engine crashed:")
        print(traceback.format_exc())
    out.flush()
    os._exit(code)


def _finish(r, job, exitcode, reason=None):
    sha = job["sha256"]
    summary = os.path.join(results_dir(sha), "summary.json")
    extend_stage = job.get("stage") == "extend"
    if exitcode == 0 and os.path.isfile(summary) and TOOLS_EXTEND and not extend_stage:
        r.lpush(TOOLS_QUEUE, json.dumps({**job, "stage": "extend"}))
        print(f"[next] {sha} -> external tools stage", flush=True)
        return
    if extend_stage and exitcode != 0 and os.path.isfile(summary):
        # The main analysis is complete; a failing extra tool must not discard it.
        RedisLog(r, sha, r.llen(f"log:{sha}")).emit(
            f"[worker] external tools stage failed ({reason or f'exit code {exitcode}'}); main results kept")
        exitcode = 0
    if exitcode == 0 and os.path.isfile(summary):
        with open(summary, encoding="utf-8") as f:
            push_event(r, sha, "done", summary=json.load(f))
        print(f"[done] {sha}", flush=True)
        return
    if reason is None:
        reason = f"analysis failed (exit code {exitcode}); see log"
    RedisLog(r, sha, r.llen(f"log:{sha}")).emit(f"[worker] {reason}")
    push_event(r, sha, "error", error=reason)
    print(f"[error] {sha}: {reason}", flush=True)


def _kill_group(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        p.kill()


def serve(queue_key, target, concurrency, timeout, banner):
    """Main loop: pull jobs from queue_key and run target(job) in forked children."""
    r = redis.Redis.from_url(REDIS_URL)
    ctx = mp.get_context("fork")
    running = {}  # sha -> (process, start_time, job)
    stopping = False

    def on_term(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    print(f"{banner}: queue={queue_key} concurrency={concurrency} timeout={timeout}s", flush=True)

    while not stopping or running:
        for sha, (p, started, job) in list(running.items()):
            if not p.is_alive():
                p.join()
                _finish(r, job, p.exitcode)
                del running[sha]
            elif time.time() - started > timeout or stopping:
                _kill_group(p)
                p.join()
                why = f"timeout after {timeout}s" if not stopping else "worker stopped; job will be re-queued on restart"
                if stopping:
                    del running[sha]  # the API re-queues 'running' samples when it starts
                    continue
                _finish(r, job, None, why)
                del running[sha]

        if stopping or len(running) >= concurrency:
            time.sleep(0.2)
            continue
        try:
            item = r.brpop(queue_key, timeout=1)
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
        if not os.path.isfile(sample_path(sha)):
            push_event(r, sha, "error", error="sample file missing")
            continue
        if job.get("stage") != "extend":
            push_event(r, sha, "running")
        p = ctx.Process(target=_child, args=(target, job), daemon=True)
        p.start()
        running[sha] = (p, time.time(), job)
        print(f"[start] {sha} ({job.get('filename')})", flush=True)
