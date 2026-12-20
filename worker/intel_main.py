"""
RE Toolkit intel worker: pulls domain / IP assessment jobs from `intel:queue`
and runs the SOC Tier 3 checklist (inteltriage) on every target.

Protocol with the Go API (Redis):
  * jobs: JSON on `intel:queue`   {"id", "targets": [{"value","kind","input"}], "vt", "probe"}
  * status: LPUSH `intel:events`  {"id", "status": running|done|error, "summary"?, "error"?}
  * results: /data/intel/<id>/result.json (rewritten after every target, so the
    page shows partial results) and report.xlsx when the job ends.
  * `intel:sources` holds which intel sources this worker can use (for the UI).

This worker never reads samples. It needs outbound internet (egress network).
"""

import json
import os
import signal
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

import redis
import urllib3

from inteltriage import VERSION
from inteltriage.assess import LEVELS, assess
from inteltriage.sources import configured
from inteltriage.xlsx import write_report

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
QUEUE = "intel:queue"
EVENTS = "intel:events"
PARALLEL = int(os.environ.get("INTEL_PARALLEL", "4"))
JOB_TIMEOUT = int(os.environ.get("INTEL_JOB_TIMEOUT", "3600"))
TARGET_TIMEOUT = int(os.environ.get("INTEL_TARGET_TIMEOUT", "240"))

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # probe retries without TLS verification
stopping = False


def job_dir(jid):
    return os.path.join(DATA_DIR, "intel", jid)


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


def summarize(results):
    return {lvl: sum(1 for r in results if r and r.get("level") == lvl) for lvl in LEVELS}


def run_job(r, job):
    jid = job["id"]
    targets = job.get("targets") or []
    use_vt, probe = bool(job.get("vt", True)), bool(job.get("probe", True))
    out = job_dir(jid)
    os.makedirs(out, exist_ok=True)
    started = time.time()
    deadline = time.monotonic() + JOB_TIMEOUT
    srcs = configured()
    results = [None] * len(targets)
    lock = threading.Lock()
    state = {"version": VERSION, "id": jid, "started_at": int(started), "finished_at": None, "total": len(targets),
             "done": 0, "options": {"vt": use_vt and srcs["virustotal"], "probe": probe}, "sources": srcs,
             "results": []}

    def save():
        state["results"] = [x for x in results if x]
        state["done"] = len(state["results"])
        state["summary"] = summarize(results)
        write_json(os.path.join(out, "result.json"), state)

    save()
    print(f"[intel] {jid}: {len(targets)} target(s), vt={state['options']['vt']} probe={probe}", flush=True)

    def one(i, t):
        if stopping or time.monotonic() > deadline:
            res = {"value": t["value"], "kind": t["kind"], "input": t.get("input"), "level": "Rủi ro thấp",
                   "description": "Chưa đánh giá: hết thời gian job (INTEL_JOB_TIMEOUT).",
                   "recommendation": "Chạy lại job với ít mục hơn.", "columns": {}, "sources": {}, "error": "timeout"}
        else:
            try:
                res = assess(t, use_vt=use_vt, probe=probe,
                             deadline=min(deadline, time.monotonic() + TARGET_TIMEOUT))
            except Exception as e:  # one bad target must not kill the job
                traceback.print_exc()
                res = {"value": t["value"], "kind": t["kind"], "input": t.get("input"), "level": "Rủi ro thấp",
                       "description": f"Lỗi khi đánh giá: {type(e).__name__}: {e}"[:300],
                       "recommendation": "Đánh giá thủ công.", "columns": {}, "sources": {}, "error": str(e)[:300]}
        res["index"] = i
        with lock:
            results[i] = res
            save()
        print(f"[intel] {jid}: {t['value']} -> {res['level']}", flush=True)

    with ThreadPoolExecutor(max_workers=max(1, PARALLEL)) as pool:
        list(pool.map(lambda a: one(*a), enumerate(targets)))

    state["finished_at"] = int(time.time())
    save()
    write_report(os.path.join(out, "report.xlsx"), state["results"], started, time.time(), srcs)
    return state["summary"]


def publish_sources(r):
    try:
        r.set("intel:sources", json.dumps({**configured(), "version": VERSION, "ts": int(time.time())}), ex=300)
    except redis.RedisError:
        pass


def main():
    def on_term(*_):
        global stopping
        stopping = True

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    r = redis.Redis.from_url(REDIS_URL)
    base = os.path.join(DATA_DIR, "intel")
    os.makedirs(base, exist_ok=True)
    if not os.access(base, os.W_OK):
        print(f"[intel] ERROR: {base} is not writable by uid {os.getuid()}. On the host run: "
              "sudo install -d -o 10001 -g 10001 -m 750 data/intel", flush=True)
    print(f"intel worker v{VERSION}: queue={QUEUE} parallel={PARALLEL} timeout={JOB_TIMEOUT}s "
          f"sources={json.dumps(configured())}", flush=True)
    last_pub = 0
    while not stopping:
        if time.time() - last_pub > 60:
            publish_sources(r)
            last_pub = time.time()
        try:
            item = r.brpop(QUEUE, timeout=2)
        except redis.ConnectionError:
            time.sleep(1)
            continue
        if not item:
            continue
        try:
            job = json.loads(item[1])
            assert isinstance(job.get("id"), str) and len(job["id"]) == 32 and job["id"].isalnum()
        except Exception:
            continue
        r.lpush(EVENTS, json.dumps({"id": job["id"], "status": "running"}))
        try:
            summary = run_job(r, job)
            if stopping:
                print(f"[intel] {job['id']}: stopped; the API re-queues it on restart", flush=True)
                break
            r.lpush(EVENTS, json.dumps({"id": job["id"], "status": "done", "summary": summary}))
        except Exception as e:
            traceback.print_exc()
            r.lpush(EVENTS, json.dumps({"id": job["id"], "status": "error", "error": f"{type(e).__name__}: {e}"[:300]}))


if __name__ == "__main__":
    main()
