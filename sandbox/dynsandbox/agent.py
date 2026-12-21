"""Sandbox agent: pulls dynamic-analysis jobs from the RE_toolskit web app.

The agent only makes outbound HTTPS calls to the VPS (Bearer token), so the
lab PC needs no open port:

  POST /api/agent/claim                 -> next queued job (or none)
  GET  /api/agent/jobs/<id>/sample      -> sample bytes
  POST /api/agent/jobs/<id>/progress    -> status line shown in the UI
  PUT  /api/agent/jobs/<id>/result      -> zip of report/IOCs/rules/pcap/screenshots
  POST /api/agent/jobs/<id>/fail        -> error message

The sample is executed with the same controller as `dynsandbox run`; results
are parsed here (dynparse) so the VPS only stores them.
"""
import hashlib
import io
import json
import os
import re
import ssl
import sys
import time
import traceback
import urllib.error
import urllib.request
import zipfile

from dynparse.analyze import analyze

from .controller import VERSION, Run, xor_bytes

UA = f"re-toolkit-sandbox-agent/{VERSION}"


class ApiError(RuntimeError):
    def __init__(self, status, msg):
        super().__init__(f"HTTP {status}: {msg}")
        self.status = status


class Agent:
    def __init__(self, cfg, log_stream=sys.stdout):
        self.cfg = cfg
        srv = cfg.get("server") or {}
        if not srv.get("url") or len(srv.get("token", "")) < 32:
            raise SystemExit("config.json: server.url và server.token (>= 32 ký tự, giống DYN_AGENT_TOKEN) là bắt buộc")
        self.url = srv["url"].rstrip("/")
        self.token = srv["token"]
        self.name = srv.get("agent_name") or os.environ.get("COMPUTERNAME") or "sandbox"
        self.poll = max(5, int(srv.get("poll_seconds", 15)))
        self.max_upload = int(srv.get("max_upload_mb", 95)) << 20
        self.ctx = ssl.create_default_context(cafile=srv["ca_file"]) if srv.get("ca_file") else ssl.create_default_context()
        if srv.get("insecure_tls"):           # only for a local test with a self-signed cert
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.out = log_stream
        self.cancelled = False
        self._last_progress = 0.0

    def log(self, msg):
        print(f"{time.strftime('%H:%M:%S')} [agent] {msg}", file=self.out, flush=True)

    # ---- HTTP ----
    def _req(self, method, path, body=None, data=None, ctype=None, timeout=60):
        headers = {"Authorization": f"Bearer {self.token}", "User-Agent": UA,
                   "X-Requested-With": "re-toolkit"}
        if body is not None:
            data = json.dumps(body).encode()
            ctype = "application/json"
        if ctype:
            headers["Content-Type"] = ctype
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                raw = resp.read()
                if "json" in (resp.headers.get("Content-Type") or ""):
                    return json.loads(raw or b"null")
                return raw
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", e.reason)
            except Exception:  # noqa: BLE001
                msg = e.reason
            raise ApiError(e.code, msg) from None

    def claim(self):
        return self._req("POST", "/api/agent/claim", {"agent": self.name, "version": VERSION}).get("job")

    def progress(self, job_id, msg, force=False):
        now = time.time()
        if not force and now - self._last_progress < 3:
            return
        self._last_progress = now
        try:
            self._req("POST", f"/api/agent/jobs/{job_id}/progress", {"message": msg[:300], "agent": self.name})
        except ApiError as e:
            if e.status == 409:              # cancelled (or reaped) on the server
                self.cancelled = True
        except (urllib.error.URLError, OSError) as e:
            self.log(f"progress not sent: {e}")

    def fail(self, job_id, error):
        try:
            self._req("POST", f"/api/agent/jobs/{job_id}/fail", {"error": error[:1000]})
        except Exception as e:  # noqa: BLE001
            self.log(f"could not report failure: {e}")

    # ---- one job ----
    def handle(self, job):
        jid, sha = job["id"], job["sha256"]
        opts = job.get("options") or {}
        self.cancelled = False
        self.log(f"job {jid}: {job['filename']} ({sha[:12]}…) {opts}")
        incoming = os.path.join(self.cfg["results_dir"], "_incoming")
        os.makedirs(incoming, exist_ok=True)
        safe = re.sub(r"[^\w.-]", "_", job["filename"])[-80:] or "sample"
        # XOR-encoded on disk: Windows Defender on the host would quarantine the raw sample.
        path = os.path.join(incoming, f"{sha[:12]}_{safe}.x")
        key = os.urandom(16)
        try:
            self.progress(jid, "đang tải mẫu về máy sandbox", force=True)
            data = self._req("GET", f"/api/agent/jobs/{jid}/sample", timeout=600)
            if hashlib.sha256(data).hexdigest() != sha:
                raise RuntimeError("SHA-256 của mẫu tải về không khớp")
            with open(path, "wb") as f:
                f.write(xor_bytes(data, key))
            del data

            run = Run(self.cfg, path, duration=opts.get("duration"), args=opts.get("args", ""),
                      dll_export=opts.get("dll_export", ""), dump=bool(opts.get("dump")),
                      no_autoruns=bool(opts.get("no_autoruns")), log_stream=self.out,
                      on_log=lambda m: self.progress(jid, m), should_stop=lambda: self.cancelled,
                      display_name=job["filename"], xor_key=key)
            try:
                run_dir, meta = run.execute()
            finally:
                run.close()
            if self.cancelled:
                self.log("job cancelled from the web UI")
                return
            if not os.path.isdir(os.path.join(run_dir, "guest")):
                raise RuntimeError(f"không có kết quả từ VM (trạng thái {meta.get('status')}: {meta.get('error', '')}); "
                                   f"xem {run_dir}\\controller.log")
            self.progress(jid, "đang phân tích kết quả (dynparse)", force=True)
            paths, summary = analyze(run_dir)
            self.progress(jid, f"đang tải kết quả lên ({summary['verdict']})", force=True)
            blob = self.bundle(run_dir, paths)
            self._req("PUT", f"/api/agent/jobs/{jid}/result", data=blob, ctype="application/zip", timeout=900)
            self.log(f"job {jid} done: {summary['verdict']} ({summary['score']}/10), {len(blob) >> 10} KB uploaded")
        except ApiError as e:
            if e.status == 409:
                self.log(f"job {jid} no longer running on the server ({e})")
            else:
                self.log(f"job {jid} failed: {e}")
                self.fail(jid, str(e))
        except Exception as e:  # noqa: BLE001
            self.log(f"job {jid} failed: {e}\n{traceback.format_exc()}")
            self.fail(jid, str(e))
        finally:
            try:
                os.remove(path)                  # never keep the malware outside the results folder
            except OSError:
                pass

    def bundle(self, run_dir, paths):
        """Zip with flat names the API accepts; drops the pcap if it does not fit."""
        items = [
            (paths["report"], "report_dynamic.md"), (paths["iocs"], "IOCs_dynamic.json"),
            (paths["summary"], "dynamic_summary.json"), (paths["rules"], "suricata_dynamic.rules"),
            (os.path.join(run_dir, "controller.log"), "controller.log"),
            (os.path.join(run_dir, "guest", "guest.log"), "guest.log"),
            (os.path.join(run_dir, "run.json"), "run.json"),
        ]
        shots = os.path.join(run_dir, "screenshots")
        if os.path.isdir(shots):
            for n in sorted(os.listdir(shots))[:20]:
                if re.fullmatch(r"shot_[A-Za-z0-9_-]{1,40}\.png", n):
                    items.append((os.path.join(shots, n), n))
        pcap = os.path.join(run_dir, "network.pcap")
        for with_pcap in (True, False):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for src, name in items + ([(pcap, "network.pcap")] if with_pcap else []):
                    if os.path.isfile(src):
                        z.write(src, name)
            if buf.tell() <= self.max_upload:
                return buf.getvalue()
            self.log("result too large with the pcap; uploading without it")
        raise RuntimeError("kết quả quá lớn để tải lên")

    # ---- main loop ----
    def loop(self, once=False):
        self.log(f"polling {self.url} every {self.poll}s as '{self.name}' (Ctrl+C to stop)")
        backoff = self.poll
        while True:
            try:
                job = self.claim()
                backoff = self.poll
                if job:
                    self.handle(job)
                    continue                     # look for the next job right away
                if once:
                    self.log("no queued job")
                    return
            except ApiError as e:
                self.log(f"server: {e}")
                if e.status in (401, 503):
                    backoff = min(300, backoff * 2)
            except (urllib.error.URLError, OSError) as e:
                self.log(f"network: {e}")
                backoff = min(300, backoff * 2)
            if once:
                return
            time.sleep(backoff)
