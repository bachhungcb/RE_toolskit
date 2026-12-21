"""Host-side controller: one sandbox run of one sample.

revert snapshot -> start VM -> copy guest_run.ps1 + sample -> start capture
on REMnux -> run guest script -> screenshots while it runs -> collect
out.zip, pcap, INetSim log -> power off + revert -> parse (dynparse).
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import time
import zipfile

from .remnux import Remnux
from .vmrun import VMRun, VMRunError

HERE = os.path.dirname(os.path.abspath(__file__))
GUEST_SCRIPT = os.path.join(os.path.dirname(HERE), "guest", "guest_run.ps1")
VERSION = "0.1.0"


def load_config(path):
    with open(path, encoding="utf-8-sig") as f:
        cfg = json.load(f)
    cfg.setdefault("snapshot", "clean")
    cfg.setdefault("guest_workdir", r"C:\Sandbox")
    cfg.setdefault("guest_tools", r"C:\Tools")
    cfg.setdefault("duration", 120)
    cfg.setdefault("screenshots", 3)
    cfg.setdefault("gui", False)
    cfg.setdefault("extra_timeout", 900)
    cfg.setdefault("remnux", {"enabled": False})
    return cfg


def xor_bytes(data, key):
    """XOR with a repeating key (big-int trick: fast without numpy)."""
    if not data:
        return b""
    ks = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")).to_bytes(len(data), "little")


def pe_kind(head):
    """'exe', 'dll' or None, from the first bytes of a PE (for samples without extension)."""
    try:
        if head[:2] != b"MZ":
            return None
        off = struct.unpack_from("<I", head, 0x3C)[0]
        if head[off:off + 4] != b"PE\0\0":
            return None
        chars = struct.unpack_from("<H", head, off + 22)[0]
        return "dll" if chars & 0x2000 else "exe"
    except struct.error:
        return None


def guest_name(sample, kind):
    """Guest file name: no spaces (vmrun), executable extension when missing."""
    base = os.path.basename(sample)
    stem, ext = os.path.splitext(base)
    stem = re.sub(r"[^\w.-]", "_", stem)[:60] or "sample"
    ext = re.sub(r"[^\w.]", "", ext)
    known = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
             ".msi", ".cpl", ".scr", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".pdf", ".lnk")
    if ext.lower() not in known:
        ext = "." + kind if kind else (ext or ".exe")
    return stem + ext


def _ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"


class Run:
    def __init__(self, cfg, sample, duration=None, args="", dll_export="", dump=False, keep_vm=False,
                 no_autoruns=False, log_stream=sys.stdout, on_log=None, should_stop=None, display_name=None,
                 xor_key=None):
        """sample: path of the sample. With xor_key, that file holds the sample
        XOR-encoded with this key (the agent never writes the raw malware on
        the host, where Defender would quarantine it)."""
        self.cfg = cfg
        self.sample = os.path.abspath(sample)
        self.duration = int(duration or cfg["duration"])
        self.args, self.dll_export, self.dump, self.keep_vm = args, dll_export, dump, keep_vm
        self.no_autoruns = no_autoruns
        self.display_name = display_name or os.path.basename(self.sample)
        with open(self.sample, "rb") as f:
            data = f.read()
        if xor_key:
            self.key, raw = xor_key, xor_bytes(data, xor_key)
        else:
            self.key, raw = os.urandom(16), data
        self.size = len(raw)
        self.hashes = {"md5": hashlib.md5(raw).hexdigest(), "sha1": hashlib.sha1(raw).hexdigest(),
                       "sha256": hashlib.sha256(raw).hexdigest()}
        self.kind = pe_kind(raw[:4096])
        self.encoded = data if xor_key else xor_bytes(raw, self.key)
        del data, raw
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        self.run_id = f"{self.hashes['sha256'][:12]}-{stamp}"
        self.dir = os.path.join(cfg["results_dir"], self.hashes["sha256"], stamp)
        os.makedirs(os.path.join(self.dir, "screenshots"), exist_ok=True)
        self._logf = open(os.path.join(self.dir, "controller.log"), "a", encoding="utf-8")
        self._stream = log_stream
        self.on_log = on_log                  # agent: forwards progress to the web UI
        self.should_stop = should_stop or (lambda: False)   # agent: job cancelled in the UI
        self.vm = VMRun(cfg["vmrun"], cfg["vmx"], cfg["guest_user"], cfg["guest_password"], log=self.log)
        rcfg = cfg.get("remnux") or {}
        self.remnux = Remnux(rcfg, log=self.log) if rcfg.get("enabled") else None

    def log(self, msg):
        line = f"{datetime.datetime.now().strftime('%H:%M:%S')} {msg}"
        self._logf.write(line + "\n")
        self._logf.flush()
        if self._stream:
            print(line, file=self._stream, flush=True)
        if self.on_log:
            try:
                self.on_log(msg)
            except Exception:  # noqa: BLE001 - progress is best effort
                pass

    def _guest(self, name):
        return self.cfg["guest_workdir"].rstrip("\\") + "\\" + name

    def execute(self):
        cfg, vm = self.cfg, self.vm
        gname = guest_name(self.display_name, self.kind)
        gsample = self._guest(gname)
        run_meta = {
            "controller": f"dynsandbox v{VERSION}", "run_id": self.run_id,
            "filename": self.display_name, "size": self.size, **self.hashes,
            "xor_key": self.key.hex(),   # dropped files in guest/dropped/*.x are XOR-encoded with it
            "vm": os.path.basename(cfg["vmx"]), "snapshot": cfg["snapshot"], "duration": self.duration,
            "arguments": self.args, "dll_export": self.dll_export,
            "guest_ip": cfg.get("guest_ip", ""), "sinkhole_ip": (cfg.get("remnux") or {}).get("ip", ""),
            "started": datetime.datetime.now().isoformat(timespec="seconds"),
            "screenshots": [], "status": "running",
        }
        self.log(f"run {self.run_id}: {run_meta['filename']} sha256={self.hashes['sha256']} -> {gname}")
        try:
            vm.revert(cfg["snapshot"])
            if not vm.is_running():
                vm.start(gui=cfg["gui"])
            vm.wait_ready(timeout=cfg.get("boot_timeout", 300))
            self.log("guest ready")
            vm.mkdir(cfg["guest_workdir"])
            vm.copy_to_guest(GUEST_SCRIPT, self._guest("guest_run.ps1"))
            # Only the XOR-encoded copy ever touches the host disk; the guest decodes it.
            enc_path = os.path.join(self.dir, "sample.x")
            with open(enc_path, "wb") as f:
                f.write(self.encoded)
            vm.copy_to_guest(enc_path, gsample + ".x")
            os.remove(enc_path)

            # The command goes through a .cmd file: vmrun loses quoting of arguments.
            ps = [f"-Sample {_ps_quote(gsample)}", f"-XorKey {self.key.hex()}", f"-Duration {self.duration}",
                  f"-ToolsDir {_ps_quote(cfg['guest_tools'])}", f"-WorkDir {_ps_quote(cfg['guest_workdir'])}"]
            if self.args:
                ps.append(f"-Arguments {_ps_quote(self.args)}")
            if self.dll_export:
                ps.append(f"-DllExport {_ps_quote(self.dll_export)}")
            if self.dump:
                ps.append("-DumpProcesses")
            if self.no_autoruns:
                ps.append("-NoAutoruns")
            launcher = os.path.join(self.dir, "run.cmd")
            with open(launcher, "w", encoding="ascii", errors="replace", newline="\r\n") as f:
                f.write("@echo off\n")
                f.write("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"& "
                        + _ps_quote(self._guest("guest_run.ps1")).replace('"', '\\"') + " "
                        + " ".join(ps).replace('"', '\\"') + "\"\n")
            vm.copy_to_guest(launcher, self._guest("run.cmd"))

            if self.remnux:
                self.remnux.start(self.run_id)

            self.log(f"start guest script ({self.duration}s run)")
            vm.run_program(r"C:\Windows\System32\cmd.exe", ["/c", self._guest("run.cmd")])
            t_script = time.time()
            # Phase 1: "before" snapshots (Autoruns takes 1-3 min) until the sample starts.
            t0 = None
            while time.time() < t_script + cfg["extra_timeout"]:
                if self.should_stop():
                    raise RuntimeError("job cancelled")
                if vm.file_exists(self._guest("started.flag")):
                    t0 = time.time()
                    self.log(f"sample launched after {int(t0 - t_script)}s of snapshots")
                    break
                if vm.file_exists(self._guest("done.flag")):
                    break
                time.sleep(3)
            done = False
            if t0 is not None:
                n = max(0, int(cfg["screenshots"]))
                shots = sorted({min(self.duration - 3, max(5, int(self.duration * (i + 1) / (n + 1))))
                                for i in range(n)}) if n else []
                deadline = t0 + self.duration + cfg["extra_timeout"]
                while time.time() < deadline:
                    if self.should_stop():
                        raise RuntimeError("job cancelled")
                    el = time.time() - t0
                    if shots and el >= shots[0]:
                        s = shots.pop(0)
                        rel = os.path.join("screenshots", f"shot_{s:04d}s.png")
                        vm.capture_screen(os.path.join(self.dir, rel))
                        if os.path.isfile(os.path.join(self.dir, rel)):
                            run_meta["screenshots"].append(rel.replace("\\", "/"))
                    if el > self.duration and vm.file_exists(self._guest("done.flag")):
                        done = True
                        break
                    time.sleep(2 if shots else 5)
            else:
                done = vm.file_exists(self._guest("done.flag"))
                self.log("sample was not launched (see guest/guest.log)")
            if not done:
                self.log("guest script did not finish in time; collecting what exists")
            final = os.path.join("screenshots", "shot_final.png")
            vm.capture_screen(os.path.join(self.dir, final))
            if os.path.isfile(os.path.join(self.dir, final)):
                run_meta["screenshots"].append(final.replace("\\", "/"))

            zpath = os.path.join(self.dir, "guest_out.zip")
            try:
                vm.copy_from_guest(self._guest("out.zip"), zpath)
                with zipfile.ZipFile(zpath) as z:
                    z.extractall(os.path.join(self.dir, "guest"))
                self.log("guest results collected")
            except (VMRunError, zipfile.BadZipFile) as e:
                self.log(f"collect failed: {e}")
                run_meta["status"] = "partial"
            if self.remnux:
                self.remnux.stop(os.path.join(self.dir, "network.pcap"),
                                 os.path.join(self.dir, "inetsim_service.log"))
            if run_meta["status"] == "running":
                run_meta["status"] = "ok" if done else "partial"
        except Exception as e:  # noqa: BLE001 - always clean up the VM
            run_meta["status"] = "error"
            run_meta["error"] = str(e)
            self.log(f"ERROR {e}")
        finally:
            run_meta["finished"] = datetime.datetime.now().isoformat(timespec="seconds")
            with open(os.path.join(self.dir, "run.json"), "w", encoding="utf-8") as f:
                json.dump(run_meta, f, indent=2, ensure_ascii=False)
            if not self.keep_vm:
                self.log("power off and revert VM")
                vm.stop(hard=True)
                try:
                    vm.revert(cfg["snapshot"])
                except VMRunError as e:
                    self.log(f"revert after run failed: {e}")
            else:
                self.log("VM left running (--keep-vm): revert it yourself before the next run")
        return self.dir, run_meta

    def close(self):
        self._logf.close()


def check(cfg):
    """Pre-flight checks; returns (ok, lines)."""
    lines, ok = [], True

    def res(good, msg):
        nonlocal ok
        ok = ok and good
        lines.append(("[OK]   " if good else "[FAIL] ") + msg)

    res(os.path.isfile(cfg["vmrun"]), f"vmrun: {cfg['vmrun']}")
    res(os.path.isfile(cfg["vmx"]), f"vmx: {cfg['vmx']}")
    res(os.path.isfile(GUEST_SCRIPT), f"guest script: {GUEST_SCRIPT}")
    os.makedirs(cfg["results_dir"], exist_ok=True)
    res(os.path.isdir(cfg["results_dir"]), f"results dir: {cfg['results_dir']}")
    if not ok:
        return ok, lines
    vm = VMRun(cfg["vmrun"], cfg["vmx"], cfg["guest_user"], cfg["guest_password"], log=lambda m: None)
    try:
        snaps = vm.snapshots()
        res(cfg["snapshot"] in snaps, f"snapshot '{cfg['snapshot']}' (có: {', '.join(snaps) or 'không có'})")
        if vm.is_running():
            state = vm.tools_state()
            res("running" in state, f"VMware Tools: {state}")
            if "running" in state:
                for p in (cfg["guest_tools"] + r"\Procmon64.exe", cfg["guest_tools"] + r"\autorunsc64.exe"):
                    try:
                        res(vm.file_exists(p), f"guest: {p}")
                    except VMRunError as e:
                        res(False, f"guest login/tool check: {e}")
                        break
        else:
            lines.append("[INFO] VM đang tắt: bật VM để kiểm tra đăng nhập và công cụ trong máy khách")
    except VMRunError as e:
        res(False, str(e))
    rcfg = cfg.get("remnux") or {}
    if rcfg.get("enabled"):
        try:
            out = Remnux(rcfg).check()
            res("tcpdump" in out, "REMnux: tcpdump " + ("có" if "tcpdump" in out else "không thấy"))
            res("cap_net_raw" in out, "REMnux: tcpdump có capability bắt gói không cần sudo")
            res("LOG_OK" in out, "REMnux: đọc được INetSim service.log")
            res("active" in out, "REMnux: INetSim đang chạy")
        except Exception as e:  # noqa: BLE001
            res(False, f"REMnux SSH: {e}")
    else:
        lines.append("[INFO] REMnux tắt trong config: không có pcap và log INetSim")
    if shutil.which("ssh") is None and rcfg.get("enabled"):
        res(False, "không tìm thấy ssh.exe (cài OpenSSH Client trong Windows Optional Features)")
    return ok, lines
