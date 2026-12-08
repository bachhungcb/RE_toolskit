"""Locate IDA Pro and run it headless (batch mode) on one sample.

IDA is NOT baked into the image: the Linux install folder lives on the VPS
(IDA_HOST_DIR in .env) and is mounted read-only at IDA_DIR. When it is
missing, the stage logs a notice and the sample keeps its main results.

Purely static: `idat -A` builds the database from the file and runs
ida_export.py; no debugger module is loaded and nothing is executed.
"""

import glob
import os
import shutil
import signal
import subprocess
import sys
import sysconfig
import time

IDA_DIR = os.environ.get("IDA_DIR", "/opt/ida")
IDA_BIN = os.environ.get("IDA_BIN", "")  # optional explicit path
IDAUSR = os.environ.get("IDAUSR", "/idausr")
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida_export.py")


def find_idat():
    """Path of the text-mode IDA (IDA 9: idat, IDA <= 8.x: idat64), or None."""
    cands = [IDA_BIN] if IDA_BIN else []
    cands += [os.path.join(IDA_DIR, n) for n in ("idat", "idat64")]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def license_files():
    pats = [os.path.join(IDA_DIR, "*.hexlic"), os.path.join(IDA_DIR, "ida.key"),
            os.path.join(IDAUSR, "*.hexlic"), os.path.join(IDAUSR, "ida.key")]
    return [p for pat in pats for p in glob.glob(pat)]


def ida_env():
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "IDAUSR": IDAUSR,
        "TVHEADLESS": "1",       # no terminal UI in batch mode
        "IDA_NO_HISTORY": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    libdir = sysconfig.get_config_var("LIBDIR")
    if libdir:
        env["LD_LIBRARY_PATH"] = libdir
    return env


def libpython():
    libdir = sysconfig.get_config_var("LIBDIR") or "/usr/local/lib"
    name = sysconfig.get_config_var("LDLIBRARY") or f"libpython{sys.version_info.major}.{sys.version_info.minor}.so"
    for cand in (os.path.join(libdir, name), os.path.join(libdir, name + ".1.0")):
        if os.path.isfile(cand):
            return cand
    found = sorted(glob.glob(os.path.join(libdir, "libpython3*.so*")))
    return found[0] if found else None


def selfcheck():
    """Startup report (printed to the worker log) and one-time IDAPython setup.
    Returns the idat path or None."""
    idat = find_idat()
    if not idat:
        print(f"IDA: not found in {IDA_DIR} (idat / idat64) -> IDA stage will be skipped", flush=True)
        return None
    print(f"IDA: {idat}", flush=True)
    os.makedirs(IDAUSR, exist_ok=True)
    lic = license_files()
    print(f"IDA: license file(s): {', '.join(os.path.basename(x) for x in lic) or 'NONE FOUND'}", flush=True)
    # Missing shared libraries are the usual reason idat fails in a slim image.
    try:
        out = subprocess.run(["ldd", idat], capture_output=True, text=True, timeout=20).stdout
        missing = [ln.split()[0] for ln in out.splitlines() if "not found" in ln]
        if missing:
            print(f"IDA: MISSING shared libraries: {', '.join(missing)}", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"IDA: ldd check failed: {e}", flush=True)
    # Point IDAPython at this container's libpython (stored in $IDAUSR/ida.reg).
    sw = os.path.join(os.path.dirname(idat), "idapyswitch")
    lp = libpython()
    if os.path.isfile(sw) and lp:
        try:
            r = subprocess.run([sw, "--force-path", lp], capture_output=True, text=True, timeout=60, env=ida_env())
            print(f"IDA: idapyswitch -> {lp} (exit {r.returncode})", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"IDA: idapyswitch failed: {e}", flush=True)
    return idat


def run_ida(idat, sample, workdir, out_json, cfg_json, timeout):
    """Run idat in its own process group; kill the whole group on timeout.
    Returns (exit_code or None on timeout, seconds, log_path, db_path)."""
    log = os.path.join(workdir, "ida.log")
    db = os.path.join(workdir, "sample.i64")
    # IDA splits the -S argument on spaces: workdir paths contain none.
    cmd = [idat, "-A", f"-L{log}", f"-o{db}", f"-S{SCRIPT} {out_json} {cfg_json}", sample]
    t0 = time.time()
    p = subprocess.Popen(cmd, cwd=workdir, env=ida_env(), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        code = p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        code = None
    return code, time.time() - t0, log, db


def tail(path, n=30):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()[-n:]
    except OSError:
        return []


def cleanup(workdir):
    shutil.rmtree(workdir, ignore_errors=True)
