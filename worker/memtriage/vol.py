"""Thin wrapper around the Volatility 3 CLI (one subprocess per plugin)."""

import json
import os
import subprocess
import time

VOL_BIN = os.environ.get("VOL_BIN", "vol")
CACHE_DIR = os.environ.get("VOL_CACHE_DIR", "/data/volcache")
# Volatility writes symbols it generates (from a PDB) into the FIRST symbol
# folder, so that one must be writable: a folder in the persistent cache, then
# the bundled pack (read-only image layer), then extra ISF files from the admin.
WRITABLE_SYMBOLS = os.path.join(CACHE_DIR, "symbols")
SYMBOL_DIRS = os.environ.get("VOL_SYMBOL_DIRS", f"{WRITABLE_SYMBOLS};/opt/vol/symbols;/symbols-extra")
PLUGIN_TIMEOUT = int(os.environ.get("VOL_PLUGIN_TIMEOUT", "1800"))
# VOL_OFFLINE=0 lets Volatility download the kernel PDB from Microsoft's symbol
# server for Windows builds missing from the pack (needs the symbols overlay,
# which gives this worker internet access). Generated symbols are cached.
OFFLINE = os.environ.get("VOL_OFFLINE", "1") != "0"


class PluginError(Exception):
    pass


def flatten(rows):
    """Volatility's JSON renderer nests tree output under __children."""
    out = []
    for row in rows or []:
        kids = row.pop("__children", None) if isinstance(row, dict) else None
        out.append(row)
        if kids:
            out.extend(flatten(kids))
    return out


def run_plugin(dump, plugin, outdir, extra_args=(), timeout=PLUGIN_TIMEOUT, out_name=None, files_dir=None):
    """Run one plugin, save its JSON to <outdir>/vol_<plugin>.json and return the rows.

    out_name overrides the JSON file name (same plugin run twice); files_dir is
    where plugins that extract files (--dump, dumpfiles) write them.
    """
    os.makedirs(os.path.join(WRITABLE_SYMBOLS, "windows"), exist_ok=True)
    out_path = os.path.join(outdir, out_name or f"vol_{plugin}.json")
    cmd = [VOL_BIN, "-q", *(["--offline"] if OFFLINE else []), "-r", "json",
           "-s", SYMBOL_DIRS, "--cache-path", CACHE_DIR,
           *(["-o", files_dir] if files_dir else []),
           "-f", dump, plugin, *extra_args]
    started = time.time()
    with open(out_path, "wb") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.PIPE)
        try:
            _, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise PluginError(f"{plugin}: timed out after {timeout}s")
    took = time.time() - started
    err_text = err.decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        tail = "\n".join(err_text.splitlines()[-8:])
        raise PluginError(f"{plugin}: exit code {proc.returncode}\n{tail}")
    try:
        with open(out_path, encoding="utf-8") as f:
            rows = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise PluginError(f"{plugin}: unreadable output ({e})")
    rows = flatten(rows if isinstance(rows, list) else [])
    return rows, took
