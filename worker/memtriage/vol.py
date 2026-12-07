"""Thin wrapper around the Volatility 3 CLI (one subprocess per plugin)."""

import json
import os
import subprocess
import time

VOL_BIN = os.environ.get("VOL_BIN", "vol")
# Bundled symbol pack + an optional folder for extra ISF files (newer Windows builds).
SYMBOL_DIRS = os.environ.get("VOL_SYMBOL_DIRS", "/opt/vol/symbols;/symbols-extra")
CACHE_DIR = os.environ.get("VOL_CACHE_DIR", "/data/volcache")
PLUGIN_TIMEOUT = int(os.environ.get("VOL_PLUGIN_TIMEOUT", "1800"))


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


def run_plugin(dump, plugin, outdir, extra_args=(), timeout=PLUGIN_TIMEOUT):
    """Run one plugin, save its JSON to <outdir>/vol_<plugin>.json and return the rows."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    out_path = os.path.join(outdir, f"vol_{plugin}.json")
    cmd = [VOL_BIN, "-q", "--offline", "-r", "json",
           "-s", SYMBOL_DIRS, "--cache-path", CACHE_DIR,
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
