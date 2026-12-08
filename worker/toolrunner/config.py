"""Load and validate tools.yml.

Schema (see tools/tools.yml for the shipped example):

    tools:
      - name: EvtxECmd                     # letters, digits, - _ only
        enabled: true
        description: Windows event logs
        kinds: [artifact]                  # sample kinds: file, memory, artifact (default: artifact)
        match: ["*.evtx"]                  # globs on the file name (case-insensitive; default "*")
        match_type: "^pe$"                 # optional regex on the detected type (file: pe, office,
                                           #   script, elf, unknown; memory: memory)
        match_path: "winevt"               # optional regex on the relative path
        run: once                          # once: one run over {root}; per_file: one run per match
        max_files: 50                      # per_file only
        command: [dotnet, "{tools}/EvtxECmd/EvtxECmd.dll", -d, "{root}", --csv, "{out}"]
        timeout: 1800                      # seconds
        outputs: ["*.csv"]                 # files kept from {out} (globs)
        stdout: tool_{n}.json              # optional: save standard output as this file in {out}
        parse: csv                         # csv | json | none
        rows_path: rules                   # json only: dot path to the list/dict holding the rows
                                           #   (dict -> one row per key, column "key")
        ioc_columns: [RemoteHost, Payload] # columns scanned for public IPs / URLs
        alerts:                            # each rule: all `where` regexes must match one row
          - title: Security log cleared
            where: {EventId: "^1102$"}
            points: 3
            mitre: [T1070.001, "Indicator Removal: Clear Windows Event Logs"]
            min_count: 1
            show: [TimeCreated, Computer, UserName]
            ioc: {type: path, value: "{ParentPath}\\{FileName}"}

Placeholders allowed in `command`: {tools} {root} {input} {out} {stem} {n}.
The program (first item) must be an allowed interpreter or a file under the
tools directory.
"""

import os
import re

import yaml

TOOLS_DIR = os.environ.get("TOOLS_DIR", "/tools")
CONFIG_PATH = os.environ.get("TOOLS_CONFIG", os.path.join(TOOLS_DIR, "tools.yml"))
INTERPRETERS = {"dotnet", "python3"}
PLACEHOLDERS = {"tools", "root", "input", "out", "stem", "n"}
KIND_ARTIFACT = "artifact"
KINDS = {"file", "memory", KIND_ARTIFACT}
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
PH_RE = re.compile(r"\{(\w+)\}")


class ConfigError(Exception):
    pass


def _compile(rx, where):
    try:
        return re.compile(rx, re.I)
    except re.error as e:
        raise ConfigError(f"{where}: bad regex {rx!r}: {e}")


def _stdout_name(v, name):
    """`stdout: capa_{n}.json` saves the tool's standard output as that file in {out}."""
    if not v:
        return None
    v = str(v)
    if not re.match(r"^[\w.{}-]{1,80}$", v) or set(PH_RE.findall(v)) - {"n", "stem"}:
        raise ConfigError(f"{name}: stdout must be a plain file name (placeholders {{n}} {{stem}} only)")
    return v


def _tool(t, i):
    if not isinstance(t, dict):
        raise ConfigError(f"tools[{i}] must be a mapping")
    name = str(t.get("name", ""))
    if not NAME_RE.match(name):
        raise ConfigError(f"tools[{i}]: invalid name {name!r}")
    cmd = t.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(a, (str, int, float)) for a in cmd):
        raise ConfigError(f"{name}: command must be a non-empty list of strings")
    cmd = [str(a) for a in cmd]
    for a in cmd:
        for ph in PH_RE.findall(a):
            if ph not in PLACEHOLDERS:
                raise ConfigError(f"{name}: unknown placeholder {{{ph}}} in command")
    prog = cmd[0]
    if prog not in INTERPRETERS:
        real = os.path.realpath(prog.replace("{tools}", TOOLS_DIR))
        if not real.startswith(os.path.realpath(TOOLS_DIR) + os.sep):
            raise ConfigError(f"{name}: program must be one of {sorted(INTERPRETERS)} or a file under {TOOLS_DIR}")
    run = t.get("run", "once")
    if run not in ("once", "per_file"):
        raise ConfigError(f"{name}: run must be 'once' or 'per_file'")
    if run == "once" and any("{input}" in a or "{stem}" in a for a in cmd):
        raise ConfigError(f"{name}: {{input}}/{{stem}} need run: per_file")
    match = t.get("match") or ["*"]
    if isinstance(match, str):
        match = [match]
    kinds = t.get("kinds") or [KIND_ARTIFACT]
    if isinstance(kinds, str):
        kinds = [kinds]
    if not set(kinds) <= KINDS:
        raise ConfigError(f"{name}: kinds must be among {sorted(KINDS)}")
    alerts = []
    for j, a in enumerate(t.get("alerts") or []):
        where = a.get("where") or {}
        if not a.get("title") or not isinstance(where, dict) or not where:
            raise ConfigError(f"{name}.alerts[{j}]: needs title and a non-empty where")
        mitre = a.get("mitre")
        if mitre and (not isinstance(mitre, list) or len(mitre) != 2):
            raise ConfigError(f"{name}.alerts[{j}]: mitre must be [id, name]")
        ioc = a.get("ioc")
        if ioc and (not isinstance(ioc, dict) or ioc.get("type") not in ("path", "registry", "url", "ip", "domain")):
            raise ConfigError(f"{name}.alerts[{j}]: ioc.type must be path, registry, url, ip or domain")
        alerts.append({
            "title": str(a["title"]),
            "where": {str(k): _compile(str(v), f"{name}.alerts[{j}].{k}") for k, v in where.items()},
            "points": max(0, min(10, int(a.get("points", 1)))),
            "mitre": mitre,
            "min_count": max(1, int(a.get("min_count", 1))),
            "show": [str(c) for c in (a.get("show") or [])],
            "ioc": ioc,
        })
    return {
        "name": name,
        "description": str(t.get("description", "")),
        "match": [str(m).lower() for m in match],
        "kinds": list(kinds),
        "match_type": _compile(t["match_type"], f"{name}.match_type") if t.get("match_type") else None,
        "match_path": _compile(t["match_path"], f"{name}.match_path") if t.get("match_path") else None,
        "run": run,
        "max_files": int(t.get("max_files", 50)),
        "command": cmd,
        "timeout": int(t.get("timeout", 1800)),
        "outputs": [str(o) for o in (t.get("outputs") or ["*"])],
        "parse": t.get("parse", "csv"),
        "stdout": _stdout_name(t.get("stdout"), name),
        "rows_path": str(t["rows_path"]) if t.get("rows_path") else None,
        "ioc_columns": [str(c) for c in (t.get("ioc_columns") or [])],
        "alerts": alerts,
    }


def load_tools(path=CONFIG_PATH, kind=None):
    """Return the enabled tool definitions (only those for `kind` if given).
    Raises ConfigError on a bad file."""
    if not os.path.isfile(path):
        raise ConfigError(f"tool config not found: {path} (mount the tools folder at {TOOLS_DIR})")
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    tools, seen = [], set()
    for i, t in enumerate(data.get("tools") or []):
        if isinstance(t, dict) and t.get("enabled", True) is False:
            continue
        tool = _tool(t, i)
        if tool["name"] in seen:
            raise ConfigError(f"duplicate tool name {tool['name']}")
        seen.add(tool["name"])
        if kind is None or kind in tool["kinds"]:
            tools.append(tool)
    return tools
