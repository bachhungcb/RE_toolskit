"""Process Monitor CSV parser (PMA ch.3 "Monitoring with Process Monitor").

The guest exports the PML log to CSV with Procmon's default columns:
Time of Day, Process Name, PID, Operation, Path, Result, Detail.

Like the manual workflow in the book, we keep only the events of the sample's
process tree (the launcher PID plus every child it creates) and only the
operations that change the system: process creation, file writes/deletes/
renames, registry writes/deletes and network activity.
"""
import re

from .util import read_csv, reg_key

PORT_NAMES = {
    "http": 80, "https": 443, "domain": 53, "ftp": 21, "smtp": 25, "pop3": 110,
    "imap": 143, "microsoft-ds": 445, "netbios-ssn": 139, "netbios-ns": 137,
    "netbios-dgm": 138, "ssh": 22, "telnet": 23, "ms-wbt-server": 3389,
    "llmnr": 5355, "ntp": 123, "ldap": 389, "kerberos": 88, "irc": 6667,
    "http-alt": 8080, "smtps": 465, "imaps": 993, "pop3s": 995, "ftps": 990,
    "ws-discovery": 3702, "ssdp": 1900, "mdns": 5353,
}

# Registry writes Windows itself makes inside any process (not interesting).
REG_NOISE = (
    r"\software\microsoft\cryptography\rng\seed",
    r"\currentversion\internet settings\zonemap",
    r"\currentversion\internet settings\5.0\cache",
    r"\currentversion\internet settings\cache",
    r"\local settings\muicache",
    r"\software\classes\local settings\software\microsoft\windows\shell\muicache",
    r"\currentversion\explorer\sessioninfo",
    r"\services\bam\state",
    r"\software\microsoft\tracing",
    r"\software\microsoft\windows\currentversion\explorer\shell folders",
    r"\software\microsoft\windows nt\currentversion\appcompatflags\compatibility assistant",
    r"\software\microsoft\windows\currentversion\appmodel",
    r"\software\microsoft\direct3d",
    r"\control\deviceclasses",
)

FILE_NOISE_PREFIX = (
    "\\device\\", "\\\\.\\", "\\\\?\\pipe", "c:\\$", "c:\\windows\\prefetch\\",
    "c:\\pagefile.sys", "c:\\swapfile.sys", "c:\\windows\\system32\\wdi\\",
    "c:\\windows\\serviceprofiles\\", "c:\\programdata\\microsoft\\windows\\wer\\",
)
FILE_NOISE_CONTAINS = (
    "\\appdata\\local\\microsoft\\windows\\inetcache\\",
    "\\appdata\\local\\microsoft\\windows\\explorer\\thumbcache",
    "\\appdata\\local\\microsoft\\windows\\explorer\\iconcache",
    "\\appdata\\local\\microsoft\\windows\\caches\\",
    "\\appdata\\local\\microsoft\\windows\\webcache\\",
    "\\appdata\\local\\microsoft\\cltoolsmb\\",
    "\\appdata\\local\\microsoft\\windows\\inetcookies\\",
    "\\appdata\\local\\connecteddevicesplatform\\",
)

_INT = re.compile(r"\d+")
_CREATE_RESULT = re.compile(r"OpenResult:\s*(Created|Overwritten|Superseded)", re.I)
_ENDPOINT = re.compile(r"^(?P<src>.+?):(?P<sport>[\w-]+)\s*->\s*(?P<dst>.+):(?P<dport>[\w-]+)$")


def _pid(value):
    m = _INT.search(value or "")
    return int(m.group()) if m else None


def _detail_field(detail, name):
    """Value of 'Name: value' inside a Procmon Detail string."""
    m = re.search(re.escape(name) + r":\s*(.*?)(?:,\s+[A-Z][\w ]{1,30}:\s|$)", detail or "")
    return m.group(1).strip() if m else ""


def _cmdline(detail):
    m = re.search(r"Command line:\s*(.*?)(?:,\s+Current directory:|$)", detail or "")
    return m.group(1).strip() if m else ""


def _port(p):
    if p.isdigit():
        return int(p)
    return PORT_NAMES.get(p.lower(), p)


def _file_noise(path, workdir_out):
    low = path.lower()
    if workdir_out and low.startswith(workdir_out):
        return True
    return low.startswith(FILE_NOISE_PREFIX) or any(s in low for s in FILE_NOISE_CONTAINS)


def _reg_noise(key):
    low = key.lower()
    return any(s in low for s in REG_NOISE)


def parse(csv_path, root_pid=None, sample_name=None, workdir=None):
    rows = read_csv(csv_path)
    out = {
        "available": bool(rows),
        "total_events": len(rows),
        "tree_events": 0,
        "root_pid": root_pid,
        "processes": [],
        "files_created": [], "files_written": [], "files_deleted": [], "files_renamed": [],
        "reg_set": [], "reg_created": [], "reg_deleted": [],
        "network": [],
        "images_loaded": [],
        "operations": {},
    }
    if not rows:
        return out

    workdir_out = (workdir.rstrip("\\") + "\\out").lower() if workdir else None
    tracked = set()
    procs = {}
    if root_pid:
        tracked.add(int(root_pid))
    elif sample_name:
        low = sample_name.lower()
        for r in rows:
            if (r.get("Process Name") or "").lower() == low:
                tracked.add(_pid(r.get("PID")))
                break
    if not tracked:
        return out
    out["root_pid"] = next(iter(tracked)) if len(tracked) == 1 else root_pid

    seen = set()

    def add(bucket, item, key):
        k = (bucket, key)
        if k in seen:
            return
        seen.add(k)
        out[bucket].append(item)

    for r in rows:
        pid = _pid(r.get("PID"))
        op = (r.get("Operation") or "").strip()
        path = (r.get("Path") or "").strip()
        result = (r.get("Result") or "").strip()
        detail = r.get("Detail") or ""
        pname = r.get("Process Name") or ""
        time = r.get("Time of Day") or ""

        # A child can be announced by its own "Process Start" (Parent PID) even
        # when the parent's "Process Create" was filtered out.
        if op == "Process Start" and pid not in tracked:
            ppid = _pid(_detail_field(detail, "Parent PID"))
            if ppid in tracked:
                tracked.add(pid)
        if pid not in tracked:
            continue
        out["tree_events"] += 1
        out["operations"][op] = out["operations"].get(op, 0) + 1

        if pid not in procs:
            procs[pid] = {"pid": pid, "name": pname, "parent_pid": None, "image": "",
                          "command_line": "", "first_seen": time}
        if op == "Process Start":
            procs[pid]["parent_pid"] = _pid(_detail_field(detail, "Parent PID"))
            procs[pid]["command_line"] = procs[pid]["command_line"] or _cmdline(detail)
        elif op == "Process Create" and result == "SUCCESS":
            child = _pid(_detail_field(detail, "PID"))
            if child:
                tracked.add(child)
                procs.setdefault(child, {"pid": child, "name": path.rsplit("\\", 1)[-1],
                                         "parent_pid": pid, "image": path,
                                         "command_line": _cmdline(detail), "first_seen": time})
                procs[child].update({"parent_pid": pid, "image": path,
                                     "command_line": _cmdline(detail) or procs[child]["command_line"]})
        elif op == "Load Image":
            if not procs[pid]["image"] and path.lower().endswith(".exe"):
                procs[pid]["image"] = path
            if not path.lower().startswith("c:\\windows\\"):
                add("images_loaded", {"pid": pid, "process": pname, "path": path, "time": time}, (pid, path.lower()))
        elif op == "CreateFile" and result == "SUCCESS":
            m = _CREATE_RESULT.search(detail)
            if m and not _file_noise(path, workdir_out):
                add("files_created", {"pid": pid, "process": pname, "path": path,
                                      "result": m.group(1), "time": time}, path.lower())
        elif op == "WriteFile" and result == "SUCCESS":
            if not _file_noise(path, workdir_out):
                add("files_written", {"pid": pid, "process": pname, "path": path, "time": time}, path.lower())
        elif op.startswith("SetDispositionInformation") and result == "SUCCESS":
            if ("Delete: True" in detail or "FILE_DISPOSITION_DELETE" in detail) and not _file_noise(path, workdir_out):
                add("files_deleted", {"pid": pid, "process": pname, "path": path, "time": time}, path.lower())
        elif op.startswith("SetRenameInformation") and result == "SUCCESS":
            new = _detail_field(detail, "FileName")
            add("files_renamed", {"pid": pid, "process": pname, "path": path, "new_path": new, "time": time},
                (path.lower(), new.lower()))
        elif op == "RegSetValue" and result == "SUCCESS":
            key = reg_key(path)
            if not _reg_noise(key):
                data = re.sub(r"^.*?Data:\s*", "", detail) if "Data:" in detail else ""
                add("reg_set", {"pid": pid, "process": pname, "key": key,
                                "type": _detail_field(detail, "Type"), "data": data, "time": time},
                    (key.lower(), data))
        elif op == "RegCreateKey" and result == "SUCCESS" and "REG_CREATED_NEW_KEY" in detail:
            key = reg_key(path)
            if not _reg_noise(key):
                add("reg_created", {"pid": pid, "process": pname, "key": key, "time": time}, key.lower())
        elif op in ("RegDeleteValue", "RegDeleteKey") and result == "SUCCESS":
            key = reg_key(path)
            add("reg_deleted", {"pid": pid, "process": pname, "key": key, "op": op, "time": time}, key.lower())
        elif op.startswith(("TCP ", "UDP ")):
            m = _ENDPOINT.match(path)
            if m:
                proto = op.split()[0]
                dst, dport = m.group("dst"), _port(m.group("dport"))
                add("network", {"pid": pid, "process": pname, "proto": proto, "op": op,
                                "remote": dst, "port": dport, "time": time},
                    (proto, dst.lower(), dport, op))

    out["processes"] = sorted(procs.values(), key=lambda p: p["first_seen"])
    return out


def process_tree(processes):
    """Text tree lines: indentation follows parent -> child."""
    by_parent = {}
    pids = {p["pid"] for p in processes}
    for p in processes:
        by_parent.setdefault(p["parent_pid"] if p["parent_pid"] in pids else None, []).append(p)
    lines = []

    def walk(parent, depth):
        for p in by_parent.get(parent, []):
            cmd = p["command_line"] or p["image"] or p["name"]
            lines.append(("  " * depth) + f"└─ [{p['pid']}] {p['name']}  {cmd}")
            if depth < 20:
                walk(p["pid"], depth + 1)

    walk(None, 0)
    return lines
