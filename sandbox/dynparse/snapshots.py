"""Before/after snapshot diffs taken inside the guest by guest_run.ps1:
Autoruns (persistence), files, processes, services, TCP connections and the
DNS client cache."""
import os

from .util import read_csv


def _p(guest_dir, name):
    return os.path.join(guest_dir, name)


def autoruns(guest_dir):
    before = read_csv(_p(guest_dir, "autoruns_before.csv"))
    after = read_csv(_p(guest_dir, "autoruns_after.csv"))
    if not after:
        return {"available": False, "added": [], "removed": []}

    def key(r):
        return ((r.get("Entry Location") or "").lower(), (r.get("Entry") or "").lower(),
                (r.get("Image Path") or "").lower(), (r.get("Launch String") or "").lower())

    def slim(r):
        return {"location": r.get("Entry Location", ""), "entry": r.get("Entry", ""),
                "category": r.get("Category", ""), "image_path": r.get("Image Path", ""),
                "launch": r.get("Launch String", ""), "signer": r.get("Signer", ""),
                "sha256": r.get("SHA-256", "")}

    bk = {key(r) for r in before}
    ak = {key(r) for r in after}
    return {
        "available": True,
        "added": [slim(r) for r in after if key(r) not in bk and (r.get("Entry") or r.get("Image Path"))],
        "removed": [slim(r) for r in before if key(r) not in ak and (r.get("Entry") or r.get("Image Path"))],
    }


def files(guest_dir):
    before = {(r.get("Path") or "").lower(): r for r in read_csv(_p(guest_dir, "files_before.csv"))}
    after = {(r.get("Path") or "").lower(): r for r in read_csv(_p(guest_dir, "files_after.csv"))}
    dropped = read_csv(_p(guest_dir, "dropped.csv"))
    deleted = [before[k].get("Path") for k in before if k and k not in after]
    return {
        "available": bool(after),
        "dropped": [{"path": r.get("Path", ""), "status": r.get("Status", ""),
                     "size": int(r.get("Size") or 0), "sha256": (r.get("SHA256") or "").lower(),
                     "is_pe": (r.get("IsPE") or "").lower() == "true", "saved_as": r.get("Saved", "")}
                    for r in dropped],
        "deleted": sorted(deleted)[:500],
    }


def processes(guest_dir):
    before = read_csv(_p(guest_dir, "procs_before.csv"))
    after = read_csv(_p(guest_dir, "procs_after.csv"))

    def key(r):
        return (r.get("ProcessId"), (r.get("Name") or "").lower())

    bk = {key(r) for r in before}
    new = [{"pid": int(r.get("ProcessId") or 0), "ppid": int(r.get("ParentProcessId") or 0),
            "name": r.get("Name", ""), "path": r.get("ExecutablePath", ""),
            "command_line": r.get("CommandLine", "")}
           for r in after if key(r) not in bk]
    return {"available": bool(after), "new_alive": new}


def services(guest_dir):
    before = {(r.get("Name") or "").lower(): r for r in read_csv(_p(guest_dir, "services_before.csv"))}
    after = {(r.get("Name") or "").lower(): r for r in read_csv(_p(guest_dir, "services_after.csv"))}
    added, changed = [], []
    for name, r in after.items():
        slim = {"name": r.get("Name", ""), "display": r.get("DisplayName", ""), "state": r.get("State", ""),
                "start": r.get("StartMode", ""), "path": r.get("PathName", "")}
        if name not in before:
            added.append(slim)
        else:
            old = before[name]
            # State alone changes all the time (trigger-start services); only
            # a new binary path or start mode is a configuration change.
            if (old.get("PathName"), old.get("StartMode")) != (r.get("PathName"), r.get("StartMode")):
                slim["old"] = {"state": old.get("State", ""), "start": old.get("StartMode", ""),
                               "path": old.get("PathName", "")}
                changed.append(slim)
    return {"available": bool(after), "added": added, "changed": changed}


def tcp(guest_dir, pids):
    rows = read_csv(_p(guest_dir, "tcp_after.csv"))
    out = []
    for r in rows:
        try:
            owner = int(r.get("OwningProcess") or 0)
        except ValueError:
            continue
        remote = r.get("RemoteAddress", "")
        if owner in pids and remote not in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            out.append({"pid": owner, "remote": remote, "port": r.get("RemotePort", ""),
                        "local_port": r.get("LocalPort", ""), "state": r.get("State", "")})
        elif owner in pids and r.get("State") == "Listen":
            out.append({"pid": owner, "remote": "", "port": "", "local_port": r.get("LocalPort", ""),
                        "state": "Listen"})
    return out


def dns_cache(guest_dir):
    before = {(r.get("Entry") or "").lower() for r in read_csv(_p(guest_dir, "dnscache_before.csv"))}
    out = []
    seen = set()
    for r in read_csv(_p(guest_dir, "dnscache_after.csv")):
        e = (r.get("Entry") or "").lower()
        if e and e not in before and e not in seen:
            seen.add(e)
            out.append({"name": e, "data": r.get("Data", "")})
    return out
