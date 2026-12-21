"""Registry snapshot diff (the Regshot step of PMA ch.3, automated).

The guest exports the same set of keys with `reg export` before and after the
run (files reg_before_<n>.reg / reg_after_<n>.reg). We parse both and report
added/deleted keys and added/modified/deleted values.
"""
import glob
import os
import re

from .util import read_text, reg_key

_VALUE = re.compile(r'^(@|"(?:[^"\\]|\\.)*")=(.*)$', re.S)


def _unquote(s):
    return s[1:-1].replace('\\"', '"').replace("\\\\", "\\") if s.startswith('"') else s


def _decode(raw):
    """Readable form of a .reg value."""
    if raw.startswith('"'):
        return _unquote(raw)
    if raw.startswith("dword:"):
        try:
            return str(int(raw[6:], 16))
        except ValueError:
            return raw
    m = re.match(r"hex(?:\((\w+)\))?:(.*)$", raw, re.S)
    if not m:
        return raw
    kind, hexdata = m.group(1), re.sub(r"[\s\\,]", "", m.group(2))
    try:
        data = bytes.fromhex(hexdata)
    except ValueError:
        return raw
    if kind in ("2", "7"):
        text = data.decode("utf-16-le", errors="replace").rstrip("\x00")
        return text.replace("\x00", " | ") if kind == "7" else text
    if kind == "b" and len(data) == 8:
        return str(int.from_bytes(data, "little"))
    if len(data) > 64:
        return data[:64].hex(" ") + f" … ({len(data)} bytes)"
    return data.hex(" ")


def parse_reg(path):
    """{key: {value_name: raw}} from a .reg export file."""
    keys = {}
    current = None
    pending = ""
    for line in read_text(path).splitlines():
        if pending:
            line = pending + line.lstrip()
            pending = ""
        if line.endswith("\\") and not line.startswith("["):
            pending = line[:-1]
            continue
        if line.startswith("[") and line.endswith("]"):
            current = reg_key(line[1:-1])
            keys.setdefault(current, {})
            continue
        if current is None or not line.strip():
            continue
        m = _VALUE.match(line)
        if m:
            name = "(Default)" if m.group(1) == "@" else _unquote(m.group(1))
            keys[current][name] = m.group(2)
    return keys


def diff(before, after, limit=2000):
    out = {"keys_added": [], "keys_deleted": [], "values_added": [],
           "values_modified": [], "values_deleted": []}
    bk, ak = set(before), set(after)
    out["keys_added"] = sorted(ak - bk)[:limit]
    out["keys_deleted"] = sorted(bk - ak)[:limit]
    for key in sorted(ak):
        old = before.get(key, {})
        new = after[key]
        for name, raw in new.items():
            if name not in old:
                out["values_added"].append({"key": key, "value": name, "data": _decode(raw)})
            elif old[name] != raw:
                out["values_modified"].append({"key": key, "value": name,
                                               "old": _decode(old[name]), "data": _decode(raw)})
        if key in bk:
            for name in old:
                if name not in new:
                    out["values_deleted"].append({"key": key, "value": name, "data": _decode(old[name])})
    for k in ("values_added", "values_modified", "values_deleted"):
        out[k] = out[k][:limit]
    return out


def diff_dir(guest_dir):
    """Diff every reg_before_<n>.reg / reg_after_<n>.reg pair in guest_dir."""
    total = {"available": False, "keys_added": [], "keys_deleted": [], "values_added": [],
             "values_modified": [], "values_deleted": [], "exports": 0}
    for b in sorted(glob.glob(os.path.join(guest_dir, "reg_before_*.reg"))):
        a = b.replace("reg_before_", "reg_after_")
        if not os.path.isfile(a):
            continue
        d = diff(parse_reg(b), parse_reg(a))
        total["available"] = True
        total["exports"] += 1
        for k, v in d.items():
            total[k].extend(v)
    return total
