"""Small helpers shared by the dynamic-analysis parsers (stdlib only)."""
import csv
import io
import os
import re

_BOMS = (
    (b"\xff\xfe", "utf-16-le"),
    (b"\xfe\xff", "utf-16-be"),
    (b"\xef\xbb\xbf", "utf-8-sig"),
)


def read_text(path, limit=None):
    """Read a text file whatever its encoding (Windows tools write UTF-16 or UTF-8)."""
    with open(path, "rb") as f:
        data = f.read() if limit is None else f.read(limit)
    for bom, enc in _BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(enc.replace("-sig", ""), errors="replace")
    # UTF-16 without BOM: every second byte is NUL for ASCII text.
    if len(data) >= 4 and data[1] == 0 and data[3] == 0:
        return data.decode("utf-16-le", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def read_csv(path):
    """Rows of a CSV file as dicts; [] when the file is missing or empty."""
    if not path or not os.path.isfile(path):
        return []
    text = read_text(path)
    if not text.strip():
        return []
    return list(csv.DictReader(io.StringIO(text)))


def defang(value):
    """Same convention as worker/triage/utils.defang."""
    v = value.replace("http://", "hxxp://").replace("https://", "hxxps://")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v):
        return v.replace(".", "[.]")
    return re.sub(r"\.(\w{2,})", r"[.]\1", v)


_USER_RE = re.compile(r"^([A-Z]):\\Users\\([^\\]+)", re.I)
_ENV_MAP = (
    (re.compile(r"^%USERPROFILE%\\AppData\\Roaming", re.I), "%APPDATA%"),
    (re.compile(r"^%USERPROFILE%\\AppData\\Local", re.I), "%LOCALAPPDATA%"),
    (re.compile(r"^C:\\Windows", re.I), "%WINDIR%"),
    (re.compile(r"^C:\\ProgramData", re.I), "%PROGRAMDATA%"),
    (re.compile(r"^C:\\Program Files \(x86\)", re.I), "%PROGRAMFILES(X86)%"),
    (re.compile(r"^C:\\Program Files", re.I), "%PROGRAMFILES%"),
)


def env_path(path):
    """C:\\Users\\bob\\AppData\\Roaming\\x -> %APPDATA%\\x (generic form for IOCs)."""
    if not path:
        return path
    p = path
    m = _USER_RE.match(p)
    if m and m.group(2).lower() not in ("public", "default", "all users"):
        p = "%USERPROFILE%" + p[m.end():]
    for rx, repl in _ENV_MAP:
        if rx.match(p):
            p = rx.sub(lambda _m: repl, p, count=1)
            break
    return p


_HKU_CLASSES = re.compile(r"^HKU\\S-1-5-21-[\d-]+_Classes", re.I)
_HKU_USER = re.compile(r"^HKU\\S-1-5-21-[\d-]+", re.I)
_ROOTS = (
    ("HKEY_LOCAL_MACHINE", "HKLM"), ("HKEY_CURRENT_USER", "HKCU"),
    ("HKEY_CLASSES_ROOT", "HKCR"), ("HKEY_USERS", "HKU"), ("HKEY_CURRENT_CONFIG", "HKCC"),
)


def reg_key(key):
    """Normalize a registry path: long root names, per-user SIDs -> HKCU."""
    if not key:
        return key
    k = key.strip()
    for long_name, short in _ROOTS:
        if k.upper().startswith(long_name):
            k = short + k[len(long_name):]
            break
    k = _HKU_CLASSES.sub(lambda _m: r"HKCU\Software\Classes", k, count=1)
    k = _HKU_USER.sub(lambda _m: "HKCU", k, count=1)
    return k


def md_cell(value, limit=300):
    """Make a value safe for a Markdown table cell."""
    s = "" if value is None else str(value)
    s = s.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    if len(s) > limit:
        s = s[:limit] + "…"
    return s


def dedupe(items, key=lambda x: x):
    seen = set()
    out = []
    for it in items:
        k = key(it)
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
    return out
