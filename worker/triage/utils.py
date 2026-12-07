"""
triage.utils — Utility functions for hashing, entropy, string extraction,
               defanging, IP validation, file-type detection, and shell helpers.
"""

import hashlib
import math
import re
import subprocess
from pathlib import Path

from triage.constants import (
    MAGIC_SIGS,
    SCRIPT_EXTENSIONS,
    OFFICE_EXTENSIONS,
    PRIVATE_RANGES,
)


def calc_entropy(data: bytes) -> float:
    """Shannon entropy of a byte sequence (0.0–8.0)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum(
        (c / length) * math.log2(c / length) for c in freq if c > 0
    )


def calc_hashes(filepath: str) -> dict:
    """Compute MD5, SHA-1 and SHA-256 of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5":    md5.hexdigest(),
        "sha1":   sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def extract_strings(data: bytes, min_len: int = 6) -> list:
    """Extract ASCII and UTF-16LE strings from binary data."""
    # ASCII
    ascii_strs = [
        m.group().decode("utf-8", errors="replace")
        for m in re.finditer(
            rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}", data
        )
    ]
    # UTF-16LE
    unicode_strs = []
    for m in re.finditer(
        rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}", data
    ):
        try:
            decoded = m.group().decode("utf-16-le", errors="ignore")
            if len(decoded) >= min_len:
                unicode_strs.append(decoded)
        except Exception:
            pass
    return ascii_strs + unicode_strs


def defang(indicator: str) -> str:
    """Defang a URL / domain / IP for safe handling."""
    result = indicator
    result = result.replace("http://", "hxxp://")
    result = result.replace("https://", "hxxps://")
    result = re.sub(r"\.(\w{2,})", r"[.]\1", result, count=0)
    return result


def is_private_ip(ip: str) -> bool:
    for pattern, _ in PRIVATE_RANGES:
        if re.match(pattern, ip):
            return True
    return False


def is_valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def detect_file_type_magic(filepath: str) -> str:
    """Detect file type from magic bytes."""
    with open(filepath, "rb") as f:
        header = f.read(16)
    for sig, ftype in MAGIC_SIGS.items():
        if header[:len(sig)] == sig:
            return ftype
    return "unknown"


def detect_file_type(filepath: str) -> str:
    """Detect file type from extension + magic bytes."""
    ext = Path(filepath).suffix.lower()
    magic = detect_file_type_magic(filepath)

    if magic == "pe":
        return "pe"
    if ext in SCRIPT_EXTENSIONS:
        return "script"
    if ext in OFFICE_EXTENSIONS or magic in ("ole", "zip"):
        # Check if ZIP is actually OOXML
        if magic == "zip" and ext in OFFICE_EXTENSIONS:
            return "office"
        if magic == "ole":
            return "office"
        # Might be a regular ZIP
        if ext in OFFICE_EXTENSIONS:
            return "office"
    if magic == "elf":
        return "elf"

    # Content-based script detection
    try:
        with open(filepath, "rb") as f:
            start = f.read(4096)
        text = start.decode("utf-8", errors="replace")
        # Shebang
        if text.startswith("#!"):
            return "script"
        # PowerShell / VBS / JS markers
        ps_markers = ["param(", "function ", "$", "Write-Host", "Invoke-",
                       "New-Object", "Get-"]
        vbs_markers = ["Dim ", "Sub ", "Function ", "CreateObject",
                        "WScript."]
        if any(m in text for m in ps_markers):
            return "script"
        if any(m in text for m in vbs_markers):
            return "script"
    except Exception:
        pass

    return "unknown"


def run_cmd(cmd: list, timeout: int = 30) -> str:
    """Run a command and return stdout, silently handling errors."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except Exception:
        return ""


def detect_script_type(filepath: str, content: str) -> str:
    """Detect specific script type."""
    ext = Path(filepath).suffix.lower()
    ext_map = {
        ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
        ".vbs": "vbscript",   ".vbe": "vbscript",
        ".js": "javascript",  ".jse": "javascript",
        ".wsc": "javascript", ".wsf": "javascript",
        ".bat": "batch",      ".cmd": "batch",
        ".hta": "javascript",
    }
    if ext in ext_map:
        return ext_map[ext]

    # Content-based detection
    lower = content.lower()
    if "param(" in lower or "$" in content or "invoke-" in lower:
        return "powershell"
    if "createobject" in lower or "dim " in lower or "wscript" in lower:
        return "vbscript"
    if "var " in lower or "function(" in lower or "activexobject" in lower:
        return "javascript"
    if "@echo" in lower or "set " in lower:
        return "batch"
    return "unknown"
