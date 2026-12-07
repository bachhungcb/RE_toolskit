"""Stage an artifact for the tools: unpack an archive safely, or expose a
single file under its original name (tools such as MFTECmd and RECmd look at
file names like $MFT or NTUSER.DAT)."""

import os
import re
import shutil
import tarfile
import zipfile

MAX_UNPACK = int(float(os.environ.get("ARTIFACT_MAX_UNPACK_GB", "20")) * (1 << 30))
MAX_FILES = int(os.environ.get("ARTIFACT_MAX_FILES", "500000"))
MAX_RATIO = 200  # zip-bomb guard: uncompressed / compressed per member


class UnpackError(Exception):
    pass


def _safe_rel(name):
    """Normalise an archive member name; None if it escapes the root."""
    name = name.replace("\\", "/")
    # KAPE uses drive letters as top folders ("C:/..." in some zips).
    name = re.sub(r"^([A-Za-z]):/", r"\1/", name)
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts) or name.startswith("/"):
        return None
    return os.path.join(*parts)


def _unzip(src, root, log):
    total = count = skipped = 0
    with zipfile.ZipFile(src) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            rel = _safe_rel(info.filename)
            # Symlinks in zips carry the unix mode in the high bits of external_attr.
            if rel is None or (info.external_attr >> 16) & 0o170000 == 0o120000:
                skipped += 1
                continue
            if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO and info.file_size > 100 << 20:
                raise UnpackError(f"suspicious compression ratio for {info.filename} (zip bomb?)")
            total += info.file_size
            count += 1
            if total > MAX_UNPACK or count > MAX_FILES:
                raise UnpackError(f"archive too large to unpack (limit {MAX_UNPACK >> 30} GB / {MAX_FILES} files)")
            dst = os.path.join(root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with z.open(info) as fi, open(dst, "wb") as fo:
                shutil.copyfileobj(fi, fo, 4 << 20)
    if skipped:
        log(f"  skipped {skipped} unsafe archive member(s)")
    return count, total


def _untar(src, root, log):
    total = count = 0
    with tarfile.open(src) as t:
        members = []
        for m in t:
            if not m.isfile():
                continue
            rel = _safe_rel(m.name)
            if rel is None:
                continue
            total += m.size
            count += 1
            if total > MAX_UNPACK or count > MAX_FILES:
                raise UnpackError(f"archive too large to unpack (limit {MAX_UNPACK >> 30} GB / {MAX_FILES} files)")
            m.name = rel
            members.append(m)
        t.extractall(root, members=members, filter="data")
    return count, total


def stage(sample, filename, root, log=print):
    """Fill `root` with the artifact's files. Returns a short description."""
    os.makedirs(root, exist_ok=True)
    if zipfile.is_zipfile(sample):
        n, size = _unzip(sample, root, log)
        return f"zip archive, {n} files, {size:,} bytes unpacked"
    if tarfile.is_tarfile(sample):
        n, size = _untar(sample, root, log)
        return f"tar archive, {n} files, {size:,} bytes unpacked"
    name = os.path.basename(filename.replace("\\", "/")) or "artifact.bin"
    if name in (".", ".."):
        name = "artifact.bin"
    # Symlink: no copy of a multi-GB $MFT; the sample store is read-only anyway.
    os.symlink(sample, os.path.join(root, name))
    return f"single file '{name}'"


def walk(root):
    """Yield (relative_path, absolute_path) of every regular file under root."""
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            if os.path.isfile(p):
                yield os.path.relpath(p, root).replace(os.sep, "/"), p
