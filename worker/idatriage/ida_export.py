# IDAPython script run INSIDE IDA in batch mode:
#
#   idat -A -L<log> -o<db> -S"ida_export.py <out.json> <config.json>" <sample>
#
# Purely static: it reads the database IDA builds from the file. It never
# starts a debugger, never uses Appcall and never writes code out of the
# database. Works with IDA 9.x (idat) and 8.x (idat64).
#
# Output: one JSON file (see the RE Toolkit worker idatriage/report.py).

import collections
import json
import re
import sys
import time
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_ua
import idautils
import idc

try:
    import ida_ida
except ImportError:  # very old IDA
    ida_ida = None

T0 = time.time()
ERRORS = []


def hx(ea):
    return "0x%X" % ea


def fname(ea):
    f = ida_funcs.get_func(ea)
    if not f:
        return None
    return ida_funcs.get_func_name(f.start_ea)


def safe(fn, default=None):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        ERRORS.append("%s: %s" % (getattr(fn, "__name__", "call"), e))
        return default


# ── metadata ─────────────────────────────────────────────────────────────

def meta():
    m = {"ida_version": ida_kernwin.get_kernel_version()}
    if ida_ida and hasattr(ida_ida, "inf_get_procname"):  # IDA >= 7.6 / 9
        m["processor"] = ida_ida.inf_get_procname()
        m["bits"] = 64 if ida_ida.inf_is_64bit() else (32 if ida_ida.inf_is_32bit_exactly() else 16)
    else:
        inf = idaapi_inf()
        m["processor"] = inf.procname
        m["bits"] = 64 if inf.is_64bit() else 32
    m["file_format"] = ida_loader.get_file_type_name()
    m["imagebase"] = hx(ida_nalt.get_imagebase())
    m["input_md5"] = (ida_nalt.retrieve_input_file_md5() or b"").hex()
    return m


def idaapi_inf():
    import idaapi
    return idaapi.get_inf_structure()


def segments():
    out = []
    for s in idautils.Segments():
        seg = ida_segment.getseg(s)
        if not seg:
            continue
        p = seg.perm
        perm = ("r" if p & ida_segment.SEGPERM_READ else "-") + ("w" if p & ida_segment.SEGPERM_WRITE else "-") + \
               ("x" if p & ida_segment.SEGPERM_EXEC else "-")
        out.append({"name": ida_segment.get_segm_name(seg), "start": hx(seg.start_ea), "end": hx(seg.end_ea),
                    "size": seg.end_ea - seg.start_ea, "perm": perm if p else "?",
                    "class": ida_segment.get_segm_class(seg)})
    return out


def entries():
    out = []
    for idx, ordinal, ea, name in idautils.Entries():
        out.append({"ordinal": ordinal, "ea": hx(ea), "name": name or ""})
    return out


# ── imports and API usage ────────────────────────────────────────────────

def index_categories(cfg):
    idx = {}
    for cat, info in cfg["categories"].items():
        for api in info["apis"]:
            idx.setdefault(api.lower(), cat)
    return idx


DECOR = re.compile(r"^(?:__imp__?|_imp_|j_|__)?_*(.*?)(?:@\d+)?$")


def lookup(name, idx):
    m = DECOR.match(name or "")
    base = m.group(1) if m else (name or "")
    low = base.lower()
    if low in idx:
        return base, idx[low]
    if low[-1:] in ("a", "w") and low[:-1] in idx:
        return base, idx[low[:-1]]
    return base, None


def callers_of(ea, depth=0):
    """(function name, referencing ea) for code/data refs to ea; follows
    import thunks (jmp ds:__imp_X) one level so callers of the thunk count."""
    out = []
    for x in idautils.XrefsTo(ea, 0):
        f = ida_funcs.get_func(x.frm)
        if f is None:
            continue
        if depth == 0 and (f.flags & ida_funcs.FUNC_THUNK):
            out.extend(callers_of(f.start_ea, 1))
            continue
        out.append((ida_funcs.get_func_name(f.start_ea), x.frm))
    return out


def imports():
    out = []
    for i in range(ida_nalt.get_import_module_qty()):
        mod = ida_nalt.get_import_module_name(i) or ""

        def cb(ea, name, ordinal, mod=mod):
            out.append({"module": mod, "name": name or ("ord_%d" % ordinal), "ea": ea})
            return True

        ida_nalt.enum_import_names(i, cb)
    return out


# ── strings ──────────────────────────────────────────────────────────────

def strings(cfg):
    s = idautils.Strings(default_setup=False)
    types = [ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16]
    s.setup(strtypes=types, minlen=int(cfg.get("min_str_len", 5)), ignore_instructions=True)
    out = []
    total = 0
    for it in s:
        total += 1
        try:
            val = str(it)
        except Exception:  # noqa: BLE001
            continue
        refs = []
        for x in idautils.XrefsTo(it.ea, 0):
            n = fname(x.frm)
            refs.append(n or hx(x.frm))
        out.append({"ea": it.ea, "value": val[:600], "len": it.length,
                    "type": "utf16" if it.strtype == ida_nalt.STRTYPE_C_16 else "ascii",
                    "xrefs": sorted(set(refs))[:12], "xref_count": len(refs)})
    return out, total


# ── per-function scan ────────────────────────────────────────────────────

def scan_functions(cfg, api_idx, str_by_ea, peb_res):
    special = cfg["special_insns"]
    funcs = {}
    for start in idautils.Functions():
        f = ida_funcs.get_func(start)
        if f is None:
            continue
        name = ida_funcs.get_func_name(start)
        info = {
            "ea": start, "name": name, "size": f.end_ea - f.start_ea,
            "lib": bool(f.flags & ida_funcs.FUNC_LIB), "thunk": bool(f.flags & ida_funcs.FUNC_THUNK),
            "callers": 0, "callees": set(), "apis": set(), "categories": collections.Counter(),
            "strings": [], "xor": 0, "special": collections.Counter(), "peb": 0, "insns": 0,
            "hook_patch": 0,
        }
        info["callers"] = sum(1 for _ in idautils.CodeRefsTo(start, 0))
        if info["lib"] or info["thunk"]:
            funcs[start] = info
            continue
        for head in idautils.FuncItems(start):
            info["insns"] += 1
            mnem = (idc.print_insn_mnem(head) or "").lower()
            if mnem == "xor":
                a, b = idc.print_operand(head, 0), idc.print_operand(head, 1)
                if a and b and a != b:
                    info["xor"] += 1
            elif mnem in special:
                info["special"][mnem] += 1
            elif mnem == "mov" and is_hook_patch(head):
                info["hook_patch"] += 1
            elif mnem == "int" and idc.get_operand_value(head, 0) in (0x2D, 3):
                info["special"]["int3"] += 1
            if peb_res and mnem in ("mov", "lea", "cmp", "movzx"):
                ops = (idc.print_operand(head, 0) or "") + " " + (idc.print_operand(head, 1) or "")
                if any(r.search(ops) for r in peb_res):
                    info["peb"] += 1
            for x in idautils.XrefsFrom(head, 0):
                to = x.to
                if x.iscode:
                    tf = ida_funcs.get_func(to)
                    if tf is not None and tf.start_ea == to and to != start:
                        info["callees"].add(to)
                    nm = ida_name.get_name(to) or ""
                    if tf is not None and (tf.flags & ida_funcs.FUNC_THUNK):
                        nm = ida_funcs.get_func_name(tf.start_ea)
                    if nm:
                        base, cat = lookup(nm, api_idx)
                        if cat:
                            info["apis"].add(base)
                            info["categories"][cat] += 1
                else:
                    if to in str_by_ea:
                        info["strings"].append(to)
                    nm = ida_name.get_name(to) or ""
                    if nm:  # call [__imp_X] / mov reg, __imp_X
                        base, cat = lookup(nm, api_idx)
                        if cat:
                            info["apis"].add(base)
                            info["categories"][cat] += 1
        funcs[start] = info
    return funcs


# Immediates written to memory when overwriting an API prologue (PMA ch. 11
# inline hooking): E9 = jmp rel32, FF 25 = jmp [rip+0] (x64), 48 B8 = mov rax, imm64.
HOOK_IMMS = (0xE9, 0x25FF, 0xB848)
MEM_OPS = (idc.o_mem, idc.o_phrase, idc.o_displ)


def is_hook_patch(head):
    """mov byte/word ptr [mem], 0E9h | 25FFh | 0B848h."""
    if idc.get_operand_type(head, 1) != idc.o_imm or idc.get_operand_type(head, 0) not in MEM_OPS:
        return False
    return (idc.get_operand_value(head, 1) & 0xFFFFFFFF) in HOOK_IMMS


def score_function(info, cfg, str_flags):
    if info["lib"] or info["thunk"]:
        return 0, []
    cats = cfg["categories"]
    score = 0
    why = []
    for cat in info["categories"]:
        w = cats.get(cat, {}).get("weight", 1)
        score += 1 + w
    if info["categories"]:
        why.append("APIs: " + ", ".join(sorted(info["apis"])[:8]))
    ioc_refs = [s for s in info["strings"] if str_flags.get(s)]
    if ioc_refs:
        score += 2 * min(len(ioc_refs), 5)
        why.append("%d IOC-like string(s)" % len(ioc_refs))
    if info["xor"] >= 3:
        score += 2
        why.append("%d XOR with distinct operands (possible encoding loop)" % info["xor"])
    if info["special"]:
        score += 3
        why.append("instructions: " + ", ".join("%s×%d" % kv for kv in info["special"].items()))
    if info["peb"]:
        score += 3
        why.append("PEB access (fs:30h / gs:60h)")
    if info["hook_patch"]:
        score += 3
        why.append("writes a JMP opcode to memory (inline hook patch) x%d" % info["hook_patch"])
    return score, why


# ── decompiler ───────────────────────────────────────────────────────────

def init_hexrays():
    try:
        import ida_hexrays
        if ida_hexrays.init_hexrays_plugin():
            return ida_hexrays
    except Exception as e:  # noqa: BLE001
        ERRORS.append("hexrays: %s" % e)
    return None


def pseudocode(hr, ea, max_lines):
    if hr is not None:
        try:
            cf = hr.decompile(ea)
            if cf is not None:
                lines = str(cf).splitlines()
                return "pseudocode", "\n".join(lines[:max_lines]), len(lines) > max_lines
        except Exception as e:  # noqa: BLE001 - DecompilationFailure and friends
            ERRORS.append("decompile %s: %s" % (hx(ea), str(e)[:200]))
    # Fallback: disassembly listing.
    out = []
    for head in idautils.FuncItems(ea):
        line = ida_lines.tag_remove(idc.generate_disasm_line(head, 0) or "")
        out.append("%s  %s" % (hx(head), line))
        if len(out) >= max_lines:
            return "disasm", "\n".join(out), True
    return "disasm", "\n".join(out), False


# ── main ─────────────────────────────────────────────────────────────────

IOC_RES = [
    re.compile(r"https?://", re.I),
    re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
    re.compile(r"\b(?:HKEY_|HKLM\\|HKCU\\|SOFTWARE\\|SYSTEM\\CurrentControlSet)", re.I),
    re.compile(r"[A-Za-z]:\\|%(?:TEMP|APPDATA|LOCALAPPDATA|PROGRAMDATA|USERPROFILE|WINDIR|SYSTEMROOT)%", re.I),
    re.compile(r"\\\\\.\\pipe\\|Global\\|Local\\", re.I),
    re.compile(r"\b(?:cmd(?:\.exe)?\s+/c|powershell|rundll32|regsvr32|schtasks|vssadmin|bcdedit|wmic)\b", re.I),
    re.compile(r"(?:/etc/|/tmp/|/dev/shm/|/proc/|crontab|\.bashrc|/bin/sh)", re.I),
    re.compile(r"\b[a-z0-9-]{2,63}\.(?:com|net|org|ru|cn|top|xyz|io|info|biz|cc|tk|pw|su|onion)\b", re.I),
]


def main():
    out_path, cfg_path = idc.ARGV[1], idc.ARGV[2]
    with open(cfg_path, "r") as f:
        cfg = json.load(f)
    ida_auto.auto_wait()
    t_auto = time.time() - T0

    api_idx = index_categories(cfg)
    m = safe(meta, {})
    segs = safe(segments, [])
    ents = safe(entries, [])
    strs, str_total = safe(lambda: strings(cfg), ([], 0))
    str_by_ea = {s["ea"]: s for s in strs}
    str_flags = {s["ea"]: any(r.search(s["value"]) for r in IOC_RES) for s in strs}
    peb_res = [re.compile(p, re.I) for p in cfg.get("peb_patterns", [])]
    funcs = safe(lambda: scan_functions(cfg, api_idx, str_by_ea, peb_res), {})

    # Imports + who calls them.
    imps = safe(imports, [])
    suspicious = collections.OrderedDict()
    for imp in imps:
        refs = callers_of(imp["ea"])
        imp["refs"] = len(refs)
        imp["callers"] = sorted({n for n, _ in refs})[:12]
        base, cat = lookup(imp["name"], api_idx)
        imp["category"] = cat
        if cat:
            e = suspicious.setdefault(base, {"api": base, "category": cat, "imported": True,
                                             "module": imp["module"], "callers": []})
            e["callers"].extend({"func": n, "ea": hx(a)} for n, a in refs[:20])
        imp["ea"] = hx(imp["ea"])

    # Non-imported APIs (statically linked / resolved names) seen in calls.
    for info in funcs.values():
        for api in info["apis"]:
            if api not in suspicious:
                _, cat = lookup(api, api_idx)
                suspicious[api] = {"api": api, "category": cat, "imported": False, "module": "", "callers": []}
            if not suspicious[api]["imported"]:
                suspicious[api]["callers"].append({"func": info["name"], "ea": hx(info["ea"])})

    # API names that appear only as strings: dynamic resolution (GetProcAddress).
    imported_low = {lookup(i["name"], api_idx)[0].lower() for i in imps}
    dynamic = []
    for s in strs:
        v = s["value"].strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{3,63}$", v):
            continue
        base, cat = lookup(v, api_idx)
        if cat and base.lower() not in imported_low:
            dynamic.append({"api": base, "category": cat, "string_ea": hx(s["ea"]), "xrefs": s["xrefs"]})

    anti_strings = []
    needles = [n.lower() for n in cfg.get("anti_analysis_strings", [])]
    for s in strs:
        low = s["value"].lower()
        hit = next((n for n in needles if n in low), None)
        if hit:
            anti_strings.append({"value": s["value"][:200], "match": hit, "ea": hx(s["ea"]), "xrefs": s["xrefs"]})

    # Rank functions, pick the key ones to decompile.
    for info in funcs.values():
        info["score"], info["why"] = score_function(info, cfg, str_flags)
    user_funcs = [i for i in funcs.values() if not i["lib"] and not i["thunk"]]
    ranked = sorted(user_funcs, key=lambda i: (-i["score"], -i["size"]))
    entry_names = set(cfg.get("entry_names", []))
    entry_eas = {int(e["ea"], 16) for e in ents}
    key = []
    seen = set()
    for i in user_funcs:  # entry points / main first
        if (i["name"] in entry_names or i["ea"] in entry_eas) and i["ea"] not in seen:
            key.append((i, ["entry point / main"]))
            seen.add(i["ea"])
    for i in ranked:
        if len(key) >= int(cfg.get("decompile_top", 15)) or i["score"] <= 0:
            break
        if i["ea"] not in seen:
            key.append((i, i["why"]))
            seen.add(i["ea"])
    key = key[: int(cfg.get("decompile_top", 15)) + 4]

    hr = init_hexrays()
    max_lines = int(cfg.get("max_pseudo_lines", 200))
    key_out = []
    for i, why in key:
        kind, text, trunc = pseudocode(hr, i["ea"], max_lines)
        key_out.append({"ea": hx(i["ea"]), "name": i["name"], "score": i["score"], "reasons": why,
                        "apis": sorted(i["apis"]), "kind": kind, "code": text, "truncated": trunc,
                        "strings": [str_by_ea[s]["value"][:200] for s in sorted(set(i["strings"]))][:15]})

    anti_insns = []
    for i in user_funcs:
        if i["special"] or i["peb"]:
            anti_insns.append({"func": i["name"], "ea": hx(i["ea"]), "special": dict(i["special"]), "peb": i["peb"]})
    hook_patches = sorted(({"func": i["name"], "ea": hx(i["ea"]), "count": i["hook_patch"]}
                           for i in user_funcs if i["hook_patch"]), key=lambda d: -d["count"])[:30]
    xor_funcs = sorted(({"func": i["name"], "ea": hx(i["ea"]), "xor": i["xor"], "size": i["size"]}
                        for i in user_funcs if i["xor"] >= 3), key=lambda d: -d["xor"])[:30]

    max_funcs = int(cfg.get("max_functions", 3000))
    func_rows = [{"ea": hx(i["ea"]), "name": i["name"], "size": i["size"], "lib": i["lib"], "thunk": i["thunk"],
                  "callers": i["callers"], "callees": len(i["callees"]), "apis": sorted(i["apis"]),
                  "strings": len(set(i["strings"])), "xor": i["xor"], "score": i["score"]}
                 for i in sorted(funcs.values(), key=lambda i: (-i["score"], -i["size"]))][:max_funcs]

    # Keep referenced strings first, then the rest, up to max_strings.
    max_strings = int(cfg.get("max_strings", 5000))
    strs_sorted = sorted(strs, key=lambda s: (-(s["xref_count"] > 0), s["ea"]))[:max_strings]
    for s in strs_sorted:
        s["ea"] = hx(s["ea"])

    result = {
        "tool": "IDA Pro",
        "meta": m,
        "decompiler": hr is not None,
        "timing": {"auto_analysis_s": round(t_auto, 1), "total_s": round(time.time() - T0, 1)},
        "stats": {
            "functions": len(funcs), "library_functions": sum(1 for i in funcs.values() if i["lib"]),
            "thunks": sum(1 for i in funcs.values() if i["thunk"]), "imports": len(imps),
            "strings": len(strs), "strings_total": str_total, "segments": len(segs),
        },
        "segments": segs,
        "entry_points": ents,
        "imports": imps,
        "suspicious_apis": list(suspicious.values()),
        "dynamic_apis": dynamic,
        "anti_analysis": {"instructions": anti_insns, "strings": anti_strings},
        "xor_functions": xor_funcs,
        "hook_patches": hook_patches,
        "key_functions": key_out,
        "functions": func_rows,
        "strings": strs_sorted,
        "errors": ERRORS[:50],
    }
    with open(out_path, "w") as f:
        json.dump(result, f)


try:
    main()
    code = 0
except Exception:  # noqa: BLE001
    try:
        with open(idc.ARGV[1], "w") as f:
            json.dump({"tool": "IDA Pro", "fatal": traceback.format_exc(), "errors": ERRORS}, f)
    except Exception:  # noqa: BLE001
        pass
    code = 2
ida_pro.qexit(code)
