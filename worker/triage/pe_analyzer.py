"""
triage.pe_analyzer — PE (Portable Executable) analysis mixin.
"""

import re
import struct

from triage.constants import (
    SUSPICIOUS_APIS, KNOWN_PACKERS, MITRE_MAP,
    TRUSTED_PUBLISHERS, WINDOWS_SYSTEM_DLLS,
)
from triage.utils import calc_entropy, run_cmd
from triage.signature import verify_pe_signature

# Optional imports
HAS_PEFILE = False
try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    pass


class PEAnalyzerMixin:
    """PE-specific static analysis methods."""

    def _analyze_pe(self):
        """PE-specific analysis."""
        if not HAS_PEFILE:
            print("\n  [!] pefile not installed — falling back to manual PE analysis")
            self._analyze_pe_manual()
            return

        try:
            pe = pefile.PE(self.sample_path)
        except pefile.PEFormatError as e:
            print(f"\n  [!] Invalid PE format: {e}")
            self._add_suspicion(1, "Invalid or corrupted PE header")
            return

        # Basic PE info
        is_64 = pe.FILE_HEADER.Machine == 0x8664
        is_dll = pe.FILE_HEADER.Characteristics & 0x2000
        type_str = f"{'PE32+' if is_64 else 'PE32'} {'DLL' if is_dll else 'EXE'}"

        self.pe_info = {
            "type_str": type_str,
            "is_64bit": is_64,
            "is_dll": bool(is_dll),
            "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "num_sections": pe.FILE_HEADER.NumberOfSections,
            "compile_time": "N/A",
            "subsystem": "N/A",
        }

        # Compile time
        try:
            import datetime
            ts = pe.FILE_HEADER.TimeDateStamp
            ct = datetime.datetime.utcfromtimestamp(ts)
            self.pe_info["compile_time"] = f"{ct} UTC (0x{ts:08x})"
            # Future compile time is suspicious
            if ct.year > 2030 or ct.year < 2000:
                self._add_suspicion(1, f"Unusual compile timestamp: {ct.year}")
        except Exception:
            pass

        # Subsystem
        try:
            subsys_map = {1: "Native", 2: "Windows GUI", 3: "Windows Console",
                          5: "OS/2", 7: "POSIX", 9: "WinCE"}
            ss = pe.OPTIONAL_HEADER.Subsystem
            self.pe_info["subsystem"] = subsys_map.get(ss, f"Unknown ({ss})")
        except Exception:
            pass

        print(f"\n  Type        : {type_str}")
        print(f"  Image Base  : {self.pe_info['image_base']}")
        print(f"  Entry Point : {self.pe_info['entry_point']}")
        print(f"  Compile Time: {self.pe_info['compile_time']}")
        print(f"  Subsystem   : {self.pe_info['subsystem']}")
        print(f"  Sections    : {pe.FILE_HEADER.NumberOfSections}")

        # ── Section analysis ──
        self.pe_info["sections"] = []
        self.pe_info["packers_detected"] = []
        high_entropy_sections = 0

        print(f"\n  {'Name':<10} {'VSize':>10} {'RSize':>10} {'Entropy':>10} {'Flags'}")
        print(f"  {'─'*55}")

        for section in pe.sections:
            try:
                name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
            except Exception:
                name = "?"
            raw_size = section.SizeOfRawData
            virt_size = section.Misc_VirtualSize
            sec_entropy = section.get_entropy()
            chars = hex(section.Characteristics)

            self.pe_info["sections"].append({
                "name": name,
                "virtual_size": virt_size,
                "raw_size": raw_size,
                "entropy": round(sec_entropy, 3),
                "characteristics": chars,
            })

            marker = " ⚠" if sec_entropy > 7.2 else ""
            print(f"  {name:<10} {virt_size:>10,} {raw_size:>10,} {sec_entropy:>10.3f} {chars}{marker}")

            if sec_entropy > 7.2:
                high_entropy_sections += 1

            # Packer detection
            for packer, signatures in KNOWN_PACKERS.items():
                if any(sig in name for sig in signatures):
                    if packer not in self.pe_info["packers_detected"]:
                        self.pe_info["packers_detected"].append(packer)

        if high_entropy_sections > 0:
            self._add_suspicion(2, f"{high_entropy_sections} section(s) with high entropy (>7.2) — packed/encrypted")
            self.findings.append(f"Packed/encrypted sections: {high_entropy_sections}")

        if self.pe_info["packers_detected"]:
            packers = ", ".join(self.pe_info["packers_detected"])
            print(f"\n  🔴 PACKER DETECTED: {packers}")
            self._add_suspicion(2, f"Packer detected: {packers}")
            self.findings.append(f"Packer: {packers}")
            self.mitre_techniques.append({
                "technique_id": "T1027.002",
                "technique_name": "Software Packing",
                "evidence": f"Packer: {packers}",
            })

        # ── Import analysis ──
        is_sys_dll = self._is_system_dll()
        self.pe_info["suspicious_apis"] = {}

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            all_imports = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                try:
                    dll_name = entry.dll.decode("utf-8", errors="replace")
                except Exception:
                    dll_name = "?"
                for imp in entry.imports:
                    if imp.name:
                        try:
                            func_name = imp.name.decode("utf-8", errors="replace")
                        except Exception:
                            func_name = "?"
                        all_imports.append((dll_name, func_name))
                    elif imp.ordinal is not None:
                        # ws2_32 / wsock32 / oleaut32 are often imported by
                        # ordinal: socket, connect, bind ... must still count.
                        func_name = _ordinal_name(dll_name, imp.ordinal)
                        if func_name:
                            all_imports.append((dll_name, func_name))
            # Store for report export
            self.pe_info["all_imports"] = all_imports

            print(f"\n  Imports: {len(all_imports)} functions from "
                  f"{len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs")

            # Check for suspicious APIs
            for category, api_list in SUSPICIOUS_APIS.items():
                found = []
                for dll, func in all_imports:
                    if func in api_list and func not in found:
                        found.append(func)
                if found:
                    # If it's a system DLL, don't flag its own expected APIs
                    if is_sys_dll and category in ("Memory Manipulation", "DLL Injection / Loading",
                                                    "Process / Thread Manipulation"):
                        continue
                    self.pe_info["suspicious_apis"][category] = found

            if self.pe_info["suspicious_apis"]:
                print(f"\n  🔴 SUSPICIOUS API IMPORTS:")
                for cat, funcs in self.pe_info["suspicious_apis"].items():
                    print(f"    [{cat}]: {', '.join(funcs[:5])}")
                    if cat in MITRE_MAP:
                        tid, tname = MITRE_MAP[cat]
                        self.mitre_techniques.append({
                            "technique_id": tid,
                            "technique_name": tname,
                            "evidence": f"Import: {', '.join(funcs[:3])}",
                        })
                n_cats = len(self.pe_info["suspicious_apis"])
                if n_cats >= 4:
                    self._add_suspicion(3, f"Suspicious APIs in {n_cats} categories")
                elif n_cats >= 2:
                    self._add_suspicion(2, f"Suspicious APIs in {n_cats} categories")
                else:
                    self._add_suspicion(1, "Suspicious API imports detected")
        else:
            print(f"\n  ⚠ No import table — packed or manually loaded?")
            if not self.pe_info["packers_detected"]:
                self._add_suspicion(2, "No import table — likely packed or obfuscated")

        # ── Export analysis (DLLs) ──
        self.pe_info["exports"] = []
        self.pe_info["forwarded_exports"] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    try:
                        self.pe_info["exports"].append(exp.name.decode("utf-8", errors="replace"))
                    except Exception:
                        pass
                if exp.forwarder:
                    # Proxy DLLs (load-order hijacking) forward exports to the real DLL.
                    try:
                        self.pe_info["forwarded_exports"].append(exp.forwarder.decode("utf-8", errors="replace"))
                    except Exception:
                        pass
            if self.pe_info["forwarded_exports"]:
                print(f"\n  Forwarded exports: {len(self.pe_info['forwarded_exports'])} "
                      f"(e.g. {', '.join(self.pe_info['forwarded_exports'][:3])})")
            if self.pe_info["exports"]:
                print(f"\n  Exports: {len(self.pe_info['exports'])}")
                for exp in self.pe_info["exports"][:10]:
                    print(f"    • {exp}")

        # ── Entry point patch (trojanized binary, PMA ch. 11) ──
        self.pe_info["ep_patch"] = _entry_point_patch(pe)
        if self.pe_info["ep_patch"].get("other_section"):
            ep = self.pe_info["ep_patch"]
            print(f"\n  ⚠ Entry point {ep['kind']} to RVA {ep['target']} in section "
                  f"{ep['target_section']!r} (EP section {ep['ep_section']!r})"
                  + (" — target starts with PUSHA/PUSHFD" if ep.get("pusha") else ""))

        # ── Resource analysis ──
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            resources = self._enumerate_resources(pe.DIRECTORY_ENTRY_RESOURCE)
            if resources:
                large = [r for r in resources if r["size"] > 100000]
                if large:
                    print(f"\n  ⚠ Large resources:")
                    for r in large[:5]:
                        print(f"    {r['type']} — {r['size']:,} bytes (entropy: {r['entropy']:.2f})")
                    high_ent = [r for r in large if r["entropy"] > 7.0]
                    if high_ent:
                        self._add_suspicion(1, f"{len(high_ent)} large high-entropy resource(s) — embedded payload?")

        # ── TLS callbacks (anti-debug) ──
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            if tls.AddressOfCallBacks:
                print(f"\n  ⚠ TLS callbacks present (potential anti-debug)")
                self._add_suspicion(1, "TLS callbacks (potential anti-debug/anti-analysis)")
                self.mitre_techniques.append({
                    "technique_id": "T1106",
                    "technique_name": "Native API",
                    "evidence": "TLS callback present",
                })

        # ── Digital signature ──
        self.signature_info = verify_pe_signature(self.sample_path)
        if self.signature_info["signer"]:
            signer = self.signature_info["signer"]
            is_trusted = signer.lower() in TRUSTED_PUBLISHERS
            self.pe_info["signed"] = True
            self.pe_info["signer"] = signer
            self.pe_info["trusted_signer"] = is_trusted

            valid_str = "✓ VALID" if self.signature_info["valid"] else "⚠ UNVERIFIED"
            trusted_str = " (TRUSTED)" if is_trusted else ""
            print(f"\n  Signature : {valid_str} — {signer}{trusted_str}")
            print(f"  Method    : {self.signature_info['method']}")

            if is_trusted and self.signature_info["valid"]:
                self._reduce_suspicion(3, f"Trusted signed binary: {signer}")
            elif is_trusted:
                self._reduce_suspicion(2, f"Trusted publisher (sig not fully verified): {signer}")
            elif self.signature_info["valid"]:
                self._reduce_suspicion(1, f"Valid signature: {signer}")
        else:
            self.pe_info["signed"] = False
            print(f"\n  Signature : No digital signature found")

        # ── System DLL detection ──
        if is_sys_dll:
            print(f"\n  ℹ Recognized as Windows system DLL — adjusting scoring")
            self._reduce_suspicion(2, f"Known Windows system DLL: {self.filename}")

        pe.close()

    def _analyze_pe_manual(self):
        """Fallback manual PE parsing when pefile is not available."""
        data = self.raw_data
        if data[:2] != b"MZ":
            return

        try:
            pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe_offset:pe_offset+4] != b"PE\x00\x00":
                return

            machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
            num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
            timestamp = struct.unpack_from("<I", data, pe_offset + 8)[0]
            characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]

            is_64 = machine == 0x8664
            is_dll = characteristics & 0x2000

            self.pe_info = {
                "type_str": f"{'PE32+' if is_64 else 'PE32'} {'DLL' if is_dll else 'EXE'}",
                "is_64bit": is_64,
                "is_dll": bool(is_dll),
                "num_sections": num_sections,
                "compile_time": f"0x{timestamp:08x}",
            }

            print(f"\n  Manual PE parse:")
            print(f"    Type     : {self.pe_info['type_str']}")
            print(f"    Machine  : 0x{machine:04x}")
            print(f"    Sections : {num_sections}")
            print(f"    Timestamp: 0x{timestamp:08x}")
            print(f"    Flags    : 0x{characteristics:04x}")

        except Exception as e:
            print(f"\n  Manual PE parse failed: {e}")

    def _enumerate_resources(self, resource_dir, level=0):
        """Recursively enumerate PE resources."""
        resources = []
        for entry in resource_dir.entries:
            if hasattr(entry, "directory"):
                resources.extend(self._enumerate_resources(entry.directory, level + 1))
            elif hasattr(entry, "data"):
                rva = entry.data.struct.OffsetToData
                size = entry.data.struct.Size
                try:
                    res_data = self.raw_data[rva:rva + min(size, 1048576)]
                    entropy = calc_entropy(res_data) if res_data else 0
                except Exception:
                    entropy = 0
                resources.append({
                    "type": getattr(entry, "id", "?"),
                    "size": size,
                    "entropy": entropy,
                })
        return resources


def _ordinal_name(dll_name, ordinal):
    """Name of an import by ordinal for the DLLs pefile knows (ws2_32, wsock32, oleaut32)."""
    try:
        from pefile import ordlookup
        name = ordlookup.ordLookup(dll_name.lower().encode(), ordinal, make_name=False)
        if name:
            return name.decode("utf-8", errors="replace") if isinstance(name, bytes) else str(name)
    except Exception:
        pass
    return None


def _section_of(pe, rva):
    for sec in pe.sections:
        start = sec.VirtualAddress
        size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if start <= rva < start + size:
            return sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
    return None


def _entry_point_patch(pe):
    """Detect an entry point that immediately jumps to code in another section.

    PMA Table 11-1 / Listing 11-5: a trojanized DLL's DllEntryPoint becomes
    `jmp DllEntryPoint_0`; the added code starts with PUSHA, loads the
    malicious DLL, POPA, replays the original prologue and jumps back.
    """
    out = {"kind": None, "target": None, "ep_section": None, "target_section": None,
           "other_section": False, "pusha": False}
    try:
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if not ep:
            return out
        base = pe.OPTIONAL_HEADER.ImageBase
        code = pe.get_data(ep, 16)
        target = None
        if code[:1] == b"\xe9" and len(code) >= 5:
            target, out["kind"] = (ep + 5 + struct.unpack_from("<i", code, 1)[0]) & 0xFFFFFFFF, "jmp rel32"
        elif code[:1] == b"\xeb" and len(code) >= 2:
            target, out["kind"] = ep + 2 + struct.unpack_from("<b", code, 1)[0], "jmp rel8"
        elif code[:1] == b"\x68" and code[5:6] == b"\xc3":
            target, out["kind"] = struct.unpack_from("<I", code, 1)[0] - base, "push/ret"
        elif code[:2] == b"\xff\x25" and pe.FILE_HEADER.Machine != 0x8664:
            return out  # jmp [IAT]: import thunk, not a patch
        if target is None or target <= 0:
            return out
        out["target"] = hex(target)
        out["ep_section"] = _section_of(pe, ep)
        out["target_section"] = _section_of(pe, target)
        out["other_section"] = bool(out["target_section"]) and out["target_section"] != out["ep_section"]
        tcode = pe.get_data(target, 2)
        out["pusha"] = tcode[:1] == b"\x60" or tcode[:2] == b"\x9c\x60"
    except Exception:
        pass
    return out
