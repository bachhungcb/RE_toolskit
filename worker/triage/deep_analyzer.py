"""
triage.deep_analyzer — Phase 3 deep analysis + ELF/unknown/YARA mixin.
"""

import re
from pathlib import Path

from triage.utils import calc_entropy, run_cmd

HAS_PEFILE = False
try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    pass

HAS_CAPSTONE = False
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    HAS_CAPSTONE = True
except ImportError:
    pass

HAS_YARA = False
try:
    import yara
    HAS_YARA = True
except ImportError:
    pass

# Compiled rules are cached per path: the web worker compiles them once before
# forking, so each job reuses them instead of recompiling every file.
_YARA_CACHE = {}


def load_yara_rules(path):
    """Return [(file_name, compiled_rules)] for a rule file or a directory
    (searched recursively). Unreadable paths and broken rule files are
    reported and skipped instead of crashing the analysis."""
    if not HAS_YARA or not path:
        return []
    if path in _YARA_CACHE:
        return _YARA_CACHE[path]

    compiled = []
    try:
        root = Path(path)
        if root.is_dir():
            files = sorted(p for p in root.rglob("*")
                           if p.is_file() and p.suffix.lower() in (".yar", ".yara"))
        elif root.is_file():
            files = [root]
        else:
            print(f"  [!] YARA rules path not found: {path}")
            files = []
    except OSError as e:
        print(f"  [!] Cannot read YARA rules path {path}: {e}")
        files = []

    for rf in files:
        try:
            compiled.append((rf.name, yara.compile(filepath=str(rf))))
        except (yara.Error, OSError) as e:
            print(f"  [!] Skipping YARA file {rf.name}: {e}")

    _YARA_CACHE[path] = compiled
    return compiled


class DeepAnalyzerMixin:
    """Phase 3 deep analysis methods mixed into MalwareTriage."""

    # ── ELF analysis ──

    def _analyze_elf(self):
        """Basic ELF analysis."""
        print(f"\n  ELF binary detected — basic analysis")
        readelf_out = run_cmd(["readelf", "-h", self.sample_path])
        if readelf_out:
            print(f"\n  ELF Header:")
            for line in readelf_out.split("\n")[:15]:
                print(f"    {line.strip()}")

        nm_out = run_cmd(["nm", "-D", self.sample_path])
        if nm_out:
            suspicious_syms = []
            for sym in ["system", "exec", "popen", "dlopen", "ptrace",
                         "socket", "connect", "bind", "fork"]:
                if sym in nm_out:
                    suspicious_syms.append(sym)
            if suspicious_syms:
                print(f"\n  ⚠ Suspicious symbols: {', '.join(suspicious_syms)}")
                self._add_suspicion(1, f"ELF suspicious symbols: {', '.join(suspicious_syms)}")

    # ── Unknown file type analysis ──

    def _analyze_unknown(self):
        """Analysis for unknown file types."""
        print(f"\n  Unknown file type — generic analysis")

        print(f"\n  First 64 bytes:")
        for i in range(0, min(64, len(self.raw_data)), 16):
            hex_part = " ".join(f"{b:02x}" for b in self.raw_data[i:i+16])
            ascii_part = "".join(
                chr(b) if 32 <= b < 127 else "."
                for b in self.raw_data[i:i+16]
            )
            print(f"    {i:08x}  {hex_part:<48}  {ascii_part}")

        print(f"\n  Scanning for embedded files...")
        embed_sigs = {
            b"MZ": "PE executable", b"PK\x03\x04": "ZIP archive",
            b"\x7fELF": "ELF binary", b"\x89PNG": "PNG image",
            b"\xff\xd8\xff": "JPEG image", b"%PDF": "PDF document",
            b"Rar!": "RAR archive",
        }
        found_embedded = []
        for offset in range(1, min(len(self.raw_data) - 4, 1048576)):
            for sig, desc in embed_sigs.items():
                if self.raw_data[offset:offset+len(sig)] == sig:
                    found_embedded.append((offset, desc))
                    if len(found_embedded) > 20:
                        break
            if len(found_embedded) > 20:
                break

        if found_embedded:
            print(f"  ⚠ Embedded files found:")
            for off, desc in found_embedded[:10]:
                print(f"    • {desc} at offset 0x{off:08x}")
            self._add_suspicion(1, f"{len(found_embedded)} embedded file(s) detected")

    # ── YARA scanning ──

    def _scan_yara(self):
        """Scan with YARA rules if available."""
        if not HAS_YARA or not self.yara_rules_path:
            return

        print(f"\n  {'─'*50}")
        print(f"  YARA SCAN")
        print(f"  {'─'*50}")

        compiled = load_yara_rules(self.yara_rules_path)
        if not compiled:
            print(f"  [!] No usable YARA rules at {self.yara_rules_path} — skipping")
            return
        print(f"  Rule files: {len(compiled)}")

        for name, rules in compiled:
            try:
                matches = rules.match(self.sample_path, timeout=60)
                for match in matches:
                    self.yara_matches.append({
                        "rule": match.rule,
                        "source": name,
                        "tags": list(match.tags),
                        "meta": dict(match.meta) if match.meta else {},
                    })
                    print(f"  🔴 MATCH: {match.rule} ({name})")
                    if match.tags:
                        print(f"       Tags: {', '.join(match.tags)}")
            except yara.Error as e:
                print(f"  [!] YARA error ({name}): {e}")

        if self.yara_matches:
            self._add_suspicion(3, f"{len(self.yara_matches)} YARA rule(s) matched")
            self.findings.append(f"YARA: {', '.join(m['rule'] for m in self.yara_matches[:3])}")
        else:
            print(f"  ✓ No YARA matches")

    # ── Phase 3 entry point ──

    def phase3_deep(self):
        """Deep analysis — disassembly hints, config patterns, etc."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 3: DEEP ANALYSIS")
        print(f"{'─'*60}")

        # String-based behavioral indicators (all file types)
        self._analyze_behavioral_strings()

        # PE-specific deep analysis
        if self.file_type == "pe" and self.pe_info:
            self._pe_deep_analysis()

        # Behavior rules (PMA ch. 11): downloaders, reverse shells, credential
        # stealers, persistence, privilege escalation, hooking.
        self._detect_behaviors()

    def _analyze_behavioral_strings(self):
        """Look for behavioral indicators in extracted strings."""
        indicators = {
            "C2 / Network": [
                r"https?://[\S]+",
                r"(?:GET|POST|PUT|DELETE)\s+/[\S]*\s+HTTP",
                r"User-Agent:\s*\S+",
                r"Content-Type:\s*\S+",
            ],
            "Persistence markers": [
                r"AppInit_DLLs",
                r"Winlogon\\Notify",
                r"GinaDLL",
                r"ServiceDll",
                r"svchost(?:\.exe)?\s+-k\s+\w+",
                r"CurrentVersion\\Run",
                r"CurrentVersion\\RunOnce",
                r"\\Services\\",
                r"schtasks\s+/create",
                r"HKLM\\SOFTWARE",
                r"HKCU\\SOFTWARE",
            ],
            "Anti-analysis": [
                r"IsDebuggerPresent",
                r"SbieDll",           # Sandboxie
                r"vmware",
                r"VBoxService",
                r"wireshark",
                r"procmon",
                r"ollydbg",
                r"x64dbg",
                r"ImmunityDebugger",
            ],
            "Crypto / Ransom": [
                r"-----BEGIN (?:RSA |EC )?(?:PUBLIC |PRIVATE )?KEY-----",
                r"bitcoin",
                r"\.onion\b",
                r"AES|Rijndael",
                r"CryptEncrypt|CryptDecrypt",
            ],
            "Credential theft": [
                r"password",
                r"credential",
                r"\\Login Data",
                r"\\cookies\.sqlite",
                r"vaultcli\.dll",
                r"samsrv\.dll",
                r"msgina\.dll",
                r"lsass\.exe",
                r"SeDebugPrivilege",
            ],
        }

        combined = "\n".join(self.raw_strings)
        found_any = False

        for category, patterns in indicators.items():
            matches = []
            for pat in patterns:
                for m in re.finditer(pat, combined, re.IGNORECASE):
                    text = m.group()[:100]
                    if text not in matches:
                        matches.append(text)
            if matches:
                if not found_any:
                    print(f"\n  Behavioral Indicators:")
                    found_any = True
                print(f"\n    [{category}]")
                for text in matches[:5]:
                    print(f"      • {text}")
                if len(matches) > 5:
                    print(f"      ... +{len(matches)-5} more")

    def _pe_deep_analysis(self):
        """PE-specific deep analysis — entry point disassembly, overlay."""
        # Check for overlay data
        if HAS_PEFILE:
            try:
                pe = pefile.PE(self.sample_path)
                overlay_offset = pe.get_overlay_data_start_offset()
                if overlay_offset and overlay_offset < len(self.raw_data):
                    overlay_size = len(self.raw_data) - overlay_offset
                    overlay_data = self.raw_data[overlay_offset:]
                    overlay_entropy = calc_entropy(overlay_data)
                    print(f"\n  Overlay data: {overlay_size:,} bytes at offset 0x{overlay_offset:x}")
                    print(f"  Overlay entropy: {overlay_entropy:.3f}")
                    if overlay_entropy > 7.0:
                        self._add_suspicion(2, f"High-entropy overlay ({overlay_size:,} bytes) — embedded payload likely")
                        self.findings.append(f"Encrypted/compressed overlay: {overlay_size:,} bytes")

                    # Check for embedded PE in overlay
                    if b"MZ" in overlay_data[:4] or b"MZ" in overlay_data:
                        mz_off = overlay_data.find(b"MZ")
                        print(f"  ⚠ Embedded PE in overlay at +0x{mz_off:x}")
                        self._add_suspicion(2, "Embedded PE executable in overlay")
                pe.close()
            except Exception:
                pass

        # Entry point disassembly (if capstone available)
        if HAS_CAPSTONE and HAS_PEFILE:
            try:
                pe = pefile.PE(self.sample_path)
                ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                is_64 = pe.FILE_HEADER.Machine == 0x8664
                ep_data = pe.get_data(ep, 64)

                mode = CS_MODE_64 if is_64 else CS_MODE_32
                md = Cs(CS_ARCH_X86, mode)
                md.detail = False

                print(f"\n  Entry Point Disassembly (RVA 0x{ep:x}):")
                for insn in md.disasm(ep_data, pe.OPTIONAL_HEADER.ImageBase + ep):
                    print(f"    0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
                pe.close()
            except Exception:
                pass
