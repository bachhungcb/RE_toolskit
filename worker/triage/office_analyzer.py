"""
triage.office_analyzer — Office document analysis mixin.
"""

import re
import zipfile

from triage.constants import OFFICE_SUSPICIOUS, MITRE_MAP
from triage.utils import detect_file_type_magic

# Optional imports
HAS_OLETOOLS = False
try:
    from oletools.olevba import VBA_Parser
    from oletools import oleid
    HAS_OLETOOLS = True
except ImportError:
    pass


class OfficeAnalyzerMixin:
    """Office document analysis methods."""

    def _analyze_office(self):
        """Office document analysis."""
        self.office_info["macro_detected"] = False
        self.office_info["findings"] = {}
        self.office_info["external_refs"] = []
        self.office_info["embedded_objects"] = []

        # oletools for VBA/XLM macros, then the structural checks (external
        # template/relationship targets, embedded objects) which oletools
        # does not score. Falls back to byte-level checks if oletools fails.
        if HAS_OLETOOLS:
            ok = self._analyze_office_oletools()
            if not ok:
                print("\n  [!] oletools could not parse the file — using basic analysis")
        else:
            print("\n  [!] oletools not installed — using basic analysis")
        self._analyze_office_basic()

    def _analyze_office_oletools(self):
        """Office analysis with oletools."""
        # OleID
        try:
            oid = oleid.OleID(self.sample_path)
            indicators = oid.check()
            print(f"\n  OLE Indicators:")
            for i in indicators:
                if i.value is not None and i.value != "":
                    risk = ""
                    if hasattr(i, "risk") and i.risk:
                        risk = f" [{i.risk}]"
                    print(f"    {i.name}: {i.value}{risk}")
        except Exception as e:
            print(f"  OleID error: {e}")

        # VBA Macros
        try:
            vba = VBA_Parser(self.sample_path)
        except Exception as e:
            print(f"  VBA parse error: {e}")
            return False

        try:
            has_macros = vba.detect_vba_macros()
        except Exception as e:
            print(f"  VBA detection error: {e}")
            vba.close()
            return False
        if not has_macros:
            print(f"\n  ✓ No VBA/XLM macros detected")
            vba.close()
            return True

        self.office_info["macro_detected"] = True
        print(f"\n  🔴 VBA MACROS DETECTED")
        self._add_suspicion(2, "VBA macros present in document")
        self.findings.append("VBA macros detected")

        # Extract macros
        all_code = []
        for (_, stream_path, vba_filename, vba_code) in vba.extract_macros():
            all_code.append(vba_code)
            print(f"\n    Macro: {vba_filename}")
            print(f"    Stream: {stream_path}")
            lines = vba_code.strip().split("\n")
            for line in lines[:30]:
                print(f"      {line.rstrip()}")
            if len(lines) > 30:
                print(f"      ... ({len(lines)-30} more lines)")

        # Suspicious keyword analysis
        combined = "\n".join(all_code)
        for category, keywords in OFFICE_SUSPICIOUS.items():
            found = []
            for kw in keywords:
                if kw.lower() in combined.lower():
                    found.append(kw)
            if found:
                self.office_info["findings"][category] = found

        if self.office_info["findings"]:
            print(f"\n  🔴 SUSPICIOUS KEYWORDS:")
            for cat, kws in self.office_info["findings"].items():
                print(f"    [{cat}]: {', '.join(kws)}")

                if cat in MITRE_MAP:
                    tid, tname = MITRE_MAP[cat]
                    self.mitre_techniques.append({
                        "technique_id": tid,
                        "technique_name": tname,
                        "evidence": f"Office macro: {', '.join(kws[:3])}"
                    })

            n_cats = len(self.office_info["findings"])
            if n_cats >= 3:
                self._add_suspicion(3, f"Macro suspicious keywords in {n_cats} categories")
            else:
                self._add_suspicion(2, "Suspicious macro keywords found")

        # oletools built-in analysis
        try:
            results = vba.analyze_macros()
            auto_exec = []
            suspicious = []
            for kw_type, keyword, description in results:
                if kw_type == "AutoExec":
                    auto_exec.append(keyword)
                elif kw_type == "Suspicious":
                    suspicious.append(keyword)

            if auto_exec:
                print(f"\n  🔴 AUTO-EXECUTION TRIGGERS: {', '.join(auto_exec)}")
                self._add_suspicion(2, f"Auto-execution: {', '.join(auto_exec)}")
                self.findings.append(f"Auto-exec triggers: {', '.join(auto_exec)}")
        except Exception:
            pass

        vba.close()
        return True

    def _analyze_office_basic(self):
        """Basic Office analysis without oletools."""
        magic = detect_file_type_magic(self.sample_path)

        if magic == "zip":  # OOXML
            self._analyze_ooxml_basic()
        elif magic == "ole":  # Legacy OLE
            self._analyze_ole_basic()

    def _analyze_ooxml_basic(self):
        """Basic OOXML (modern Office) analysis."""
        if not zipfile.is_zipfile(self.sample_path):
            return

        with zipfile.ZipFile(self.sample_path, "r") as zf:
            entries = zf.namelist()
            print(f"\n  OOXML entries: {len(entries)}")

            # Macros
            macros = [e for e in entries if "vbaProject" in e or "vbaData" in e]
            if macros and not self.office_info["macro_detected"]:
                self.office_info["macro_detected"] = True
                print(f"  🔴 MACRO FILES: {', '.join(macros)}")
                self._add_suspicion(2, "VBA project found in OOXML")
                self.findings.append("VBA macros in OOXML document")

            # External refs
            for rel_file in [e for e in entries if e.endswith(".rels")]:
                try:
                    content = zf.read(rel_file).decode("utf-8", errors="replace")
                    urls = re.findall(r'Target="((?:https?|file|mhtml):[^"]+)"', content)
                    for url in urls:
                        if url in self.office_info["external_refs"]:
                            continue
                        self.office_info["external_refs"].append(url)
                        print(f"  🔴 External ref: {url}")
                        self._add_suspicion(2, f"External reference: {url}")
                except Exception:
                    pass

            # Embedded objects
            embedded = [e for e in entries
                         if "embeddings" in e.lower() or "oleobject" in e.lower()]
            if embedded:
                self.office_info["embedded_objects"] = embedded
                print(f"  ⚠ Embedded objects: {len(embedded)}")
                self._add_suspicion(1, f"{len(embedded)} embedded OLE objects")

    def _analyze_ole_basic(self):
        """Basic OLE2 (legacy Office) analysis."""
        data = self.raw_data
        if b"VBA" in data and not self.office_info["macro_detected"]:
            self.office_info["macro_detected"] = True
            print(f"  🔴 VBA project stream detected")
            self._add_suspicion(2, "VBA project stream in OLE document")
            self.findings.append("VBA macros in OLE document")

        text = data.decode("utf-8", errors="replace")
        for category, keywords in OFFICE_SUSPICIOUS.items():
            found = [kw for kw in keywords if kw.lower() in text.lower()]
            if found and category not in self.office_info["findings"]:
                self.office_info["findings"][category] = found
                print(f"  ⚠ [{category}]: {', '.join(found)}")
