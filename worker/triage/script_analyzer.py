"""
triage.script_analyzer — Script (PowerShell, VBS, JS, Batch) analysis mixin.
"""

import base64
import re

from triage.constants import SCRIPT_PATTERNS, MITRE_MAP
from triage.utils import detect_script_type


class ScriptAnalyzerMixin:
    """Script-specific static analysis methods."""

    def _analyze_script(self):
        """Script-specific analysis."""
        try:
            content = self.raw_data.decode("utf-8", errors="replace")
        except Exception:
            content = self.raw_data.decode("latin-1", errors="replace")

        stype = detect_script_type(self.sample_path, content, self.filename)
        self.script_info["script_type"] = stype
        self.script_info["size_lines"] = content.count("\n") + 1
        self.script_info["findings"] = {}

        print(f"\n  Script type: {stype.upper()}")
        print(f"  Lines: {self.script_info['size_lines']}")

        # Pattern matching
        patterns = SCRIPT_PATTERNS.get(stype, {})
        total_matches = 0

        for category, regexes in patterns.items():
            matches = []
            for pattern in regexes:
                for m in re.finditer(pattern, content, re.IGNORECASE):
                    matched_text = m.group()[:100]
                    if matched_text not in [x[0] for x in matches]:
                        matches.append((matched_text, m.start()))
            if matches:
                self.script_info["findings"][category] = matches
                total_matches += len(matches)

        if self.script_info["findings"]:
            print(f"\n  🔴 SUSPICIOUS PATTERNS DETECTED:")
            for category, matches in self.script_info["findings"].items():
                print(f"\n    [{category}] ({len(matches)} matches)")
                for text, offset in matches[:5]:
                    print(f"      • {text}")

                # MITRE mapping
                if category in MITRE_MAP:
                    tid, tname = MITRE_MAP[category]
                    self.mitre_techniques.append({
                        "technique_id": tid,
                        "technique_name": tname,
                        "evidence": f"Script pattern: {category}"
                    })

            if total_matches >= 10:
                self._add_suspicion(3, f"{total_matches} suspicious script patterns across {len(self.script_info['findings'])} categories")
            elif total_matches >= 5:
                self._add_suspicion(2, f"{total_matches} suspicious patterns found")
            else:
                self._add_suspicion(1, "Some suspicious script patterns detected")
        else:
            print(f"\n  ✓ No suspicious patterns detected")

        # Base64 detection
        b64_finds = []
        for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", content):
            encoded = m.group()
            try:
                decoded = base64.b64decode(encoded).decode("utf-8", errors="replace")
                printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t") / max(len(decoded), 1)
                if printable_ratio > 0.7 and len(decoded) > 10:
                    b64_finds.append({"encoded": encoded[:60], "decoded": decoded[:200]})
            except Exception:
                pass

        if b64_finds:
            self.script_info["base64_decoded"] = b64_finds
            print(f"\n  🔐 BASE64 ENCODED CONTENT ({len(b64_finds)} blocks):")
            for b in b64_finds[:3]:
                print(f"    Encoded: {b['encoded']}...")
                print(f"    Decoded: {b['decoded'][:80]}...")
            self._add_suspicion(2, f"{len(b64_finds)} base64-encoded payload(s)")
            self.findings.append(f"{len(b64_finds)} base64-encoded payloads detected")

        # Encoded commands (PowerShell -enc)
        enc_cmds = re.findall(
            r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]+)",
            content, re.IGNORECASE
        )
        if enc_cmds:
            self.script_info["encoded_commands"] = []
            print(f"\n  🔴 ENCODED COMMANDS ({len(enc_cmds)}):")
            for cmd in enc_cmds[:3]:
                try:
                    decoded = base64.b64decode(cmd).decode("utf-16-le", errors="replace")
                    self.script_info["encoded_commands"].append(decoded[:500])
                    print(f"    → {decoded[:120]}")
                    self._add_suspicion(3, "PowerShell encoded command detected")
                except Exception:
                    pass
