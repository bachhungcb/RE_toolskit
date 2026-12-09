"""
triage.behavior_analyzer — behavior rules (Practical Malware Analysis ch. 11).

Combines imports, exports, strings and PE facts into behaviors such as
"reverse shell", "GINA interceptor", "pwdump-style hash dumping", "polling
keylogger", "AppInit_DLLs persistence", "SeDebugPrivilege", "IAT / inline
hooking". The rules live in the shared `behaviors` package so the IDA stage
applies the same ones to code-level evidence.
"""

from behaviors import collect_evidence, evaluate, process_context, register_system_dlls
from triage.constants import TRUSTED_PUBLISHERS, WINDOWS_SYSTEM_DLLS
from triage.utils import extract_strings

# Behaviors may add at most this many points to the score (each rule adds its
# own points until the cap); the import-category scoring is separate.
BEHAVIOR_MAX_POINTS = 6

register_system_dlls(WINDOWS_SYSTEM_DLLS)


class BehaviorAnalyzerMixin:
    """Behavior rule evaluation mixed into MalwareTriage."""

    def _behavior_facts(self):
        facts = set()
        pe = self.pe_info or {}
        if pe.get("is_dll"):
            facts.add("is_dll")
        if pe.get("forwarded_exports"):
            facts.add("forwarded_exports")
        ep = pe.get("ep_patch") or {}
        if ep.get("other_section"):
            facts.add("ep_jmp_other_section")
            if ep.get("pusha"):
                facts.add("ep_jmp_pusha")
        if not self._trusted_signed():
            facts.add("untrusted")
        return facts

    def _trusted_signed(self):
        sig = self.signature_info or {}
        return bool(sig.get("valid") and sig.get("signer", "").lower() in TRUSTED_PUBLISHERS)

    def _detect_behaviors(self):
        """Evaluate behavior rules; add score, MITRE techniques and findings."""
        print(f"\n  {'─'*50}")
        print(f"  BEHAVIOR RULES (PMA ch. 11)")
        print(f"  {'─'*50}")

        imports = [f for _dll, f in (self.pe_info or {}).get("all_imports", [])]
        # Short strings matter here ("[Up]", "cmd", "nc -e"), so re-extract at 4 chars.
        strings = extract_strings(self.raw_data, min_len=4) if self.raw_data else list(self.raw_strings)
        exports = (self.pe_info or {}).get("exports", [])
        ev = collect_evidence(imports, strings, exports, self._behavior_facts(), self.filename)
        trusted = self._trusted_signed()
        hits = evaluate(ev, trusted=trusted)

        left = BEHAVIOR_MAX_POINTS
        for h in hits:
            applied = min(h["points"], left)
            left -= applied
            h["points_applied"] = applied
            if applied:
                self._add_suspicion(applied, f"Behavior {h['id']}: {h['title']}")
            self.findings.append(f"Hành vi — {h['family']}: {h['title']}")
            if h["mitre"]:
                self.mitre_techniques.append({
                    "technique_id": h["mitre"][0],
                    "technique_name": h["mitre"][1],
                    "evidence": f"{h['id']}: " + "; ".join(h["evidence"][:4]),
                })

        self.behaviors = hits
        self.process_context = process_context(hits, strings)

        if not hits:
            print("  ✓ No behavior rule matched")
            return
        for h in hits:
            pts = f"+{h['points_applied']}" if not trusted else "info"
            print(f"  🔴 [{pts}] {h['family']}: {h['title']}")
            print(f"       {h['id']} — {'; '.join(h['evidence'][:5])}")
        if trusted:
            print("  ℹ Trusted signed binary: behaviors reported without score")
        for p in self.process_context:
            print(f"  • process context: {p['name']} ({p['behavior']})")
