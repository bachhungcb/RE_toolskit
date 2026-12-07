"""
triage.scoring — Suspicion scoring mixin.
"""

from triage.constants import TRUSTED_PUBLISHERS, WINDOWS_SYSTEM_DLLS


class ScoringMixin:
    """Methods for managing the suspicion score."""

    def _add_suspicion(self, points: int, reason: str):
        """Add points to suspicion score with reason."""
        self.suspicion_score = min(10, self.suspicion_score + points)
        self.suspicion_reasons.append((points, reason))

    def _reduce_suspicion(self, points: int, reason: str):
        """Reduce suspicion score based on trust signals (valid signature, VT clean, etc.)."""
        self.suspicion_score = max(0, self.suspicion_score - points)
        self.trust_reductions.append((points, reason))

    def _is_system_dll(self) -> bool:
        """Check if the file looks like a known Windows system DLL."""
        name_lower = self.filename.lower()
        # Check basename match
        if name_lower in WINDOWS_SYSTEM_DLLS:
            return True
        # Check if it's a DLL with trusted signature
        if (name_lower.endswith(".dll") and
                self.signature_info.get("valid") and
                self.signature_info.get("signer", "").lower() in TRUSTED_PUBLISHERS):
            return True
        return False

    def _get_verdict(self) -> str:
        """Get verdict string from score, considering trust signals."""
        # Override: if VT says clean with high confidence, cap verdict
        if (self.vt_result and self.vt_result.get("found") and
                self.vt_result.get("score_label") == "clean" and
                self.vt_result.get("total", 0) >= 30):
            if self.suspicion_score <= 4:
                return "LOW — likely benign (VT clean)"
            # Even with high static score, VT clean is a strong counter-signal
            return "MODERATE — suspicious indicators but VT clean"

        if self.suspicion_score <= 2:
            return "LOW — likely benign"
        elif self.suspicion_score <= 4:
            return "MODERATE — some suspicious indicators"
        elif self.suspicion_score <= 6:
            return "HIGH — likely malicious"
        elif self.suspicion_score <= 8:
            return "CRITICAL — strong malware indicators"
        else:
            return "CRITICAL — confirmed malicious behavior"
