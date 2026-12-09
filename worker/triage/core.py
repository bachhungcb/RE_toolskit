"""
triage.core — MalwareTriage orchestrator class.

Combines all analyzer mixins and runs the 5-phase pipeline:
  Phase 1: File Identification
  Phase 1b: VirusTotal Hash Lookup
  Phase 2: Static Analysis (PE / Script / Office / ELF / Unknown)
  Phase 3: Deep Analysis
  Phase 4: IOC Extraction + Network IOC Verification
  Phase 5: Report Generation
"""

import datetime
import os
import sys

from triage.constants import VERSION
from triage.utils import (
    calc_entropy, calc_hashes, extract_strings,
    detect_file_type, run_cmd,
)
from triage.vt_client import lookup_virustotal
from triage.scoring import ScoringMixin
from triage.pe_analyzer import PEAnalyzerMixin
from triage.script_analyzer import ScriptAnalyzerMixin
from triage.office_analyzer import OfficeAnalyzerMixin
from triage.deep_analyzer import DeepAnalyzerMixin
from triage.behavior_analyzer import BehaviorAnalyzerMixin
from triage.ioc_extractor import IOCExtractorMixin
from triage.report import ReportMixin

# ── Re-export optional library flags for __main__ ─────────
HAS_PEFILE = False
HAS_OLETOOLS = False
HAS_YARA = False
HAS_CAPSTONE = False

try:
    import pefile  # noqa: F401
    HAS_PEFILE = True
except ImportError:
    pass

try:
    from oletools.olevba import VBA_Parser  # noqa: F401
    from oletools import oleid  # noqa: F401
    HAS_OLETOOLS = True
except ImportError:
    pass

try:
    import yara  # noqa: F401
    HAS_YARA = True
except ImportError:
    pass

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64  # noqa: F401
    HAS_CAPSTONE = True
except ImportError:
    pass


class MalwareTriage(
    ScoringMixin,
    PEAnalyzerMixin,
    ScriptAnalyzerMixin,
    OfficeAnalyzerMixin,
    DeepAnalyzerMixin,
    BehaviorAnalyzerMixin,
    IOCExtractorMixin,
    ReportMixin,
):
    """Automated malware triage pipeline."""

    def __init__(self, sample_path: str, output_dir: str = None,
                 yara_rules_path: str = None, vt_api_key: str = None):
        self.sample_path = os.path.abspath(sample_path)
        self.filename = os.path.basename(sample_path)
        self.yara_rules_path = yara_rules_path
        self.vt_api_key = vt_api_key or os.environ.get("VT_API_KEY", "")

        # Default output: <filename>_<YYYYMMDD>_result/ beside the sample
        if output_dir:
            self.output_dir = output_dir
        else:
            date_str = datetime.datetime.now().strftime("%Y%m%d")
            safe_name = self.filename.replace(" ", "_")
            folder_name = f"{safe_name}_{date_str}_result"
            self.output_dir = os.path.join(
                os.path.dirname(self.sample_path), folder_name
            )

        # Phase results
        self.file_info = {}
        self.pe_info = {}
        self.script_info = {}
        self.office_info = {}
        self.raw_strings = []
        self.yara_matches = []
        self.iocs = {
            "ipv4": [], "ipv6": [], "urls": [], "domains": [],
            "emails": [], "file_paths_windows": [],
            "file_paths_unix": [], "registry_keys": [],
            "mutexes": [], "crypto_wallets": [],
            "base64_decoded": [], "user_agents": [],
        }
        self.suspicion_score = 0
        self.suspicion_reasons = []
        self.trust_reductions = []
        self.mitre_techniques = []
        self.file_type = "unknown"
        self.findings = []
        self.network_ioc_verification = {}
        self.raw_data = b""
        self.vt_result = None
        self.signature_info = {}
        self.behaviors = []
        self.process_context = []

        os.makedirs(self.output_dir, exist_ok=True)

    # ──────────────────────────────────────────────────────
    #  PHASE 1: FILE IDENTIFICATION
    # ──────────────────────────────────────────────────────

    def phase1_identify(self):
        """Compute hashes, detect file type, basic metadata."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 1: FILE IDENTIFICATION")
        print(f"{'─'*60}")

        if not os.path.isfile(self.sample_path):
            print(f"  [ERROR] File not found: {self.sample_path}")
            sys.exit(1)

        with open(self.sample_path, "rb") as f:
            self.raw_data = f.read()

        file_size = len(self.raw_data)
        hashes = calc_hashes(self.sample_path)
        entropy = calc_entropy(self.raw_data)
        self.file_type = detect_file_type(self.sample_path, self.filename)

        file_output = run_cmd(["file", "-b", self.sample_path])
        magic_hex = " ".join(f"{b:02x}" for b in self.raw_data[:16])

        self.file_info = {
            "filename": self.filename,
            "filepath": self.sample_path,
            "size": file_size,
            "size_human": self._human_size(file_size),
            "md5": hashes["md5"],
            "sha1": hashes["sha1"],
            "sha256": hashes["sha256"],
            "entropy": round(entropy, 4),
            "file_type": self.file_type,
            "file_output": file_output,
            "magic_hex": magic_hex,
        }

        print(f"  File     : {self.filename}")
        print(f"  Size     : {self.file_info['size_human']} ({file_size:,} bytes)")
        print(f"  Type     : {self.file_type.upper()} — {file_output}")
        print(f"  MD5      : {hashes['md5']}")
        print(f"  SHA-1    : {hashes['sha1']}")
        print(f"  SHA-256  : {hashes['sha256']}")
        print(f"  Entropy  : {entropy:.4f} / 8.0", end="")

        if entropy > 7.5:
            print("  ⚠ HIGH — likely packed/encrypted")
            self._add_suspicion(2, "Very high overall entropy (>7.5) — packed or encrypted")
        elif entropy > 6.5:
            print("  ⚡ MODERATE")
            self._add_suspicion(1, "Moderately high entropy (>6.5)")
        else:
            print("  ✓ Normal")

        print(f"  Magic    : {magic_hex}")

    # ──────────────────────────────────────────────────────
    #  PHASE 1b: VIRUSTOTAL HASH LOOKUP
    # ──────────────────────────────────────────────────────

    def phase1b_virustotal(self):
        """Query VirusTotal for hash reputation before deep analysis."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 1b: VIRUSTOTAL HASH LOOKUP")
        print(f"{'─'*60}")

        if not self.vt_api_key:
            print(f"\n  ℹ VirusTotal lookup off for this job (not configured or not requested) — skipping")
            return

        sha256 = self.file_info.get("sha256", "")
        if not sha256:
            print(f"\n  ⚠ No SHA-256 hash available — skipping VT lookup")
            return

        print(f"\n  Querying VT for: {sha256[:16]}...")
        self.vt_result = lookup_virustotal(sha256, self.vt_api_key)

        if self.vt_result is None:
            print(f"  ⚠ VT lookup failed (network error or invalid API key)")
            return

        if not self.vt_result.get("found"):
            print(f"  ℹ Hash NOT FOUND on VirusTotal (first submission?)")
            print(f"  Link: {self.vt_result.get('link', 'N/A')}")
            self._reduce_suspicion(6, "Hash not found on VT — not previously flagged as malicious")
            print(f"\n  ✓ Not known to VT — reducing suspicion score (-6)")
            return

        mal = self.vt_result.get("malicious", 0)
        sus = self.vt_result.get("suspicious", 0)
        total = self.vt_result.get("total", 0)
        label = self.vt_result.get("score_label", "")
        threat = self.vt_result.get("popular_threat_label", "")

        print(f"  Detection: {mal}/{total} engines flagged as malicious")
        if sus > 0:
            print(f"  Suspicious: {sus}/{total} engines flagged as suspicious")
        if threat:
            print(f"  Threat label: {threat}")
        print(f"  VT verdict: {label.upper()}")
        print(f"  Link: {self.vt_result.get('link', 'N/A')}")

        if label == "clean":
            if total >= 50:
                self._reduce_suspicion(6, f"VT clean: 0/{total} detections (high confidence)")
                self.findings.append(f"VirusTotal: CLEAN — 0/{total} engines detected")
            elif total >= 30:
                self._reduce_suspicion(5, f"VT clean: 0/{total} detections")
                self.findings.append(f"VirusTotal: CLEAN — 0/{total} engines detected")
            else:
                self._reduce_suspicion(3, f"VT clean: 0/{total} detections (limited scanners)")
            print(f"\n  ✓ CLEAN on VirusTotal — reducing suspicion score")
        elif label == "low_risk":
            self._reduce_suspicion(1, f"VT low risk: {mal}/{total} detections")
            print(f"\n  ⚠ Low risk on VT — {mal} detections may be FP")
        elif label == "suspicious":
            self._add_suspicion(1, f"VT suspicious: {mal}/{total} detections")
            self.findings.append(f"VirusTotal: SUSPICIOUS — {mal}/{total} detections")
            print(f"\n  🔶 Suspicious on VirusTotal")
        elif label == "malicious":
            self._add_suspicion(3, f"VT malicious: {mal}/{total} detections")
            self.findings.append(f"VirusTotal: MALICIOUS — {mal}/{total} ({threat})")
            print(f"\n  🔴 MALICIOUS on VirusTotal — high confidence")

    # ──────────────────────────────────────────────────────
    #  PHASE 2: STATIC ANALYSIS
    # ──────────────────────────────────────────────────────

    def phase2_static(self):
        """Run appropriate analysis pipeline based on file type."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 2: STATIC ANALYSIS ({self.file_type.upper()})")
        print(f"{'─'*60}")

        self.raw_strings = extract_strings(self.raw_data, min_len=6)
        print(f"\n  Strings extracted: {len(self.raw_strings)}")

        if self.file_type == "pe":
            self._analyze_pe()
        elif self.file_type == "script":
            self._analyze_script()
        elif self.file_type == "office":
            self._analyze_office()
        elif self.file_type == "elf":
            self._analyze_elf()
        else:
            self._analyze_unknown()

        self._scan_yara()

    # ──────────────────────────────────────────────────────
    #  MAIN PIPELINE
    # ──────────────────────────────────────────────────────

    def run(self):
        """Execute the full triage pipeline."""
        print(f"\n{'='*60}")
        print(f"  MALWARE TRIAGE — triage v{VERSION}")
        print(f"  {self.filename}")
        print(f"  {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")

        self.phase1_identify()
        self.phase1b_virustotal()
        self.phase2_static()
        self.phase3_deep()
        self.phase4_ioc_extract()
        outputs = self.phase5_report()

        print(f"\n{'='*60}")
        print(f"  TRIAGE COMPLETE")
        print(f"  Score  : {self.suspicion_score}/10 — {self._get_verdict()}")
        print(f"  Output : {self.output_dir}/")
        for label, path in outputs.items():
            print(f"    {label:20s}: {os.path.basename(path)}")
        print(f"{'='*60}\n")

        return {
            "score": self.suspicion_score,
            "verdict": self._get_verdict(),
            "output_dir": self.output_dir,
            **outputs,
        }

    # ── Helpers ──

    @staticmethod
    def _human_size(size: int) -> str:
        for unit in ["B", "KB", "MB", "GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"
