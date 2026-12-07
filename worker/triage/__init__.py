"""
triage — Automated Malware Triage Pipeline for REMnux
=====================================================
Modular static analysis toolkit for SOC analysts.

Usage:
  python -m triage <sample_path> [options]
  python -m triage sample.exe --vt-api-key YOUR_KEY
"""

from triage.constants import VERSION
from triage.core import MalwareTriage

__version__ = VERSION
__all__ = ["MalwareTriage", "VERSION"]
