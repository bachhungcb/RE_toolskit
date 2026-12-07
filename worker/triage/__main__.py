#!/usr/bin/env python3
"""
triage.__main__ — CLI entry point for `python -m triage`.
"""

import argparse
import os
import sys

from triage.constants import VERSION


def main():
    parser = argparse.ArgumentParser(
        description="triage.py — Automated Malware Triage for REMnux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 -m triage suspicious.exe
  python3 -m triage malware.dll --output-dir ./reports/
  python3 -m triage document.docm --yara-rules /opt/yara-rules/
  python3 -m triage script.ps1 --output-dir /cases/case001/
  python3 -m triage sample.exe --vt-api-key YOUR_API_KEY
  VT_API_KEY=xxx python3 -m triage sample.exe
        """,
    )
    parser.add_argument("sample", help="Path to the sample file to analyze")
    parser.add_argument(
        "--output-dir", "-o",
        help="Directory for report and IOC output (default: same as sample)",
        default=None,
    )
    parser.add_argument(
        "--yara-rules", "-y",
        help="Path to YARA rules file or directory",
        default=None,
    )
    parser.add_argument(
        "--vt-api-key",
        help="VirusTotal API key (or set VT_API_KEY env var)",
        default=None,
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"triage v{VERSION}",
    )

    args = parser.parse_args()

    if not os.path.isfile(args.sample):
        print(f"[ERROR] File not found: {args.sample}")
        sys.exit(1)

    # Optional library hints
    from triage.core import (
        HAS_PEFILE, HAS_OLETOOLS, HAS_YARA, HAS_CAPSTONE,
    )
    missing = []
    if not HAS_PEFILE:
        missing.append("pefile")
    if not HAS_OLETOOLS:
        missing.append("oletools")
    if not HAS_YARA:
        missing.append("yara-python")
    if not HAS_CAPSTONE:
        missing.append("capstone")
    if missing:
        print(f"[INFO] Optional libraries not installed: {', '.join(missing)}")
        print(f"[INFO] Install: pip install {' '.join(missing)} --break-system-packages")

    from triage.core import MalwareTriage

    triage = MalwareTriage(
        sample_path=args.sample,
        output_dir=args.output_dir,
        yara_rules_path=args.yara_rules,
        vt_api_key=args.vt_api_key,
    )
    result = triage.run()
    sys.exit(0 if result["score"] < 7 else 1)


if __name__ == "__main__":
    main()
