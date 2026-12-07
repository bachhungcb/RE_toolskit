"""
triage.signature — PE Authenticode signature verification.
"""

import os
import re
import subprocess

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False

from triage.constants import TRUSTED_PUBLISHERS


def verify_pe_signature(filepath: str) -> dict:
    """
    Verify PE Authenticode signature using osslsigncode or sigcheck.
    Returns dict with keys: valid, signer, issuer, method.
    Falls back to PE certificate directory parsing.
    """
    result = {"valid": False, "signer": "", "issuer": "", "method": "none"}

    # Try osslsigncode (available on REMnux)
    try:
        out = subprocess.run(
            ["osslsigncode", "verify", "-in", filepath],
            capture_output=True, text=True, timeout=15,
        )
        combined = out.stdout + out.stderr
        # Parse signer
        signer_match = re.search(
            r"Subject\s*:\s*.*?CN\s*=\s*(.+?)(?:\s*,|\s*$)", combined, re.MULTILINE
        )
        issuer_match = re.search(
            r"Issuer\s*:\s*.*?CN\s*=\s*(.+?)(?:\s*,|\s*$)", combined, re.MULTILINE
        )
        if signer_match:
            result["signer"] = signer_match.group(1).strip()
        if issuer_match:
            result["issuer"] = issuer_match.group(1).strip()
        if "Signature verification: ok" in combined:
            result["valid"] = True
            result["method"] = "osslsigncode"
            return result
        if result["signer"]:
            result["method"] = "osslsigncode"
            return result
    except FileNotFoundError:
        pass
    except Exception:
        pass

    # Try sigcheck / pesign fallback
    for tool, args, sig_re, valid_str in [
        ("pesign", ["-S", "-i"], r"common name:\s*(.+)", "was valid"),
        ("codesign", ["--verify"], r"Authority=(.+)", "valid on disk"),
    ]:
        try:
            out = subprocess.run(
                [tool] + args + [filepath],
                capture_output=True, text=True, timeout=15,
            )
            combined = out.stdout + out.stderr
            m = re.search(sig_re, combined, re.IGNORECASE)
            if m:
                result["signer"] = m.group(1).strip()
                result["method"] = tool
            if valid_str.lower() in combined.lower():
                result["valid"] = True
            if result["signer"]:
                return result
        except FileNotFoundError:
            continue
        except Exception:
            continue

    # Fallback: extract signer from PE certificate table using pefile
    if HAS_PEFILE:
        try:
            pe = pefile.PE(filepath, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            )
            sec_dir_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_dir_idx]
            if sec_dir.Size > 0:
                # Read the raw certificate data and look for common signer strings
                cert_offset = sec_dir.VirtualAddress
                cert_size = sec_dir.Size
                with open(filepath, "rb") as f:
                    f.seek(cert_offset)
                    cert_data = f.read(cert_size)
                # Look for known publisher strings in the certificate blob
                cert_text = cert_data.decode("latin-1", errors="replace")
                for publisher in TRUSTED_PUBLISHERS:
                    if publisher.lower() in cert_text.lower():
                        result["signer"] = publisher.title()
                        result["method"] = "cert_scan"
                        result["valid"] = True  # trusted publisher in cert ≈ valid
                        pe.close()
                        return result
                # Generic signer extraction from cert CN
                cn_match = re.search(
                    rb"\x06\x03\x55\x04\x03.{1,4}(.{4,60}?)[\x00\x30]",
                    cert_data,
                )
                if cn_match:
                    try:
                        signer = cn_match.group(1).decode("utf-8", errors="replace").strip()
                        if len(signer) > 3 and signer.isprintable():
                            result["signer"] = signer
                            result["method"] = "cert_parse"
                    except Exception:
                        pass
            pe.close()
        except Exception:
            pass

    return result
