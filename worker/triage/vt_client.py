"""
triage.vt_client — VirusTotal API client and DGA detection.
"""

import json
import math
import os
import ssl
import urllib.error
import urllib.request


def lookup_virustotal(sha256: str, api_key: str, timeout: int = 15) -> dict:
    """
    Query VirusTotal v3 API for a file hash.
    Returns dict with keys: found, malicious, undetected, total, score_label,
    suggested_names, popular_threat_name, scan_date, link.
    Returns None on network/API errors.
    """
    if not api_key or not sha256:
        return None
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    try:
        req = urllib.request.Request(url, headers=headers)
        ctx = ssl.create_default_context()
        # Use system CA bundle if available
        ca_bundle = os.environ.get("SSL_CERT_FILE", "/root/.ccr/ca-bundle.crt")
        if os.path.exists(ca_bundle):
            ctx.load_verify_locations(ca_bundle)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        total = malicious + suspicious + undetected + harmless

        # Popular threat classification
        popular = attrs.get("popular_threat_classification", {})
        threat_label = popular.get("suggested_threat_label", "")
        threat_names = [
            c.get("value", "") for c in popular.get("popular_threat_name", [])
        ]

        # Score label
        if total == 0:
            score_label = "no_data"
        elif malicious == 0 and suspicious == 0:
            score_label = "clean"
        elif malicious <= 2:
            score_label = "low_risk"
        elif malicious <= 10:
            score_label = "suspicious"
        else:
            score_label = "malicious"

        return {
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "harmless": harmless,
            "total": total,
            "score_label": score_label,
            "popular_threat_label": threat_label,
            "popular_threat_names": threat_names,
            "suggested_names": attrs.get("names", [])[:5],
            "scan_date": attrs.get("last_analysis_date", ""),
            "link": f"https://www.virustotal.com/gui/file/{sha256}",
        }

    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "found": False,
                "score_label": "not_found",
                "link": f"https://www.virustotal.com/gui/file/{sha256}",
            }
        return None
    except Exception:
        return None


def lookup_vt_domain(domain: str, api_key: str, timeout: int = 10) -> dict:
    """
    Query VirusTotal v3 API for a domain reputation.
    Returns dict with keys: found, malicious, suspicious, harmless, undetected, total,
    score_label, categories, reputation.
    Returns None on network/API errors.
    """
    if not api_key or not domain:
        return None
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    try:
        req = urllib.request.Request(url, headers=headers)
        ctx = ssl.create_default_context()
        ca_bundle = os.environ.get("SSL_CERT_FILE", "/root/.ccr/ca-bundle.crt")
        if os.path.exists(ca_bundle):
            ctx.load_verify_locations(ca_bundle)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        total = malicious + suspicious + undetected + harmless

        if total == 0:
            score_label = "no_data"
        elif malicious == 0 and suspicious == 0:
            score_label = "clean"
        elif malicious <= 2:
            score_label = "low_risk"
        elif malicious <= 5:
            score_label = "suspicious"
        else:
            score_label = "malicious"

        return {
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "harmless": harmless,
            "total": total,
            "score_label": score_label,
            "categories": attrs.get("categories", {}),
            "reputation": attrs.get("reputation", 0),
            "link": f"https://www.virustotal.com/gui/domain/{domain}",
        }

    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"found": False, "score_label": "not_found"}
        return None
    except Exception:
        return None


def calc_domain_entropy(domain: str) -> float:
    """
    Calculate Shannon entropy of a domain name (without TLD).
    High entropy (> 3.5) suggests DGA-generated domain.
    Normal domains typically have entropy < 3.0.
    """
    # Strip TLD — only analyze the subdomain/label part
    parts = domain.split(".")
    if len(parts) >= 2:
        label = ".".join(parts[:-1])  # everything except TLD
    else:
        label = domain

    if not label:
        return 0.0

    freq = {}
    for c in label.lower():
        freq[c] = freq.get(c, 0) + 1
    length = len(label)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values() if count > 0
    )


def is_dga_suspect(domain: str, entropy_threshold: float = 3.5) -> tuple:
    """
    Check if a domain looks like it was generated by a DGA.
    Returns (is_suspect: bool, entropy: float, reasons: list).
    """
    reasons = []
    entropy = calc_domain_entropy(domain)

    # High entropy
    if entropy > entropy_threshold:
        reasons.append(f"high entropy ({entropy:.2f})")

    # Long random-looking label
    parts = domain.split(".")
    label = parts[0] if parts else domain
    if len(label) > 15:
        reasons.append(f"long label ({len(label)} chars)")

    # Consonant-heavy (no vowels in long stretches)
    vowels = set("aeiou")
    consonant_run = 0
    max_consonant_run = 0
    for c in label.lower():
        if c.isalpha() and c not in vowels:
            consonant_run += 1
            max_consonant_run = max(max_consonant_run, consonant_run)
        else:
            consonant_run = 0
    if max_consonant_run >= 5:
        reasons.append(f"consonant cluster ({max_consonant_run})")

    # Digit-heavy in non-numeric context
    if label and not label.isdigit():
        digit_ratio = sum(1 for c in label if c.isdigit()) / len(label)
        if digit_ratio > 0.3:
            reasons.append(f"digit-heavy ({digit_ratio:.0%})")

    # Suspicious TLDs commonly used by DGA
    dga_tlds = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "pw", "cc", "ws", "su"}
    tld = parts[-1].lower() if len(parts) >= 2 else ""
    if tld in dga_tlds:
        reasons.append(f"DGA-associated TLD (.{tld})")

    is_suspect = entropy > entropy_threshold or len(reasons) >= 2
    return is_suspect, entropy, reasons
