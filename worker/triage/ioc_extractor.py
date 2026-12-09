"""
triage.ioc_extractor — Phase 4 IOC extraction and network IOC verification mixin.
"""

import base64
import re

from triage.constants import FP_DOMAINS
from triage.utils import is_valid_ip, is_private_ip
from triage.vt_client import lookup_vt_domain, is_dga_suspect


class IOCExtractorMixin:
    """Phase 4 IOC extraction methods mixed into MalwareTriage."""

    def phase4_ioc_extract(self):
        """Extract and classify IOCs."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 4: IOC EXTRACTION")
        print(f"{'─'*60}")

        combined = "\n".join(self.raw_strings)
        # Also try raw text
        try:
            combined += "\n" + self.raw_data.decode("utf-8", errors="replace")
        except Exception:
            pass

        # ── IPv4 ──
        for m in re.finditer(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', combined):
            ip = m.group(1)
            if is_valid_ip(ip) and not is_private_ip(ip) and ip not in self.iocs["ipv4"]:
                self.iocs["ipv4"].append(ip)

        # ── IPv6 ──
        ipv6_pat = re.compile(
            r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|'
            r'\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|'
            r'\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b'
        )
        for m in ipv6_pat.finditer(combined):
            v6 = m.group()
            if v6 != "::" and v6 not in self.iocs["ipv6"]:
                self.iocs["ipv6"].append(v6)

        # ── URLs ──
        for m in re.finditer(r'https?://[^\s\x00-\x1f\'"<>\[\]{}|\\^`]{3,200}', combined):
            url = m.group().rstrip(".,;:!?)")
            if url not in self.iocs["urls"]:
                self.iocs["urls"].append(url)

        # ── Domains ──
        tlds = (r"com|net|org|io|info|biz|xyz|top|tk|ml|ga|cf|ru|cn|cc|pw|ws|su|"
                r"gov|edu|mil|int|co|me|tv|name|pro|mobi|asia|tel|onion")
        domain_pat = re.compile(
            r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:' + tlds + r')\b',
            re.IGNORECASE
        )
        url_domains = set()
        for url in self.iocs["urls"]:
            try:
                d = url.split("//")[1].split("/")[0].split(":")[0]
                url_domains.add(d.lower())
            except IndexError:
                pass

        for m in domain_pat.finditer(combined):
            dom = m.group().lower()
            if (dom not in url_domains and dom not in self.iocs["domains"]
                    and not any(dom.endswith(fp) for fp in FP_DOMAINS)
                    and not dom.endswith((".dll.com", ".exe.com", ".sys.com"))):
                self.iocs["domains"].append(dom)

        # ── Emails ──
        for m in re.finditer(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', combined):
            email = m.group()
            if email not in self.iocs["emails"]:
                self.iocs["emails"].append(email)

        # ── Windows file paths ──
        for m in re.finditer(r'[A-Za-z]:\\(?:[^\s\x00-\x1f\\/:*?"<>|]{1,100}\\)*[^\s\x00-\x1f\\/:*?"<>|]{1,100}', combined):
            path = m.group()
            if len(path) > 5 and path not in self.iocs["file_paths_windows"]:
                self.iocs["file_paths_windows"].append(path)

        # Environment variable paths
        for m in re.finditer(
            r'(?:%(?:TEMP|APPDATA|LOCALAPPDATA|USERPROFILE|SYSTEMROOT|WINDIR|PROGRAMFILES)%[\\\/][^\s]+)',
            combined, re.IGNORECASE
        ):
            path = m.group()
            if path not in self.iocs["file_paths_windows"]:
                self.iocs["file_paths_windows"].append(path)

        # ── Unix file paths ──
        for m in re.finditer(r'(?:/(?:tmp|var|etc|usr|home|opt|dev|proc|sys)/[^\s\x00]{2,100})', combined):
            path = m.group()
            if path not in self.iocs["file_paths_unix"]:
                self.iocs["file_paths_unix"].append(path)

        # ── Registry keys ──
        reg_pat = re.compile(
            r'(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC)'
            r'\\[^\s\x00-\x1f]{5,200}',
            re.IGNORECASE
        )
        for m in reg_pat.finditer(combined):
            key = m.group()
            if key not in self.iocs["registry_keys"]:
                self.iocs["registry_keys"].append(key)
        # Keys opened relative to a hive handle (RegOpenKeyEx(HKEY_LOCAL_MACHINE,
        # "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows")): no
        # HKLM prefix in the string, but AppInit_DLLs / Winlogon / Svchost /
        # Services keys from PMA ch. 11 are written this way.
        rel_pat = re.compile(
            r'(?<![\\\w])(?:SOFTWARE|SYSTEM|Software|System)\\(?:Microsoft|CurrentControlSet|ControlSet\d{3}|'
            r'Wow6432Node|Classes|Policies)\\[^\x00-\x1f"<>|]{3,200}'
        )
        known = {k.lower() for k in self.iocs["registry_keys"]}
        for m in rel_pat.finditer(combined):
            key = m.group().rstrip()
            if not any(k.endswith(key.lower()) for k in known):
                known.add(key.lower())
                self.iocs["registry_keys"].append(key)

        # ── Mutexes ──
        for pat in [re.compile(r'(?:Global|Local)\\[A-Za-z0-9_\-{}.]{5,}'),
                     re.compile(r'\\BaseNamedObjects\\[^\s\x00]+')]:
            for m in pat.finditer(combined):
                mutex = m.group()
                if mutex not in self.iocs["mutexes"]:
                    self.iocs["mutexes"].append(mutex)

        # ── Crypto wallets ──
        for m in re.finditer(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b', combined):
            w = f"BTC: {m.group()}"
            if w not in self.iocs["crypto_wallets"]:
                self.iocs["crypto_wallets"].append(w)
        for m in re.finditer(r'\b0x[0-9a-fA-F]{40}\b', combined):
            w = f"ETH: {m.group()}"
            if w not in self.iocs["crypto_wallets"]:
                self.iocs["crypto_wallets"].append(w)

        # ── Base64 decoded ──
        for m in re.finditer(r'[A-Za-z0-9+/]{40,}={0,2}', combined):
            encoded = m.group()
            try:
                decoded = base64.b64decode(encoded)
                text = decoded.decode("utf-8", errors="replace")
                printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t") / max(len(text), 1)
                if printable > 0.7 and len(text) > 10:
                    self.iocs["base64_decoded"].append({
                        "encoded": encoded[:60] + ("..." if len(encoded) > 60 else ""),
                        "decoded": text[:200] + ("..." if len(text) > 200 else ""),
                    })
            except Exception:
                pass

        # ── User-Agent ──
        ua_pat = re.compile(r'(?:Mozilla|Opera|curl|wget|python-requests|Go-http-client)/[^\s\x00]{3,100}')
        for m in ua_pat.finditer(combined):
            ua = m.group()
            if ua not in self.iocs["user_agents"]:
                self.iocs["user_agents"].append(ua)

        # ── Print summary ──
        total = sum(
            len(v) if isinstance(v, list) else 0
            for v in self.iocs.values()
        )

        sections = [
            ("IPv4", "ipv4"), ("IPv6", "ipv6"), ("URLs", "urls"),
            ("Domains", "domains"), ("Emails", "emails"),
            ("Win Paths", "file_paths_windows"), ("Unix Paths", "file_paths_unix"),
            ("Registry", "registry_keys"), ("Mutexes", "mutexes"),
            ("Crypto Wallets", "crypto_wallets"), ("User-Agents", "user_agents"),
            ("Base64", "base64_decoded"),
        ]

        print(f"\n  IOC Summary: {total} indicators extracted")
        for title, key in sections:
            items = self.iocs[key]
            if items:
                print(f"\n    [{title}] ({len(items)})")
                display = items[:10]
                for item in display:
                    if isinstance(item, dict):
                        print(f"      • {item.get('decoded', item.get('encoded', ''))[:80]}")
                    else:
                        print(f"      • {item}")
                if len(items) > 10:
                    print(f"      ... +{len(items)-10} more")

        # ── Smart network IOC scoring ──
        # Instead of blindly scoring by count, verify each domain/URL
        # against VirusTotal and check domain entropy (DGA detection)
        self._score_network_iocs()

    def _score_network_iocs(self):
        """
        Smart scoring for network IOCs:
        1. Check domain entropy (DGA detection)
        2. Lookup domains on VirusTotal (if API key available)
        3. Only flag domains that are VT-malicious OR high-entropy
        """
        print(f"\n  ── Network IOC Verification ──")

        # Collect all unique domains from URLs + standalone domains
        all_domains = set()
        for url in self.iocs["urls"]:
            try:
                d = url.split("//")[1].split("/")[0].split(":")[0].lower()
                all_domains.add(d)
            except (IndexError, AttributeError):
                pass
        for dom in self.iocs["domains"]:
            all_domains.add(dom.lower())

        # Filter out FP domains
        all_domains = {
            d for d in all_domains
            if not any(d.endswith(fp) for fp in FP_DOMAINS)
            and not is_private_ip(d.split(".")[0] if d[0].isdigit() else "0")
        }

        if not all_domains and not self.iocs["ipv4"]:
            print(f"  ✓ No network IOCs to verify")
            return

        malicious_domains = []
        dga_domains = []
        clean_domains = []
        vt_checked = 0
        vt_limit = 10  # Max domains to check on VT per run (rate limit friendly)

        for dom in sorted(all_domains):
            # Step 1: Entropy / DGA check
            is_dga, entropy, dga_reasons = is_dga_suspect(dom)
            if is_dga:
                dga_domains.append({
                    "domain": dom,
                    "entropy": entropy,
                    "reasons": dga_reasons,
                })
                print(f"  ⚠ DGA suspect: {dom} (entropy={entropy:.2f}, {', '.join(dga_reasons)})")

            # Step 2: VT domain lookup (rate limited)
            if self.vt_api_key and vt_checked < vt_limit:
                vt_result = lookup_vt_domain(dom, self.vt_api_key)
                vt_checked += 1

                if vt_result and vt_result.get("found"):
                    label = vt_result.get("score_label", "no_data")
                    mal = vt_result.get("malicious", 0)
                    total = vt_result.get("total", 0)

                    if label in ("malicious", "suspicious"):
                        malicious_domains.append({
                            "domain": dom,
                            "vt_malicious": mal,
                            "vt_total": total,
                            "vt_label": label,
                            "link": vt_result.get("link", ""),
                        })
                        print(f"  🔴 VT malicious: {dom} ({mal}/{total} detections)")
                    elif label == "clean":
                        clean_domains.append(dom)
                        print(f"  ✓ VT clean: {dom} (0/{total})")
                    else:
                        print(f"  ○ VT {label}: {dom}")
                elif vt_result and not vt_result.get("found"):
                    print(f"  ○ VT not found: {dom}")
            elif not self.vt_api_key:
                # No VT key — rely on entropy only
                if not is_dga:
                    clean_domains.append(dom)

        # Store verification results for the report
        self.network_ioc_verification = {
            "total_domains": len(all_domains),
            "malicious_domains": malicious_domains,
            "dga_domains": dga_domains,
            "clean_domains": clean_domains,
            "vt_checked": vt_checked,
        }

        # ── Apply scoring based on verification ──
        # Only score domains confirmed malicious or DGA-suspect
        if malicious_domains:
            count = len(malicious_domains)
            self._add_suspicion(
                min(3, count),
                f"{count} domain(s) flagged malicious on VT: "
                + ", ".join(d["domain"] for d in malicious_domains[:3])
            )
            self.findings.append(
                f"Malicious domains: {', '.join(d['domain'] for d in malicious_domains[:3])}"
            )

        if dga_domains:
            # Only add score for DGA domains not already flagged as VT-malicious
            mal_set = {d["domain"] for d in malicious_domains}
            unique_dga = [d for d in dga_domains if d["domain"] not in mal_set]
            if unique_dga:
                count = len(unique_dga)
                self._add_suspicion(
                    min(2, count),
                    f"{count} DGA-suspect domain(s): "
                    + ", ".join(d["domain"] for d in unique_dga[:3])
                )
                self.findings.append(
                    f"DGA-suspect domains: {', '.join(d['domain'] for d in unique_dga[:3])}"
                )

        # IPs: only mild suspicion if present (they could be CDN / legit infrastructure)
        if self.iocs["ipv4"]:
            # Don't blindly score — just note for awareness
            print(f"\n  ℹ {len(self.iocs['ipv4'])} public IP(s) found (not scored — verify manually)")

        # Summary
        total_flagged = len(malicious_domains) + len(dga_domains)
        total_clean = len(clean_domains)
        print(f"\n  Network IOC Summary: {total_flagged} flagged, {total_clean} clean, {len(all_domains)} total domains checked")
