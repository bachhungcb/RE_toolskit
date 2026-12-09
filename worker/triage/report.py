"""
triage.report — Phase 5 report generation mixin (Markdown + IOCs JSON).
"""

import datetime
import json
import os
import re

from triage.constants import VERSION, TRUSTED_PUBLISHERS
from triage.utils import defang
from behaviors import PERSISTENCE_REGISTRY_HINTS, FAMILIES

BEHAVIOR_TOOL = "Behavior rules (PMA ch.11)"

try:
    import pefile  # noqa: F401
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False

try:
    from oletools.olevba import VBA_Parser  # noqa: F401
    HAS_OLETOOLS = True
except ImportError:
    HAS_OLETOOLS = False

try:
    import yara  # noqa: F401
    HAS_YARA = True
except ImportError:
    HAS_YARA = False

try:
    from capstone import Cs  # noqa: F401
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


class ReportMixin:
    """Phase 5 report generation methods mixed into MalwareTriage."""

    def phase5_report(self):
        """Generate all output files into the result folder."""
        print(f"\n{'─'*60}")
        print(f"  PHASE 5: REPORT GENERATION")
        print(f"{'─'*60}")

        # Scoring summary
        print(f"\n  Suspicion Score: {self.suspicion_score}/10 — {self._get_verdict()}")
        print(f"  Suspicion reasons:")
        for pts, reason in self.suspicion_reasons:
            print(f"    +{pts}: {reason}")
        if self.trust_reductions:
            print(f"  Trust reductions:")
            for pts, reason in self.trust_reductions:
                print(f"    -{pts}: {reason}")

        # Generate all files
        outputs = {}
        outputs["report"] = self._generate_report_md()
        outputs["iocs_json"] = self._generate_iocs_json()
        outputs["full_strings"] = self._generate_full_strings()
        outputs["full_iocs"] = self._generate_full_iocs()
        outputs["full_imports_exports"] = self._generate_full_imports_exports()

        print(f"\n  Output folder: {self.output_dir}/")
        for label, path in outputs.items():
            print(f"    {label:22s}: {os.path.basename(path)}")

        return outputs

    def _generate_report_md(self) -> str:
        """Generate comprehensive Markdown report."""
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        safe_name = re.sub(r'[^\w\-.]', '_', self.filename)
        report_path = os.path.join(self.output_dir, f"malware_report_{safe_name}.md")

        verdict = self._get_verdict()
        lines = []

        # ── Header ──
        lines.append(f"# Malware Analysis Report — {self.filename}")
        lines.append("")
        lines.append(f"| Field | Value |")
        lines.append(f"|---|---|")
        lines.append(f"| Date | {now} |")
        lines.append(f"| Analyst | triage.py v{VERSION} (Automated Static Analysis) |")
        lines.append(f"| File | `{self.filename}` |")
        lines.append(f"| SHA-256 | `{self.file_info.get('sha256', 'N/A')}` |")
        lines.append(f"| Score | **{self.suspicion_score}/10** — {verdict} |")
        lines.append("")

        # ── 1. Conclusion / Summary ──
        lines.append("## 1. Kết luận")
        lines.append("")
        if self.suspicion_score >= 7:
            lines.append(f"**Mẫu có dấu hiệu mã độc rõ ràng.** "
                          f"Điểm đánh giá: {self.suspicion_score}/10.")
        elif self.suspicion_score >= 4:
            lines.append(f"**Mẫu có một số dấu hiệu đáng ngờ cần điều tra thêm.** "
                          f"Điểm đánh giá: {self.suspicion_score}/10.")
        else:
            lines.append(f"**Không phát hiện dấu hiệu mã độc rõ ràng từ phân tích tĩnh.** "
                          f"Điểm đánh giá: {self.suspicion_score}/10.")
        lines.append("")

        if self.findings:
            lines.append("Phát hiện chính:")
            lines.append("")
            for f in self.findings:
                lines.append(f"- {f}")
            lines.append("")

        # ── 2. File Identification ──
        lines.append("## 2. Định danh file")
        lines.append("")
        lines.append("| Thuộc tính | Giá trị |")
        lines.append("|---|---|")
        lines.append(f"| Tên file | `{self.file_info.get('filename', 'N/A')}` |")
        lines.append(f"| Kích thước | {self.file_info.get('size_human', 'N/A')} ({self.file_info.get('size', 0):,} bytes) |")
        lines.append(f"| Loại file | {self.file_info.get('file_type', 'N/A').upper()} — {self.file_info.get('file_output', 'N/A')} |")
        lines.append(f"| MD5 | `{self.file_info.get('md5', 'N/A')}` |")
        lines.append(f"| SHA-1 | `{self.file_info.get('sha1', 'N/A')}` |")
        lines.append(f"| SHA-256 | `{self.file_info.get('sha256', 'N/A')}` |")
        lines.append(f"| Entropy | {self.file_info.get('entropy', 'N/A')} / 8.0 |")
        lines.append(f"| Magic bytes | `{self.file_info.get('magic_hex', 'N/A')}` |")
        lines.append("")

        # ── 2b. VirusTotal Results ──
        if self.vt_result:
            lines.append("## 2b. VirusTotal Lookup")
            lines.append("")
            if self.vt_result.get("found"):
                mal = self.vt_result.get("malicious", 0)
                total = self.vt_result.get("total", 0)
                label = self.vt_result.get("score_label", "unknown")
                threat = self.vt_result.get("popular_threat_label", "")
                lines.append("| Thuộc tính | Giá trị |")
                lines.append("|---|---|")
                lines.append(f"| Detection | {mal}/{total} engines |")
                lines.append(f"| Verdict | **{label.upper()}** |")
                if threat:
                    lines.append(f"| Threat Label | {threat} |")
                if self.vt_result.get("popular_threat_names"):
                    names = ", ".join(self.vt_result["popular_threat_names"][:3])
                    lines.append(f"| Threat Names | {names} |")
                lines.append(f"| VT Link | [{self.vt_result.get('link', 'N/A')}]({self.vt_result.get('link', '#')}) |")
                lines.append("")
            else:
                lines.append(f"Hash chưa được ghi nhận trên VirusTotal (chưa ai submit).")
                lines.append("")
                lines.append(f"Link: {self.vt_result.get('link', 'N/A')}")
                lines.append("")

        # ── 2c. Digital Signature ──
        if self.signature_info and self.signature_info.get("signer"):
            lines.append("## 2c. Chữ ký số")
            lines.append("")
            lines.append("| Thuộc tính | Giá trị |")
            lines.append("|---|---|")
            lines.append(f"| Signer | {self.signature_info['signer']} |")
            if self.signature_info.get("issuer"):
                lines.append(f"| Issuer | {self.signature_info['issuer']} |")
            lines.append(f"| Valid | {'Yes' if self.signature_info.get('valid') else 'Unverified'} |")
            is_trusted = self.signature_info.get("signer", "").lower() in TRUSTED_PUBLISHERS
            lines.append(f"| Trusted Publisher | {'Yes ✓' if is_trusted else 'No'} |")
            lines.append(f"| Method | {self.signature_info.get('method', 'N/A')} |")
            lines.append("")

        # ── 3. Static Analysis ──
        lines.append("## 3. Phân tích tĩnh")
        lines.append("")

        if self.file_type == "pe" and self.pe_info:
            lines.append("### PE Analysis")
            lines.append("")
            lines.append("| Thuộc tính | Giá trị |")
            lines.append("|---|---|")
            lines.append(f"| Kiến trúc | {self.pe_info.get('type_str', 'N/A')} |")
            lines.append(f"| Image Base | {self.pe_info.get('image_base', 'N/A')} |")
            lines.append(f"| Entry Point | {self.pe_info.get('entry_point', 'N/A')} |")
            lines.append(f"| Compile Time | {self.pe_info.get('compile_time', 'N/A')} |")
            lines.append(f"| Subsystem | {self.pe_info.get('subsystem', 'N/A')} |")
            lines.append(f"| Sections | {self.pe_info.get('num_sections', 'N/A')} |")
            signed_str = "No"
            if self.pe_info.get("signed"):
                signer = self.pe_info.get("signer", "")
                if signer:
                    trusted = " ✓ TRUSTED" if self.pe_info.get("trusted_signer") else ""
                    signed_str = f"Yes — {signer}{trusted}"
                else:
                    signed_str = "Yes (signer unknown)"
            lines.append(f"| Signed | {signed_str} |")
            lines.append("")

            # Sections table
            if self.pe_info.get("sections"):
                lines.append("#### Section Table")
                lines.append("")
                lines.append("| Name | Virtual Size | Raw Size | Entropy | Flags |")
                lines.append("|---|---|---|---|---|")
                for sec in self.pe_info["sections"]:
                    marker = " ⚠" if sec["entropy"] > 7.2 else ""
                    lines.append(f"| `{sec['name']}` | {sec['virtual_size']:,} | "
                                  f"{sec['raw_size']:,} | {sec['entropy']:.3f}{marker} | "
                                  f"{sec['characteristics']} |")
                lines.append("")

            # Packers
            if self.pe_info.get("packers_detected"):
                lines.append(f"**Packer detected:** {', '.join(self.pe_info['packers_detected'])}")
                lines.append("")

            # Suspicious APIs
            if self.pe_info.get("suspicious_apis"):
                lines.append("#### Suspicious API Imports")
                lines.append("")
                for cat, funcs in self.pe_info["suspicious_apis"].items():
                    lines.append(f"**{cat}:**")
                    for fn in funcs:
                        lines.append(f"- `{fn}`")
                    lines.append("")

            # Exports
            if self.pe_info.get("exports"):
                lines.append(f"#### Exports ({len(self.pe_info['exports'])})")
                lines.append("")
                for exp in self.pe_info["exports"][:20]:
                    lines.append(f"- `{exp}`")
                if len(self.pe_info["exports"]) > 20:
                    lines.append(f"- ... +{len(self.pe_info['exports'])-20} more")
                lines.append("")

        elif self.file_type == "script" and self.script_info:
            lines.append("### Script Analysis")
            lines.append("")
            lines.append(f"- Script type: **{self.script_info.get('script_type', 'unknown').upper()}**")
            lines.append(f"- Lines: {self.script_info.get('size_lines', 'N/A')}")
            lines.append("")

            if self.script_info.get("findings"):
                lines.append("#### Suspicious Patterns")
                lines.append("")
                for cat, matches in self.script_info["findings"].items():
                    lines.append(f"**{cat}** ({len(matches)} matches):")
                    for text, _ in matches[:5]:
                        lines.append(f"- `{text}`")
                    lines.append("")

            if self.script_info.get("encoded_commands"):
                lines.append("#### Decoded Encoded Commands")
                lines.append("")
                for cmd in self.script_info["encoded_commands"][:3]:
                    lines.append(f"```")
                    lines.append(cmd[:500])
                    lines.append(f"```")
                    lines.append("")

        elif self.file_type == "office" and self.office_info:
            lines.append("### Office Document Analysis")
            lines.append("")
            lines.append(f"- Macros: **{'DETECTED' if self.office_info.get('macro_detected') else 'None'}**")
            lines.append("")

            if self.office_info.get("findings"):
                lines.append("#### Suspicious Macro Keywords")
                lines.append("")
                for cat, kws in self.office_info["findings"].items():
                    lines.append(f"**{cat}:** {', '.join(kws)}")
                lines.append("")

            if self.office_info.get("external_refs"):
                lines.append("#### External References")
                lines.append("")
                for ref in self.office_info["external_refs"]:
                    lines.append(f"- `{defang(ref)}`")
                lines.append("")

        # ── 3b. Behaviors (PMA ch. 11) ──
        lines.extend(self._behavior_report_lines())

        # ── 4. Strings (notable) ──
        lines.append("## 4. Chuỗi đáng chú ý")
        lines.append("")
        # Filter interesting strings
        interesting = [s for s in self.raw_strings
                       if any(kw in s.lower() for kw in
                              ["http", "password", "admin", "cmd", "shell",
                               "exec", "download", "upload", "inject",
                               "hook", "crypt", "key", "token", "registry",
                               "mutex", "pipe", "socket", "connect"])][:30]
        if interesting:
            lines.append("```")
            for s in interesting:
                lines.append(s[:120])
            lines.append("```")
        else:
            lines.append("Không tìm thấy chuỗi đáng chú ý nào.")
        lines.append("")

        # ── 5. IOC Summary ──
        lines.append("## 5. Indicators of Compromise (IOCs)")
        lines.append("")

        ioc_sections = [
            ("Network — URLs", "urls"),
            ("Network — IPs", "ipv4"),
            ("Network — Domains", "domains"),
            ("File Paths (Windows)", "file_paths_windows"),
            ("File Paths (Unix)", "file_paths_unix"),
            ("Registry Keys", "registry_keys"),
            ("Mutexes", "mutexes"),
            ("User-Agents", "user_agents"),
            ("Emails", "emails"),
        ]

        has_iocs = False
        for title, key in ioc_sections:
            items = self.iocs.get(key, [])
            if items:
                has_iocs = True
                lines.append(f"### {title}")
                lines.append("")
                lines.append("| # | Value |")
                lines.append("|---|---|")
                for i, item in enumerate(items[:20], 1):
                    display = defang(item) if key in ("urls", "ipv4", "domains") else item
                    lines.append(f"| {i} | `{display}` |")
                lines.append("")

        if not has_iocs:
            lines.append("Không trích xuất được IOC nào từ phân tích tĩnh.")
            lines.append("")

        # ── 6. MITRE ATT&CK ──
        lines.append("## 6. MITRE ATT&CK Mapping")
        lines.append("")

        if self.mitre_techniques:
            # Deduplicate
            seen = set()
            unique = []
            for t in self.mitre_techniques:
                tid = t["technique_id"]
                if tid not in seen:
                    seen.add(tid)
                    unique.append(t)

            lines.append("| Technique ID | Name | Evidence |")
            lines.append("|---|---|---|")
            for t in unique:
                lines.append(f"| {t['technique_id']} | {t['technique_name']} | {t['evidence']} |")
            lines.append("")
        else:
            lines.append("Chưa mapping được kỹ thuật MITRE ATT&CK nào.")
            lines.append("")

        # ── 7. YARA ──
        lines.append("## 7. YARA Matches")
        lines.append("")
        if self.yara_matches:
            lines.append("| Rule | Source | Tags |")
            lines.append("|---|---|---|")
            for ym in self.yara_matches:
                tags = ", ".join(ym["tags"]) if ym["tags"] else "—"
                lines.append(f"| {ym['rule']} | {ym['source']} | {tags} |")
        elif self.yara_rules_path:
            lines.append("✓ Đã quét YARA rules — không phát hiện rule nào khớp.")
        else:
            lines.append("⚠ Chưa cấu hình YARA rules. Sử dụng `--yara-rules <path>` để bật quét YARA.")
        lines.append("")

        # ── 7b. Network IOC Verification ──
        if hasattr(self, 'network_ioc_verification') and self.network_ioc_verification:
            nv = self.network_ioc_verification
            lines.append("## 7b. Network IOC Verification")
            lines.append("")
            lines.append(f"Tổng domains kiểm tra: {nv['total_domains']} | "
                         f"VT checked: {nv['vt_checked']} | "
                         f"Malicious: {len(nv['malicious_domains'])} | "
                         f"DGA suspect: {len(nv['dga_domains'])} | "
                         f"Clean: {len(nv['clean_domains'])}")
            lines.append("")

            if nv['malicious_domains']:
                lines.append("### Domains flagged malicious (VirusTotal)")
                lines.append("")
                lines.append("| Domain | VT Detections | Label | Link |")
                lines.append("|---|---|---|---|")
                for d in nv['malicious_domains']:
                    lines.append(
                        f"| `{defang(d['domain'])}` | "
                        f"{d['vt_malicious']}/{d['vt_total']} | "
                        f"{d['vt_label']} | "
                        f"[VT]({d['link']}) |"
                    )
                lines.append("")

            if nv['dga_domains']:
                lines.append("### DGA-suspect domains (high entropy)")
                lines.append("")
                lines.append("| Domain | Entropy | Indicators |")
                lines.append("|---|---|---|")
                for d in nv['dga_domains']:
                    lines.append(
                        f"| `{defang(d['domain'])}` | "
                        f"{d['entropy']:.2f} | "
                        f"{', '.join(d['reasons'])} |"
                    )
                lines.append("")

            if not nv['malicious_domains'] and not nv['dga_domains']:
                lines.append("✓ Không phát hiện domain đáng ngờ.")
                lines.append("")

        # ── 8. Suspicion Assessment ──
        lines.append("## 8. Đánh giá mức độ nghi ngờ")
        lines.append("")
        lines.append(f"**Score: {self.suspicion_score}/10 — {verdict}**")
        lines.append("")
        lines.append("### Tăng điểm nghi ngờ")
        lines.append("")
        lines.append("| Điểm | Lý do |")
        lines.append("|---|---|")
        for pts, reason in self.suspicion_reasons:
            lines.append(f"| +{pts} | {reason} |")
        lines.append("")

        if self.trust_reductions:
            lines.append("### Giảm điểm (tín hiệu tin cậy)")
            lines.append("")
            lines.append("| Điểm | Lý do |")
            lines.append("|---|---|")
            for pts, reason in self.trust_reductions:
                lines.append(f"| -{pts} | {reason} |")
            lines.append("")

        # ── 9. Recommendations ──
        lines.append("## 9. Khuyến nghị")
        lines.append("")
        if self.suspicion_score >= 7:
            lines.append("- **CÁCH LY MẪU** ngay lập tức — không thực thi trên môi trường production")
            lines.append("- Tiến hành phân tích động trong sandbox (Cuckoo/ANY.RUN/Joe Sandbox)")
            lines.append("- Kiểm tra C2 indicators trên SIEM/firewall/proxy logs")
            lines.append("- Tìm kiếm IOC trên các endpoint khác trong mạng")
            lines.append("- Báo cáo incident response team")
        elif self.suspicion_score >= 4:
            lines.append("- Tiến hành phân tích thêm: dynamic analysis hoặc reverse engineering sâu hơn")
            lines.append("- Kiểm tra hash trên VirusTotal, MalwareBazaar, Hybrid Analysis")
            lines.append("- Giám sát IOC trên hệ thống logging")
        else:
            lines.append("- Mẫu có vẻ lành tính, nhưng nên kiểm tra hash trên VirusTotal để xác nhận")
            lines.append("- Nếu có nghi ngờ, tiến hành phân tích động trong sandbox")
        lines.append("")

        # ── 10. Methodology ──
        lines.append("## 10. Phương pháp phân tích")
        lines.append("")
        lines.append(f"- Tool: `triage.py v{VERSION}` — Automated Static Analysis Pipeline")
        libs = []
        if HAS_PEFILE:
            libs.append("pefile")
        if HAS_OLETOOLS:
            libs.append("oletools")
        if HAS_YARA:
            libs.append("yara-python")
        if HAS_CAPSTONE:
            libs.append("capstone")
        lines.append(f"- Libraries: {', '.join(libs) if libs else 'standard library only'}")
        lines.append(f"- Analysis type: Static only — không thực thi mẫu")
        lines.append(f"- Thời gian: {now}")
        lines.append("")

        # Write report
        report_content = "\n".join(lines)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_content)

        return report_path

    def _behavior_report_lines(self) -> list:
        """Markdown for section 3b (behavior rules)."""
        L = ["## 3b. Hành vi mã độc (Practical Malware Analysis ch. 11)", ""]
        if not self.behaviors:
            L += ["Không rule hành vi nào khớp (downloader/launcher, backdoor/reverse shell, credential "
                  "stealer, persistence, privilege escalation, rootkit/hooking).", ""]
            return L
        trusted = any(h.get("note") for h in self.behaviors)
        if trusted:
            L += ["> File có chữ ký hợp lệ của publisher tin cậy: các hành vi dưới đây chỉ để tham khảo, "
                  "không cộng điểm.", ""]
        L += ["| Nhóm | Hành vi | Điểm | ATT&CK | Bằng chứng |", "|---|---|---|---|---|"]
        for h in self.behaviors:
            mt = f"{h['mitre'][0]} {h['mitre'][1]}" if h.get("mitre") else "—"
            ev = "; ".join(h["evidence"][:5]).replace("|", "\\|").replace("`", "'")
            pts = f"+{h.get('points_applied', 0)}"
            if h.get("points") and not h.get("points_applied"):
                pts = "+0 (đã đạt trần điểm hành vi)"
            elif h.get("note"):
                pts = "0 (tham khảo)"
            L.append(f"| {h['family']} | **{h['title']}** (`{h['id']}`) | {pts} | {mt} | {ev} |")
        L.append("")
        L += ["<details><summary>Giải thích từng hành vi</summary>", ""]
        for fam in FAMILIES:
            fam_hits = [h for h in self.behaviors if h["family"] == fam]
            if not fam_hits:
                continue
            L.append(f"**{fam}**")
            L.append("")
            for h in fam_hits:
                L.append(f"- `{h['id']}` — {h['detail']}")
            L.append("")
        L += ["</details>", ""]
        if self.process_context:
            L += ["**Tiến trình liên quan:** " + ", ".join(
                f"`{p['name']}` ({p['behavior']})" for p in self.process_context), ""]
        L += ["Rule khớp là bằng chứng tĩnh (import, export, chuỗi, entry point), không phải xác nhận động: "
              "cần xác minh trong disassembly/IDA trước khi kết luận.", ""]
        return L

    def _generate_iocs_json(self) -> str:
        """Generate structured IOCs JSON matching reference format."""
        safe_name = re.sub(r'[^\w\-.]', '_', self.filename)
        iocs_path = os.path.join(self.output_dir, f"IOCs_{safe_name}.json")

        output = {
            "analysis": "static only; automated triage — no sample execution",
            "tool": f"triage.py v{VERSION}",
            "timestamp": datetime.datetime.now().isoformat(),
            "sample_info": {
                "filename": self.filename,
                "filepath": self.sample_path,
                "size": self.file_info.get("size", 0),
                "file_type": self.file_type,
            },
            "sha256": self.file_info.get("sha256", ""),
            "md5": self.file_info.get("md5", ""),
            "sha1": self.file_info.get("sha1", ""),
            "suspicion_score": self.suspicion_score,
            "verdict": self._get_verdict(),
        }

        # ── Network IOCs ──
        network = []
        for url in self.iocs["urls"]:
            network.append({
                "type": "url",
                "value": url,
                "defanged": defang(url),
                "status": "extracted from strings; not contacted",
                "confidence": "medium static",
            })
        for ip in self.iocs["ipv4"]:
            network.append({
                "type": "ipv4",
                "value": ip,
                "defanged": defang(ip),
                "status": "extracted from strings",
                "confidence": "medium static",
            })
        for ip in self.iocs["ipv6"]:
            network.append({
                "type": "ipv6",
                "value": ip,
                "status": "extracted from strings",
                "confidence": "low static",
            })
        for dom in self.iocs["domains"]:
            network.append({
                "type": "domain",
                "value": dom,
                "defanged": defang(dom),
                "status": "extracted from strings; DNS not resolved",
                "confidence": "medium static",
            })
        for email in self.iocs["emails"]:
            network.append({
                "type": "email",
                "value": email,
                "confidence": "low static",
            })
        for ua in self.iocs["user_agents"]:
            network.append({
                "type": "user_agent",
                "value": ua,
                "confidence": "low static",
            })
        output["network"] = network

        # ── Filesystem IOCs ──
        filesystem = []
        for path in self.iocs["file_paths_windows"]:
            filesystem.append({
                "path": path,
                "behavior": "referenced in binary strings",
                "confidence": "medium static",
            })
        for path in self.iocs["file_paths_unix"]:
            filesystem.append({
                "path": path,
                "behavior": "referenced in binary strings",
                "confidence": "medium static",
            })
        output["filesystem"] = filesystem

        # ── Registry IOCs ──
        registry = []
        fired = {h["id"]: h for h in self.behaviors}
        for key in self.iocs["registry_keys"]:
            low = key.lower()
            is_persist = any(p in low for p in PERSISTENCE_REGISTRY_HINTS + ("\\startup",))
            behavior = "persistence location" if is_persist else "referenced in strings"
            rule = next((h for rid, h in fired.items() if h["family"] == "Persistence"
                         and _key_matches_rule(low, rid)), None)
            if rule:
                behavior = f"persistence: {rule['title']} ({rule['id']})"
            registry.append({
                "key": key,
                "behavior": behavior,
                "persistence_confirmed": False,
                "standalone_ioc": is_persist,
            })
        output["registry"] = registry

        # ── Process context (PMA ch. 11 targets: lsass, winlogon, svchost ...) ──
        if self.process_context:
            output["process_context"] = self.process_context

        # ── Mutex IOCs ──
        if self.iocs["mutexes"]:
            output["mutexes"] = [
                {"value": m, "confidence": "medium static"}
                for m in self.iocs["mutexes"]
            ]

        # ── Crypto wallets ──
        if self.iocs["crypto_wallets"]:
            output["crypto_wallets"] = self.iocs["crypto_wallets"]

        # ── Base64 decoded content ──
        if self.iocs["base64_decoded"]:
            output["base64_decoded"] = self.iocs["base64_decoded"]

        # ── PE-specific metadata ──
        if self.pe_info:
            pe_meta = {
                "type": self.pe_info.get("type_str", ""),
                "compile_time": self.pe_info.get("compile_time", ""),
                "num_sections": self.pe_info.get("num_sections", 0),
            }
            if self.pe_info.get("packers_detected"):
                pe_meta["packers"] = self.pe_info["packers_detected"]
            if self.pe_info.get("suspicious_apis"):
                pe_meta["suspicious_api_categories"] = list(
                    self.pe_info["suspicious_apis"].keys()
                )
            if self.pe_info.get("exports"):
                pe_meta["num_exports"] = len(self.pe_info["exports"])
            output["pe_metadata"] = pe_meta

        # ── Script-specific metadata ──
        if self.script_info:
            script_meta = {
                "type": self.script_info.get("script_type", ""),
                "lines": self.script_info.get("size_lines", 0),
            }
            if self.script_info.get("findings"):
                script_meta["suspicious_categories"] = list(
                    self.script_info["findings"].keys()
                )
            if self.script_info.get("encoded_commands"):
                script_meta["has_encoded_commands"] = True
            output["script_metadata"] = script_meta

        # ── Office-specific metadata ──
        if self.office_info and self.office_info.get("macro_detected"):
            office_meta = {
                "macro_detected": True,
            }
            if self.office_info.get("findings"):
                office_meta["suspicious_categories"] = list(
                    self.office_info["findings"].keys()
                )
            if self.office_info.get("external_refs"):
                office_meta["external_references"] = self.office_info["external_refs"]
            output["office_metadata"] = office_meta

        # ── MITRE ATT&CK ──
        if self.mitre_techniques:
            seen = set()
            unique = []
            for t in self.mitre_techniques:
                tid = t["technique_id"]
                if tid not in seen:
                    seen.add(tid)
                    unique.append(t)
            output["mitre_attck"] = unique

        # ── YARA ──
        if self.yara_matches:
            output["yara_matches"] = self.yara_matches

        # ── Behaviors (PMA ch. 11) + alerts in the shape the web UI lists ──
        if self.behaviors:
            output["behaviors"] = [
                {k: h[k] for k in ("id", "family", "title", "detail", "mitre", "points", "points_applied",
                                   "evidence", "apis", "note") if k in h}
                for h in self.behaviors
            ]
            output["alerts"] = [{
                "tool": BEHAVIOR_TOOL,
                "title": f"{h['family']}: {h['title']}",
                "points": h.get("points_applied", 0),
                "count": len(h["evidence"]),
                "mitre": h["mitre"],
                "examples": [{"rule": h["id"], "evidence": e} for e in h["evidence"][:5]],
            } for h in self.behaviors]

        # ── VirusTotal results ──
        if self.vt_result:
            output["virustotal"] = self.vt_result

        # ── Digital signature ──
        if self.signature_info and self.signature_info.get("signer"):
            output["digital_signature"] = {
                "signer": self.signature_info["signer"],
                "issuer": self.signature_info.get("issuer", ""),
                "valid": self.signature_info.get("valid", False),
                "trusted_publisher": self.signature_info.get("signer", "").lower() in TRUSTED_PUBLISHERS,
                "method": self.signature_info.get("method", ""),
            }

        # ── Suspicion scoring breakdown ──
        output["scoring"] = {
            "total": self.suspicion_score,
            "max": 10,
            "verdict": self._get_verdict(),
            "breakdown": [
                {"points": pts, "reason": reason}
                for pts, reason in self.suspicion_reasons
            ],
            "trust_reductions": [
                {"points": pts, "reason": reason}
                for pts, reason in self.trust_reductions
            ],
        }

        # Write JSON
        with open(iocs_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        return iocs_path

    # ── Full strings dump ──

    def _generate_full_strings(self) -> str:
        """Dump all extracted strings to a text file."""
        safe_name = re.sub(r'[^\w\-.]', '_', self.filename)
        path = os.path.join(self.output_dir, f"full_strings_{safe_name}.txt")

        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# Full strings extracted from: {self.filename}\n")
            f.write(f"# Total: {len(self.raw_strings)} strings (min length 6)\n")
            f.write(f"# SHA-256: {self.file_info.get('sha256', 'N/A')}\n")
            f.write(f"# Generated by triage v{VERSION}\n")
            f.write(f"#{'─'*60}\n\n")
            for i, s in enumerate(self.raw_strings, 1):
                f.write(f"{i:6d}  {s}\n")

        return path

    # ── Full IOC dump (all IOCs, unfiltered) ──

    def _generate_full_iocs(self) -> str:
        """Dump all IOCs (before network verification filtering) to JSON."""
        safe_name = re.sub(r'[^\w\-.]', '_', self.filename)
        path = os.path.join(self.output_dir, f"full_iocs_{safe_name}.json")

        output = {
            "description": "All extracted IOCs (unfiltered, before network verification)",
            "tool": f"triage v{VERSION}",
            "timestamp": datetime.datetime.now().isoformat(),
            "sample": {
                "filename": self.filename,
                "sha256": self.file_info.get("sha256", ""),
            },
        }

        # Copy all IOC categories
        for key, values in self.iocs.items():
            if values:
                if key in ("urls", "ipv4", "domains"):
                    output[key] = [
                        {"value": v, "defanged": defang(v)} for v in values
                    ]
                else:
                    output[key] = values

        # Include network verification results if available
        if hasattr(self, "network_ioc_verification") and self.network_ioc_verification:
            output["network_verification"] = self.network_ioc_verification

        with open(path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        return path

    # ── Full import / export functions ──

    def _generate_full_imports_exports(self) -> str:
        """Dump all import and export functions to a text file."""
        safe_name = re.sub(r'[^\w\-.]', '_', self.filename)
        path = os.path.join(self.output_dir, f"full_imports_exports_{safe_name}.txt")

        with open(path, "w", encoding="utf-8") as f:
            f.write(f"# Import / Export functions: {self.filename}\n")
            f.write(f"# SHA-256: {self.file_info.get('sha256', 'N/A')}\n")
            f.write(f"# File type: {self.file_type}\n")
            f.write(f"# Generated by triage v{VERSION}\n")
            f.write(f"#{'─'*60}\n\n")

            if self.file_type == "pe" and self.pe_info:
                # ── Imports ──
                all_imports = self.pe_info.get("all_imports", [])
                f.write(f"{'='*60}\n")
                f.write(f"  IMPORTS ({len(all_imports)} functions)\n")
                f.write(f"{'='*60}\n\n")

                if all_imports:
                    # Group by DLL
                    dll_groups = {}
                    for dll, func in all_imports:
                        dll_groups.setdefault(dll, []).append(func)

                    for dll in sorted(dll_groups.keys(), key=str.lower):
                        funcs = dll_groups[dll]
                        f.write(f"[{dll}] ({len(funcs)} functions)\n")
                        for func in sorted(funcs):
                            f.write(f"    {func}\n")
                        f.write("\n")
                else:
                    f.write("  (no import table found)\n\n")

                # ── Exports ──
                exports = self.pe_info.get("exports", [])
                f.write(f"{'='*60}\n")
                f.write(f"  EXPORTS ({len(exports)} functions)\n")
                f.write(f"{'='*60}\n\n")

                if exports:
                    for exp in sorted(exports):
                        f.write(f"    {exp}\n")
                else:
                    f.write("  (no exports)\n")

            elif self.file_type == "script" and self.script_info:
                f.write("  File type: Script\n")
                f.write(f"  Script type: {self.script_info.get('script_type', 'unknown')}\n\n")
                if self.script_info.get("findings"):
                    f.write("  Detected patterns:\n")
                    for cat, matches in self.script_info["findings"].items():
                        f.write(f"\n  [{cat}]\n")
                        for text, _ in matches:
                            f.write(f"    {text}\n")
                if self.script_info.get("encoded_commands"):
                    f.write(f"\n  Decoded encoded commands:\n")
                    for cmd in self.script_info["encoded_commands"]:
                        f.write(f"    {cmd[:500]}\n")

            elif self.file_type == "elf":
                f.write("  File type: ELF\n\n")
                # Try to get symbol table
                from triage.utils import run_cmd
                nm_out = run_cmd(["nm", "-D", self.sample_path])
                if nm_out:
                    f.write("  Dynamic symbols (nm -D):\n\n")
                    f.write(nm_out)
                else:
                    f.write("  (could not read symbol table)\n")

            else:
                f.write(f"  File type '{self.file_type}' — no import/export data available.\n")

        return path


# Which persistence rule explains a registry key (for the IOC "behavior" text).
_RULE_KEYS = {
    "PMA11-APPINIT": ("appinit_dlls", "currentversion\\windows"),
    "PMA11-WINLOGON": ("\\winlogon",),
    "PMA11-SVCHOST-DLL": ("\\svchost", "servicedll", "\\services\\"),
    "PMA11-SERVICE-INSTALL": ("\\services\\",),
    "PMA11-PERSIST-RUN": ("\\run",),
}


def _key_matches_rule(key_lower, rule_id):
    return any(h in key_lower for h in _RULE_KEYS.get(rule_id, ()))
