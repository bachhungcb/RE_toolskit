"""Markdown report for one sandbox run (Vietnamese, like the static reports)."""
import datetime

from .procmon import process_tree
from .util import defang, env_path, md_cell

SEV_VI = {"high": "Cao", "medium": "Trung bình", "low": "Thấp"}


def _table(headers, rows, limit=60):
    if not rows:
        return "_Không có._\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows[:limit]:
        out.append("| " + " | ".join(md_cell(c) for c in r) + " |")
    if len(rows) > limit:
        out.append(f"\n_… và {len(rows) - limit} dòng nữa (xem dynamic_summary.json)._")
    return "\n".join(out) + "\n"


def _ts(epoch):
    try:
        return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%H:%M:%S")
    except (TypeError, ValueError, OverflowError):
        return ""


def render_report(s):
    run, meta, pm, net = s["run"], s["guest"], s["procmon"], s["network"]
    name = run.get("filename") or meta.get("sample_name") or "sample"
    L = []
    L.append(f"# Báo cáo phân tích động: {md_cell(name)}\n")
    L.append(f"_Tạo bởi {s['tool']} lúc {s['generated']}. Mẫu được chạy thật trong VM cô lập "
             f"(mạng host-only, INetSim), theo quy trình Basic Dynamic Analysis của PMA ch.3._\n")

    # 1. Conclusion
    L.append("## 1. Kết luận\n")
    L.append(f"**{s['verdict']}**, điểm động {s['score']}/10.\n")
    highs = [f for f in s["behaviors"] if f["severity"] == "high"]
    if highs:
        L.append("Hành vi mức cao quan sát được:\n")
        for f in highs[:10]:
            L.append(f"- **{f['title']}** (`{f['id']}`): {md_cell(f['evidence'][0], 200)}")
        L.append("")
    if not pm["available"]:
        L.append("> ⚠️ Không có log Procmon: kiểm tra Procmon trong VM (cần quyền admin, UAC tắt).\n")
    elif pm["tree_events"] == 0:
        L.append("> ⚠️ Procmon không ghi nhận sự kiện nào của tiến trình mẫu: mẫu có thể thoát ngay, "
                 "cần tham số/export khác, hoặc phát hiện môi trường ảo (PMA ch.17).\n")

    # 2. Identification + environment
    L.append("## 2. Định danh và môi trường chạy\n")
    L.append(_table(["Thuộc tính", "Giá trị"], [
        ["SHA-256", run.get("sha256", "")], ["MD5", run.get("md5", "")], ["Kích thước", run.get("size", "")],
        ["Đường dẫn trong VM", meta.get("sample_guest_path", "")],
        ["Lệnh khởi chạy", meta.get("launch_command", "")],
        ["PID khởi chạy", meta.get("launcher_pid", "")],
        ["Mã thoát", meta.get("exit_code") if meta.get("exit_code") is not None else "vẫn chạy khi hết giờ"],
        ["Thời gian chạy", f"{meta.get('duration', '')} giây ({meta.get('start_utc', '')} → {meta.get('end_utc', '')} UTC)"],
        ["VM / snapshot", f"{run.get('vm', '')} / {run.get('snapshot', '')}"],
        ["Hệ điều hành khách", meta.get("os", "")],
        ["Quyền admin trong VM", meta.get("is_admin", "")],
        ["pcap / INetSim log", f"{'có' if s['pcap']['available'] else 'không'} / {'có' if s['inetsim']['available'] else 'không'}"],
    ], limit=50))
    if meta.get("errors"):
        L.append("Lỗi khi thu thập trong VM:\n")
        for e in meta["errors"][:20]:
            L.append(f"- {md_cell(e)}")
        L.append("")

    # 3. Behaviours
    L.append("## 3. Hành vi phát hiện\n")
    L.append(_table(["Mức", "Rule", "Hành vi", "Bằng chứng", "Tham chiếu"],
                    [[SEV_VI[f["severity"]], f["id"], f["title"], "; ".join(f["evidence"][:3]), f["reference"]]
                     for f in s["behaviors"]]))

    # 4. Process tree
    L.append("## 4. Cây tiến trình (Procmon)\n")
    tree = process_tree(pm["processes"])
    if tree:
        L.append("```\n" + "\n".join(tree[:80]) + "\n```\n")
    else:
        L.append("_Không có._\n")
    alive = s["processes_alive"]["new_alive"]
    if alive:
        L.append("Tiến trình mới còn sống khi kết thúc (mọi tiến trình mới trong VM, kể cả của Windows):\n")
        L.append(_table(["PID", "PPID", "Tên", "Command line"],
                        [[p["pid"], p["ppid"], p["name"], p["command_line"] or p["path"]] for p in alive], limit=40))
    ops = sorted(pm["operations"].items(), key=lambda kv: -kv[1])[:15]
    if ops:
        L.append(f"Tổng {pm['tree_events']} sự kiện của cây tiến trình mẫu (trên {pm['total_events']} sự kiện Procmon). "
                 "Nhiều nhất: " + ", ".join(f"{k} ({v})" for k, v in ops) + ".\n")

    # 5. Files
    L.append("## 5. Hệ thống tệp\n")
    L.append("### 5.1 File tạo / ghi (Procmon)\n")
    rows = [[e.get("result", "Write"), env_path(e["path"]), f"{e['process']} ({e['pid']})", e["time"]]
            for e in pm["files_created"]]
    created = {e["path"].lower() for e in pm["files_created"]}
    rows += [["Write", env_path(e["path"]), f"{e['process']} ({e['pid']})", e["time"]]
             for e in pm["files_written"] if e["path"].lower() not in created]
    L.append(_table(["Thao tác", "Đường dẫn", "Tiến trình", "Thời điểm"], rows))
    L.append("### 5.2 File thả ra (so sánh snapshot, đã chép về `guest/dropped/`)\n")
    L.append(_table(["Trạng thái", "Đường dẫn", "Kích thước", "PE", "SHA-256"],
                    [[d["status"], env_path(d["path"]), d["size"], "có" if d["is_pe"] else "", d["sha256"]]
                     for d in s["files"]["dropped"]]))
    if pm["files_deleted"] or pm["files_renamed"]:
        L.append("### 5.3 File xoá / đổi tên\n")
        L.append(_table(["Thao tác", "Đường dẫn", "Đích", "Tiến trình"],
                        [["Delete", env_path(e["path"]), "", f"{e['process']} ({e['pid']})"] for e in pm["files_deleted"]] +
                        [["Rename", env_path(e["path"]), env_path(e["new_path"]), f"{e['process']} ({e['pid']})"]
                         for e in pm["files_renamed"]]))

    # 6. Registry
    L.append("## 6. Registry\n")
    L.append("### 6.1 Ghi registry của tiến trình mẫu (Procmon)\n")
    L.append(_table(["Thao tác", "Khoá", "Dữ liệu", "Tiến trình"],
                    [["SetValue", e["key"], e["data"], f"{e['process']} ({e['pid']})"] for e in pm["reg_set"]] +
                    [["CreateKey", e["key"], "", f"{e['process']} ({e['pid']})"] for e in pm["reg_created"]] +
                    [[e["op"], e["key"], "", f"{e['process']} ({e['pid']})"] for e in pm["reg_deleted"]]))
    rd = s["registry_diff"]
    L.append("### 6.2 So sánh snapshot registry (kiểu Regshot)\n")
    if not rd["available"]:
        L.append("_Không có snapshot registry._\n")
    else:
        L.append("_Gồm cả thay đổi của chính Windows trong lúc chạy; đối chiếu với 6.1._\n")
        L.append(_table(["Loại", "Khoá", "Giá trị", "Dữ liệu"],
                        [["Key mới", k, "", ""] for k in rd["keys_added"]] +
                        [["Value mới", v["key"], v["value"], v["data"]] for v in rd["values_added"]] +
                        [["Value sửa", v["key"], v["value"], f"{v['old']} → {v['data']}"] for v in rd["values_modified"]] +
                        [["Value xoá", v["key"], v["value"], v["data"]] for v in rd["values_deleted"]] +
                        [["Key xoá", k, "", ""] for k in rd["keys_deleted"]]))

    # 7. Persistence
    L.append("## 7. Tự khởi động (Autoruns) và dịch vụ\n")
    auto = s["autoruns"]
    if not auto["available"]:
        L.append("_Không có dữ liệu Autoruns._\n")
    else:
        L.append(_table(["Loại", "Vị trí", "Mục", "Lệnh"],
                        [[a["category"], a["location"], a["entry"], a["launch"] or a["image_path"]] for a in auto["added"]]))
    sv = s["services"]
    if sv["added"] or sv["changed"]:
        L.append(_table(["Dịch vụ", "Trạng thái", "Khởi động", "Đường dẫn", "Ghi chú"],
                        [[x["name"], x["state"], x["start"], x["path"], "mới"] for x in sv["added"]] +
                        [[x["name"], x["state"], x["start"], x["path"],
                          f"trước: {x['old']['state']}/{x['old']['start']}"] for x in sv["changed"]]))

    # 8. Network
    L.append("## 8. Mạng\n")
    L.append("_Mọi tên miền được INetSim trả về IP của REMnux, nên IP phân giải không phải IP thật của C2._\n")
    L.append("### 8.1 DNS\n")
    L.append(_table(["Tên miền", "Nguồn", "Ghi chú"],
                    [[defang(d["name"]), ", ".join(d["sources"]), "Windows (bỏ qua)" if d["noise"] else "**IOC**"]
                     for d in net["domains"]]))
    L.append("### 8.2 HTTP\n")
    L.append(_table(["Method", "URL", "User-Agent", "Nguồn"],
                    [[u["method"], defang(u["url"]), u["user_agent"], ", ".join(u["sources"])]
                     for u in net["urls"] if not u["noise"]]))
    if net["tls"]:
        L.append("### 8.3 TLS (SNI)\n")
        L.append(_table(["SNI", "Server", "Cổng"], [[defang(t["sni"]), t["server"], t["port"]] for t in net["tls"]]))
    if net["direct_ips"]:
        L.append("### 8.4 Kết nối IP trực tiếp\n")
        L.append(_table(["IP", "Cổng", "Nguồn"], [[d["ip"], ", ".join(map(str, d["ports"])), ", ".join(d["sources"])]
                                                  for d in net["direct_ips"]]))
    if net["procmon"]:
        L.append("### 8.5 Hoạt động mạng của tiến trình mẫu (Procmon)\n")
        L.append(_table(["Tiến trình", "Thao tác", "Đích", "Cổng"],
                        [[f"{n['process']} ({n['pid']})", n["op"], n["remote"], n["port"]] for n in net["procmon"]]))
    if net["tcp_listen"]:
        L.append("### 8.6 Cổng lắng nghe\n")
        L.append(_table(["PID", "Cổng"], [[t["pid"], t["local_port"]] for t in net["tcp_listen"]]))
    if net["conversations"]:
        L.append("### 8.7 Các luồng trong pcap\n")
        L.append(_table(["Bắt đầu (UTC)", "Client", "Server", "Proto", "Cổng", "Gói", "Byte"],
                        [[_ts(c["first_ts"]), c["client"], c["server"], c["proto"], c["port"], c["packets"], c["bytes"]]
                         for c in net["conversations"]], limit=40))

    # 9. Signatures
    L.append("## 9. Rule mạng nháp (PMA ch.14)\n")
    if s["suricata"]:
        L.append("Rule Suricata chỉ dựa trên phần ổn định (tên miền, path URI, User-Agent lạ). "
                 "Cần rà soát trước khi đưa vào IDS.\n")
        L.append("```\n" + "\n".join(s["suricata"][:40]) + "\n```\n")
    else:
        L.append("_Không có lưu lượng đủ để tạo rule._\n")

    # 10. Screenshots
    shots = run.get("screenshots", [])
    if shots:
        L.append("## 10. Ảnh chụp màn hình\n")
        for sh in shots:
            L.append(f"- `{sh}`")
        L.append("")

    # 11. Limits
    L.append("## 11. Giới hạn\n")
    L.append("- Chỉ quan sát trong thời gian chạy đã đặt; mẫu có thể ngủ lâu hơn, chờ lệnh C2 hoặc cần tham số/export cụ thể.\n"
             "- Mạng là INetSim: C2 không trả lệnh thật, nên các nhánh phụ thuộc phản hồi C2 không được kích hoạt.\n"
             "- Mẫu có thể phát hiện VMware (VMware Tools, MAC, registry) và đổi hành vi (PMA ch.17).\n"
             "- Procmon không thấy injection trong bộ nhớ; hãy kết hợp memory dump (Volatility) và phân tích tĩnh/IDA.\n"
             "- Snapshot registry chỉ gồm các khoá quan trọng; Procmon mới là nguồn đầy đủ cho thao tác ghi registry.\n")
    return "\n".join(L) + "\n"
