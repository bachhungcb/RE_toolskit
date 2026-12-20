"""Excel report with the analyst template: row 1 title, row 2 headers, one target per row."""

from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

HEADERS = [
    ("STT", 6),
    ("Domain/URL", 30),
    ("Mức rủi ro", 13),
    ("Miêu tả rủi ro", 45),
    ("Khuyến nghị", 38),
    ("1. Đánh giá rủi ro & Danh tiếng (VirusTotal/AlienVault/AbuseIP/URLVoid/Fortinet)", 60),
    ("2. Chiến dịch tấn công (Google Search)", 55),
    ("3. Rủi ro tiềm ẩn (Domain fake/VPS)", 45),
    ("4a. Tổ chức đăng ký (WHOIS)", 38),
    ("4b. IP Hosting", 40),
    ("4c. Trạng thái Active", 40),
    ("5. Dịch vụ đang chạy (nếu có)", 40),
]
COL_KEYS = ["reputation", "campaigns", "hidden", "whois", "hosting", "active", "services"]
FILL = {
    "Độc hại": "FFC7CE",
    "Nghi ngờ": "FFEB9C",
    "Rủi ro thấp": "DDEBF7",
    "An toàn": "C6EFCE",
}
FONT_COLOR = {"Độc hại": "9C0006", "Nghi ngờ": "9C5700", "Rủi ro thấp": "1F4E78", "An toàn": "006100"}


def _clean(s):
    # openpyxl rejects control characters other than tab/newline.
    return "".join(ch for ch in str(s or "") if ch in "\t\n" or ord(ch) >= 32)[:32000]


def write_report(path, results, started_at, finished_at=None, sources=None):
    wb = Workbook()
    ws = wb.active
    ws.title = "Đánh giá"
    thin = Side(style="thin", color="BFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")

    d0 = datetime.fromtimestamp(started_at).strftime("%d/%m/%Y")
    d1 = datetime.fromtimestamp(finished_at or started_at).strftime("%d/%m/%Y")
    span = d0 if d0 == d1 else f"{d0} – {d1}"
    ws.cell(row=1, column=1, value=f"BÁO CÁO ĐÁNH GIÁ RỦI RO DOMAIN / IP ({span}) — {len(results)} mục")
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=len(HEADERS))
    ws["A1"].font = Font(bold=True, size=14, color="FFFFFF")
    ws["A1"].fill = PatternFill("solid", fgColor="1F3864")
    ws["A1"].alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[1].height = 28

    for i, (h, width) in enumerate(HEADERS, 1):
        c = ws.cell(row=2, column=i, value=h)
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="2F5597")
        c.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        c.border = border
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.row_dimensions[2].height = 45

    for n, r in enumerate(results, 1):
        row = n + 2
        cols = r.get("columns", {})
        values = [n, r.get("input") or r.get("value"), r.get("level"), r.get("description"),
                  r.get("recommendation")] + [cols.get(k, "") for k in COL_KEYS]
        for i, v in enumerate(values, 1):
            c = ws.cell(row=row, column=i, value=_clean(v) if i > 1 else v)
            c.alignment = wrap
            c.border = border
        lvl = r.get("level")
        if lvl in FILL:
            c = ws.cell(row=row, column=3)
            c.fill = PatternFill("solid", fgColor=FILL[lvl])
            c.font = Font(bold=True, color=FONT_COLOR[lvl])
        ws.cell(row=row, column=2).font = Font(bold=True)
        lines = max(str(v).count("\n") + 1 for v in values[3:])
        ws.row_dimensions[row].height = min(409, max(30, 15 * min(lines, 25)))

    ws.freeze_panes = "C3"
    ws.auto_filter.ref = f"A2:{get_column_letter(len(HEADERS))}{len(results) + 2}"

    info = wb.create_sheet("Thông tin")
    info.column_dimensions["A"].width = 28
    info.column_dimensions["B"].width = 80
    rows = [
        ("Bắt đầu", datetime.fromtimestamp(started_at).strftime("%Y-%m-%d %H:%M:%S")),
        ("Kết thúc", datetime.fromtimestamp(finished_at).strftime("%Y-%m-%d %H:%M:%S") if finished_at else ""),
        ("Số mục", len(results)),
    ]
    for lvl in FILL:
        rows.append((lvl, sum(1 for r in results if r.get("level") == lvl)))
    rows.append(("", ""))
    rows.append(("Nguồn", "Trạng thái"))
    for k, v in (sources or {}).items():
        rows.append((k, "có" if v is True else "không" if v is False else str(v)))
    rows.append(("", ""))
    rows.append(("Ghi chú", "URLVoid / Fortinet / Google không có API miễn phí: cột 1 và 2 có link để tra thủ công."))
    for i, (a, b) in enumerate(rows, 1):
        info.cell(row=i, column=1, value=a).font = Font(bold=True)
        info.cell(row=i, column=2, value=b)
    wb.save(path)
