"""dynsandbox: run a sample in the VMware sandbox and parse the results.

  python -m dynsandbox check --config config.json
  python -m dynsandbox run   --config config.json --sample D:\\samples\\x.exe [--duration 120]
                             [--args "..."] [--dll-export Name] [--dump] [--keep-vm] [--no-autoruns]
  python -m dynsandbox parse <run folder>
  python -m dynsandbox agent --config config.json [--once]   # lấy job từ web (VPS)
"""
import argparse
import os
import sys

# Make the sibling package dynparse importable when run from anywhere.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dynparse.analyze import analyze  # noqa: E402

from .controller import Run, check, load_config  # noqa: E402


def _print_result(paths, summary):
    print()
    print(f"Verdict : {summary['verdict']}  (điểm {summary['score']}/10)")
    for f in summary["behaviors"][:12]:
        print(f"  [{f['severity']:<6}] {f['id']}: {f['title']}")
    print(f"Báo cáo : {paths['report']}")
    print(f"IOCs    : {paths['iocs']}")
    print(f"Rules   : {paths['rules']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dynsandbox", description="PMA-style dynamic analysis in a VMware sandbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="kiểm tra cấu hình, VM, công cụ, REMnux")
    c.add_argument("--config", default="config.json")
    r = sub.add_parser("run", help="chạy một mẫu")
    r.add_argument("--config", default="config.json")
    r.add_argument("--sample", required=True)
    r.add_argument("--duration", type=int, help="số giây cho mẫu chạy (mặc định theo config)")
    r.add_argument("--args", default="", help="tham số dòng lệnh truyền cho mẫu")
    r.add_argument("--dll-export", default="", help="export gọi qua rundll32 cho DLL (mặc định #1)")
    r.add_argument("--dump", action="store_true", help="procdump các tiến trình mới (tối đa 5)")
    r.add_argument("--keep-vm", action="store_true", help="không tắt/khôi phục VM sau khi chạy")
    r.add_argument("--no-autoruns", action="store_true", help="bỏ snapshot Autoruns (nhanh hơn 2-4 phút)")
    p = sub.add_parser("parse", help="phân tích lại một thư mục kết quả")
    p.add_argument("run_dir")
    g = sub.add_parser("agent", help="chạy agent: lấy job phân tích động từ web app")
    g.add_argument("--config", default="config.json")
    g.add_argument("--once", action="store_true", help="xử lý các job đang chờ rồi thoát")
    a = ap.parse_args(argv)

    if a.cmd == "check":
        ok, lines = check(load_config(a.config))
        print("\n".join(lines))
        return 0 if ok else 1
    if a.cmd == "agent":
        from .agent import Agent
        try:
            Agent(load_config(a.config)).loop(once=a.once)
        except KeyboardInterrupt:
            print("\nagent stopped")
        return 0
    if a.cmd == "parse":
        paths, summary = analyze(a.run_dir)
        _print_result(paths, summary)
        return 0
    cfg = load_config(a.config)
    if not os.path.isfile(a.sample):
        print(f"không thấy mẫu: {a.sample}", file=sys.stderr)
        return 2
    run = Run(cfg, a.sample, duration=a.duration, args=a.args, dll_export=a.dll_export,
              dump=a.dump, keep_vm=a.keep_vm, no_autoruns=a.no_autoruns)
    try:
        run_dir, meta = run.execute()
        if os.path.isdir(os.path.join(run_dir, "guest")):
            run.log("parsing results")
            paths, summary = analyze(run_dir)
            _print_result(paths, summary)
        else:
            print(f"Không có kết quả từ VM (trạng thái {meta['status']}). Xem {run_dir}\\controller.log")
            return 1
    finally:
        run.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
