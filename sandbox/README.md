# sandbox/: phân tích động trên VMware

Chạy mẫu thật trong VM Windows 10 cô lập, thu thập như **Practical Malware Analysis ch.3 (Basic Dynamic Analysis)**, rồi xuất báo cáo Markdown + IOC JSON + rule Suricata nháp (**ch.14**). Chạy tay (`run`) hoặc để **agent** lấy job từ web app trên VPS (`agent`, mục 5).

```
PC (Windows, VMware Workstation Pro)
 ├─ python -m dynsandbox run ...   (controller, chỉ dùng thư viện chuẩn)
 │     │ vmrun: revert snapshot, chép file, chạy lệnh, chụp màn hình
 │     ▼
 │   VM Win10 (host-only 192.168.80.0/24, IP 192.168.80.50)
 │     guest_run.ps1: snapshot trước → Procmon → chạy mẫu → chờ → snapshot sau → out.zip
 │     │ DNS + gateway
 │     ▼
 │   VM REMnux 192.168.80.128: INetSim (dịch vụ giả) + tcpdump (pcap)
 │     ▲ ssh/scp: bật/tắt tcpdump, lấy pcap và log INetSim
 └─────┘
```

| Bước PMA ch.3 | Ở đây |
|---|---|
| Snapshot VM, khôi phục sau mỗi lần chạy | `vmrun revertToSnapshot` trước và sau |
| Process Monitor | Procmon `/BackingFile`, xuất CSV, lọc theo cây tiến trình mẫu |
| Process Explorer | danh sách tiến trình trước/sau, cây tiến trình từ Procmon |
| Regshot | `reg export` các khoá quan trọng trước/sau rồi diff (Regshot không có CLI) |
| Autoruns | `autorunsc -a * -c -h` trước/sau, liệt kê mục mới |
| ApateDNS + INetSim | INetSim trên REMnux trả lời mọi DNS/HTTP/HTTPS/SMTP… |
| Wireshark | tcpdump trên REMnux, đọc DNS/HTTP/TLS SNI từ pcap |
| rundll32 cho DLL | `rundll32 <dll>,<export>` (mặc định `#1`, đổi bằng `--dll-export`) |
| ch.14 network signatures | rule Suricata chỉ dựa trên tên miền, path URI, User-Agent lạ |

## 1. Chuẩn bị VM Windows 10 (một lần)

Làm khi VM còn có mạng NAT, xong mới chuyển về host-only.

1. **Tài khoản admin có mật khẩu** (vmrun không đăng nhập được tài khoản mật khẩu rỗng).
2. **Tắt UAC** (Procmon cần nạp driver, chạy qua vmrun không có hộp thoại UAC), chạy PowerShell admin rồi khởi động lại:
   ```powershell
   Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name EnableLUA -Value 0
   ```
3. **Tự đăng nhập** (`vmrun -interactive` cần phiên desktop): dùng Sysinternals `Autologon64.exe` hoặc `netplwiz`.
4. **Tắt Windows Defender** (cả Tamper Protection, Real-time, Cloud), Windows Update, SmartScreen.
5. **Cài VMware Tools** (VM → Install VMware Tools).
6. **Công cụ trong `C:\Tools`**: giải nén Sysinternals Suite vào đó. Cần `Procmon64.exe`, `autorunsc64.exe`; `procdump64.exe` nếu dùng `--dump`. Không cần Python.
7. Chuyển card mạng về **host-only**, IP tĩnh `192.168.80.50/24`, gateway và DNS `192.168.80.128`. Kiểm tra `nslookup google.com` ra `192.168.80.128`.
8. Tắt shared folders, drag & drop, copy/paste trong VM Settings → Options → Guest Isolation (vmrun vẫn chép file được qua VMware Tools).
9. **Tạo snapshot `clean` khi VM đang chạy và đã đăng nhập** (nhanh hơn khởi động lại mỗi lần, và desktop sẵn sàng cho `-interactive`).

## 2. Chuẩn bị REMnux (một lần)

INetSim đã chạy bằng `inetsim-lab.service`. Thêm:

```bash
sudo systemctl enable --now ssh                                 # để PC điều khiển qua SSH
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)"   # tcpdump không cần sudo
getcap "$(command -v tcpdump)"                                  # phải thấy cap_net_raw
sudo chmod o+rx /var/log/inetsim && sudo chmod o+r /var/log/inetsim/service.log
ip -br a                                                        # tên card host-only, ví dụ ens33
```

Trên PC (PowerShell), tạo khoá SSH và đưa sang REMnux (máy thật có card VMnet host-only nên SSH tới `192.168.80.128` được):

```powershell
ssh-keygen -t ed25519            # Enter để dùng đường dẫn mặc định
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh remnux@192.168.80.128 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
ssh remnux@192.168.80.128 echo ok   # không được hỏi mật khẩu
```

Nên chặn bằng Windows Firewall mọi kết nối **vào** máy thật từ dải `192.168.80.0/24` (SMB, RDP…), để mẫu trong VM không chạm được máy thật qua card host-only.

## 3. Cấu hình controller trên PC

Cần Python 3.10+ trên Windows (không cần thư viện ngoài).

```powershell
cd F:\RE_toolskit\sandbox
copy config.example.json config.json
notepad config.json
```

| Khoá | Ý nghĩa |
|---|---|
| `vmrun` | đường dẫn `vmrun.exe` (thường `C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe`) |
| `vmx` | file `.vmx` của VM Win10 |
| `snapshot` | tên snapshot sạch (`clean`) |
| `guest_user` / `guest_password` | tài khoản admin trong Win10 |
| `guest_ip` | IP tĩnh của Win10 (lọc pcap) |
| `duration` | số giây cho mẫu chạy (mặc định 120) |
| `results_dir` | nơi lưu kết quả trên PC |
| `remnux.*` | IP, `user@ip`, khoá SSH, tên card, thư mục log INetSim; `enabled: false` để chạy không có pcap |

`config.json` chứa mật khẩu VM và đã có trong `.gitignore`.

**Thêm `results_dir` và thư mục chứa mẫu vào exclusion của Windows Defender trên PC**, nếu không Defender sẽ xoá mẫu và file thả ra (`guest/dropped/`) trước khi controller kịp xử lý.

## 4. Sử dụng

```powershell
python -m dynsandbox check --config config.json            # kiểm tra mọi thứ trước lần chạy đầu
python -m dynsandbox run --config config.json --sample D:\samples\evil.exe
python -m dynsandbox run --config config.json --sample D:\samples\x.dll --dll-export DllRegisterServer --duration 180
python -m dynsandbox run --config config.json --sample D:\samples\y.exe --args "-install" --dump
python -m dynsandbox parse D:\sandbox-results\<sha256>\<thời điểm>   # phân tích lại một lần chạy
```

Tuỳ chọn: `--keep-vm` để giữ VM chạy sau khi xong (để tự xem bằng Process Explorer; nhớ revert thủ công), `--no-autoruns` để bỏ Autoruns (nhanh hơn 2 đến 4 phút).

Mỗi lần chạy mất khoảng `duration` + 4 đến 6 phút (snapshot trước/sau, Autoruns, xuất Procmon CSV).

## 5. Chạy từ web (agent)

Agent chạy trên PC lab, **chỉ gọi ra** VPS qua HTTPS (không cần mở cổng ở nhà), nhận job khi bạn bấm "Chạy động" trong tab **Phân tích động** của mẫu, chạy giống `run`, phân tích ngay trên PC rồi tải kết quả (báo cáo, IOC, rule, pcap, ảnh chụp; **không** gồm file mẫu thả ra) lên VPS.

1. Trên VPS: tạo token và bật tính năng
   ```bash
   openssl rand -hex 32                      # copy giá trị
   nano .env                                 # thêm: DYN_AGENT_TOKEN=<giá trị>
   docker compose up -d --build api web      # hoặc push để GitHub Actions deploy
   ```
2. Trên PC: thêm khối `server` vào `config.json` (xem `config.example.json`): `url` = địa chỉ web (`https://<DOMAIN>`), `token` = cùng giá trị, `agent_name` tuỳ ý.
3. Chạy agent (để cửa sổ mở; Ctrl+C để dừng):
   ```powershell
   python -m dynsandbox agent --config config.json
   python -m dynsandbox agent --config config.json --once   # chỉ xử lý job đang chờ rồi thoát
   ```
4. Trên web, mở mẫu → tab **Phân tích động**: badge "Agent … đang kết nối" phải xanh. Chọn thời gian, tham số (DLL thì nhập export), bấm **Chạy động**. Tiến độ cập nhật mỗi vài giây; khi xong tab hiện điểm, hành vi, mạng, tiến trình, file, registry, rule Suricata, ảnh chụp và báo cáo.

Mẫu tải về được ghi tạm vào `results_dir\_incoming\` và xoá ngay sau khi chạy (thư mục này cần nằm trong exclusion của Defender). Job bị huỷ trên web sẽ dừng ở lần kiểm tra kế tiếp của agent; nếu PC tắt giữa chừng, server tự đánh lỗi job sau thời gian chạy + 1 giờ.

## 6. Kết quả

`results_dir\<sha256>\<YYYYMMDD-HHMMSS>\`

| File | Nội dung |
|---|---|
| `report_dynamic_<tên>.md` | báo cáo: kết luận, hành vi, cây tiến trình, file, registry, autoruns, mạng, rule, giới hạn |
| `IOCs_dynamic_<tên>.json` | IOC cùng khung với `IOCs.json` tĩnh: `network`, `filesystem`, `registry`, `process_context`, `dropped_files`, `persistence`, `behaviors`, `alerts`, `signatures` |
| `suricata_dynamic.rules` | rule Suricata nháp (PMA ch.14), cần rà soát |
| `dynamic_summary.json` | toàn bộ dữ liệu đã parse (đầu vào cho giai đoạn tích hợp VPS/UI) |
| `guest\procmon.pml` / `procmon.csv` | log Procmon đầy đủ, mở lại được bằng Procmon |
| `guest\dropped\` | **file mẫu thả ra (là mã độc thật)** + `dropped.csv` có SHA-256 |
| `network.pcap`, `inetsim_service.log` | lưu lượng và log INetSim trong lúc chạy |
| `screenshots\` | ảnh màn hình VM trong lúc chạy |
| `controller.log`, `guest\guest.log` | nhật ký để gỡ lỗi |

Rule hành vi có mã `DYN-*` (Run/RunOnce, service, AppInit_DLLs, Winlogon, IFEO, SvcHost, LSA security packages, scheduled task, Startup, thả PE, chạy file vừa thả, LOLBin, xoá shadow copy, tự xoá, DNS/HTTP/IP cứng, cổng lắng nghe…). Điểm động 0 đến 10, cùng thang với điểm tĩnh.

## 7. Gỡ lỗi nhanh

| Hiện tượng | Nguyên nhân thường gặp |
|---|---|
| `guest not ready` | VMware Tools chưa chạy, sai mật khẩu, snapshot chụp khi chưa đăng nhập |
| Báo cáo ghi "Không có log Procmon" | UAC chưa tắt hoặc tài khoản không phải admin (xem `guest\guest.log`) |
| Procmon có log nhưng 0 sự kiện của mẫu | mẫu thoát ngay, cần tham số/export khác, hoặc phát hiện VM (PMA ch.17) |
| Không có pcap | `getcap` chưa có `cap_net_raw`, sai tên card trong `remnux.interface`, SSH hỏi mật khẩu |
| Không có log INetSim | quyền đọc `/var/log/inetsim/service.log` |
| Agent báo `HTTP 401` | `server.token` khác `DYN_AGENT_TOKEN` trên VPS |
| Agent báo `HTTP 503` | VPS chưa đặt `DYN_AGENT_TOKEN` (hoặc chưa khởi động lại `api`) |
| Web báo agent offline | agent chưa chạy, sai `server.url`, hoặc PC không ra được internet |

## 8. An toàn

- Chỉ chạy mẫu khi Win10 ở mạng host-only. Chế độ internet thật **không** có trong giai đoạn này.
- VM luôn được tắt cứng và revert về `clean` sau mỗi lần chạy (trừ khi dùng `--keep-vm`).
- `guest_out.zip` và `guest\dropped\` chứa mã độc: không mở trên máy thật, không đồng bộ lên cloud.
- Mật khẩu VM xuất hiện trong dòng lệnh vmrun trên máy thật; dùng mật khẩu riêng cho VM.

## 9. Các bước tiếp theo

- Đưa file thả ra (dropped) về VPS làm mẫu mới để phân tích tĩnh.
- Chuyển memory dump (`--dump`) sang memworker/Volatility.
- Làm cứng chống phát hiện VM (PMA ch.17).
