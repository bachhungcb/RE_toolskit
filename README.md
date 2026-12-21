# RE_toolskit

Web nội bộ để triage malware tĩnh: upload mẫu, xem tiến độ phân tích theo thời gian thực, đọc báo cáo Markdown và xuất IOC (`IOCs_<file>.json`). Engine là package Python `triage` (5 phase: định danh, VirusTotal tùy chọn, phân tích tĩnh PE/script/Office/ELF, deep analysis, trích IOC, báo cáo). **Mẫu không bao giờ được thực thi trên VPS**; phân tích động (tùy chọn) chạy mẫu trong VM sandbox trên máy phân tích của bạn, xem mục "Phân tích động".

## Kiến trúc

```
Trình duyệt ──HTTPS/HTTP2──> nginx ──> Go API ──LPUSH──> Redis ──BRPOP──> Python worker (triage)
                              │  SPA tĩnh    │ SQLite (WAL)        ▲ log/pubsub    │
                              │              └─ SSE <──────────────┘               └─ /data/results/<sha256>/
```

| Thành phần | Công nghệ | Lý do |
|---|---|---|
| Reverse proxy | nginx (stable-alpine) + certbot | HTTPS Let's Encrypt tự gia hạn, HTTP/2, gzip tĩnh nén sẵn, SSE không buffer, rate limit login, header bảo mật, CSP |
| Frontend | React 19 + TypeScript + Vite, React Router, TanStack Query + Table | SPA tĩnh; trang báo cáo, Markdown và màn hình mẫu tải lazy; vendor tách chunk riêng để cache lâu |
| API | Go (net/http chuẩn) | Binary tĩnh ~15 MB RAM, upload stream thẳng xuống đĩa vừa băm SHA-256/SHA-1/MD5 |
| DB | SQLite WAL (`modernc.org/sqlite`, không CGO) | Nhúng trong tiến trình, không tốn network round-trip; API là nơi ghi duy nhất |
| Hàng đợi + live log | Redis 7 (không persist) | Job queue, pub/sub cho SSE |
| Worker | Python 3.12, fork mỗi job | Module nặng import 1 lần, mỗi job một tiến trình con có giới hạn RAM/thời gian |

**Bảo mật**

- Đăng nhập mật khẩu argon2id + **MFA TOTP** (Google Authenticator, Authy…), seed TOTP mã hóa AES-GCM, chống dùng lại mã, khóa tài khoản sau 5 lần sai, rate limit.
- Cookie phiên `HttpOnly; Secure; SameSite=Strict`, token xoay vòng sau khi qua MFA, chống CSRF bằng header bắt buộc.
- Báo cáo chứa chuỗi trích từ malware nên luôn được sanitize (DOMPurify) trước khi render, cộng CSP chặt.
- Worker chỉ nằm trong mạng Docker `internal` (**không có internet**), filesystem read-only, non-root, `cap_drop: ALL`, giới hạn CPU/RAM/PID, mẫu mount read-only.
- Mẫu lưu theo SHA-256, quyền `0440`, không bao giờ được phục vụ lại qua web.
- Nhật ký audit (đăng nhập, upload, xóa…) trong bảng `audit`.

## Triển khai lên VPS (Ubuntu/Debian, 4 vCPU / 8 GB)

1. Trỏ bản ghi DNS A của domain (ví dụ `re.example.com`) về IP VPS.
2. Trên VPS:
   ```bash
   git clone https://github.com/bachhungcb/RE_toolskit.git && cd RE_toolskit
   bash deploy/setup.sh          # cài Docker nếu chưa có, tạo .env với APP_SECRET ngẫu nhiên
   nano .env                     # sửa DOMAIN=re.example.com
   bash deploy/setup.sh          # mở firewall 22/80/443, build và chạy stack
   docker compose exec api /api user add admin
   ```
3. Lần đầu nginx dùng chứng chỉ tự ký tạm; container `certbot` xin chứng chỉ Let's Encrypt (vài chục giây) và nginx tự reload. Xem tiến trình: `docker compose logs -f certbot`.
4. Mở `https://<domain>`, đăng nhập, vào **Cài đặt → Thiết lập MFA** để quét mã QR.

### Tự động deploy bằng GitHub Actions

`.github/workflows/deploy.yml` chạy khi push vào `main` (hoặc bấm Run workflow): job `check` build thử Go, web, Python; nếu qua thì SSH vào VPS, checkout đúng commit, build image mới trong lúc bản cũ vẫn chạy, rồi `docker compose up -d` chỉ thay container có thay đổi và chờ `/api/health` trả lời.

Thêm các secret trong **Settings → Secrets and variables → Actions**:

| Secret | Ví dụ |
|---|---|
| `SERVER_HOST` | IP hoặc hostname VPS |
| `SERVER_USER` | user SSH (thuộc nhóm `docker`) |
| `SSH_PRIVATE_KEY` | private key dành riêng cho deploy |
| `SERVER_PORT` | tùy chọn, mặc định 22 |
| `CODE_DIR` | thư mục repo trên VPS, ví dụ `/opt/RE_toolskit` |

Làm `deploy/setup.sh` một lần trên VPS trước (tạo `.env`, `./data`). `.env` và `./data` không nằm trong git nên deploy không đụng tới.

Quản lý người dùng:

```bash
docker compose exec api /api user list
docker compose exec api /api user passwd <name>
docker compose exec api /api user reset-mfa <name>   # khi mất điện thoại
docker compose exec api /api user delete <name>
```

Tùy chọn:

- **YARA**: chép rule (`.yar`/`.yara`, có thể nằm trong thư mục con) vào `./rules`, hoặc đặt `YARA_RULES_DIR=/đường/dẫn/trên/VPS` trong `.env`. Thư mục đó được mount vào worker tại `/rules`; rule được compile một lần lúc worker khởi động. Tránh để trong `/root` vì worker chạy bằng uid 10001.
- **VirusTotal**: trong `.env` đặt `VT_ENABLED=true`, `VT_API_KEY=<key>` và `COMPOSE_FILE=docker-compose.yml:docker-compose.vt.yml` (mở internet cho worker; `docker compose` và workflow deploy tự đọc dòng này). Khi bật, mọi mẫu đều được tra VT; bỏ tick "Tra VirusTotal" lúc upload nếu không muốn gửi hash.
- **Giới hạn IP**: bỏ comment `allow`/`deny` trong `deploy/nginx/templates/default.conf.template`.
- **Email Let's Encrypt**: đặt `LETSENCRYPT_EMAIL` để nhận cảnh báo hết hạn. `LETSENCRYPT_STAGING=1` khi cần thử mà không đụng giới hạn rate của Let's Encrypt.

Sao lưu: thư mục `./data` (DB SQLite ở `data/db/app.db`, mẫu, kết quả). Với SQLite đang chạy, dùng
`sqlite3 data/db/app.db ".backup backup.db"` hoặc Litestream.

## Rule hành vi (Practical Malware Analysis chương 11)

Package `worker/behaviors` (Python thuần, dùng chung cho `worker` và `idaworker`) chứa các rule kết hợp import, export, chuỗi và đặc điểm PE thành **hành vi**:

| Nhóm | Rule (ví dụ bằng chứng) |
|---|---|
| Downloader / Launcher | `URLDownloadToFile` + `WinExec`/`CreateProcess`; đọc HTTP → ghi file → chạy; resource → ghi file → chạy |
| Backdoor / Reverse shell | socket + connect + `CreateProcess` + `cmd.exe`; bản đa luồng `CreatePipe` + `CreateThread` + `PeekNamedPipe`; bind shell; lệnh `nc ... -e cmd.exe` |
| Credential stealer | GINA interceptor (DLL export ≥5 hàm `Wlx*`, `msgina.dll`, `GinaDLL`, chuỗi `U: %s D: %s P: %s`); hash dumping kiểu pwdump (`samsrv.dll`, `SamIConnect`, `SamrQueryInformationUser`, `SamIGetPrivateData`, `SystemFunction025/027`, export `GetHash`) và whosthere (`LsaEnumerateLogonSessions` + `msv1_0`, `NlpGetPrimaryCredential`, export `TestDump`); mở `lsass.exe` để inject/đọc/dump; keylogger polling (`GetAsyncKeyState` + `GetForegroundWindow` + `GetWindowText`), hooking (`SetWindowsHookEx` + dịch phím) và chuỗi phím `[Up]`, `[Num Lock]`... |
| Persistence | Run/RunOnce + API ghi registry; `AppInit_DLLs`; `Winlogon\Notify` / Userinit / Shell; SvcHost DLL (`ServiceDll`, `svchost -k`, export `ServiceMain`); trojanized DLL (entry point `jmp` sang section khác bắt đầu bằng `pusha`); DLL load-order hijacking (DLL không ký mang tên DLL hệ thống, forward export hoặc nạp bản thật từ System32) |
| Privilege escalation | `SeDebugPrivilege` + `AdjustTokenPrivileges` (hoặc `RtlAdjustPrivilege`); các privilege nhạy cảm khác |
| Rootkit / Hooking | IAT hooking (`ImageDirectoryEntryToData` + `VirtualProtect`); inline hooking (`VirtualProtect` + `GetProcAddress` + `FlushInstructionCache`, hoặc IDA thấy lệnh ghi `0xE9` vào bộ nhớ); Detours/MinHook; resolve hàm dùng để ẩn file/tiến trình + đổi quyền trang |

API resolve lúc chạy (`GetProcAddress("SamIGetPrivateData")`) được tính từ chuỗi và ghi `(runtime)`. Mỗi rule có điểm riêng, tổng điểm hành vi tối đa `BEHAVIOR_MAX_POINTS = 6` (`worker/triage/behavior_analyzer.py`); file có chữ ký hợp lệ của publisher tin cậy vẫn được liệt kê nhưng không cộng điểm. Kết quả nằm ở mục **3b** của báo cáo, trong `IOCs_<file>.json` (`behaviors`, `alerts` với tool `Behavior rules (PMA ch.11)`, `process_context`, `mitre_attck`, mô tả persistence của khóa registry) và tab IOC trên web. Stage IDA chạy lại cùng rule trên bằng chứng có xref từ code, ghi tên hàm liên quan (`ida_functions`) và +1 điểm (trong `IDA_MAX_POINTS`) cho hành vi mà phân tích import không thấy.

Thêm rule: thêm một mục vào `RULES` trong `worker/behaviors/rules.py` (cú pháp điều kiện ghi ở đầu file).

## Phân tích memory dump Windows (Volatility 3)

Trên trang chủ chọn tab **Memory dump (Windows)**. Worker riêng `memworker` chạy Volatility 3 hoàn toàn offline, mỗi lần 1 dump (container giới hạn 4 GB RAM, 2 CPU), các plugin: `windows.info`, `pslist`, `psscan`, `pstree`, `cmdline`, `malfind`, `dlllist`, `netscan`, `svcscan`, `handles` (chỉ cho tiến trình bị gắn cờ). Kết quả vẫn là `malware_report_<file>.md` + `IOCs_<file>.json` (thêm `processes`, `services`), và JSON thô của từng plugin `vol_<plugin>.json`.

- **Đưa dump lên**: upload trên web theo từng phần 32 MB, gửi song song nhiều phần cùng lúc (mặc định 4 luồng, chỉnh 1–8 ngay trên trang), có thể tải tiếp sau khi mất mạng (chọn lại đúng file). Nhiều luồng giúp nhanh hơn khi ping tới VPS cao; nếu một luồng đã dùng hết băng thông upload thì tăng thêm không nhanh hơn. Dump rất lớn thì chép thẳng lên VPS rồi bấm **Phân tích** trong mục Inbox:
  ```bash
  scp memory.raw user@vps:/đường/dẫn/RE_toolskit/data/inbox/
  ```
- **Symbol**: gói `windows.zip` chính thức của Volatility được tải và kiểm SHA-256 lúc build image (~1 GB, chỉ tải lần đầu nhờ cache layer). Gói này không có các bản Windows mới; khi đó `windows.info` báo lỗi không nhận diện được dump. Cách nhanh nhất: bật overlay `docker-compose.symbols.yml` (thêm vào `COMPOSE_FILE` trong `.env`, rồi `docker compose up -d`) để memworker tải PDB kernel từ máy chủ symbol của Microsoft. Symbol sinh ra được lưu ở `data/volcache/symbols`, lần sau chạy offline vẫn dùng được, nên có thể tắt overlay sau đó. Cách thủ công: tạo ISF bằng `pdbconv.py` trên máy có internet rồi chép vào `data/symbols/windows/`.
- **Tốc độ**: Volatility chạy đơn luồng, mỗi plugin chỉ dùng 1 nhân. Sau `windows.info`, các plugin còn lại chạy song song `VOL_PARALLEL` (mặc định 3) trên `MEM_CPUS` nhân (mặc định 3).
- **File và hash của tiến trình đáng ngờ** (phase 6): với mỗi tiến trình có finding (tối đa `VOL_MAX_PROC_FILES`, mặc định 15), lấy đường dẫn image từ `dlllist`, đối chiếu với `windows.filescan` để ra FILE_OBJECT còn trong RAM, rồi tính MD5/SHA-1/SHA-256 của image trong bộ nhớ (`pslist --dump`, dựng lại từ các trang nhớ nên hiếm khi khớp file trên đĩa) và của file trong cache của hệ điều hành (`dumpfiles`, DataSectionObject đầy đủ thường khớp file gốc). File trích ra bị xóa sau khi băm; đặt `VOL_KEEP_EXTRACTED=1` để giữ lại trong `data/results/<sha>/extracted`.
- **Dung lượng**: mặc định xóa dump sau khi phân tích xong (`KEEP_DUMPS=false`), chỉ giữ kết quả; muốn phân tích lại phải upload lại. API từ chối upload nếu ổ đĩa còn dưới 2 GB sau khi nhận file. Upload dở dang bị dọn sau 24 giờ.
- Biến cấu hình: `MAX_DUMP_GB`, `KEEP_DUMPS`, `MEM_CONCURRENCY`, `MEM_JOB_TIMEOUT`, `VOL_PLUGIN_TIMEOUT` (xem `.env.example`).

## Phân tích nâng cao bằng IDA Pro (tùy chọn)

Với mẫu **PE/ELF**, sau phân tích tĩnh của `worker`, mẫu được chuyển sang worker riêng `idaworker` chạy IDA Pro ở chế độ batch (`idat -A -S ida_export.py`), rồi mới tới stage tool ngoài. Chỉ phân tích tĩnh: IDA dựng database từ file, không nạp debugger, không dùng Appcall, không chạy mẫu, không ghi file thực thi nào ra ngoài. Mỗi lần 1 job (`IDA_CONCURRENCY=1`), có timeout (`IDA_TIMEOUT`, mặc định 1200 s), container giới hạn 3 GB RAM, chỉ có mạng internal.

Script IDAPython (`worker/idatriage/ida_export.py`) xuất:
- danh sách hàm (lib/thunk, caller/callee, API nghi vấn, số lệnh XOR), imports kèm hàm gọi, strings kèm xref, segment, entry point/export;
- **API nghi vấn có call site** theo nhóm (Practical Malware Analysis ch.7, 11–14, 16–17 và malware-analysis-SKILL.md): injection, hollowing, hook/keylog, dynamic resolution, persistence, credential access, network, crypto, anti-debug, anti-VM…;
- **API resolve lúc chạy**: tên API chỉ xuất hiện dưới dạng chuỗi (GetProcAddress) mà import table không thấy;
- **anti-analysis**: `rdtsc`, `cpuid`, `sidt/sgdt/sldt/str`, `in` (cổng VMware), `int 2d/int 3`, truy cập PEB `fs:30h/gs:60h`, chuỗi VM/sandbox/tool phân tích; hàm có vòng XOR nghi vấn;
- **hàm quan trọng** (xếp hạng theo các dấu hiệu trên + entry/main): pseudocode Hex-Rays nếu license có decompiler, nếu không thì disassembly.

Kết quả: tab **IDA Pro** trên trang mẫu, phần "IDA Pro — advanced static analysis" nối vào báo cáo, và `IOCs_<file>.json` được bổ sung URL/IP/domain/đường dẫn/registry/mutex lấy từ **chuỗi có code tham chiếu** (`confidence: high static (code xref)`), cảnh báo `tool: "IDA Pro"`, kỹ thuật MITRE có call site, khối `ida`. Điểm chỉ tăng tối đa `IDA_MAX_POINTS` (mặc định 2) cho bằng chứng mà phân tích import không thấy (API nguy hiểm resolve lúc chạy, lệnh anti-analysis). File kết quả: `ida_analysis.json`, `ida_pseudocode.c`, `ida.log`, `ida_database.i64` (mở tiếp bằng IDA trên máy mình; tắt bằng `IDA_KEEP_DB=0`).

**Cài đặt trên VPS**
1. **License**: IDA không nằm trong image. Bản license Hex-Rays của bạn phải **cho phép cài và chạy IDA trên server này** (máy Linux, headless, có thể truy cập qua web bởi người khác). License named/thiết bị cá nhân thường giới hạn số máy và người dùng; license floating/online cần kết nối tới license server, mà `idaworker` không có internet. Kiểm tra điều khoản hoặc hỏi Hex-Rays trước khi cài.
2. Cài bản **Linux** của IDA (9.x: `idat`; 8.x: `idat64`) vào VPS, ví dụ `/opt/idapro-9.1`, cùng file license (`*.hexlic` / `ida.key`) trong thư mục đó, cho uid 10001 quyền đọc và chạy.
3. Trong `.env`: `IDA_HOST_DIR=/opt/idapro-9.1` và thêm overlay `COMPOSE_FILE=docker-compose.yml:docker-compose.ida.yml` (giữ các overlay khác, ngăn bằng `:`). Overlay này bật `IDA_EXTEND=1` cho `worker` và thêm service `idaworker`; không bật overlay thì pipeline như cũ.
4. `sudo install -d -o 10001 -g 10001 -m 750 data/idausr data/idawork` (đã có trong `deploy/setup.sh`), rồi `docker compose up -d --build`.
5. **EULA**: lần đầu IDA cần chấp nhận EULA. Chạy một lần có terminal để lưu vào `data/idausr/ida.reg`:
   `docker compose run --rm -it -e TERM=xterm-256color idaworker /opt/ida/idat64` (IDA 9.1+: `idat`), chấp nhận license, gặp hộp chọn file thì Esc rồi thoát (Alt+X). Kiểm tra `data/idausr/ida.reg` đã có. Thư mục này được mount vào `/idausr` (`IDAUSR`) nên chỉ cần làm một lần; xóa nó thì phải chấp nhận lại.
6. Xem `docker compose logs idaworker`: dòng `IDA: ...` báo đường dẫn idat, file license, thư viện thiếu (thêm bằng `IDA_EXTRA_PKGS` rồi build lại) và kết quả `idapyswitch` (IDAPython dùng Python 3.12 của image; đổi bằng `IDA_PYTHON_VERSION` nếu bản IDA của bạn không hỗ trợ).

Không có IDA, sai license hoặc IDA lỗi/timeout: log ghi rõ, stage bị bỏ qua và mẫu vẫn giữ kết quả phân tích chính. Mẫu lớn hơn `IDA_MAX_MB` (mặc định 64) cũng bỏ qua.

## Tool ngoài: khung mở rộng

Thêm một công cụ phân tích mới **không cần sửa code**: chép tool vào thư mục tools trên VPS (`tools/<Tên>/`, mount chỉ đọc vào worker) và khai báo nó trong `tools/tools.yml`. Worker `toolworker` (Python + .NET runtime, mạng internal không internet, 1 job, 3 GB RAM) đọc lại file này ở mỗi job.

Mỗi tool khai báo:

| Trường | Ý nghĩa |
|---|---|
| `kinds` | Chạy cho loại mẫu nào: `file` (sau phân tích tĩnh), `memory` (sau Volatility), `artifact` (gói KAPE, .evtx, $MFT, hive) |
| `match`, `match_type`, `match_path` | Chọn file theo tên (glob), theo loại phát hiện được (`pe`, `office`, `script`, `elf`, `memory`…), theo đường dẫn trong gói |
| `command`, `run`, `timeout` | Lệnh dạng danh sách (chỉ các biến `{tools} {root} {input} {out} {stem} {n}`), chạy một lần hay từng file |
| `outputs`, `stdout`, `parse`, `rows_path` | File đầu ra cần giữ / lưu stdout thành file; đọc CSV, JSON lines hoặc một tài liệu JSON (chỉ đường tới danh sách dòng) |
| `ioc_columns`, `alerts` | Cột quét IP/URL công khai; luật cảnh báo (regex theo cột, điểm, MITRE, số lần tối thiểu, cột hiển thị, IOC sinh ra) |

Với `file` và `memory`, sau khi engine chính xong, mẫu được chuyển sang tool worker; kết quả tool được **ghép vào cùng báo cáo và IOCs.json** (mục "External tools", `alerts`, `tools`), điểm cảnh báo cộng vào điểm mẫu (tối đa 10). Tool lỗi hay quá giờ không làm mất kết quả chính. Với `artifact`, các tool chính là phần phân tích.

`tools/tools.yml` có sẵn: EvtxECmd, MFTECmd, RECmd (artifact) kèm ~20 luật cảnh báo; ví dụ tắt sẵn cho capa, FLOSS (file) và bulk_extractor (memory), LECmd, AmcacheParser. Bật bằng `enabled: true` sau khi chép tool vào.

An toàn: chương trình phải là `dotnet`/`python3` hoặc nằm trong thư mục tools; web không truyền lệnh hay tham số; gói artifact được giải nén có kiểm tra (`../`, symlink, zip bomb, `ARTIFACT_MAX_UNPACK_GB`). Muốn tắt hẳn bước tool cho file/memory: `TOOLS_EXTEND=0` trong `.env`.

Ví dụ với Eric Zimmerman's tools:
```bash
sudo apt install -y unzip
bash tools/fetch-ez.sh                      # EvtxECmd, MFTECmd, RECmd (bản .NET 9)
bash tools/fetch-ez.sh LECmd AmcacheParser  # thêm tool khác nếu cần
```
Image dùng .NET 10 runtime với `DOTNET_ROLL_FORWARD=Major` nên chạy được bản net6/net9. Tool cần runtime khác (Java, Wine…) thì thêm vào `worker/Dockerfile.tools` hoặc dùng bản build tĩnh. File ảnh đĩa (`.vhdx`, `.e01`) chưa được mở.

## Đánh giá Domain / IP (tab "Domain/IP")

Nhập một hoặc nhiều domain / IP / URL (mỗi dòng một mục, hoặc phân tách bằng dấu phẩy, chấm phẩy, khoảng trắng; nhận cả dạng defang `evil[.]com`, `hxxps://…`; URL được đánh giá theo host, bỏ trùng; tối đa `INTEL_MAX_TARGETS`, mặc định 200). Service `intelworker` (package `worker/inteltriage`) chạy checklist SOC Tier 3 theo skill domain-threat-assessment cho từng mục:

1. **Rủi ro & danh tiếng**: VirusTotal (số vendor, reputation, phân loại, tags, xếp hạng phổ biến), AlienVault OTX (pulse, họ malware, nhóm tấn công), AbuseIPDB (IP, hoặc IP hosting của domain), URLhaus, ThreatFox, Shodan InternetDB. URLVoid / Fortinet không có API miễn phí: kèm link tra thủ công.
2. **Chiến dịch tấn công**: pulse OTX, IOC ThreatFox, URL URLhaus, link báo cáo; kèm link Google search.
3. **Rủi ro tiềm ẩn**: giả mạo thương hiệu / typosquatting / punycode, tên giả dạng CDN-cloud-VPS mà hosting không khớp, DGA (entropy, chuỗi phụ âm, số), subdomain 1 ký tự hay "mã quốc gia + số", TLD rủi ro, dynamic DNS / tunnel (DuckDNS, No-IP, ngrok, trycloudflare…), hosting miễn phí, VPS và hosting hay bị báo cáo lạm dụng, nhà đăng ký hay bị lạm dụng.
4. **Tính hợp lệ**: RDAP/WHOIS (tổ chức, nhà đăng ký, ngày đăng ký, privacy), DNS (A/AAAA/CNAME/NS/MX), ASN qua Team Cymru, nhận diện CDN; trạng thái active bằng 1 request HTTP(S) (theo redirect, tiêu đề trang, chứng chỉ TLS, trang parking).
5. **Dịch vụ đang chạy**: tiêu đề web, server, MX, port / phần mềm từ Shodan, xếp hạng phổ biến.

Kết quả được phân loại **Độc hại / Nghi ngờ / Rủi ro thấp / An toàn** (bằng chứng xác nhận như VT ≥ 5 vendor, ThreatFox, URLhaus, AbuseIPDB ≥ 75 % là Độc hại; còn lại cộng điểm rủi ro, trừ điểm cho dịch vụ phổ biến / domain lâu năm), kèm miêu tả, khuyến nghị và căn cứ. Trang kết quả cập nhật dần trong lúc chạy; tải **Excel** đúng mẫu (dòng 1 tiêu đề, dòng 2 cột STT → "5. Dịch vụ đang chạy") hoặc JSON.

Cấu hình trong `.env` (đều tùy chọn): `VT_API_KEY` (dùng chung), `OTX_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY` (URLhaus + ThreatFox), `VT_RATE_PER_MIN` (mặc định 4 = key miễn phí). Nguồn nào thiếu key thì bỏ qua và hiện "○" trên form.

Lưu ý: `intelworker` là container duy nhất có internet theo mặc định (mạng `egress`), không mount mẫu. Bỏ tick "Truy cập trực tiếp" nếu không muốn server gửi request tới đối tượng (đối tượng sẽ thấy IP của VPS). Probe chặn mọi địa chỉ không công khai (chống SSRF vào mạng Docker nội bộ).

## Phân tích động (tab "Phân tích động", PMA ch.3 / ch.14)

Mẫu được **chạy thật trên máy phân tích của bạn**, không bao giờ trên VPS: VMware Workstation với VM Windows 10 (Procmon, Autoruns, snapshot sạch) và VM REMnux (INetSim + tcpdump), mạng host-only. Trên máy đó chạy agent `sandbox/` (Python, chỉ thư viện chuẩn), agent **chủ động gọi ra VPS** qua HTTPS bằng token nên máy lab không cần mở cổng nào.

```
Web: bấm "Chạy động" → job queued (SQLite)
PC lab: python -m dynsandbox agent  ──HTTPS + Bearer DYN_AGENT_TOKEN──> POST /api/agent/claim
  → tải mẫu → revert snapshot → Procmon/Regshot-style/Autoruns → chạy mẫu → pcap + log INetSim → screenshot
  → dynparse (báo cáo, IOC, rule Suricata nháp) ngay trên PC → PUT kết quả (zip) → data/results/<sha>/dynamic/
```

Bật: tạo token `openssl rand -hex 32`, đặt `DYN_AGENT_TOKEN=` trong `.env` của VPS, `docker compose up -d api`; điền cùng token và URL web vào `sandbox/config.json` (khối `server`) trên PC rồi chạy `python -m dynsandbox agent --config config.json`. Hướng dẫn dựng VM, REMnux, cấu hình: `sandbox/README.md`.

Tab hiển thị trạng thái agent, tiến độ từng bước, điểm động 0-10, hành vi `DYN-*` (persistence Run/service/AppInit/Winlogon/IFEO/LSA, scheduled task, thả và chạy PE, LOLBin, xoá shadow copy, tự xoá, DNS/HTTP/TLS/IP cứng, cổng lắng nghe), cây tiến trình, file, registry, rule Suricata, ảnh chụp màn hình; tải báo cáo `.md`, `IOCs_dynamic.json`, pcap. Job bị huỷ được từ web; job mà agent im lặng quá thời gian chạy + 1 giờ sẽ tự báo lỗi. File mẫu thả ra (dropped) chỉ được giữ trên PC lab, không tải lên VPS.

## Chạy thử trên máy (Docker Desktop)

```bash
cp .env.example .env   # đặt DOMAIN=localhost, APP_SECRET=<chuỗi ≥32 ký tự>
docker compose up -d --build
docker compose exec api /api user add admin
# mở https://localhost (chứng chỉ tự ký, trình duyệt sẽ cảnh báo)
```

Phát triển frontend: `cd web && npm install && npm run dev` (proxy `/api` tới `localhost:8080`).

## Cấu trúc

```
api/       Go API (auth, MFA, upload, queue, SSE, CLI quản lý user)
sandbox/   Phân tích động trên PC lab: dynsandbox (controller vmrun + agent), dynparse (parser Procmon/registry/pcap/INetSim → báo cáo + IOC), guest/guest_run.ps1
worker/    Worker Python: inteltriage (đánh giá domain/IP), triage (file mẫu), behaviors (rule hành vi PMA ch.11, dùng chung), memtriage (memory dump, Volatility 3), idatriage (IDA Pro headless), toolrunner (tool ngoài cho artifact)
tools/     tools.yml (khai báo tool + luật cảnh báo), fetch-ez.sh; binary của tool không đưa vào git
web/       React SPA (src/app, src/features/{auth,samples,iocs,ida,intel,dynamic}, src/components, src/hooks)
deploy/    nginx (config, template, script chứng chỉ), certbot, Dockerfile của web, script setup VPS
docker-compose.yml, docker-compose.vt.yml, docker-compose.ida.yml, .env.example
```

## API

| Method | Path | Mô tả |
|---|---|---|
| POST | `/api/auth/login` | `{username,password}` → `{mfa_required}` |
| POST | `/api/auth/mfa` | `{code}` hoàn tất đăng nhập MFA |
| POST | `/api/auth/logout` | |
| GET | `/api/me` | |
| POST | `/api/mfa/setup`, `/api/mfa/enable`, `/api/mfa/disable` | Quản lý TOTP |
| POST | `/api/samples?force=1&vt=1` | Upload multipart field `file` |
| GET | `/api/samples?q=` | Danh sách / tìm theo hash, tên |
| GET | `/api/samples/{sha256}` | Metadata + điểm |
| GET | `/api/samples/{sha256}/events` | SSE log từng phase |
| GET | `/api/samples/{sha256}/report` | Báo cáo Markdown |
| GET | `/api/samples/{sha256}/iocs` | IOCs JSON |
| GET | `/api/samples/{sha256}/files[/{name}]` | Toàn bộ file kết quả |
| POST | `/api/samples/{sha256}/rerun` | Phân tích lại |
| DELETE | `/api/samples/{sha256}` | Xóa mẫu + kết quả |
| POST | `/api/uploads` | `{filename,size,kind}` (`kind`: file, memory, artifact) → `{id,chunk_size}` bắt đầu upload theo phần |
| GET / PUT / DELETE | `/api/uploads/{id}` (`PUT ?index=N`) | Trạng thái (kèm các phần đã nhận) / gửi phần thứ N, được gửi song song và không cần theo thứ tự / hủy |
| POST | `/api/uploads/{id}/complete?force=1` | Ghép xong, đưa vào hàng đợi |
| GET | `/api/inbox` | File đang có trong `data/inbox` |
| POST | `/api/inbox/import` | `{name,kind,force}` (`kind`: memory hoặc artifact) |
| GET | `/api/limits` | Giới hạn kích thước, dung lượng trống |
| POST | `/api/intel` | `{targets: "<nhiều dòng>", vt, probe}` → `{id, targets, rejected}` tạo job đánh giá domain/IP |
| GET | `/api/intel` | Danh sách job đánh giá |
| GET | `/api/intel/sources` | Worker có chạy không, nguồn nào đã có key |
| GET / DELETE | `/api/intel/{id}` | Job + kết quả (từng phần khi đang chạy) / xóa |
| GET | `/api/intel/{id}/report.xlsx`, `/api/intel/{id}/result.json` | Tải báo cáo Excel / JSON |
| GET | `/api/dynamic/status` | Phân tích động có bật không, agent online, số job chờ/chạy |
| POST | `/api/samples/{sha256}/dynamic` | `{duration, args, dll_export, no_autoruns}` xếp hàng một lần chạy động |
| GET | `/api/samples/{sha256}/dynamic` | Lịch sử chạy, trạng thái agent, file kết quả |
| GET | `/api/samples/{sha256}/dynamic/files/{name}` | `report_dynamic.md`, `IOCs_dynamic.json`, `suricata_dynamic.rules`, `network.pcap`, `shot_*.png`… |
| DELETE | `/api/dynamic/{id}` | Huỷ job đang chờ/chạy |
| POST / GET / PUT | `/api/agent/claim`, `/api/agent/jobs/{id}/{progress,sample,fail,result}` | Chỉ cho agent sandbox (header `Authorization: Bearer DYN_AGENT_TOKEN`) |

Mọi request không phải GET phải có header `X-Requested-With: re-toolkit`.
