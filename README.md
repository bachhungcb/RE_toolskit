# RE_toolskit

Web nội bộ để triage malware tĩnh: upload mẫu, xem tiến độ phân tích theo thời gian thực, đọc báo cáo Markdown và xuất IOC (`IOCs_<file>.json`). Engine là package Python `triage` (5 phase: định danh, VirusTotal tùy chọn, phân tích tĩnh PE/script/Office/ELF, deep analysis, trích IOC, báo cáo). **Mẫu không bao giờ được thực thi.**

## Kiến trúc

```
Trình duyệt ──HTTPS/HTTP2──> nginx ──> Go API ──LPUSH──> Redis ──BRPOP──> Python worker (triage)
                              │  SPA tĩnh    │ SQLite (WAL)        ▲ log/pubsub    │
                              │              └─ SSE <──────────────┘               └─ /data/results/<sha256>/
```

| Thành phần | Công nghệ | Lý do |
|---|---|---|
| Reverse proxy | nginx (stable-alpine) + certbot | HTTPS Let's Encrypt tự gia hạn, HTTP/2, gzip tĩnh nén sẵn, SSE không buffer, rate limit login, header bảo mật, CSP |
| Frontend | Svelte 5 + Vite (SPA tĩnh) | ~28 KB gzip trang đầu; thư viện Markdown chỉ tải khi mở báo cáo |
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

## Phân tích memory dump Windows (Volatility 3)

Trên trang chủ chọn tab **Memory dump (Windows)**. Worker riêng `memworker` chạy Volatility 3 hoàn toàn offline, mỗi lần 1 dump (container giới hạn 4 GB RAM, 2 CPU), các plugin: `windows.info`, `pslist`, `psscan`, `pstree`, `cmdline`, `malfind`, `dlllist`, `netscan`, `svcscan`, `handles` (chỉ cho tiến trình bị gắn cờ). Kết quả vẫn là `malware_report_<file>.md` + `IOCs_<file>.json` (thêm `processes`, `services`), và JSON thô của từng plugin `vol_<plugin>.json`.

- **Đưa dump lên**: upload trên web theo từng phần 32 MB, gửi song song nhiều phần cùng lúc (mặc định 4 luồng, chỉnh 1–8 ngay trên trang), có thể tải tiếp sau khi mất mạng (chọn lại đúng file). Nhiều luồng giúp nhanh hơn khi ping tới VPS cao; nếu một luồng đã dùng hết băng thông upload thì tăng thêm không nhanh hơn. Dump rất lớn thì chép thẳng lên VPS rồi bấm **Phân tích** trong mục Inbox:
  ```bash
  scp memory.raw user@vps:/đường/dẫn/RE_toolskit/data/inbox/
  ```
- **Symbol**: gói `windows.zip` chính thức của Volatility được tải và kiểm SHA-256 lúc build image (~1 GB, chỉ tải lần đầu nhờ cache layer). Gói này không có các bản Windows mới; khi đó `windows.info` báo lỗi không nhận diện được dump. Cách nhanh nhất: bật overlay `docker-compose.symbols.yml` (thêm vào `COMPOSE_FILE` trong `.env`, rồi `docker compose up -d`) để memworker tải PDB kernel từ máy chủ symbol của Microsoft. Symbol sinh ra được lưu ở `data/volcache/symbols`, lần sau chạy offline vẫn dùng được, nên có thể tắt overlay sau đó. Cách thủ công: tạo ISF bằng `pdbconv.py` trên máy có internet rồi chép vào `data/symbols/windows/`.
- **Tốc độ**: Volatility chạy đơn luồng, mỗi plugin chỉ dùng 1 nhân. Sau `windows.info`, các plugin còn lại chạy song song `VOL_PARALLEL` (mặc định 3) trên `MEM_CPUS` nhân (mặc định 3).
- **Dung lượng**: mặc định xóa dump sau khi phân tích xong (`KEEP_DUMPS=false`), chỉ giữ kết quả; muốn phân tích lại phải upload lại. API từ chối upload nếu ổ đĩa còn dưới 2 GB sau khi nhận file. Upload dở dang bị dọn sau 24 giờ.
- Biến cấu hình: `MAX_DUMP_GB`, `KEEP_DUMPS`, `MEM_CONCURRENCY`, `MEM_JOB_TIMEOUT`, `VOL_PLUGIN_TIMEOUT` (xem `.env.example`).

## Artifact và tool ngoài (Eric Zimmerman's tools)

Tab **Artifact / KAPE** nhận gói KAPE (`.zip`, `.tar.gz`) hoặc từng file `.evtx`, `$MFT`, registry hive (`NTUSER.DAT`, `SYSTEM`, `SOFTWARE`, `Amcache.hve`…). Worker riêng `toolworker` (có .NET runtime, mạng internal không internet, 1 job, 3 GB RAM) giải nén an toàn (chặn `../`, symlink, zip bomb, giới hạn `ARTIFACT_MAX_UNPACK_GB`), chọn tool theo tên file rồi chạy, đọc CSV/JSON đầu ra, áp luật cảnh báo và ghi `malware_report_*.md` + `IOCs_*.json` (thêm `alerts`, `tools`). CSV gốc của từng tool nằm trong mục file kết quả (`tool_<Tên>_*.csv`, log `tool_<Tên>.log`).

1. Tải tool lên VPS (trong thư mục dự án):
   ```bash
   sudo apt install -y unzip
   bash tools/fetch-ez.sh                      # EvtxECmd, MFTECmd, RECmd (bản .NET 9)
   bash tools/fetch-ez.sh LECmd AmcacheParser  # thêm tool khác nếu cần
   docker compose up -d --build toolworker
   ```
   Hoặc tự chép tool vào `tools/<Tên>/` (ví dụ `tools/EvtxECmd/EvtxECmd.dll`). Muốn để tool ở chỗ khác thì đặt `TOOLS_DIR=/opt/tools` trong `.env` và chép `tools/tools.yml` vào đó.
2. Khai báo tool trong `tools/tools.yml`: file nào thì chạy (`match`), lệnh (`command`, chỉ dùng các biến `{tools} {root} {input} {out} {stem} {n}`), timeout, file đầu ra, cột cần quét IOC (`ioc_columns`) và luật cảnh báo (`alerts`: regex theo cột, điểm, MITRE). File được đọc lại ở mỗi job, sửa xong không cần restart.
3. Chỉ chạy được những gì có trong file này; chương trình phải là `dotnet`/`python3` hoặc nằm trong thư mục tools. Web không bao giờ truyền lệnh hay tham số tùy ý.

Lưu ý: image dùng .NET 10 runtime và `DOTNET_ROLL_FORWARD=Major` nên chạy được bản net6/net9 của EZ tools. PECmd trên Linux không giải nén được prefetch Windows 10+ nên không cấu hình sẵn; tool có GUI không dùng được. File ảnh đĩa (`.vhdx`, `.e01`) chưa được mở: xuất KAPE ra dạng file/zip.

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
worker/    Worker Python: triage (file mẫu), memtriage (memory dump, Volatility 3), toolrunner (tool ngoài cho artifact)
tools/     tools.yml (khai báo tool + luật cảnh báo), fetch-ez.sh; binary của tool không đưa vào git
web/       Svelte SPA
deploy/    nginx (config, template, script chứng chỉ), certbot, Dockerfile của web, script setup VPS
docker-compose.yml, docker-compose.vt.yml, .env.example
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

Mọi request không phải GET phải có header `X-Requested-With: re-toolkit`.
