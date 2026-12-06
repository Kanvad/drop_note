# Luồng hoạt động & Kiến trúc hệ thống — Discord Dropzone

Tài liệu này mô tả chi tiết cách hệ thống **Discord Dropzone** xử lý yêu cầu từ trình duyệt trên máy tính công cộng cho đến khi tin nhắn xuất hiện trong kênh Discord cá nhân, tập trung vào nguyên tắc **Write-Only (chỉ ghi 1 chiều)**.

---

## 1. Kiến trúc tổng thể

```mermaid
flowchart LR
    PC["Trình duyệt máy công cộng\n(Không đăng nhập, không cookie)"]
    EDGE["Cloudflare Worker Edge\nsrc/worker.js"]
    SECRET["Cloudflare Secrets\nDISCORD_WEBHOOK_URL + ACCESS_PIN"]
    KV["Rate Limit Store\n(In-memory hoặc Cloudflare KV)"]
    DISCORD["Discord Webhook API\ndiscord.com/api/webhooks/..."]
    CHANNEL["Kênh Discord cá nhân\n(#inbox)"]

    PC -->|"GET / (tải giao diện)"| EDGE
    PC -->|"POST /api/drop (text, ảnh, file, PIN)"| EDGE
    EDGE -.->|"Đọc bí mật nội bộ"| SECRET
    EDGE <-->|"Kiểm tra tần suất & khóa sai PIN"| KV
    EDGE -->|"POST payload_json + files[n]"| DISCORD
    DISCORD -->|"Hiển thị Embed / File"| CHANNEL
```

### Nguyên tắc bảo mật cốt lõi
- **1 chiều hoàn toàn (Write-Only):** Worker chỉ nhận dữ liệu để đẩy sang Discord, tuyệt đối không có API đọc lại lịch sử kênh hay liệt kê ghi chú cũ.
- **Ẩn hoàn toàn Webhook URL:** `DISCORD_WEBHOOK_URL` nằm trong Secret của Cloudflare, không bao giờ gửi xuống trình duyệt.
- **Không lưu vết phía client:** Giao diện không dùng cookie, không dùng `localStorage`/`sessionStorage`, trả về `Cache-Control: no-store` và `X-Robots-Tag: noindex, nofollow, noarchive`.

---

## 2. Luồng tương tác End-to-End

```mermaid
sequenceDiagram
    actor User as Người dùng (Máy công cộng)
    participant UI as Trình duyệt (HTML/JS)
    participant Worker as Cloudflare Worker
    participant Discord as Discord Webhook API

    User->>UI: Mở URL Worker (tab ẩn danh)
    UI->>Worker: GET /
    Worker-->>UI: HTML giao diện + Security Headers (CSP, no-store, noindex)
    Note over UI: Tự focus ô nhập nội dung

    User->>UI: Dán text / Ctrl+V ảnh / kéo thả file + nhập PIN
    User->>UI: Bấm Gửi (hoặc Ctrl+Enter)
    UI->>UI: Kiểm tra nhanh (rỗng, giới hạn 5 file / 8 MB / 15 MB)
    UI->>Worker: POST /api/drop (FormData)

    Worker->>Worker: 1. Kiểm tra Webhook hợp lệ
    Worker->>Worker: 2. Kiểm tra IP có đang bị khóa sai PIN không
    Worker->>Worker: 3. Chặn bot qua trường Honeypot
    Worker->>Worker: 4. Xác thực ACCESS_PIN (SHA-256 constant-time)
    Worker->>Worker: 5. Kiểm tra Rate Limit (10 lần / 60s / IP)
    Worker->>Worker: 6. Validate text & file, chọn chiến lược gửi

    alt Chế độ Embed hoặc File (.txt)
        Worker->>Discord: POST 1 tin nhắn (JSON hoặc Multipart)
        Discord-->>Worker: 200 OK
    else Chế độ Chia nhiều tin (Split)
        Worker->>Discord: POST Embed tiêu đề + file người dùng
        loop Từng đoạn [i/N] (nghỉ 250ms mỗi đoạn)
            Worker->>Discord: POST đoạn nội dung <= 1.850 ký tự
            Discord-->>Worker: 200 OK
        end
    end

    Worker-->>UI: 200 { ok: true, mode, messagesSent }
    UI->>UI: Tự xóa trắng nội dung, tiêu đề & danh sách file
    UI-->>User: Hiện thông báo thành công
```

---

## 3. Pipeline kiểm duyệt & chống spam (`POST /api/drop`)

Mỗi request gửi đến `/api/drop` đi qua 7 bước kiểm tra theo đúng thứ tự dưới đây để chặn spam sớm trước khi gọi sang Discord:

| Bước | Kiểm tra | Cấu hình mặc định | Phản hồi khi lỗi |
| :--- | :--- | :--- | :--- |
| 1 | `DISCORD_WEBHOOK_URL` hợp lệ | Host thuộc `discord.com` / `discordapp.com` / `ptb` / `canary`, đúng chuẩn `/api/webhooks/...` | `500` |
| 2 | Trạng thái khóa brute-force PIN (`pinfail`) | Tối đa **5 lần nhập sai / 300 giây** theo IP | `429` + `Retry-After` |
| 3 | Parse payload | Hỗ trợ `multipart/form-data` và `application/json` | `400` / `415` |
| 4 | Trường Honeypot (`website`) | Phải rỗng (người dùng thật không nhìn thấy ô này) | `400` |
| 5 | Xác thực `ACCESS_PIN` (nếu có cấu hình) | Băm SHA-256 rồi so sánh XOR hằng số thời gian; sai sẽ tăng bộ đếm `pinfail` | `401` |
| 6 | Giới hạn tần suất gửi (`drop`) | **10 lần / 60 giây** theo IP (`RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW`) | `429` + `Retry-After` |
| 7 | Kiểm tra dữ liệu hợp lệ | Có text hoặc file; text ≤ 200.000 ký tự; ≤ 5 file; ≤ 8 MB/file; ≤ 15 MB tổng | `400` |

### Cơ chế lưu trữ Rate Limit
- **Mặc định (0 cấu hình):** Lưu sliding-window trong bộ nhớ `Map` theo từng isolate của Cloudflare Worker (tự dọn khi vượt 500 khóa).
- **Nâng cao (tùy chọn):** Khi bind thêm Cloudflare KV với tên `RATE_LIMIT_KV`, Worker tự chuyển sang đọc/ghi KV để đồng bộ giới hạn toàn cầu.

### Ghi nhận log chống spam trên Cloudflare (Workers Logs)
- Mọi sự kiện bất thường đều được ghi bằng `console.warn(JSON.stringify(...))` qua hàm `logSecurityEvent`, hỗ trợ lọc trực tiếp trên **Cloudflare Dashboard → Workers & Pages → Worker → Logs** (và bật sẵn `[observability] enabled = true` trong `wrangler.toml`):
  - `honeypot_triggered`: Bot điền vào trường ẩn.
  - `pin_failed`: Nhập sai `ACCESS_PIN` (kèm `remainingBeforeLock`).
  - `pin_locked`: IP đang bị khóa brute-force PIN (kèm `retryAfter`).
  - `rate_limited`: Vượt giới hạn gửi trong khung thời gian (kèm `retryAfter`, `limit`, `windowSec`).
- Mỗi dòng log gồm `ts`, `event`, `ip`, `country`, `colo`, `ua` — **tuyệt đối không ghi mã PIN, Webhook URL hay nội dung ghi chú**.

---

## 4. Định dạng Tag & Chiến lược xử lý text dài

### Định dạng theo Tag
- **`note` (`📝`, xanh dương `#3B82F6`):** Giữ nguyên văn bản.
- **`link` (`🔗`, cyan `#06B6D4`):** Tự động gợi ý khi người dùng dán một URL đơn mà chưa tự chọn Tag.
- **`code` (`💻`, tím `#8B5CF6`):** Bọc trong code block ```` ``` ```` và chèn zero-width space vào các chuỗi ```` ``` ```` bên trong để không bị vỡ khối code.
- **`todo` (`✅`, xanh lá `#10B981`):** Tự thêm tiền tố `☐ ` cho các dòng chưa có ký hiệu danh sách.
- **`urgent` (`📌`, vàng cam `#F59E0B`):** Làm nổi bật tiêu đề và màu viền Embed.

### Sơ đồ chọn chế độ gửi sang Discord

Discord giới hạn **4.096 ký tự** cho Embed description (ngưỡng an toàn trong Worker: **3.800 ký tự**) và **2.000 ký tự** cho nội dung tin nhắn thường (ngưỡng chia đoạn: **1.850 ký tự**).

```mermaid
flowchart TD
    START["Nội dung sau định dạng"] --> CHECK_MODE{"longMode được chọn?"}
    CHECK_MODE -->|"file"| MODE_FILE["Chế độ file:\nEmbed preview 600 ký tự\n+ đính kèm file .txt"]
    CHECK_MODE -->|"auto hoặc split"| CHECK_LEN{"Độ dài > 3.800 ký tự?"}
    CHECK_LEN -->|"Không"| MODE_EMBED["Chế độ embed:\nGửi 1 Discord Embed\n+ file người dùng (nếu có)"]
    CHECK_LEN -->|"Có + auto"| MODE_FILE
    CHECK_LEN -->|"Có + split"| SPLIT["Tách đoạn <= 1.850 ký tự\n(ưu tiên: đoạn \\n\\n -> dòng \\n -> khoảng trắng)"]
    SPLIT --> CHECK_CAP{"Số đoạn > 10?"}
    CHECK_CAP -->|"Có"| FALLBACK["Chế độ file-fallback:\nTự chuyển thành file .txt\nđể tránh spam rate limit"]
    CHECK_CAP -->|"Không"| SEND_SPLIT["Gửi Embed tiêu đề + file\nRồi gửi tuần tự [1/N]..[N/N]\n(cách nhau 250ms)"]
```

---

## 5. Danh sách Endpoint & Mã trạng thái

| Endpoint | Method | Mô tả |
| :--- | :--- | :--- |
| `/` hoặc `/index.html` | `GET` | Trả về giao diện web tĩnh (tiêm trạng thái `pinRequired` dạng boolean và `SITE_TITLE` đã HTML-escape). |
| `/api/health` | `GET` | Trả về JSON kiểm tra tình trạng cấu hình (`webhookConfigured`, `pinRequired`) — không lộ giá trị bí mật. |
| `/api/drop` | `POST` | Nhận nội dung + file, xác thực và chuyển tiếp sang Discord Webhook. |

### Mã trạng thái trả về
- `200 OK`: Gửi thành công (`{ ok: true, mode, messagesSent }`).
- `400 Bad Request`: Thiếu nội dung/file, vượt giới hạn dung lượng, JSON hỏng hoặc dính honeypot.
- `401 Unauthorized`: Mã PIN không chính xác.
- `415 Unsupported Media Type`: `Content-Type` không phải `multipart/form-data` hoặc `application/json`.
- `429 Too Many Requests`: Vượt giới hạn tần suất gửi, nhập sai PIN quá số lần, hoặc Discord trả rate limit.
- `500 Internal Server Error`: Chưa cấu hình `DISCORD_WEBHOOK_URL` hợp lệ hoặc lỗi không mong muốn.
- `502 Bad Gateway`: Discord Webhook từ chối yêu cầu (URL bị thu hồi, kênh bị xóa, hoặc payload bị Discord chặn).

---

## 6. Luồng xem thử & kiểm thử local

Do Worker viết bằng chuẩn Web API thuần (không phụ thuộc npm), dự án đi kèm 2 tiện ích Python để kiểm thử trực tiếp trên máy không cần cài Node.js:
- **`scripts/preview_local.py`:** Đọc và dựng trực tiếp template HTML trong `src/worker.js`, phục vụ tại `http://127.0.0.1:8787` ở chế độ *Mock* (in payload ra terminal) hoặc *Live* (khi truyền biến `DISCORD_WEBHOOK_URL`).
- **`tests/test_worker.py`:** Kiểm tra tính toàn vẹn tĩnh của `src/worker.js` (0 import ngoài, đủ header bảo mật, toàn bộ DOM ID khớp script, không dùng `localStorage`/cookie, escape XSS) và test HTTP end-to-end cho các tình huống PIN/honeypot/text dài.
