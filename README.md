# Discord Dropzone — Hòm thư 1 chiều gửi thẳng vào Discord

Một trang web cá nhân siêu nhẹ chạy miễn phí trên **Cloudflare Workers** (100.000 lượt/ngày), giúp bạn gửi nhanh **text, link, code, ảnh chụp màn hình và file nhỏ** từ máy tính công cộng (trường học, công ty, quán net...) về thẳng kênh Discord cá nhân **mà không cần đăng nhập bất kỳ tài khoản nào**.

## Tính năng chính

- **Write-Only bảo mật cho máy công cộng:** Chỉ gửi đi, tuyệt đối không hiển thị lại ghi chú cũ, không dùng cookie, không dùng `localStorage`, tự xóa trắng ô nhập sau khi gửi, kèm nút **🔒 Xóa sạch** xóa luôn mã PIN và có header `Cache-Control: no-store` + `noindex`.
- **Tự xử lý text dài (> 3.800 ký tự):**
  - *Tự động:* Gửi Embed tóm tắt kèm file `.txt` chứa nguyên vẹn toàn bộ nội dung (Discord xem trước `.txt` trực tiếp trên app).
  - *Chia nhiều tin:* Tự ngắt thông minh theo đoạn/dòng, đánh số `[1/N]` và giữ nguyên code block.
  - *Luôn xuất `.txt`:* Đính kèm file văn bản cho mọi ghi chú.
- **Dán ảnh chụp màn hình (`Ctrl+V`) & đính kèm file:** Hỗ trợ chụp màn hình rồi dán thẳng vào trang, kéo thả hoặc chọn tối đa **5 file** (8 MB/file, tổng 15 MB).
- **Chọn nhanh Tag & Discord Embed gọn đẹp:** `📝 Note`, `🔗 Link` (tự nhận diện URL), `💻 Code` (tự bọc code block), `✅ Todo` (tự thêm checklist `☐`), `📌 Quan trọng`.
- **Chống spam 2 lớp:** Mã PIN so sánh an toàn hằng số thời gian (constant-time SHA-256), khóa tạm IP nếu nhập sai PIN 5 lần/5 phút, giới hạn tốc độ gửi (10 lần/phút/IP) và trường honeypot chặn bot.

---

## Bước 1: Tạo Discord Webhook (30 giây)

1. Mở Discord → tạo một **Server riêng chỉ có mình bạn** (ví dụ: `My Vault`) và tạo kênh `#inbox` (hoặc dùng kênh sẵn có).
2. Bấm biểu tượng **Cài đặt kênh (⚙️)** → **Tích hợp (Integrations)** → **Webhooks** → **Webhook mới (New Webhook)**.
3. Đặt tên tùy ý (ví dụ: `Quick Drop`) → bấm **Sao chép URL Webhook (Copy Webhook URL)**.
   > ⚠️ **Giữ bí mật URL này** — ai có URL đều gửi tin vào kênh được. Khi dùng Worker, URL này chỉ nằm trong Secret của Cloudflare, trình duyệt máy công cộng không bao giờ thấy được.

---

## Bước 2: Deploy miễn phí lên Cloudflare Workers

### Cách 1: Không cần cài đặt gì (Copy-Paste trực tiếp trên web — 1 phút)

1. Đăng nhập [Cloudflare Dashboard](https://dash.cloudflare.com/) → menu bên trái chọn **Workers & Pages** → **Create** → **Create Worker**.
2. Đặt tên Worker dễ nhớ (ví dụ: `drop-tenban` → đường dẫn sẽ là `https://drop-tenban.<subdomain>.workers.dev`) → bấm **Deploy**.
3. Bấm **Edit code** → xóa toàn bộ code mẫu → copy toàn bộ nội dung file `src/worker.js` dán vào → bấm **Deploy** ở góc trên bên phải.
4. Quay lại trang cài đặt Worker → **Settings** → **Variables and Secrets** → bấm **Add** để thêm 2 biến kiểu **Secret** (chọn *Encrypt* / *Secret*):
   - `DISCORD_WEBHOOK_URL`: dán Webhook URL ở Bước 1.
   - `ACCESS_PIN`: đặt mã PIN ngắn bạn dễ nhớ (ví dụ `2468` hoặc một cụm từ ngắn).
   - *(Tùy chọn)* Thêm biến Text `SITE_TITLE` để đổi tiêu đề trang web.
5. Bấm **Deploy** để lưu biến môi trường. Xong! Truy cập link `*.workers.dev` để dùng ngay.
6. *(Tùy chọn)* Vào **Settings → Observability** bật **Workers Logs** (miễn phí) để xem log JSON chi tiết khi có spam (`pin_failed`, `pin_locked`, `rate_limited`, `honeypot_triggered`).

### Cách 2: Deploy bằng Wrangler CLI (nếu có Node.js)

```bash
npm install
npx wrangler login
npx wrangler secret put DISCORD_WEBHOOK_URL
npx wrangler secret put ACCESS_PIN
npm run deploy
```

*(Tùy chọn nâng cao)* Nếu muốn rate-limit đồng bộ trên toàn mạng lưới Cloudflare:
1. Tạo 1 KV Namespace miễn phí trong Cloudflare Dashboard → **Storage & Databases → KV**.
2. Bỏ comment phần `[[kv_namespaces]]` trong `wrangler.toml` và điền ID vào (hoặc bind tên `RATE_LIMIT_KV` trên Dashboard).

---

## Chạy xem thử ngay trên máy (không cần Node.js)

Bạn có thể chạy server xem thử giao diện bằng Python có sẵn:

```bash
# Chế độ Mock (in dữ liệu ra terminal, chưa cần Discord Webhook):
ACCESS_PIN=1234 python3 scripts/preview_local.py

# Hoặc test gửi thật vào Discord Webhook:
DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..." ACCESS_PIN=1234 python3 scripts/preview_local.py
```

Sau đó mở trình duyệt tại `http://127.0.0.1:8787`.

Chạy bộ kiểm thử tự động:

```bash
python3 tests/test_worker.py
```

Xem chi tiết kiến trúc, sơ đồ luồng xử lý và các lớp bảo mật tại [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Mẹo dùng an toàn trên máy công cộng

1. Rút gọn link Worker (hoặc gắn domain riêng nếu có) cho dễ gõ trên máy lạ.
2. Nên mở trong **cửa sổ ẩn danh (Incognito / Private)** để không lưu URL vào lịch sử trình duyệt của máy công cộng.
3. Dùng phím tắt **`Ctrl + Enter`** để gửi cực nhanh và **`Ctrl + V`** để dán thẳng ảnh chụp màn hình.
4. Trước khi đứng dậy, bấm nút **🔒 Xóa sạch** (nếu không dùng tab ẩn danh) rồi đóng tab.
