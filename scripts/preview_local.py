#!/usr/bin/env python3
"""
Local preview & mock server for Discord Dropzone (no Node.js required).

Usage:
  # Mock mode (prints payload to terminal instead of sending to Discord):
  python3 scripts/preview_local.py

  # With PIN enabled:
  ACCESS_PIN=1234 python3 scripts/preview_local.py

  # Live Discord mode (forwards real requests to your webhook):
  DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..." ACCESS_PIN=1234 python3 scripts/preview_local.py
"""

from __future__ import annotations

import email
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKER_PATH = ROOT / "src" / "worker.js"

CONFIG = {
    "MAX_FILES": 5,
    "MAX_FILE_SIZE": 8 * 1024 * 1024,
    "MAX_TOTAL_FILE_SIZE": 15 * 1024 * 1024,
    "EMBED_DESC_SAFE_LIMIT": 3800,
    "SPLIT_CHUNK_LIMIT": 1850,
    "MAX_SPLIT_CHUNKS": 10,
}


def render_worker_html(pin_required: bool = True, site_title: str = "Quick Drop") -> str:
    """Extract and evaluate the HTML template directly from src/worker.js."""
    src = WORKER_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"function renderHtml\(\{ pinRequired, siteTitle \}\)\s*\{[\s\S]*?return `([\s\S]*?)`;\s*\}\s*$",
        src,
    )
    if not match:
        raise RuntimeError("Could not locate renderHtml template in src/worker.js")

    template = match.group(1)
    safe_title = html.escape(site_title, quote=True)

    # Evaluate the exact template expressions used in renderHtml
    replacements = {
        "${safeTitle}": safe_title,
        '${pinRequired ? "1fr 1fr" : "1fr"}': "1fr 1fr" if pin_required else "1fr",
        '${pinRequired ? "true" : "false"}': "true" if pin_required else "false",
        "${CONFIG.MAX_FILES}": str(CONFIG["MAX_FILES"]),
        "${CONFIG.MAX_FILE_SIZE}": str(CONFIG["MAX_FILE_SIZE"]),
        "${CONFIG.MAX_TOTAL_FILE_SIZE}": str(CONFIG["MAX_TOTAL_FILE_SIZE"]),
        "${CONFIG.EMBED_DESC_SAFE_LIMIT}": str(CONFIG["EMBED_DESC_SAFE_LIMIT"]),
        "${CONFIG.SPLIT_CHUNK_LIMIT}": str(CONFIG["SPLIT_CHUNK_LIMIT"]),
        "${CONFIG.MAX_SPLIT_CHUNKS}": str(CONFIG["MAX_SPLIT_CHUNKS"]),
    }

    pin_block = (
        """<div>
          <label for="pinInput">Mã PIN xác thực</label>
          <input type="password" id="pinInput" inputmode="text" placeholder="Nhập mã PIN..." autocomplete="new-password" required />
        </div>"""
        if pin_required
        else ""
    )
    template = re.sub(
        r"\$\{\s*pinRequired\s*\?\s*`[\s\S]*?`\s*:\s*\"\"\s*\}",
        lambda _: pin_block,
        template,
    )

    for token, value in replacements.items():
        template = template.replace(token, value)

    # Unescape JS template literal double-backslashes (\\r, \\n, \\/, \\S)
    template = template.replace("\\\\", "\\")
    return template


def parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], list[dict]]:
    """Parse multipart/form-data using Python stdlib email parser."""
    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8")
    msg = email.message_from_bytes(header + body)
    fields: dict[str, str] = {}
    files: list[dict] = []

    if not msg.is_multipart():
        return fields, files

    for part in msg.get_payload():
        disp = part.get("Content-Disposition", "")
        name_m = re.search(r'name="([^"]+)"', disp)
        if not name_m:
            continue
        name = name_m.group(1)
        filename_m = re.search(r'filename="([^"]*)"', disp)
        payload = part.get_payload(decode=True) or b""
        if filename_m is not None:
            if len(payload) > 0:
                files.append(
                    {
                        "name": filename_m.group(1) or "upload.bin",
                        "content_type": part.get_content_type(),
                        "data": payload,
                    }
                )
        else:
            fields[name] = payload.decode("utf-8", errors="replace")
    return fields, files


def create_handler(webhook_url: str, access_pin: str, site_title: str):
    rate_store: dict[str, list[float]] = {}

    class PreviewHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            if os.environ.get("QUIET_PREVIEW") != "1":
                super().log_message(fmt, *args)

        def send_json(self, status: int, data: dict):
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                page = render_worker_html(pin_required=bool(access_pin), site_title=site_title).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return

            if self.path == "/api/health":
                self.send_json(
                    200,
                    {
                        "ok": True,
                        "mode": "live" if webhook_url else "mock",
                        "pinRequired": bool(access_pin),
                    },
                )
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path != "/api/drop":
                self.send_response(404)
                self.end_headers()
                return

            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            ctype = self.headers.get("Content-Type", "")

            if "multipart/form-data" in ctype:
                fields, files = parse_multipart(ctype, body)
            elif "application/json" in ctype:
                try:
                    fields = json.loads(body.decode("utf-8"))
                except json.JSONDecodeError:
                    self.send_json(400, {"ok": False, "error": "JSON không hợp lệ."})
                    return
                files = []
            else:
                self.send_json(415, {"ok": False, "error": "Định dạng không hỗ trợ."})
                return

            if str(fields.get("website", "")).strip():
                self.send_json(400, {"ok": False, "error": "Yêu cầu bị từ chối."})
                return

            if access_pin and str(fields.get("pin", "")).strip() != access_pin:
                self.send_json(401, {"ok": False, "error": "Mã PIN không đúng."})
                return

            # Basic sliding-window rate limit (10/60s)
            now = time.time()
            ip = self.client_address[0]
            history = [t for t in rate_store.get(ip, []) if now - t < 60]
            if len(history) >= 10:
                self.send_json(429, {"ok": False, "error": "Gửi quá nhanh! Đợi một lát."})
                return
            history.append(now)
            rate_store[ip] = history

            text = str(fields.get("text", "")).strip()
            if not text and not files:
                self.send_json(400, {"ok": False, "error": "Vui lòng nhập nội dung hoặc đính kèm file."})
                return

            long_mode = str(fields.get("longMode", "auto"))
            is_long = len(text) > CONFIG["EMBED_DESC_SAFE_LIMIT"]
            mode = "embed"
            if text:
                if long_mode == "file" or (long_mode == "auto" and is_long):
                    mode = "file"
                elif long_mode == "split" and is_long:
                    mode = "split"

            if webhook_url:
                payload = {
                    "embeds": [
                        {
                            "title": f"[{fields.get('tag', 'note').upper()}] {fields.get('title') or 'Quick Drop (Local Preview)'}",
                            "description": text[:3800] or "_(Chỉ có tệp đính kèm)_",
                        }
                    ]
                }
                req = urllib.request.Request(
                    webhook_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "DiscordDropzonePreview/1.0"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=15):
                        pass
                except urllib.error.URLError as exc:
                    self.send_json(502, {"ok": False, "error": f"Không gọi được Discord: {exc}"})
                    return
            else:
                if os.environ.get("QUIET_PREVIEW") != "1":
                    print("\n--- [MOCK DISCORD DROP] ---")
                    print(f"Tag: {fields.get('tag')} | Title: {fields.get('title')} | Mode: {mode}")
                    print(f"Text ({len(text)} chars): {text[:200]}{'...' if len(text) > 200 else ''}")
                    print(f"Files: {[f['name'] for f in files]}")
                    print("---------------------------\n")

            messages_sent = (
                (len(text) // CONFIG["SPLIT_CHUNK_LIMIT"]) + 2 if mode == "split" else 1
            )
            self.send_json(200, {"ok": True, "mode": mode, "messagesSent": messages_sent})

    return PreviewHandler


def main():
    port = int(os.environ.get("PORT", "8787"))
    webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    access_pin = os.environ.get("ACCESS_PIN", "").strip()
    site_title = os.environ.get("SITE_TITLE", "Quick Drop").strip()

    server = ThreadingHTTPServer(("127.0.0.1", port), create_handler(webhook_url, access_pin, site_title))
    mode_label = "LIVE Discord Webhook" if webhook_url else "MOCK (in ra terminal)"
    print(f"Discord Dropzone preview đang chạy tại: http://127.0.0.1:{port}")
    print(f"Chế độ: {mode_label} | PIN: {'BẬT' if access_pin else 'TẮT'}")
    print("Nhấn Ctrl+C để dừng.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng server.")
        server.server_close()


if __name__ == "__main__":
    main()
