#!/usr/bin/env python3
"""Automated verification suite for Discord Dropzone Cloudflare Worker."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import preview_local  # noqa: E402

WORKER_PATH = ROOT / "src" / "worker.js"


class TestWorkerStaticIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = WORKER_PATH.read_text(encoding="utf-8")

    def test_zero_external_imports(self):
        self.assertNotRegex(self.src, r"^\s*import\s+.+\s+from\s+", "Worker must have zero external dependencies")
        self.assertIn("export default {", self.src)
        self.assertIn("async fetch(request, env)", self.src)

    def test_security_headers_and_privacy_controls(self):
        for header in [
            "Cache-Control",
            "no-store",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "X-Robots-Tag",
            "Content-Security-Policy",
        ]:
            self.assertIn(header, self.src, f"Missing security header: {header}")

        self.assertIn("constantTimeEqual", self.src)
        self.assertIn("crypto.subtle.digest", self.src)
        self.assertIn("isValidDiscordWebhook", self.src)

    def test_all_dom_ids_referenced_in_script_exist_in_html(self):
        html_with_pin = preview_local.render_worker_html(pin_required=True, site_title="Test Drop")
        script_m = re.search(r"<script>([\s\S]*?)</script>", html_with_pin)
        self.assertIsNotNone(script_m)
        script = script_m.group(1)

        referenced_ids = set(re.findall(r'getElementById\("([^"]+)"\)', script))
        defined_ids = set(re.findall(r'\bid="([^"]+)"', html_with_pin))
        missing = referenced_ids - defined_ids
        self.assertEqual(missing, set(), f"Script references undefined DOM IDs: {missing}")

    def test_html_renders_without_unreplaced_template_tokens(self):
        for pin_required in (True, False):
            rendered = preview_local.render_worker_html(pin_required=pin_required, site_title='<script>alert(1)</script>')
            self.assertNotIn("${", rendered, "Found unreplaced template token in rendered HTML")
            self.assertNotIn("<script>alert(1)</script>", rendered, "SITE_TITLE must be HTML-escaped")
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
            if pin_required:
                self.assertIn('id="pinInput"', rendered)
            else:
                self.assertNotIn('id="pinInput"', rendered)

    def test_no_localstorage_or_cookies_used_in_client_script(self):
        rendered = preview_local.render_worker_html(pin_required=True, site_title="Quick Drop")
        script = re.search(r"<script>([\s\S]*?)</script>", rendered).group(1)
        self.assertNotIn("localStorage", script)
        self.assertNotIn("sessionStorage", script)
        self.assertNotIn("document.cookie", script)

    def test_all_required_features_present(self):
        # Clipboard Ctrl+V paste
        self.assertIn('addEventListener("paste"', self.src)
        # Ctrl+Enter submit
        self.assertIn('e.key === "Enter"', self.src)
        # Quick tags
        for tag in ("note", "link", "code", "todo", "urgent"):
            self.assertIn(f'data-tag="{tag}"', self.src)
        # Long text modes
        for mode in ("auto", "split", "file"):
            self.assertIn(f'value="{mode}"', self.src)
        # Discord multipart upload
        self.assertIn("payload_json", self.src)
        self.assertIn("files[${index}]", self.src)

    def test_structured_security_logging(self):
        self.assertIn("function logSecurityEvent(", self.src)
        for event in ("pin_locked", "honeypot_triggered", "pin_failed", "rate_limited"):
            self.assertIn(f'"{event}"', self.src, f"Missing security log event: {event}")
        # Ensure logSecurityEvent calls never leak PIN or user text
        for call in re.findall(r"logSecurityEvent\(([\s\S]*?)\);", self.src):
            self.assertNotIn("expectedPin", call)
            self.assertNotIn("trimmedText", call)
            self.assertNotIn("webhookUrl", call)


class TestPreviewServerEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QUIET_PREVIEW"] = "1"
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            preview_local.create_handler(webhook_url="", access_pin="9988", site_title="Test Drop"),
        )
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _post_json(self, payload: dict):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/drop",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            try:
                return err.code, json.loads(err.read().decode("utf-8"))
            finally:
                err.close()

    def test_get_index_and_health(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            body = resp.read().decode("utf-8")
            self.assertIn("Test Drop", body)
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")

        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/health", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(data["ok"])
            self.assertTrue(data["pinRequired"])

    def test_rejects_wrong_pin(self):
        status, data = self._post_json({"text": "hello", "pin": "0000"})
        self.assertEqual(status, 401)
        self.assertFalse(data["ok"])

    def test_rejects_honeypot(self):
        status, data = self._post_json({"text": "hello", "pin": "9988", "website": "https://spam.example"})
        self.assertEqual(status, 400)
        self.assertFalse(data["ok"])

    def test_rejects_empty_submission(self):
        status, data = self._post_json({"text": "   ", "pin": "9988"})
        self.assertEqual(status, 400)
        self.assertFalse(data["ok"])

    def test_accepts_normal_and_long_text_modes(self):
        status, data = self._post_json({"text": "Xin chào từ máy trường", "tag": "note", "pin": "9988"})
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "embed")

        long_text = "A" * 4500
        status, data = self._post_json({"text": long_text, "tag": "note", "longMode": "auto", "pin": "9988"})
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "file")

        status, data = self._post_json({"text": long_text, "tag": "code", "longMode": "split", "pin": "9988"})
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "split")
        self.assertGreaterEqual(data["messagesSent"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
