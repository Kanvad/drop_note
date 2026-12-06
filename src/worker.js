/**
 * Discord Dropzone — Personal Write-Only Inbox on Cloudflare Workers
 *
 * Zero dependencies. Copy-paste directly into Cloudflare Dashboard
 * OR deploy via Wrangler CLI / GitHub integration.
 *
 * Required Secret:
 *   DISCORD_WEBHOOK_URL  - Discord channel webhook URL
 *
 * Optional Secrets / Env Vars:
 *   ACCESS_PIN           - PIN to prevent unauthorized spam (recommended)
 *   SITE_TITLE           - Custom page title (default: "Quick Drop")
 *   RATE_LIMIT_MAX       - Max submissions per window per IP (default: 10)
 *   RATE_LIMIT_WINDOW    - Window in seconds (default: 60)
 *
 * Optional KV Binding:
 *   RATE_LIMIT_KV        - Cloudflare KV namespace for global rate limiting
 */

const CONFIG = {
  MAX_FILES: 5,
  MAX_FILE_SIZE: 8 * 1024 * 1024, // 8 MB per file (safe for non-boosted Discord servers)
  MAX_TOTAL_FILE_SIZE: 15 * 1024 * 1024, // 15 MB total
  MAX_TEXT_LENGTH: 200_000, // 200k chars (~200 KB) safety ceiling
  EMBED_DESC_SAFE_LIMIT: 3800, // Discord embed description max is 4096
  SPLIT_CHUNK_LIMIT: 1850, // Discord message content max is 2000
  MAX_SPLIT_CHUNKS: 10, // Safety cap to avoid flooding Discord rate limits
  DEFAULT_RATE_LIMIT_MAX: 10,
  DEFAULT_RATE_LIMIT_WINDOW: 60,
  PIN_FAIL_MAX: 5,
  PIN_FAIL_WINDOW: 300, // 5 minutes lockout on repeated bad PINs
};

const TAGS = {
  note: { label: "Note", emoji: "📝", color: 0x3b82f6, defaultTitle: "Ghi chú mới" },
  link: { label: "Link", emoji: "🔗", color: 0x06b6d4, defaultTitle: "Đường dẫn mới" },
  code: { label: "Code", emoji: "💻", color: 0x8b5cf6, defaultTitle: "Đoạn mã nguồn" },
  todo: { label: "Todo", emoji: "✅", color: 0x10b981, defaultTitle: "Việc cần làm" },
  urgent: { label: "Quan trọng", emoji: "📌", color: 0xf59e0b, defaultTitle: "Ghi chú quan trọng" },
};

// Per-isolate in-memory fallback rate-limit stores (used when KV is not bound)
const memoryRateStore = new Map();
const memoryPinFailStore = new Map();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    try {
      if (method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
        const pinRequired = Boolean(env.ACCESS_PIN && String(env.ACCESS_PIN).trim().length > 0);
        const siteTitle = sanitizeSingleLine(env.SITE_TITLE || "Quick Drop", 60) || "Quick Drop";
        return new Response(renderHtml({ pinRequired, siteTitle }), {
          status: 200,
          headers: securityHeaders("text/html; charset=utf-8"),
        });
      }

      if (method === "GET" && url.pathname === "/api/health") {
        const configured = isValidDiscordWebhook(env.DISCORD_WEBHOOK_URL);
        return jsonResponse({
          ok: true,
          webhookConfigured: configured,
          pinRequired: Boolean(env.ACCESS_PIN && String(env.ACCESS_PIN).trim().length > 0),
        });
      }

      if (method === "POST" && url.pathname === "/api/drop") {
        return await handleDrop(request, env);
      }

      if (method === "OPTIONS" && url.pathname === "/api/drop") {
        return new Response(null, { status: 204, headers: securityHeaders("text/plain") });
      }

      return new Response("Not Found", {
        status: 404,
        headers: securityHeaders("text/plain; charset=utf-8"),
      });
    } catch (err) {
      console.error("Worker unhandled error:", err);
      return jsonResponse({ ok: false, error: "Lỗi máy chủ nội bộ. Vui lòng thử lại." }, 500);
    }
  },
};

function securityHeaders(contentType) {
  return {
    "Content-Type": contentType,
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": [
      "default-src 'self'",
      "script-src 'unsafe-inline'",
      "style-src 'unsafe-inline'",
      "img-src 'self' blob: data:",
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
  };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...securityHeaders("application/json; charset=utf-8"),
      ...extraHeaders,
    },
  });
}

function isValidDiscordWebhook(url) {
  if (!url || typeof url !== "string") return false;
  try {
    const parsed = new URL(url.trim());
    const allowedHosts = new Set([
      "discord.com",
      "discordapp.com",
      "ptb.discord.com",
      "canary.discord.com",
    ]);
    return (
      parsed.protocol === "https:" &&
      allowedHosts.has(parsed.hostname) &&
      /^\/api\/(v\d+\/)?webhooks\/\d+\/[A-Za-z0-9_-]+/.test(parsed.pathname)
    );
  } catch {
    return false;
  }
}

function getClientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown"
  );
}

async function constantTimeEqual(a, b) {
  const encoder = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(String(a))),
    crypto.subtle.digest("SHA-256", encoder.encode(String(b))),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

async function checkRateLimit(env, bucket, ip, maxRequests, windowSec, increment = true) {
  const now = Math.floor(Date.now() / 1000);
  const kvKey = `rl:${bucket}:${ip}`;

  if (env.RATE_LIMIT_KV) {
    const raw = await env.RATE_LIMIT_KV.get(kvKey);
    let record = raw ? safeJsonParse(raw) : null;
    if (!record || record.resetAt <= now) {
      record = { count: 0, resetAt: now + windowSec };
    }
    if (record.count >= maxRequests) {
      return { allowed: false, retryAfter: Math.max(1, record.resetAt - now) };
    }
    if (increment) {
      record.count += 1;
      const ttl = Math.max(60, record.resetAt - now);
      await env.RATE_LIMIT_KV.put(kvKey, JSON.stringify(record), { expirationTtl: ttl });
    }
    return { allowed: true, remaining: Math.max(0, maxRequests - record.count) };
  }

  const store = bucket === "pinfail" ? memoryPinFailStore : memoryRateStore;
  // Opportunistic cleanup to keep memory bounded
  if (store.size > 500) {
    for (const [key, val] of store.entries()) {
      if (val.resetAt <= now) store.delete(key);
    }
  }

  let record = store.get(ip);
  if (!record || record.resetAt <= now) {
    record = { count: 0, resetAt: now + windowSec };
  }
  if (record.count >= maxRequests) {
    return { allowed: false, retryAfter: Math.max(1, record.resetAt - now) };
  }
  if (increment) {
    record.count += 1;
    store.set(ip, record);
  }
  return { allowed: true, remaining: Math.max(0, maxRequests - record.count) };
}

function safeJsonParse(str) {
  try {
    return JSON.parse(str);
  } catch {
    return null;
  }
}

function sanitizeSingleLine(input, maxLen = 120) {
  return String(input || "")
    .replace(/[\r\n\t]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function sanitizeFilename(name, fallback = "attachment.bin") {
  const cleaned = String(name || "")
    .replace(/[/\\]/g, "_")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/_{2,}/g, "_")
    .replace(/^\.+/, "")
    .slice(0, 80);
  return cleaned || fallback;
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatCodeSafe(text) {
  // Prevent accidental closing of triple-backtick fences inside code blocks
  const safe = text.replace(/```/g, "`\u200b``");
  return "```\n" + safe + "\n```";
}

function formatTodoText(text) {
  return text
    .split(/\r?\n/)
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed) return "";
      if (/^([-*•]|\[\s?[xX]?\s?\]|☐|☑|✅)/.test(trimmed)) return trimmed;
      return `☐ ${trimmed}`;
    })
    .join("\n");
}

/**
 * Split long text into Discord-safe chunks (<= maxLen each),
 * preferring paragraph breaks, then line breaks, then spaces.
 */
export function splitTextIntoChunks(text, maxLen = CONFIG.SPLIT_CHUNK_LIMIT, isCode = false) {
  const normalized = String(text || "").replace(/\r\n/g, "\n");
  const effectiveMax = isCode ? maxLen - 12 : maxLen; // reserve room for ``` fences
  const chunks = [];
  let cursor = 0;

  while (cursor < normalized.length) {
    if (normalized.length - cursor <= effectiveMax) {
      chunks.push(normalized.slice(cursor));
      break;
    }

    const slice = normalized.slice(cursor, cursor + effectiveMax);
    let splitAt = -1;

    // 1. Prefer double newline
    const paraBreak = slice.lastIndexOf("\n\n");
    if (paraBreak > effectiveMax * 0.45) {
      splitAt = paraBreak + 2;
    }

    // 2. Fallback to single newline
    if (splitAt === -1) {
      const lineBreak = slice.lastIndexOf("\n");
      if (lineBreak > effectiveMax * 0.35) {
        splitAt = lineBreak + 1;
      }
    }

    // 3. Fallback to whitespace (skip for code unless needed)
    if (splitAt === -1) {
      const spaceBreak = slice.lastIndexOf(" ");
      if (spaceBreak > effectiveMax * 0.5) {
        splitAt = spaceBreak + 1;
      }
    }

    // 4. Hard cut
    if (splitAt === -1) {
      splitAt = effectiveMax;
    }

    chunks.push(normalized.slice(cursor, cursor + splitAt));
    cursor += splitAt;
  }

  return chunks;
}

async function handleDrop(request, env) {
  const webhookUrl = env.DISCORD_WEBHOOK_URL;
  if (!isValidDiscordWebhook(webhookUrl)) {
    return jsonResponse(
      { ok: false, error: "Server chưa cấu hình DISCORD_WEBHOOK_URL hợp lệ." },
      500
    );
  }

  const ip = getClientIp(request);
  const maxReq = Math.max(1, parseInt(env.RATE_LIMIT_MAX || CONFIG.DEFAULT_RATE_LIMIT_MAX, 10) || CONFIG.DEFAULT_RATE_LIMIT_MAX);
  const windowSec = Math.max(10, parseInt(env.RATE_LIMIT_WINDOW || CONFIG.DEFAULT_RATE_LIMIT_WINDOW, 10) || CONFIG.DEFAULT_RATE_LIMIT_WINDOW);

  // Check brute-force PIN lockout first (without incrementing)
  const pinLock = await checkRateLimit(env, "pinfail", ip, CONFIG.PIN_FAIL_MAX, CONFIG.PIN_FAIL_WINDOW, false);
  if (!pinLock.allowed) {
    return jsonResponse(
      { ok: false, error: `Bạn nhập sai PIN quá nhiều lần. Vui lòng thử lại sau ${pinLock.retryAfter} giây.` },
      429,
      { "Retry-After": String(pinLock.retryAfter) }
    );
  }

  // Parse payload (supports multipart/form-data and application/json)
  const contentType = request.headers.get("Content-Type") || "";
  let text = "";
  let title = "";
  let tag = "note";
  let source = "";
  let pin = "";
  let longMode = "auto";
  let honeypot = "";
  const files = [];

  if (contentType.includes("multipart/form-data")) {
    let formData;
    try {
      formData = await request.formData();
    } catch {
      return jsonResponse({ ok: false, error: "Dữ liệu biểu mẫu không hợp lệ hoặc quá lớn." }, 400);
    }
    text = String(formData.get("text") || "");
    title = String(formData.get("title") || "");
    tag = String(formData.get("tag") || "note");
    source = String(formData.get("source") || "");
    pin = String(formData.get("pin") || "");
    longMode = String(formData.get("longMode") || "auto");
    honeypot = String(formData.get("website") || "");

    const rawFiles = formData.getAll("files");
    for (const entry of rawFiles) {
      if (entry && typeof entry === "object" && typeof entry.arrayBuffer === "function" && entry.size > 0) {
        files.push(entry);
      }
    }
  } else if (contentType.includes("application/json")) {
    const body = await request.json().catch(() => null);
    if (!body || typeof body !== "object") {
      return jsonResponse({ ok: false, error: "JSON không hợp lệ." }, 400);
    }
    text = String(body.text || "");
    title = String(body.title || "");
    tag = String(body.tag || "note");
    source = String(body.source || "");
    pin = String(body.pin || "");
    longMode = String(body.longMode || "auto");
    honeypot = String(body.website || "");
  } else {
    return jsonResponse({ ok: false, error: "Định dạng dữ liệu không được hỗ trợ." }, 415);
  }

  // Honeypot anti-bot check
  if (honeypot.trim().length > 0) {
    return jsonResponse({ ok: false, error: "Yêu cầu bị từ chối." }, 400);
  }

  // Verify PIN if configured
  const expectedPin = env.ACCESS_PIN ? String(env.ACCESS_PIN).trim() : "";
  if (expectedPin.length > 0) {
    const validPin = pin.trim().length > 0 && (await constantTimeEqual(pin.trim(), expectedPin));
    if (!validPin) {
      await checkRateLimit(env, "pinfail", ip, CONFIG.PIN_FAIL_MAX, CONFIG.PIN_FAIL_WINDOW, true);
      return jsonResponse({ ok: false, error: "Mã PIN không đúng." }, 401);
    }
  }

  // Check normal submission rate limit
  const rate = await checkRateLimit(env, "drop", ip, maxReq, windowSec, true);
  if (!rate.allowed) {
    return jsonResponse(
      { ok: false, error: `Gửi quá nhanh! Vui lòng đợi ${rate.retryAfter} giây.` },
      429,
      { "Retry-After": String(rate.retryAfter) }
    );
  }

  // Validate content & files
  const trimmedText = text.trim();
  if (!trimmedText && files.length === 0) {
    return jsonResponse({ ok: false, error: "Vui lòng nhập nội dung hoặc đính kèm ít nhất 1 file." }, 400);
  }
  if (trimmedText.length > CONFIG.MAX_TEXT_LENGTH) {
    return jsonResponse(
      { ok: false, error: `Nội dung quá dài (tối đa ${CONFIG.MAX_TEXT_LENGTH.toLocaleString()} ký tự).` },
      400
    );
  }
  if (files.length > CONFIG.MAX_FILES) {
    return jsonResponse({ ok: false, error: `Chỉ hỗ trợ tối đa ${CONFIG.MAX_FILES} file mỗi lần gửi.` }, 400);
  }

  let totalFileSize = 0;
  for (const file of files) {
    if (file.size > CONFIG.MAX_FILE_SIZE) {
      return jsonResponse(
        { ok: false, error: `File "${file.name}" vượt quá giới hạn ${formatBytes(CONFIG.MAX_FILE_SIZE)}.` },
        400
      );
    }
    totalFileSize += file.size;
  }
  if (totalFileSize > CONFIG.MAX_TOTAL_FILE_SIZE) {
    return jsonResponse(
      { ok: false, error: `Tổng dung lượng file vượt quá ${formatBytes(CONFIG.MAX_TOTAL_FILE_SIZE)}.` },
      400
    );
  }

  const tagMeta = TAGS[tag] || TAGS.note;
  const cleanTitle = sanitizeSingleLine(title, 200) || tagMeta.defaultTitle;
  const cleanSource = sanitizeSingleLine(source, 80);
  const validLongMode = ["auto", "file", "split"].includes(longMode) ? longMode : "auto";

  // Format text according to tag
  let formattedText = trimmedText;
  if (trimmedText) {
    if (tag === "code") {
      formattedText = formatCodeSafe(trimmedText);
    } else if (tag === "todo") {
      formattedText = formatTodoText(trimmedText);
    }
  }

  const nowIso = new Date().toISOString();
  const lineCount = trimmedText ? trimmedText.split(/\r?\n/).length : 0;
  const footerParts = [`Quick Drop`, `${tagMeta.label}`];
  if (trimmedText) footerParts.push(`${trimmedText.length.toLocaleString()} ký tự · ${lineCount} dòng`);
  if (files.length > 0) footerParts.push(`${files.length} tệp đính kèm`);
  if (cleanSource) footerParts.push(`Từ: ${cleanSource}`);

  const baseEmbed = {
    title: `${tagMeta.emoji} ${cleanTitle}`,
    color: tagMeta.color,
    timestamp: nowIso,
    footer: { text: footerParts.join("  •  ") },
  };

  // Decide delivery strategy for long text
  const isLongForEmbed = formattedText.length > CONFIG.EMBED_DESC_SAFE_LIMIT;
  let deliveryMode = "embed";
  if (trimmedText) {
    if (validLongMode === "file") {
      deliveryMode = "file";
    } else if (validLongMode === "split" && isLongForEmbed) {
      deliveryMode = "split";
    } else if (validLongMode === "auto" && isLongForEmbed) {
      deliveryMode = "file";
    }
  }

  const attachmentsToSend = files.map((file, idx) => ({
    blob: file,
    filename: sanitizeFilename(file.name, `file_${idx + 1}.bin`),
  }));

  if (deliveryMode === "embed") {
    if (formattedText) {
      baseEmbed.description = formattedText;
    } else {
      baseEmbed.description = "_(Chỉ có tệp đính kèm)_";
    }
    const res = await sendToDiscord(webhookUrl, { embeds: [baseEmbed] }, attachmentsToSend);
    if (!res.ok) return res.errorResponse;
    return jsonResponse({ ok: true, mode: "embed", messagesSent: 1 });
  }

  if (deliveryMode === "file") {
    const preview = trimmedText.slice(0, 600);
    const suffix = trimmedText.length > 600 ? "\n… _(xem đầy đủ trong file đính kèm)_" : "";
    const previewBody = tag === "code" ? formatCodeSafe(preview) + suffix : preview + suffix;

    baseEmbed.description = previewBody;
    const stamp = nowIso.replace(/[-:T]/g, "").slice(0, 14);
    const slug = sanitizeFilename(cleanTitle.toLowerCase().replace(/\s+/g, "-"), "note").slice(0, 32);
    const textBlob = new Blob([trimmedText], { type: "text/plain; charset=utf-8" });
    attachmentsToSend.unshift({
      blob: textBlob,
      filename: `${slug}-${stamp}.txt`,
    });

    const res = await sendToDiscord(webhookUrl, { embeds: [baseEmbed] }, attachmentsToSend);
    if (!res.ok) return res.errorResponse;
    return jsonResponse({ ok: true, mode: "file", messagesSent: 1 });
  }

  // deliveryMode === "split"
  const splitSource =
    tag === "code"
      ? trimmedText.replace(/```/g, "`\u200b``")
      : tag === "todo"
      ? formattedText
      : trimmedText;
  const rawChunks = splitTextIntoChunks(splitSource, CONFIG.SPLIT_CHUNK_LIMIT, tag === "code");

  // If chunk count exceeds safety cap, fall back to .txt attachment so nothing is lost
  if (rawChunks.length > CONFIG.MAX_SPLIT_CHUNKS) {
    const preview = trimmedText.slice(0, 600) + "\n… _(quá dài để chia nhỏ, đã tự chuyển thành file .txt)_";
    baseEmbed.description = preview;
    const stamp = nowIso.replace(/[-:T]/g, "").slice(0, 14);
    attachmentsToSend.unshift({
      blob: new Blob([trimmedText], { type: "text/plain; charset=utf-8" }),
      filename: `long-note-${stamp}.txt`,
    });
    const res = await sendToDiscord(webhookUrl, { embeds: [baseEmbed] }, attachmentsToSend);
    if (!res.ok) return res.errorResponse;
    return jsonResponse({ ok: true, mode: "file-fallback", messagesSent: 1 });
  }

  // Send header embed + user files first
  baseEmbed.description = `Nội dung dài được chia thành **${rawChunks.length} phần** bên dưới.`;
  const headerRes = await sendToDiscord(webhookUrl, { embeds: [baseEmbed] }, attachmentsToSend);
  if (!headerRes.ok) return headerRes.errorResponse;

  // Send each chunk sequentially with short pause to preserve order
  for (let i = 0; i < rawChunks.length; i++) {
    const header = `**[${i + 1}/${rawChunks.length}]**\n`;
    const body = tag === "code" ? "```\n" + rawChunks[i] + "\n```" : rawChunks[i];
    const chunkRes = await sendToDiscord(webhookUrl, { content: header + body }, []);
    if (!chunkRes.ok) return chunkRes.errorResponse;
    if (i < rawChunks.length - 1) {
      await sleep(250);
    }
  }

  return jsonResponse({ ok: true, mode: "split", messagesSent: rawChunks.length + 1 });
}

async function sendToDiscord(webhookUrl, payload, attachments) {
  const targetUrl = webhookUrl.includes("?") ? `${webhookUrl}&wait=true` : `${webhookUrl}?wait=true`;
  let response;

  if (attachments && attachments.length > 0) {
    const form = new FormData();
    form.append("payload_json", JSON.stringify(payload));
    attachments.forEach((item, index) => {
      form.append(`files[${index}]`, item.blob, item.filename);
    });
    response = await fetch(targetUrl, { method: "POST", body: form });
  } else {
    response = await fetch(targetUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  }

  if (response.status === 429) {
    const retryAfter = response.headers.get("Retry-After") || "5";
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error: `Discord đang giới hạn tốc độ. Thử lại sau ${retryAfter} giây.` },
        429,
        { "Retry-After": retryAfter }
      ),
    };
  }

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    console.error("Discord webhook error:", response.status, errText.slice(0, 300));
    return {
      ok: false,
      errorResponse: jsonResponse(
        { ok: false, error: `Discord từ chối yêu cầu (HTTP ${response.status}). Kiểm tra lại Webhook URL hoặc dung lượng file.` },
        502
      ),
    };
  }

  return { ok: true };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderHtml({ pinRequired, siteTitle }) {
  const safeTitle = escapeHtml(siteTitle);
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow, noarchive" />
  <title>${safeTitle}</title>
  <style>
    :root {
      --bg: #0f1117;
      --surface: #171a23;
      --surface-2: #1f2430;
      --border: #2b3142;
      --text: #e6eaf2;
      --muted: #8b95a7;
      --accent: #5865f2;
      --accent-hover: #4752c4;
      --danger: #ef4444;
      --success: #10b981;
      --warn: #f59e0b;
      --radius: 12px;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      display: flex;
      justify-content: center;
      padding: 24px 16px 48px;
      line-height: 1.5;
    }

    .container {
      width: 100%;
      max-width: 680px;
    }

    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-icon {
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: linear-gradient(135deg, #5865f2, #3b82f6);
      display: grid;
      place-items: center;
      font-size: 18px;
      flex-shrink: 0;
    }

    h1 {
      margin: 0;
      font-size: 1.15rem;
      font-weight: 650;
      letter-spacing: -0.01em;
    }

    .subtitle {
      font-size: 0.78rem;
      color: var(--muted);
    }

    .btn-wipe {
      background: transparent;
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 7px 12px;
      font-size: 0.8rem;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .btn-wipe:hover {
      color: #fca5a5;
      border-color: rgba(239, 68, 68, 0.5);
      background: rgba(239, 68, 68, 0.08);
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
    }

    .tags {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }

    .tag-btn {
      background: var(--surface-2);
      color: var(--muted);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 6px 13px;
      font-size: 0.84rem;
      cursor: pointer;
      transition: all 0.15s ease;
      user-select: none;
    }
    .tag-btn:hover {
      color: var(--text);
      border-color: #3f4860;
    }
    .tag-btn.active {
      background: rgba(88, 101, 242, 0.18);
      color: #c7d2fe;
      border-color: var(--accent);
      font-weight: 550;
    }

    .row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 12px;
    }
    @media (max-width: 540px) {
      .row { grid-template-columns: 1fr; }
    }

    .field {
      margin-bottom: 12px;
    }

    label {
      display: block;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 5px;
    }

    input[type="text"],
    input[type="password"],
    select,
    textarea {
      width: 100%;
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 10px 12px;
      font-size: 0.93rem;
      font-family: inherit;
      outline: none;
      transition: border-color 0.15s ease;
    }
    input:focus, select:focus, textarea:focus {
      border-color: var(--accent);
    }

    textarea {
      min-height: 200px;
      resize: vertical;
      line-height: 1.55;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.9rem;
    }

    .textarea-meta {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      margin-top: 6px;
      font-size: 0.78rem;
      color: var(--muted);
    }

    .badge {
      padding: 2px 8px;
      border-radius: 6px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      font-size: 0.75rem;
    }
    .badge.warn {
      color: #fcd34d;
      border-color: rgba(245, 158, 11, 0.45);
      background: rgba(245, 158, 11, 0.1);
    }

    .dropzone {
      border: 1.5px dashed var(--border);
      border-radius: 10px;
      padding: 14px;
      text-align: center;
      background: rgba(31, 36, 48, 0.45);
      cursor: pointer;
      transition: all 0.15s ease;
      margin-top: 12px;
    }
    .dropzone:hover, .dropzone.dragover {
      border-color: var(--accent);
      background: rgba(88, 101, 242, 0.08);
    }
    .dropzone-hint {
      font-size: 0.83rem;
      color: var(--muted);
    }
    .dropzone-hint strong {
      color: var(--text);
    }

    .file-list {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
      gap: 10px;
      margin-top: 12px;
    }
    .file-list:empty { display: none; }

    .file-item {
      position: relative;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 8px;
      font-size: 0.76rem;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .file-thumb {
      width: 100%;
      height: 82px;
      object-fit: cover;
      border-radius: 6px;
      background: #0d0f14;
    }
    .file-icon {
      width: 100%;
      height: 82px;
      border-radius: 6px;
      background: #141822;
      display: grid;
      place-items: center;
      font-size: 26px;
    }
    .file-name {
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      color: var(--text);
    }
    .file-size {
      color: var(--muted);
      font-size: 0.72rem;
    }
    .file-remove {
      position: absolute;
      top: 5px;
      right: 5px;
      width: 22px;
      height: 22px;
      border-radius: 999px;
      border: none;
      background: rgba(15, 17, 23, 0.85);
      color: #f87171;
      cursor: pointer;
      font-size: 13px;
      line-height: 1;
      display: grid;
      place-items: center;
    }
    .file-remove:hover { background: var(--danger); color: #fff; }

    .options-bar {
      display: grid;
      grid-template-columns: ${pinRequired ? "1fr 1fr" : "1fr"};
      gap: 10px;
      margin-top: 14px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
    }
    @media (max-width: 540px) {
      .options-bar { grid-template-columns: 1fr; }
    }

    .actions {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-top: 16px;
    }

    .shortcut-hint {
      font-size: 0.78rem;
      color: var(--muted);
    }
    kbd {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 2px 6px;
      font-size: 0.74rem;
      font-family: inherit;
      color: var(--text);
    }

    .btn-send {
      background: var(--accent);
      color: #fff;
      border: none;
      border-radius: 9px;
      padding: 11px 22px;
      font-size: 0.94rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, transform 0.08s ease;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }
    .btn-send:hover:not(:disabled) { background: var(--accent-hover); }
    .btn-send:active:not(:disabled) { transform: translateY(1px); }
    .btn-send:disabled { opacity: 0.55; cursor: not-allowed; }

    .status {
      margin-top: 14px;
      padding: 11px 14px;
      border-radius: 9px;
      font-size: 0.87rem;
      display: none;
    }
    .status.show { display: block; }
    .status.ok {
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.4);
      color: #6ee7b7;
    }
    .status.err {
      background: rgba(239, 68, 68, 0.12);
      border: 1px solid rgba(239, 68, 68, 0.4);
      color: #fca5a5;
    }

    .privacy-note {
      margin-top: 14px;
      text-align: center;
      font-size: 0.76rem;
      color: var(--muted);
    }

    /* Honeypot invisible to humans */
    .hp-field {
      position: absolute;
      left: -9999px;
      width: 1px;
      height: 1px;
      opacity: 0;
      pointer-events: none;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <div class="brand-icon">📥</div>
        <div>
          <h1>${safeTitle}</h1>
          <div class="subtitle">Hòm thư 1 chiều gửi thẳng vào Discord — không lưu lịch sử</div>
        </div>
      </div>
      <button type="button" class="btn-wipe" id="wipeBtn" title="Xóa trắng toàn bộ ô nhập và mã PIN">
        🔒 Xóa sạch
      </button>
    </header>

    <form class="card" id="dropForm" autocomplete="off">
      <!-- Honeypot -->
      <input type="text" name="website" id="hpWebsite" class="hp-field" tabindex="-1" autocomplete="off" />

      <div class="tags" id="tagGroup" role="radiogroup" aria-label="Chọn loại ghi chú">
        <button type="button" class="tag-btn active" data-tag="note">📝 Note</button>
        <button type="button" class="tag-btn" data-tag="link">🔗 Link</button>
        <button type="button" class="tag-btn" data-tag="code">💻 Code</button>
        <button type="button" class="tag-btn" data-tag="todo">✅ Todo</button>
        <button type="button" class="tag-btn" data-tag="urgent">📌 Quan trọng</button>
      </div>

      <div class="row">
        <div>
          <label for="titleInput">Tiêu đề (tùy chọn)</label>
          <input type="text" id="titleInput" maxlength="200" placeholder="VD: Link tài liệu, Lệnh Linux..." autocomplete="off" />
        </div>
        <div>
          <label for="sourceInput">Nơi gửi (tùy chọn)</label>
          <input type="text" id="sourceInput" maxlength="80" placeholder="VD: Phòng máy B2, Máy công ty..." autocomplete="off" />
        </div>
      </div>

      <div class="field">
        <label for="textInput">Nội dung (có thể bấm Ctrl+V để dán thẳng ảnh chụp màn hình)</label>
        <textarea id="textInput" placeholder="Dán text, link, code hoặc ảnh chụp màn hình vào đây..." spellcheck="false"></textarea>
        <div class="textarea-meta">
          <span id="charCount">0 ký tự · 0 dòng</span>
          <span id="modeBadge" class="badge">Gửi dạng Embed</span>
        </div>
      </div>

      <div class="dropzone" id="dropzone">
        <input type="file" id="fileInput" multiple hidden />
        <div class="dropzone-hint">
          <strong>Chọn file</strong>, kéo thả vào đây, hoặc <strong>Ctrl+V</strong> để dán ảnh<br />
          Tối đa 5 file · 8 MB/file (tổng 15 MB)
        </div>
      </div>

      <div class="file-list" id="fileList"></div>

      <div class="options-bar">
        <div>
          <label for="longMode">Khi text dài (&gt; 3.800 ký tự)</label>
          <select id="longMode">
            <option value="auto" selected>Tự động (đính kèm file .txt)</option>
            <option value="split">Chia thành nhiều tin nhắn liên tiếp</option>
            <option value="file">Luôn đính kèm file .txt</option>
          </select>
        </div>
        ${
          pinRequired
            ? `<div>
          <label for="pinInput">Mã PIN xác thực</label>
          <input type="password" id="pinInput" inputmode="text" placeholder="Nhập mã PIN..." autocomplete="new-password" required />
        </div>`
            : ""
        }
      </div>

      <div class="actions">
        <span class="shortcut-hint">Phím tắt: <kbd>Ctrl</kbd> + <kbd>Enter</kbd> để gửi</span>
        <button type="submit" class="btn-send" id="sendBtn">Gửi vào Discord ↗</button>
      </div>

      <div class="status" id="statusBox" role="status" aria-live="polite"></div>
    </form>

    <p class="privacy-note">
      Chế độ Write-Only: trang này không lưu cookie, không dùng localStorage và không hiển thị lại các ghi chú cũ.
    </p>
  </div>

  <script>
    (function () {
      const PIN_REQUIRED = ${pinRequired ? "true" : "false"};
      const MAX_FILES = ${CONFIG.MAX_FILES};
      const MAX_FILE_SIZE = ${CONFIG.MAX_FILE_SIZE};
      const MAX_TOTAL_SIZE = ${CONFIG.MAX_TOTAL_FILE_SIZE};
      const EMBED_LIMIT = ${CONFIG.EMBED_DESC_SAFE_LIMIT};

      const form = document.getElementById("dropForm");
      const tagGroup = document.getElementById("tagGroup");
      const titleInput = document.getElementById("titleInput");
      const sourceInput = document.getElementById("sourceInput");
      const textInput = document.getElementById("textInput");
      const longModeSelect = document.getElementById("longMode");
      const pinInput = document.getElementById("pinInput");
      const hpWebsite = document.getElementById("hpWebsite");
      const dropzone = document.getElementById("dropzone");
      const fileInput = document.getElementById("fileInput");
      const fileList = document.getElementById("fileList");
      const charCount = document.getElementById("charCount");
      const modeBadge = document.getElementById("modeBadge");
      const sendBtn = document.getElementById("sendBtn");
      const wipeBtn = document.getElementById("wipeBtn");
      const statusBox = document.getElementById("statusBox");

      let selectedTag = "note";
      let tagManuallyPicked = false;
      let attachedFiles = [];
      let isSubmitting = false;

      function showStatus(message, type) {
        statusBox.textContent = message;
        statusBox.className = "status show " + type;
      }

      function clearStatus() {
        statusBox.className = "status";
        statusBox.textContent = "";
      }

      function formatBytes(bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";
      }

      function setActiveTag(tag) {
        selectedTag = tag;
        tagGroup.querySelectorAll(".tag-btn").forEach((btn) => {
          btn.classList.toggle("active", btn.dataset.tag === tag);
        });
      }

      tagGroup.addEventListener("click", (e) => {
        const btn = e.target.closest(".tag-btn");
        if (!btn) return;
        tagManuallyPicked = true;
        setActiveTag(btn.dataset.tag);
        updateStats();
      });

      function updateStats() {
        const val = textInput.value;
        const trimmed = val.trim();
        const len = trimmed.length;
        const lines = trimmed ? trimmed.split(/\\r?\\n/).length : 0;
        charCount.textContent = len.toLocaleString("vi-VN") + " ký tự · " + lines + " dòng";

        // Auto-detect link if user hasn't manually chosen a tag
        if (!tagManuallyPicked && /^https?:\\/\\/\\S+$/i.test(trimmed)) {
          setActiveTag("link");
        }

        const mode = longModeSelect.value;
        if (len === 0 && attachedFiles.length > 0) {
          modeBadge.textContent = "Gửi " + attachedFiles.length + " tệp đính kèm";
          modeBadge.className = "badge";
        } else if (mode === "file" && len > 0) {
          modeBadge.textContent = "Sẽ đính kèm file .txt";
          modeBadge.className = "badge warn";
        } else if (len > EMBED_LIMIT) {
          if (mode === "split") {
            const est = Math.ceil(len / ${CONFIG.SPLIT_CHUNK_LIMIT});
            modeBadge.textContent = est > ${CONFIG.MAX_SPLIT_CHUNKS}
              ? "Quá dài → tự chuyển thành file .txt"
              : "Sẽ chia khoảng " + est + " tin nhắn";
          } else {
            modeBadge.textContent = "Vượt " + EMBED_LIMIT + " ký tự → đính kèm .txt";
          }
          modeBadge.className = "badge warn";
        } else {
          modeBadge.textContent = "Gửi gọn trong Embed";
          modeBadge.className = "badge";
        }
      }

      textInput.addEventListener("input", updateStats);
      longModeSelect.addEventListener("change", updateStats);

      function addFiles(incoming) {
        const errors = [];
        let currentTotal = attachedFiles.reduce((acc, f) => acc + f.size, 0);

        for (const file of incoming) {
          if (!file || file.size === 0) continue;
          if (attachedFiles.length >= MAX_FILES) {
            errors.push("Chỉ hỗ trợ tối đa " + MAX_FILES + " file mỗi lần gửi.");
            break;
          }
          if (file.size > MAX_FILE_SIZE) {
            errors.push('File "' + file.name + '" vượt quá ' + formatBytes(MAX_FILE_SIZE) + ".");
            continue;
          }
          if (currentTotal + file.size > MAX_TOTAL_SIZE) {
            errors.push("Tổng dung lượng file vượt quá " + formatBytes(MAX_TOTAL_SIZE) + ".");
            break;
          }
          attachedFiles.push(file);
          currentTotal += file.size;
        }

        renderFileList();
        updateStats();
        if (errors.length > 0) {
          showStatus(errors[0], "err");
        }
      }

      function renderFileList() {
        // Revoke old object URLs
        fileList.querySelectorAll("img[data-url]").forEach((img) => {
          URL.revokeObjectURL(img.dataset.url);
        });
        fileList.innerHTML = "";

        attachedFiles.forEach((file, index) => {
          const item = document.createElement("div");
          item.className = "file-item";

          if (file.type && file.type.startsWith("image/")) {
            const img = document.createElement("img");
            const objUrl = URL.createObjectURL(file);
            img.src = objUrl;
            img.dataset.url = objUrl;
            img.className = "file-thumb";
            img.alt = file.name;
            item.appendChild(img);
          } else {
            const icon = document.createElement("div");
            icon.className = "file-icon";
            icon.textContent = "📎";
            item.appendChild(icon);
          }

          const nameEl = document.createElement("div");
          nameEl.className = "file-name";
          nameEl.textContent = file.name;
          nameEl.title = file.name;

          const sizeEl = document.createElement("div");
          sizeEl.className = "file-size";
          sizeEl.textContent = formatBytes(file.size);

          const removeBtn = document.createElement("button");
          removeBtn.type = "button";
          removeBtn.className = "file-remove";
          removeBtn.textContent = "×";
          removeBtn.title = "Gỡ file này";
          removeBtn.addEventListener("click", () => {
            attachedFiles.splice(index, 1);
            renderFileList();
            updateStats();
          });

          item.appendChild(nameEl);
          item.appendChild(sizeEl);
          item.appendChild(removeBtn);
          fileList.appendChild(item);
        });
      }

      // Click / drag-drop upload
      dropzone.addEventListener("click", () => fileInput.click());
      fileInput.addEventListener("change", () => {
        if (fileInput.files && fileInput.files.length > 0) {
          addFiles(Array.from(fileInput.files));
          fileInput.value = "";
        }
      });

      dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
      dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
      dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files.length > 0) {
          addFiles(Array.from(e.dataTransfer.files));
        }
      });

      // Paste screenshot / files directly with Ctrl+V anywhere on page
      document.addEventListener("paste", (e) => {
        const items = e.clipboardData && e.clipboardData.items;
        if (!items) return;
        const pastedFiles = [];
        const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
        let imgIdx = 1;

        for (const item of items) {
          if (item.kind === "file") {
            const raw = item.getAsFile();
            if (!raw) continue;
            if (!raw.name || raw.name === "image.png") {
              const ext = (raw.type.split("/")[1] || "png").replace(/[^a-z0-9]/gi, "");
              const renamed = new File([raw], "screenshot-" + stamp + "-" + imgIdx + "." + ext, {
                type: raw.type || "image/png",
              });
              pastedFiles.push(renamed);
              imgIdx++;
            } else {
              pastedFiles.push(raw);
            }
          }
        }

        if (pastedFiles.length > 0) {
          addFiles(pastedFiles);
        }
      });

      // Ctrl+Enter / Cmd+Enter to submit
      document.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
          e.preventDefault();
          form.requestSubmit();
        }
      });

      // Wipe everything (including PIN) for leaving public PC cleanly
      function wipeContent(includePin) {
        titleInput.value = "";
        textInput.value = "";
        attachedFiles = [];
        renderFileList();
        tagManuallyPicked = false;
        setActiveTag("note");
        if (includePin) {
          sourceInput.value = "";
          if (pinInput) pinInput.value = "";
        }
        updateStats();
      }

      wipeBtn.addEventListener("click", () => {
        wipeContent(true);
        clearStatus();
        showStatus("Đã xóa sạch nội dung và mã PIN khỏi trang.", "ok");
      });

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (isSubmitting) return;
        clearStatus();

        const text = textInput.value.trim();
        if (!text && attachedFiles.length === 0) {
          showStatus("Vui lòng nhập nội dung hoặc dán/chọn ít nhất 1 file.", "err");
          textInput.focus();
          return;
        }
        if (PIN_REQUIRED && pinInput && !pinInput.value.trim()) {
          showStatus("Vui lòng nhập mã PIN xác thực.", "err");
          pinInput.focus();
          return;
        }

        isSubmitting = true;
        sendBtn.disabled = true;
        sendBtn.textContent = "Đang gửi...";

        try {
          const fd = new FormData();
          fd.append("text", textInput.value);
          fd.append("title", titleInput.value);
          fd.append("tag", selectedTag);
          fd.append("source", sourceInput.value);
          fd.append("longMode", longModeSelect.value);
          fd.append("website", hpWebsite.value);
          if (pinInput) fd.append("pin", pinInput.value);
          attachedFiles.forEach((file) => fd.append("files", file, file.name));

          const res = await fetch("/api/drop", { method: "POST", body: fd });
          const data = await res.json().catch(() => ({ ok: false, error: "Phản hồi không hợp lệ từ server." }));

          if (!res.ok || !data.ok) {
            showStatus(data.error || "Gửi thất bại (HTTP " + res.status + ").", "err");
            if (res.status === 401 && pinInput) {
              pinInput.select();
              pinInput.focus();
            }
            return;
          }

          const modeText =
            data.mode === "split"
              ? "Đã gửi vào Discord (chia " + data.messagesSent + " tin nhắn)!"
              : data.mode === "file" || data.mode === "file-fallback"
              ? "Đã gửi vào Discord kèm file .txt!"
              : "Đã gửi thẳng vào Discord!";

          wipeContent(false);
          showStatus("✓ " + modeText + " Ô nhập đã tự xóa sạch.", "ok");
          textInput.focus();
        } catch (err) {
          showStatus("Lỗi kết nối mạng. Vui lòng kiểm tra internet và thử lại.", "err");
        } finally {
          isSubmitting = false;
          sendBtn.disabled = false;
          sendBtn.textContent = "Gửi vào Discord ↗";
        }
      });

      updateStats();
    })();
  </script>
</body>
</html>`;
}
