/**
 * Zero-dependency, security-hardened RFC 6455 WebSocket bridge server.
 *
 * Security controls:
 * 1. Strictly binds to 127.0.0.1 only (never 0.0.0.0 or public interfaces).
 * 2. Host header verification (prevents DNS Rebinding).
 * 3. Strict Origin header verification (only chrome-extension://<32-char-id>,
 *    optionally pinned to a single ALLOWED_EXTENSION_ID — blocks all web page CSRF).
 * 4. First-frame 256-bit Pairing Token authentication via crypto.timingSafeEqual
 *    (never passed in URL query strings; 5s auth timeout).
 * 5. Bounded message frames (16 MB max) to prevent memory exhaustion.
 */
import crypto from "node:crypto";
import http from "node:http";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const AUTH_TIMEOUT_MS = 5000;
const CHROME_EXT_ORIGIN_RE = /^chrome-extension:\/\/([a-p]{32})$/;

export function timingSafeTokenEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function validateUpgradeHeaders(req, { port, allowedExtensionId = "" }) {
  const rawHost = String(req.headers.host || "").trim().toLowerCase();
  const validHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
  if (!validHosts.has(rawHost)) {
    return { ok: false, status: 403, reason: "Invalid Host header (DNS rebinding protection)." };
  }

  const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
  if (url.pathname !== "/bridge") {
    return { ok: false, status: 404, reason: "Not Found." };
  }
  if (url.search && url.search.length > 0) {
    return { ok: false, status: 400, reason: "Query parameters are not allowed on /bridge (send auth token in first WebSocket frame)." };
  }

  const origin = String(req.headers.origin || "").trim();
  const match = origin.match(CHROME_EXT_ORIGIN_RE);
  if (!match) {
    return { ok: false, status: 403, reason: "Forbidden Origin: only Chrome extensions may connect." };
  }
  const extensionId = match[1];
  if (allowedExtensionId && extensionId !== allowedExtensionId.trim().toLowerCase()) {
    return { ok: false, status: 403, reason: "Extension ID does not match CHROME_MCP_EXTENSION_ID." };
  }

  const upgrade = String(req.headers.upgrade || "").toLowerCase();
  const wsKey = String(req.headers["sec-websocket-key"] || "").trim();
  if (upgrade !== "websocket" || !wsKey) {
    return { ok: false, status: 400, reason: "Invalid WebSocket upgrade headers." };
  }

  return { ok: true, extensionId, wsKey };
}

function encodeWsFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(String(payloadBuf || ""), "utf8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function unmaskPayload(buf, dataStart, payloadLen, mask) {
  const payload = Buffer.allocUnsafe(payloadLen);
  const m0 = mask[0];
  const m1 = mask[1];
  const m2 = mask[2];
  const m3 = mask[3];
  let i = 0;
  const alignedEnd = payloadLen - 3;
  for (; i < alignedEnd; i += 4) {
    const p = dataStart + i;
    payload[i] = buf[p] ^ m0;
    payload[i + 1] = buf[p + 1] ^ m1;
    payload[i + 2] = buf[p + 2] ^ m2;
    payload[i + 3] = buf[p + 3] ^ m3;
  }
  for (; i < payloadLen; i += 1) {
    payload[i] = buf[dataStart + i] ^ mask[i & 3];
  }
  return payload;
}

function attachWsFrameParser(socket, initialHead, { onText, onClose }) {
  const queue = [];
  let queueBytes = 0;
  if (initialHead && initialHead.length > 0) {
    const headBuf = Buffer.from(initialHead);
    queue.push(headBuf);
    queueBytes = headBuf.length;
  }
  let fragOpcode = 0;
  let fragChunks = [];
  let fragBytes = 0;
  let closed = false;

  const peekByte = (index) => {
    let remaining = index;
    for (let i = 0; i < queue.length; i += 1) {
      const c = queue[i];
      if (remaining < c.length) return c[remaining];
      remaining -= c.length;
    }
    return 0;
  };

  const readHeaderUInt16BE = (offset) => (peekByte(offset) << 8) | peekByte(offset + 1);

  const readHeaderBigUInt64BE = (offset) => {
    const hi =
      ((peekByte(offset) << 24) >>> 0) +
      (peekByte(offset + 1) << 16) +
      (peekByte(offset + 2) << 8) +
      peekByte(offset + 3);
    const lo =
      ((peekByte(offset + 4) << 24) >>> 0) +
      (peekByte(offset + 5) << 16) +
      (peekByte(offset + 6) << 8) +
      peekByte(offset + 7);
    return (BigInt(hi) << 32n) | BigInt(lo);
  };

  const flattenAndConsume = (totalNeeded) => {
    const first = queue[0];
    if (first.length >= totalNeeded) {
      if (first.length === totalNeeded) {
        queue.shift();
      } else {
        queue[0] = first.subarray(totalNeeded);
      }
      queueBytes -= totalNeeded;
      return first;
    }
    const merged = Buffer.concat(queue, queueBytes);
    queue.length = 0;
    if (merged.length > totalNeeded) {
      queue.push(merged.subarray(totalNeeded));
    }
    queueBytes = merged.length - totalNeeded;
    return merged;
  };

  const sendFrame = (opcode, payload) => {
    if (closed || socket.destroyed) return false;
    try {
      socket.write(encodeWsFrame(opcode, payload));
      return true;
    } catch {
      return false;
    }
  };

  const close = (code = 1000, reason = "") => {
    if (closed) return;
    closed = true;
    clearInterval(pingTimer);
    try {
      const reasonBuf = Buffer.from(String(reason || "").slice(0, 100), "utf8");
      const body = Buffer.allocUnsafe(2 + reasonBuf.length);
      body.writeUInt16BE(code, 0);
      reasonBuf.copy(body, 2);
      if (!socket.destroyed) socket.write(encodeWsFrame(0x8, body));
    } catch {}
    try {
      socket.end();
      socket.destroy();
    } catch {}
    onClose?.();
  };

  const pingTimer = setInterval(() => {
    sendFrame(0x9, Buffer.from("keepalive"));
  }, 20_000);
  pingTimer.unref?.();

  const processFrames = () => {
    while (!closed && queueBytes >= 2) {
      const b0 = peekByte(0);
      const b1 = peekByte(1);
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;

      // RFC 6455 section 5.1: client-to-server frames MUST be masked
      if (!masked) {
        close(1002, "Client frames must be masked");
        return;
      }

      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (queueBytes < 4) return;
        payloadLen = readHeaderUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (queueBytes < 10) return;
        const bigLen = readHeaderBigUInt64BE(2);
        if (bigLen > BigInt(MAX_FRAME_BYTES)) {
          close(1009, "Message too big");
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      if (payloadLen > MAX_FRAME_BYTES) {
        close(1009, "Message too big");
        return;
      }

      const frameTotalBytes = offset + 4 + payloadLen;
      if (queueBytes < frameTotalBytes) return;

      const frameBuf = flattenAndConsume(frameTotalBytes);
      const mask = frameBuf.subarray(offset, offset + 4);
      const payload = unmaskPayload(frameBuf, offset + 4, payloadLen, mask);

      if (opcode === 0x8) {
        close(1000);
        return;
      }
      if (opcode === 0x9) {
        sendFrame(0xA, payload);
        continue;
      }
      if (opcode === 0xA) {
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        if (fin) {
          if (opcode === 0x1) onText(payload.toString("utf8"));
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragBytes = payload.length;
        }
      } else if (opcode === 0x0 && fragOpcode) {
        fragBytes += payload.length;
        if (fragBytes > MAX_FRAME_BYTES) {
          close(1009, "Fragmented message too big");
          return;
        }
        fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(fragChunks, fragBytes);
          const doneOp = fragOpcode;
          fragChunks = [];
          fragBytes = 0;
          fragOpcode = 0;
          if (doneOp === 0x1) onText(full.toString("utf8"));
        }
      }
    }
  };

  socket.on("data", (chunk) => {
    if (closed) return;
    queue.push(chunk);
    queueBytes += chunk.length;
    if (queueBytes > MAX_FRAME_BYTES + 1024) {
      close(1009, "Buffer limit exceeded");
      return;
    }
    processFrames();
  });
  socket.on("close", () => close(1000));
  socket.on("error", () => close(1006));

  if (queueBytes > 0) processFrames();

  return {
    get closed() {
      return closed;
    },
    sendJson(obj) {
      return sendFrame(0x1, Buffer.from(JSON.stringify(obj), "utf8"));
    },
    close,
  };
}

export class ExtensionBridge {
  constructor({ port = 18765, token, allowedExtensionId = "", logger = () => {} }) {
    if (!token || typeof token !== "string" || token.length < 16) {
      throw new Error("ExtensionBridge requires a pairing token of at least 16 characters.");
    }
    this.port = port;
    this.token = token;
    this.allowedExtensionId = allowedExtensionId;
    this.logger = logger;
    this.httpServer = null;
    this.activeClient = null;
    this.activeExtensionId = "";
    this.activeExtensionVersion = "";
    this.connectedAt = null;
    this.pending = new Map();
    this.requestSeq = 0;
  }

  getStatus() {
    return {
      connected: Boolean(this.activeClient && !this.activeClient.closed),
      port: this.port,
      extensionId: this.activeExtensionId || null,
      extensionVersion: this.activeExtensionVersion || null,
      connectedAt: this.connectedAt,
    };
  }

  async start() {
    if (this.httpServer) return this.port;

    const server = http.createServer((req, res) => {
      // Never serve arbitrary HTTP endpoints; only reply minimal 426/404 with strict headers
      res.writeHead(404, {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      });
      res.end(JSON.stringify({ ok: false, error: "WebSocket upgrade required on /bridge." }));
    });

    server.on("upgrade", (req, socket, head) => {
      const actualPort = server.address()?.port ?? this.port;
      const check = validateUpgradeHeaders(req, {
        port: actualPort,
        allowedExtensionId: this.allowedExtensionId,
      });
      if (!check.ok) {
        this.logger(`[security] Rejected upgrade (${check.status}): ${check.reason}`);
        socket.write(
          `HTTP/1.1 ${check.status} Rejected\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${check.reason}`
        );
        socket.destroy();
        return;
      }

      const accept = crypto.createHash("sha1").update(check.wsKey + WS_GUID).digest("base64");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );

      let authenticated = false;
      const authTimer = setTimeout(() => {
        if (!authenticated) {
          this.logger(`[security] Disconnected unauthenticated client (${check.extensionId}) after timeout.`);
          ws.close(4001, "Authentication timeout");
        }
      }, AUTH_TIMEOUT_MS);
      authTimer.unref?.();

      const ws = attachWsFrameParser(socket, head, {
        onText: (text) => {
          let msg;
          try {
            msg = JSON.parse(text);
          } catch {
            ws.close(1003, "Invalid JSON");
            return;
          }

          if (!authenticated) {
            clearTimeout(authTimer);
            if (!msg || msg.type !== "auth" || !timingSafeTokenEqual(msg.token, this.token)) {
              this.logger(`[security] Invalid pairing token from extension ${check.extensionId}.`);
              ws.sendJson({ type: "auth_error", error: "Invalid pairing token." });
              ws.close(4003, "Invalid pairing token");
              return;
            }
            authenticated = true;

            if (this.activeClient && this.activeClient !== ws) {
              const old = this.activeClient;
              this.activeClient = null;
              old.close(1000, "Superseded by newer extension connection");
            }

            this.activeClient = ws;
            this.activeExtensionId = check.extensionId;
            this.activeExtensionVersion = String(msg.version || "unknown").slice(0, 32);
            this.connectedAt = new Date().toISOString();
            this.logger(`[bridge] Authenticated Chrome extension ${check.extensionId} (v${this.activeExtensionVersion}).`);
            ws.sendJson({ type: "auth_ok", serverVersion: "1.0.0", port: actualPort });
            return;
          }

          if (msg.type === "ping") {
            ws.sendJson({ type: "pong", ts: Date.now() });
            return;
          }

          if (msg.type === "response" && msg.id != null) {
            const waiter = this.pending.get(String(msg.id));
            if (waiter) {
              clearTimeout(waiter.timer);
              this.pending.delete(String(msg.id));
              if (msg.ok) {
                waiter.resolve(msg.result);
              } else {
                waiter.reject(new Error(String(msg.error || "Extension command failed.")));
              }
            }
          }
        },
        onClose: () => {
          clearTimeout(authTimer);
          if (this.activeClient === ws) {
            this.activeClient = null;
            this.activeExtensionId = "";
            this.activeExtensionVersion = "";
            this.connectedAt = null;
            this.logger("[bridge] Chrome extension disconnected.");
            for (const [id, waiter] of this.pending) {
              clearTimeout(waiter.timer);
              waiter.reject(new Error("Chrome extension disconnected while executing command."));
              this.pending.delete(id);
            }
          }
        },
      });
    });

    await new Promise((resolve, reject) => {
      server.once("error", reject);
      // STRICT SECURITY INVARIANT: Bind ONLY to 127.0.0.1 loopback.
      server.listen(this.port, "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    });

    this.httpServer = server;
    this.port = server.address().port;
    return this.port;
  }

  async callExtension(tool, args = {}, { timeoutMs = 35_000 } = {}) {
    if (!this.activeClient || this.activeClient.closed) {
      throw new Error(
        "Antigravity-Chrome extension is not connected. Open Chrome, click the Antigravity-Chrome icon to open the Side Panel, paste your Pairing Token, and click Connect."
      );
    }
    const id = String(++this.requestSeq);
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Extension tool "${tool}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref?.();

      this.pending.set(id, { resolve, reject, timer });
      const sent = this.activeClient.sendJson({
        type: "request",
        deadlineAt: Date.now() + timeoutMs - Math.min(1000, Math.floor(timeoutMs / 5)),
        id,
        tool,
        args,
      });
      if (!sent) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error("Failed to send command to Chrome extension."));
      }
    });
  }

  async stop() {
    for (const [id, waiter] of this.pending) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error("Bridge server shutting down."));
      this.pending.delete(id);
    }
    if (this.activeClient) {
      this.activeClient.close(1001, "Server shutting down");
      this.activeClient = null;
    }
    if (this.httpServer) {
      const srv = this.httpServer;
      this.httpServer = null;
      await new Promise((resolve) => srv.close(() => resolve()));
    }
  }
}
