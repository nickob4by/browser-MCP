import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createMcpMessageHandler } from "../server/index.mjs";
import { forwardRpcToHub, startHubIpcServer } from "../server/hub.mjs";
import { TOOL_DEFINITIONS, assertSafeHttpUrl, validateToolCall } from "../server/tools-schema.mjs";
import { ExtensionBridge, validateUpgradeHeaders } from "../server/ws-bridge.mjs";
import { injectedClearHud, injectedShowHud } from "../extension/background/dom-actions.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function makeMaskedClientFrame(text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(6);
    header[0] = 0x81; // FIN + text
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else {
    header = Buffer.alloc(8);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i += 1) {
    masked[i] = payload[i] ^ mask[i & 3];
  }
  return Buffer.concat([header, masked]);
}

function decodeServerFrames(buf) {
  const frames = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const opcode = buf[offset] & 0x0f;
    let len = buf[offset + 1] & 0x7f;
    let pos = offset + 2;
    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      if (pos + 8 > buf.length) break;
      len = Number(buf.readBigUInt64BE(pos));
      pos += 8;
    }
    if (pos + len > buf.length) break;
    const payload = buf.subarray(pos, pos + len);
    frames.push({ opcode, text: opcode === 0x1 ? payload.toString("utf8") : "" });
    offset = pos + len;
  }
  return { frames, remaining: buf.subarray(offset) };
}

function openRawUpgrade({ port, host, origin, urlPath = "/bridge" }) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString("base64");
    const req = http.request({
      hostname: "127.0.0.1",
      port,
      path: urlPath,
      method: "GET",
      headers: {
        Host: host ?? `127.0.0.1:${port}`,
        ...(origin !== undefined ? { Origin: origin } : {}),
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
      },
    });
    req.on("upgrade", (res, socket, head) => {
      resolve({ upgraded: true, statusCode: res.statusCode, socket, head });
    });
    req.on("response", (res) => {
      let body = "";
      res.on("data", (c) => {
        body += c.toString("utf8");
      });
      res.on("end", () => resolve({ upgraded: false, statusCode: res.statusCode, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("Security: blocks DNS rebinding, web page CSRF origins, wrong extension ID, and query tokens", () => {
  const port = 18765;
  const validExtId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const otherExtId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  // 1. DNS Rebinding host attack
  const dnsRebind = validateUpgradeHeaders(
    {
      url: "/bridge",
      headers: {
        host: "evil.attacker.com:18765",
        origin: `chrome-extension://${validExtId}`,
        upgrade: "websocket",
        "sec-websocket-key": "abc123",
      },
    },
    { port }
  );
  assert.equal(dnsRebind.ok, false);
  assert.equal(dnsRebind.status, 403);

  // 2. Malicious web page Origin (CSWSH / CSRF)
  for (const badOrigin of ["https://evil.com", "http://127.0.0.1:3000", "null", ""]) {
    const res = validateUpgradeHeaders(
      {
        url: "/bridge",
        headers: {
          host: `127.0.0.1:${port}`,
          origin: badOrigin,
          upgrade: "websocket",
          "sec-websocket-key": "abc123",
        },
      },
      { port }
    );
    assert.equal(res.ok, false, `Expected origin "${badOrigin}" to be rejected`);
    assert.equal(res.status, 403);
  }

  // 3. Query string token disallowed
  const queryAttempt = validateUpgradeHeaders(
    {
      url: "/bridge?token=leaked",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `chrome-extension://${validExtId}`,
        upgrade: "websocket",
        "sec-websocket-key": "abc123",
      },
    },
    { port }
  );
  assert.equal(queryAttempt.ok, false);
  assert.equal(queryAttempt.status, 400);

  // 4. Pinned extension ID check
  const wrongExt = validateUpgradeHeaders(
    {
      url: "/bridge",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `chrome-extension://${otherExtId}`,
        upgrade: "websocket",
        "sec-websocket-key": "abc123",
      },
    },
    { port, allowedExtensionId: validExtId }
  );
  assert.equal(wrongExt.ok, false);
  assert.equal(wrongExt.status, 403);

  // 5. Valid upgrade passes
  const good = validateUpgradeHeaders(
    {
      url: "/bridge",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `chrome-extension://${validExtId}`,
        upgrade: "websocket",
        "sec-websocket-key": "abc123",
      },
    },
    { port, allowedExtensionId: validExtId }
  );
  assert.equal(good.ok, true);
  assert.equal(good.extensionId, validExtId);
});

test("Security: blocks javascript:, file://, chrome://, and data: URLs in tool calls", () => {
  const blocked = [
    "javascript:alert(1)",
    "file:///C:/Windows/System32/cmd.exe",
    "chrome://extensions",
    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/sidepanel.html",
    "data:text/html,<script>alert(1)</script>",
    "about:blank",
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeHttpUrl(url), /Blocked disallowed URL protocol/);
    assert.throws(() => validateToolCall("browser_navigate", { url }), /Blocked disallowed URL protocol/);
    assert.throws(() => validateToolCall("browser_open_tab", { url }), /Blocked disallowed URL protocol/);
    assert.throws(
      () => validateToolCall("browser_run_workflow", { steps: [{ action: "navigate", params: { url } }] }),
      /Blocked disallowed URL protocol/
    );
    assert.throws(
      () => validateToolCall("browser_batch_read", { urls: ["https://example.com", url] }),
      /Blocked disallowed URL protocol/
    );
  }

  assert.equal(assertSafeHttpUrl("https://example.com/login"), "https://example.com/login");
  assert.equal(assertSafeHttpUrl("http://127.0.0.1:3000/app"), "http://127.0.0.1:3000/app");

  // Workflow and batch_read bounds enforcement
  assert.throws(() => validateToolCall("browser_run_workflow", { steps: [] }), /1 to 15/);
  assert.throws(
    () => validateToolCall("browser_run_workflow", { steps: [{ action: "eval_js", params: {} }] }),
    /Unsupported workflow action/
  );
  assert.throws(() => validateToolCall("browser_batch_read", { urls: [] }), /1 to 6/);
});

test("End-to-end: WebSocket auth enforcement and MCP JSON-RPC 2.0 tool execution", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const validExtId = "abcdefghijklmnopabcdefghijklmnop";
  const bridge = new ExtensionBridge({ port: 0, token, allowedExtensionId: validExtId });
  const port = await bridge.start();

  try {
    // Reject web page origin over real TCP socket
    const webAttempt = await openRawUpgrade({ port, origin: "https://attacker.example" });
    assert.equal(webAttempt.upgraded, false);
    assert.equal(webAttempt.statusCode, 403);

    // Reject wrong pairing token on first frame
    const badAuth = await openRawUpgrade({ port, origin: `chrome-extension://${validExtId}` });
    assert.equal(badAuth.upgraded, true);
    const badReply = await new Promise((resolve) => {
      let buf = badAuth.head || Buffer.alloc(0);
      badAuth.socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const { frames } = decodeServerFrames(buf);
        const textFrame = frames.find((f) => f.opcode === 0x1);
        if (textFrame) resolve(JSON.parse(textFrame.text));
      });
      badAuth.socket.write(makeMaskedClientFrame(JSON.stringify({ type: "auth", token: "wrong-token-1234567890" })));
    });
    assert.equal(badReply.type, "auth_error");
    badAuth.socket.destroy();

    // Connect as valid authenticated mock Chrome extension
    const goodConn = await openRawUpgrade({ port, origin: `chrome-extension://${validExtId}` });
    assert.equal(goodConn.upgraded, true);

    let recvBuf = goodConn.head || Buffer.alloc(0);
    let authResolve;
    const authDone = new Promise((r) => {
      authResolve = r;
    });

    goodConn.socket.on("data", (chunk) => {
      recvBuf = Buffer.concat([recvBuf, chunk]);
      const parsed = decodeServerFrames(recvBuf);
      recvBuf = parsed.remaining;
      for (const frame of parsed.frames) {
        if (frame.opcode !== 0x1) continue;
        const msg = JSON.parse(frame.text);
        if (msg.type === "auth_ok") {
          authResolve(msg);
        } else if (msg.type === "request") {
          if (msg.tool === "browser_screenshot") {
            goodConn.socket.write(
              makeMaskedClientFrame(
                JSON.stringify({
                  type: "response",
                  id: msg.id,
                  ok: true,
                  result: {
                    tabId: 42,
                    title: "Login Page",
                    url: "https://example.com/login",
                    mimeType: "image/png",
                    dataBase64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
                  },
                })
              )
            );
          } else if (msg.tool === "browser_snapshot" && msg.args?.compact) {
            goodConn.socket.write(
              makeMaskedClientFrame(
                JSON.stringify({
                  type: "response",
                  id: msg.id,
                  ok: true,
                  result: {
                    title: "Demo",
                    url: "https://example.com",
                    elementCount: 2,
                    compactText: '[UNTRUSTED_PAGE_SNAPSHOT]\n[e1] input(email) "Email"\n[e2] button "Sign In"',
                  },
                })
              )
            );
          } else {
            goodConn.socket.write(
              makeMaskedClientFrame(
                JSON.stringify({
                  type: "response",
                  id: msg.id,
                  ok: true,
                  result: { ok: true, echoedTool: msg.tool, echoedArgs: msg.args },
                })
              )
            );
          }
        }
      }
    });

    goodConn.socket.write(makeMaskedClientFrame(JSON.stringify({ type: "auth", token, version: "1.0.0" })));
    const authOk = await authDone;
    assert.equal(authOk.type, "auth_ok");

    // Test MCP JSON-RPC handler
    const handleRpc = createMcpMessageHandler({ bridge });

    const initRes = await handleRpc({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", clientInfo: { name: "test-client", version: "1.0" } },
    });
    assert.equal(initRes.result.serverInfo.name, "antigravity-chrome");

    const listRes = await handleRpc({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    assert.equal(listRes.result.tools.length, TOOL_DEFINITIONS.length);
    assert.equal(listRes.result.tools.some((t) => /eval|exec|shell/i.test(t.name)), false);

    // Test fill_form call round-trip
    const formRes = await handleRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "browser_fill_form",
        arguments: {
          fields: [
            { ref: "e1", value: "alice@example.com" },
            { ref: "e2", value: "s3cr3t-pass" },
          ],
          submitRef: "e3",
        },
      },
    });
    assert.equal(formRes.result.isError, undefined);
    const parsedForm = JSON.parse(formRes.result.content[0].text);
    assert.equal(parsedForm.echoedTool, "browser_fill_form");

    // Test screenshot image block formatting
    const shotRes = await handleRpc({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "browser_screenshot", arguments: {} },
    });
    assert.equal(shotRes.result.content[0].type, "image");
    assert.equal(shotRes.result.content[0].mimeType, "image/png");

    // Test compact snapshot text passthrough (zero redundant JSON wrapper)
    const snapRes = await handleRpc({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "browser_snapshot", arguments: { selector: "main", compact: true } },
    });
    assert.equal(snapRes.result.isError, undefined);
    assert.match(snapRes.result.content[0].text, /^\[UNTRUSTED_PAGE_SNAPSHOT\]/);

    // Test single-turn workflow round-trip (including optional closeTabOnDone)
    const wfRes = await handleRpc({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "browser_run_workflow",
        arguments: {
          closeTabOnDone: true,
          steps: [
            { action: "navigate", params: { url: "https://ip.net.coffee" } },
            { action: "wait_for", params: { delayMs: 300 } },
            { action: "read_page", params: { maxChars: 2000 } },
          ],
        },
      },
    });
    assert.equal(wfRes.result.isError, undefined);
    const parsedWf = JSON.parse(wfRes.result.content[0].text);
    assert.equal(parsedWf.echoedTool, "browser_run_workflow");
    assert.equal(parsedWf.echoedArgs.steps.length, 3);
    assert.equal(parsedWf.echoedArgs.closeTabOnDone, true);

    goodConn.socket.destroy();
  } finally {
    await bridge.stop();
  }
});

test("Static Audit: Manifest V3 compliance, zero dependencies, valid PNG icons, zero eval/shell", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined, "Server must have zero third-party runtime dependencies");

  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "extension", "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.action.default_popup, undefined, "Must not define default_popup when using openPanelOnActionClick");

  // NOTE: "debugger" is intentionally allowed — it is used only by
  // browser_set_files (DOM.setFileInputFiles), attached briefly per call.
  const forbiddenPerms = new Set([
    "cookies",
    "downloads",
    "history",
    "bookmarks",
    "nativeMessaging",
    "management",
    "userScripts",
  ]);
  for (const p of manifest.permissions || []) {
    assert.equal(forbiddenPerms.has(p), false, `Forbidden high-risk permission declared: ${p}`);
  }

  // Verify PNG icons exist and match declared exact pixel dimensions (IHDR width/height)
  for (const size of [16, 48, 128]) {
    const iconRel = manifest.icons[String(size)];
    const iconPath = path.join(ROOT, "extension", iconRel);
    assert.equal(fs.existsSync(iconPath), true, `Missing icon: ${iconPath}`);
    const png = fs.readFileSync(iconPath);
    assert.equal(png.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "Invalid PNG signature");
    assert.equal(png.readUInt32BE(16), size, `Icon ${iconRel} width mismatch`);
    assert.equal(png.readUInt32BE(20), size, `Icon ${iconRel} height mismatch`);
  }

  // Verify zero eval / new Function / child_process in production code
  const prodFiles = [
    "server/index.mjs",
    "server/hub.mjs",
    "server/ws-bridge.mjs",
    "server/tools-schema.mjs",
    "extension/background/service-worker.js",
    "extension/background/dom-actions.js",
    "extension/sidepanel/sidepanel.js",
  ];
  for (const rel of prodFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(/\beval\s*\(/.test(src), false, `Found eval() in ${rel}`);
    assert.equal(/new\s+Function\s*\(/.test(src), false, `Found new Function() in ${rel}`);
    assert.equal(/child_process/.test(src), false, `Found child_process in ${rel}`);
  }

  // Verify sidepanel HTML has zero inline scripts or inline event handlers
  const html = fs.readFileSync(path.join(ROOT, "extension", "sidepanel", "sidepanel.html"), "utf8");
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "Found inline <script> in sidepanel.html");
  assert.equal(/\son[a-z]+\s*=/i.test(html), false, "Found inline event handler attribute in sidepanel.html");
  assert.equal(TOOL_DEFINITIONS.length, 30, "Expected 30 structured MCP tools");
  assert.equal(fs.existsSync(path.join(ROOT, "AI_SETUP.md")), true, "Missing AI_SETUP.md");
  assert.equal(fs.existsSync(path.join(ROOT, "skill", "SKILL.md")), true, "Missing skill/SKILL.md");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "README_EN.md")), true, "Missing English README");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "assets", "banner.svg")), true, "Missing Hero Banner SVG");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "assets", "architecture.svg")), true, "Missing Architecture SVG");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "assets", "sidepanel-preview.svg")), true, "Missing Side Panel Preview SVG");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "assets", "en", "banner.svg")), true, "Missing EN Hero Banner SVG");
  assert.equal(fs.existsSync(path.join(ROOT, "docs", "assets", "en", "sidepanel-preview.svg")), true, "Missing EN Side Panel Preview SVG");

  // Verify v1.3 tab lifecycle & domain policy invariants exist in service worker and Side Panel
  const swSrc = fs.readFileSync(path.join(ROOT, "extension", "background", "service-worker.js"), "utf8");
  assert.match(swSrc, /maxAiTabs:\s*3/, "Expected default maxAiTabs: 3 in service-worker.js");
  assert.match(swSrc, /idleCloseMinutes:\s*0/, "Expected default idleCloseMinutes: 0 in service-worker.js");
  assert.match(swSrc, /backgroundTabs:\s*true/, "Expected default backgroundTabs: true in service-worker.js");
  assert.match(swSrc, /domainPolicyMode:\s*"denylist"/, "Expected default domainPolicyMode in service-worker.js");
  assert.match(swSrc, /CLOSE_AI_TABS/, "Expected CLOSE_AI_TABS message handler in service-worker.js");
  assert.match(html, /id="select-max-tabs"/, "Expected max AI tabs control in sidepanel.html");
  assert.match(html, /id="select-idle-close"/, "Expected idle auto-close control in sidepanel.html");
  assert.match(html, /id="btn-close-ai-tabs"/, "Expected one-click close AI tabs button in sidepanel.html");
  assert.match(html, /id="chk-bg-tabs"/, "Expected background tabs toggle in sidepanel.html");
  assert.match(html, /id="select-domain-mode"/, "Expected domain policy mode selector in sidepanel.html");
  assert.match(swSrc, /async function getAgentGroupIds\s*\(/, "Expected getAgentGroupIds helper in service-worker.js");
  assert.match(swSrc, /async function assertTabInAgentGroup\s*\(/, "Expected assertTabInAgentGroup helper in service-worker.js");
  assert.match(swSrc, /async function resolveTargetTab\s*\(\s*tabId\s*,\s*agentCtx\s*=\s*null\s*\)/, "Expected resolveTargetTab to accept agentCtx");
  assert.match(swSrc, /await assertTabInAgentGroup\(existing,\s*agentCtx\)/, "Expected assertTabInAgentGroup enforcement in switch/close tab");
  assert.match(swSrc, /groupTitle:\s*"antigravity"/, "Expected antigravity tab group in service-worker.js");
  assert.match(swSrc, /groupTitle:\s*"opencode"/, "Expected opencode tab group in service-worker.js");
  assert.match(swSrc, /groupTitle:\s*"codex"/, "Expected codex tab group in service-worker.js");
  assert.match(html, /id="btn-hub-antigravity"/, "Expected Antigravity hub button in sidepanel.html");
  assert.match(html, /id="btn-hub-opencode"/, "Expected OpenCode hub button in sidepanel.html");
  assert.match(html, /id="btn-hub-codex"/, "Expected Codex hub button in sidepanel.html");
  assert.match(html, /id="btn-takeover"/, "Expected Take Over button in sidepanel.html");
  assert.match(html, /id="takeover-card"/, "Expected Take Over card in sidepanel.html");
  assert.match(html, /id="btn-takeover-done"/, "Expected Take Over Done button in sidepanel.html");
});

test("Multi-Agent Hub: enforces token auth and forwards concurrent client RPCs", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const bridge = new ExtensionBridge({ port: 0, token });
  await bridge.start();
  const handleMessage = createMcpMessageHandler({ bridge });
  const hub = await startHubIpcServer({ port: 0, token, handleMessage });

  try {
    // Reject wrong token
    await assert.rejects(
      () =>
        forwardRpcToHub({
          hubPort: hub.port,
          token: "wrong-token",
          message: { jsonrpc: "2.0", id: 1, method: "ping" },
        }),
      /HTTP 401/
    );

    // Concurrent calls from two simulated agents (e.g. Codex + OpenCode)
    const [r1, r2] = await Promise.all([
      forwardRpcToHub({
        hubPort: hub.port,
        token,
        message: { jsonrpc: "2.0", id: 10, method: "tools/list" },
      }),
      forwardRpcToHub({
        hubPort: hub.port,
        token,
        message: { jsonrpc: "2.0", id: 11, method: "ping" },
      }),
    ]);

    assert.equal(r1.id, 10);
    assert.equal(r1.result.tools.length, TOOL_DEFINITIONS.length);
    assert.equal(r2.id, 11);
    assert.deepEqual(r2.result, {});
  } finally {
    await hub.close();
    await bridge.stop();
  }
});

test("WebSocket Bridge: decodes split 64-bit frames, multi-frame chunks, and fragmented payloads", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const validExtId = "abcdefghijklmnopabcdefghijklmnop";
  const bridge = new ExtensionBridge({ port: 0, token, allowedExtensionId: validExtId });
  const port = await bridge.start();

  const makeLargeMaskedFrame = (text, { fin = true, opcode = 0x1 } = {}) => {
    const payload = Buffer.from(text, "utf8");
    const mask = crypto.randomBytes(4);
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.alloc(6);
      header[0] = (fin ? 0x80 : 0x00) | opcode;
      header[1] = 0x80 | len;
      mask.copy(header, 2);
    } else if (len < 65536) {
      header = Buffer.alloc(8);
      header[0] = (fin ? 0x80 : 0x00) | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = (fin ? 0x80 : 0x00) | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i += 1) {
      masked[i] = payload[i] ^ mask[i & 3];
    }
    return Buffer.concat([header, masked]);
  };

  try {
    const conn = await openRawUpgrade({ port, origin: `chrome-extension://${validExtId}` });
    assert.equal(conn.upgraded, true);

    let recvBuf = conn.head || Buffer.alloc(0);
    let authResolve;
    const authDone = new Promise((r) => {
      authResolve = r;
    });

    conn.socket.on("data", (chunk) => {
      recvBuf = Buffer.concat([recvBuf, chunk]);
      const parsed = decodeServerFrames(recvBuf);
      recvBuf = parsed.remaining;
      for (const frame of parsed.frames) {
        if (frame.opcode !== 0x1) continue;
        const msg = JSON.parse(frame.text);
        if (msg.type === "auth_ok") {
          authResolve(msg);
        } else if (msg.type === "request") {
          if (msg.id === "1") {
            // Split a >64KB (64-bit length) frame across 13KB TCP chunks
            const bigText = "X".repeat(70_000);
            const frameBytes = makeLargeMaskedFrame(
              JSON.stringify({ type: "response", id: "1", ok: true, result: { text: bigText } })
            );
            for (let i = 0; i < frameBytes.length; i += 13_333) {
              conn.socket.write(frameBytes.subarray(i, i + 13_333));
            }
          } else if (msg.id === "2" || msg.id === "3") {
            // Coalesce two frames into one write, with id 3 fragmented across two WebSocket frames
            const f2 = makeLargeMaskedFrame(
              JSON.stringify({ type: "response", id: "2", ok: true, result: { ok: 2 } })
            );
            const f3Json = JSON.stringify({ type: "response", id: "3", ok: true, result: { ok: 3 } });
            const mid = Math.floor(f3Json.length / 2);
            const f3a = makeLargeMaskedFrame(f3Json.slice(0, mid), { fin: false, opcode: 0x1 });
            const f3b = makeLargeMaskedFrame(f3Json.slice(mid), { fin: true, opcode: 0x0 });
            if (msg.id === "3") {
              conn.socket.write(Buffer.concat([f2, f3a, f3b]));
            }
          }
        }
      }
    });

    conn.socket.write(makeMaskedClientFrame(JSON.stringify({ type: "auth", token, version: "1.3.0" })));
    await authDone;

    const r1 = await bridge.callExtension("browser_read_page", {});
    assert.equal(r1.text.length, 70_000);

    const [r2, r3] = await Promise.all([
      bridge.callExtension("browser_hover", {}),
      bridge.callExtension("browser_scroll", {}),
    ]);
    assert.equal(r2.ok, 2);
    assert.equal(r3.ok, 3);

    conn.socket.destroy();
  } finally {
    await bridge.stop();
  }
});

test("Service Worker: skips broadcast when side panel closed, avoids redundant tabGroups.update, and exits waitForTabComplete on tab close", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const bridge = new ExtensionBridge({ port: 0, token });
  const port = await bridge.start();

  const listeners = {
    onMessage: null,
    onUpdated: new Set(),
    onRemoved: new Set(),
  };
  let tabsQueryCount = 0;
  let tabGroupsQueryCount = 0;
  let tabGroupsUpdateCount = 0;
  let scriptCalls = 0;

  const sessionStore = {};
  const localStore = {};
  const liveTabs = new Map([
    [10, { id: 10, windowId: 1, index: 0, active: true, pinned: false, status: "complete", groupId: 77, url: "https://example.com", title: "Ex" }],
  ]);

  const prevChrome = globalThis.chrome;
  const prevWebSocket = globalThis.WebSocket;
  globalThis.WebSocket = class TestExtWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(rawUrl) {
      super();
      this.readyState = 0;
      const u = new URL(rawUrl);
      let recvBuf = Buffer.alloc(0);
      openRawUpgrade({
        port: Number(u.port),
        host: u.host,
        origin: "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        urlPath: u.pathname,
      }).then(({ upgraded, socket, head }) => {
        if (!upgraded) {
          this.readyState = 3;
          this.dispatchEvent(new Event("error"));
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1006, reason: "Rejected" }));
          return;
        }
        this._socket = socket;
        if (head && head.length > 0) recvBuf = Buffer.from(head);
        socket.on("data", (chunk) => {
          recvBuf = Buffer.concat([recvBuf, chunk]);
          const parsed = decodeServerFrames(recvBuf);
          recvBuf = parsed.remaining;
          for (const frame of parsed.frames) {
            if (frame.opcode === 0x1) {
              this.dispatchEvent(Object.assign(new Event("message"), { data: frame.text }));
            }
          }
        });
        socket.on("close", () => {
          this.readyState = 3;
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1000, reason: "" }));
        });
        this.readyState = 1;
        this.dispatchEvent(new Event("open"));
      });
    }
    send(text) {
      this._socket?.write(makeMaskedClientFrame(String(text)));
    }
    close() {
      this.readyState = 3;
      try {
        const mask = crypto.randomBytes(4);
        this._socket?.write(Buffer.from([0x88, 0x80, mask[0], mask[1], mask[2], mask[3]]));
      } catch {}
      this._socket?.end();
      this._socket?.destroy();
    }
  };
  globalThis.chrome = {
    runtime: {
      id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      getManifest: () => ({ name: "Browser MCP", version: "1.3.0" }),
      getContexts: async () => [], // Side panel closed
      sendMessage: async () => {},
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onConnect: { addListener: () => {} },
      onMessage: { addListener: (fn) => { listeners.onMessage = fn; } },
    },
    sidePanel: { setPanelBehavior: async () => {} },
    action: {
      setIcon: async () => {},
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
      setBadgeTextColor: async () => {},
      setTitle: async () => {},
    },
    alarms: { create: async () => {}, clear: async () => {}, onAlarm: { addListener: () => {} } },
    storage: {
      local: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...localStore }),
        set: async (patch) => { Object.assign(localStore, patch); },
      },
      session: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...sessionStore }),
        set: async (patch) => { Object.assign(sessionStore, patch); },
        remove: async (key) => { delete sessionStore[key]; },
      },
    },
    windows: {
      create: async ({ url, type, focused }) => {
        assert.equal(type, "normal");
        assert.equal(focused, false);
        const tab = { id: 11, windowId: 2, index: 0, active: true, pinned: false, status: "loading", groupId: -1, url };
        liveTabs.set(tab.id, tab);
        return { id: 2, tabs: [tab] };
      },
      getLastFocused: async () => ({ id: 1, tabs: Array.from(liveTabs.values()) }),
    },
    tabs: {
      query: async () => { tabsQueryCount += 1; return Array.from(liveTabs.values()); },
      get: async (id) => {
        const t = liveTabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return t;
      },
      create: async ({ url, active }) => {
        const t = { id: 11, windowId: 1, index: 1, active: Boolean(active), pinned: false, status: "loading", groupId: -1, url };
        liveTabs.set(11, t);
        return t;
      },
      remove: async (ids) => {
        for (const id of Array.isArray(ids) ? ids : [ids]) liveTabs.delete(id);
      },
      group: async () => 77,
      onUpdated: {
        addListener: (fn) => listeners.onUpdated.add(fn),
        removeListener: (fn) => listeners.onUpdated.delete(fn),
      },
      onRemoved: {
        addListener: (fn) => listeners.onRemoved.add(fn),
        removeListener: (fn) => listeners.onRemoved.delete(fn),
      },
    },
    tabGroups: {
      get: async (id) => (id === 77 ? { id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true } : null),
      query: async () => {
        tabGroupsQueryCount += 1;
        return [{ id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true }];
      },
      update: async () => { tabGroupsUpdateCount += 1; },
    },
    scripting: {
      executeScript: async () => {
        scriptCalls += 1;
        return [{ result: { matched: true, url: "https://example.com", title: "Ex" } }];
      },
    },
  };

  const sendToSw = (msg) =>
    new Promise((resolve) => {
      listeners.onMessage(msg, {}, resolve);
    });

  try {
    await import(`../extension/background/service-worker.js?test=${Date.now()}`);
    const connRes = await sendToSw({
      type: "CONNECT_HUB",
      hubId: "antigravity",
      payload: { token, port, autoConnect: false },
    });
    assert.equal(connRes.ok, true);

    // Wait briefly for WebSocket auth_ok handshake
    const deadline = Date.now() + 2000;
    while (!bridge.getStatus().connected && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(bridge.getStatus().connected, true);

    const tabsQueriesBefore = tabsQueryCount;
    const waitRes = await bridge.callExtension("browser_wait_for", { tabId: 10, selector: "#done", timeoutMs: 2000 });
    assert.equal(waitRes.ok, true);
    assert.equal(scriptCalls, 1);
    assert.equal(tabGroupsUpdateCount, 0, "Should not call tabGroups.update when group settings already match");

    // Give post-response appendAuditLog a tick to finish
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(tabsQueryCount, tabsQueriesBefore, "broadcastState should skip tabs.query when side panel is closed");

    const opened = await bridge.callExtension("browser_open_tab", { url: "https://example.com", waitForLoad: false });
    assert.equal(opened.windowId, 2);
    assert.equal(opened.tabId, 11);
    assert.equal(sessionStore["aiWindowForTab:11"], 2);
    liveTabs.delete(11);
    for (const fn of listeners.onRemoved) await fn(11);

    // Verify open_tab settles immediately (not waiting 20s) when tab is closed mid-load
    const openStart = Date.now();
    setTimeout(() => {
      liveTabs.delete(11);
      for (const fn of listeners.onRemoved) fn(11);
    }, 30);
    await assert.rejects(
      () => bridge.callExtension("browser_open_tab", { url: "https://example.com/slow" }, { timeoutMs: 5000 }),
      /closed before loading/
    );
    assert.ok(Date.now() - openStart < 1000, "waitForTabComplete should abort promptly on tab close");

    const disc1 = await sendToSw({ type: "DISCONNECT_ALL" });
    assert.equal(disc1.ok, true, `DISCONNECT_ALL failed: ${disc1.error}`);
  } finally {
    if (prevWebSocket === undefined) delete globalThis.WebSocket;
    else globalThis.WebSocket = prevWebSocket;
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
    await bridge.stop();
  }
});

test("Takeover Schema & MCP Handler: validates browser_request_takeover args and uses 70s bridge timeout", async () => {
  const def = TOOL_DEFINITIONS.find((t) => t.name === "browser_request_takeover");
  assert.ok(def, "browser_request_takeover should be registered in TOOL_DEFINITIONS");
  assert.equal(def.annotations?.readOnlyHint, true);

  const valid = validateToolCall("browser_request_takeover", {
    reason: "  Sign in and complete 2FA  ",
    tabId: 5,
    focusTab: true,
    waitTimeoutMs: 45_000,
  });
  assert.equal(valid.reason, "Sign in and complete 2FA");
  assert.equal(valid.tabId, 5);
  assert.equal(valid.focusTab, true);
  assert.equal(valid.waitTimeoutMs, 45_000);

  assert.throws(
    () => validateToolCall("browser_request_takeover", { reason: "x".repeat(301) }),
    /300/
  );
  assert.throws(
    () => validateToolCall("browser_request_takeover", { waitTimeoutMs: 1000 }),
    /waitTimeoutMs/
  );
  assert.throws(
    () => validateToolCall("browser_request_takeover", { waitTimeoutMs: 90_000 }),
    /waitTimeoutMs/
  );
  assert.throws(
    () => validateToolCall("browser_request_takeover", { focusTab: "yes" }),
    /focusTab/
  );

  const calls = [];
  const fakeBridge = {
    getStatus: () => ({ connected: true }),
    callExtension: async (tool, args, opts) => {
      calls.push({ tool, args, opts });
      if (calls.length === 1) {
        return { ok: true, status: "waiting_for_user", reason: args.reason, tabId: 5, elapsedMs: 45_000 };
      }
      return { ok: true, status: "done", resumed: true, tabId: 5, url: "https://example.com/app", title: "App" };
    },
  };

  const handler = createMcpMessageHandler({ bridge: fakeBridge });
  const initRes = await handler({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.match(initRes.result.instructions, /browser_request_takeover/);

  const waitRes = await handler({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "browser_request_takeover", arguments: { reason: "Login", waitTimeoutMs: 45_000 } },
  });
  assert.equal(calls[0].opts?.timeoutMs, 70_000);
  assert.equal(JSON.parse(waitRes.result.content[0].text).status, "waiting_for_user");

  const doneRes = await handler({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "browser_request_takeover", arguments: { reason: "Login", waitTimeoutMs: 45_000 } },
  });
  assert.equal(JSON.parse(doneRes.result.content[0].text).status, "done");
  assert.equal(JSON.parse(doneRes.result.content[0].text).resumed, true);
});

test("HUD: injectedShowHud supports Take Over / Done modes and disables Esc abort during Take Over", async () => {
  const prevDocument = globalThis.document;
  const prevWindow = globalThis.window;
  const prevChrome = globalThis.chrome;
  const sentMessages = [];
  const winListeners = new Map();
  const byId = new Map();

  const makeEl = (tag) => {
    const el = {
      tagName: tag.toUpperCase(),
      _id: "",
      get id() {
        return this._id;
      },
      set id(v) {
        this._id = v;
        if (v) byId.set(v, this);
      },
      className: "",
      textContent: "",
      type: "",
      style: {},
      children: [],
      listeners: new Map(),
      shadowRoot: null,
      append(...nodes) {
        this.children.push(...nodes);
      },
      appendChild(node) {
        this.children.push(node);
        return node;
      },
      attachShadow() {
        const root = makeEl("shadow-root");
        this.shadowRoot = root;
        return root;
      },
      addEventListener(evt, fn) {
        if (!this.listeners.has(evt)) this.listeners.set(evt, []);
        this.listeners.get(evt).push(fn);
      },
      click() {
        for (const fn of this.listeners.get("click") || []) {
          fn({ preventDefault() {}, stopPropagation() {} });
        }
      },
      remove() {
        if (this._id) byId.delete(this._id);
      },
    };
    return el;
  };

  const docEl = makeEl("html");
  globalThis.document = {
    documentElement: docEl,
    body: docEl,
    getElementById: (id) => byId.get(id) || null,
    createElement: (tag) => makeEl(tag),
  };
  globalThis.window = {
    addEventListener: (evt, fn) => {
      if (!winListeners.has(evt)) winListeners.set(evt, new Set());
      winListeners.get(evt).add(fn);
    },
    removeEventListener: (evt, fn) => {
      winListeners.get(evt)?.delete(fn);
    },
    dispatchKeydown: (key) => {
      for (const fn of winListeners.get("keydown") || []) fn({ key });
    },
  };
  globalThis.chrome = {
    runtime: {
      sendMessage: async (msg) => {
        sentMessages.push(msg);
      },
    },
  };

  try {
    // Active mode: shows Take Over + Stop, Esc aborts
    injectedShowHud({ mode: "active", action: "Click e3", agentLabel: "Antigravity" });
    const host = byId.get("__chrome_mcp_pilot_hud__");
    assert.ok(host, "HUD host should be mounted");
    assert.ok(host.__mcpTakeoverBtn, "Active HUD should expose Take Over button");
    assert.ok(host.__mcpDoneBtn, "HUD should prepare Done button");
    assert.ok(host.__mcpTimer, "Active HUD should set auto-fade timer");

    // Clicking Take Over sends HUD_TAKEOVER and transitions to takeover mode
    host.__mcpTakeoverBtn.click();
    assert.deepEqual(sentMessages[0], { type: "HUD_TAKEOVER" });
    assert.equal(host.__mcpMode, "takeover");

    // Explicit takeover mode call: no fade timer, Esc does NOT abort
    injectedShowHud({ mode: "takeover", reason: "Enter 2FA code", agentLabel: "Antigravity" });
    assert.equal(host.__mcpMode, "takeover");
    assert.equal(host.__mcpAction.textContent, "Enter 2FA code");
    globalThis.window.dispatchKeydown("Escape");
    assert.equal(
      sentMessages.some((m) => m.type === "HUD_ABORT"),
      false,
      "Escape must not abort AI while user is in Take Over mode"
    );

    // Clicking Done sends HUD_TAKEOVER_DONE and clears HUD
    host.__mcpDoneBtn.click();
    assert.deepEqual(sentMessages[sentMessages.length - 1], { type: "HUD_TAKEOVER_DONE" });
    assert.equal(globalThis.document.getElementById("__chrome_mcp_pilot_hud__"), null);

    // Active mode Esc still aborts normally
    injectedShowHud({ mode: "active", action: "Type", agentLabel: "Antigravity" });
    globalThis.window.dispatchKeydown("Escape");
    assert.equal(sentMessages[sentMessages.length - 1].type, "HUD_ABORT");
    injectedClearHud();
  } finally {
    if (prevDocument === undefined) delete globalThis.document;
    else globalThis.document = prevDocument;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
  }
});

test("Service Worker: Take Over pauses softly without disconnecting, re-injects on navigation, and resumes on Done", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const bridge = new ExtensionBridge({ port: 0, token });
  const port = await bridge.start();

  const listeners = {
    onMessage: null,
    onUpdated: new Set(),
    onRemoved: new Set(),
  };
  const hudCalls = [];
  const badgeUpdates = [];
  const sessionStore = {};
  const localStore = {};
  const liveTabs = new Map([
    [10, { id: 10, windowId: 1, index: 0, active: false, pinned: false, status: "complete", groupId: 77, url: "https://example.com/login", title: "Login" }],
  ]);

  const prevChrome = globalThis.chrome;
  const prevWebSocket = globalThis.WebSocket;
  globalThis.WebSocket = class TestTakeoverWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(rawUrl) {
      super();
      this.readyState = 0;
      const u = new URL(rawUrl);
      let recvBuf = Buffer.alloc(0);
      openRawUpgrade({
        port: Number(u.port),
        host: u.host,
        origin: "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        urlPath: u.pathname,
      }).then(({ upgraded, socket, head }) => {
        if (!upgraded) {
          this.readyState = 3;
          this.dispatchEvent(new Event("error"));
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1006, reason: "Rejected" }));
          return;
        }
        this._socket = socket;
        if (head && head.length > 0) recvBuf = Buffer.from(head);
        socket.on("data", (chunk) => {
          recvBuf = Buffer.concat([recvBuf, chunk]);
          const parsed = decodeServerFrames(recvBuf);
          recvBuf = parsed.remaining;
          for (const frame of parsed.frames) {
            if (frame.opcode === 0x1) {
              this.dispatchEvent(Object.assign(new Event("message"), { data: frame.text }));
            }
          }
        });
        socket.on("close", () => {
          this.readyState = 3;
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1000, reason: "" }));
        });
        this.readyState = 1;
        this.dispatchEvent(new Event("open"));
      });
    }
    send(text) {
      this._socket?.write(makeMaskedClientFrame(String(text)));
    }
    close() {
      this.readyState = 3;
      try {
        const mask = crypto.randomBytes(4);
        this._socket?.write(Buffer.from([0x88, 0x80, mask[0], mask[1], mask[2], mask[3]]));
      } catch {}
      this._socket?.end();
      this._socket?.destroy();
    }
  };

  globalThis.chrome = {
    runtime: {
      id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      getManifest: () => ({ name: "Browser MCP", version: "1.3.0" }),
      getContexts: async () => [],
      sendMessage: async () => {},
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onConnect: { addListener: () => {} },
      onMessage: { addListener: (fn) => { listeners.onMessage = fn; } },
    },
    sidePanel: { setPanelBehavior: async () => {} },
    action: {
      setIcon: async () => {},
      setBadgeText: async (b) => { badgeUpdates.push(b.text); },
      setBadgeBackgroundColor: async () => {},
      setBadgeTextColor: async () => {},
      setTitle: async () => {},
    },
    alarms: { create: async () => {}, clear: async () => {}, onAlarm: { addListener: () => {} } },
    storage: {
      local: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...localStore }),
        set: async (patch) => { Object.assign(localStore, patch); },
      },
      session: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...sessionStore }),
        set: async (patch) => { Object.assign(sessionStore, patch); },
      },
    },
    windows: {
      getLastFocused: async () => ({ id: 1, tabs: Array.from(liveTabs.values()) }),
      update: async () => ({ id: 1 }),
    },
    tabs: {
      query: async () => Array.from(liveTabs.values()),
      get: async (id) => {
        const t = liveTabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return t;
      },
      update: async (id, patch) => {
        const t = liveTabs.get(id);
        Object.assign(t, patch);
        return t;
      },
      group: async () => 77,
      onUpdated: {
        addListener: (fn) => listeners.onUpdated.add(fn),
        removeListener: (fn) => listeners.onUpdated.delete(fn),
      },
      onRemoved: {
        addListener: (fn) => listeners.onRemoved.add(fn),
        removeListener: (fn) => listeners.onRemoved.delete(fn),
      },
    },
    tabGroups: {
      get: async (id) => (id === 77 ? { id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true } : null),
      query: async () => [{ id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true }],
      update: async () => {},
    },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        if (func === injectedShowHud) {
          hudCalls.push({ tabId: target.tabId, payload: args?.[0] });
          return [{ result: undefined }];
        }
        return [{ result: { matched: true, url: liveTabs.get(target.tabId)?.url || "", title: "OK" } }];
      },
    },
  };

  const sendToSw = (msg) =>
    new Promise((resolve) => {
      listeners.onMessage(msg, {}, resolve);
    });

  try {
    await import(`../extension/background/service-worker.js?takeover=${Date.now()}`);
    const connRes = await sendToSw({
      type: "CONNECT_HUB",
      hubId: "antigravity",
      payload: { token, port, autoConnect: false },
    });
    assert.equal(connRes.ok, true);

    const deadline = Date.now() + 2000;
    while (!bridge.getStatus().connected && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(bridge.getStatus().connected, true);

    // 1. Slice expiry returns waiting_for_user without erroring and keeps bridge connected
    const sliceRes = await bridge.callExtension("browser_request_takeover", {
      reason: "Sign in with SSO",
      tabId: 10,
      waitTimeoutMs: 80,
    });
    assert.equal(sliceRes.ok, true);
    assert.equal(sliceRes.status, "waiting_for_user");
    assert.equal(liveTabs.get(10).active, true);
    assert.equal(bridge.getStatus().connected, true);
    assert.equal(badgeUpdates.includes("||"), true);
    assert.equal(hudCalls.some((c) => c.payload?.mode === "takeover" && c.payload?.reason === "Sign in with SSO"), true);

    // 2. browser_status reports active takeover
    const statusRes = await bridge.callExtension("browser_status", {});
    assert.equal(statusRes.takeover?.active, true);
    assert.equal(statusRes.takeover?.reason, "Sign in with SSO");

    // 3. Full-page navigation while takeover active re-injects takeover HUD
    const beforeReinject = hudCalls.length;
    liveTabs.get(10).url = "https://sso.example.com/2fa";
    for (const fn of listeners.onUpdated) {
      await fn(10, { status: "complete" }, liveTabs.get(10));
    }
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(hudCalls.length > beforeReinject, "Navigation during takeover should re-inject HUD");
    assert.equal(hudCalls[hudCalls.length - 1].payload?.mode, "takeover");

    // 4. Second wait slice resolves immediately as done when user clicks Done
    setTimeout(() => {
      void sendToSw({ type: "HUD_TAKEOVER_DONE" });
    }, 40);
    const doneRes = await bridge.callExtension("browser_request_takeover", {
      reason: "Sign in with SSO",
      tabId: 10,
      waitTimeoutMs: 2000,
    });
    assert.equal(doneRes.ok, true);
    assert.equal(doneRes.status, "done");
    assert.equal(doneRes.resumed, true);
    assert.equal(doneRes.url, "https://sso.example.com/2fa");

    // 5. User-initiated HUD_TAKEOVER mid-session pauses next tool without killing bridge and resumes on Done
    await sendToSw({ type: "HUD_TAKEOVER" });
    assert.equal(bridge.getStatus().connected, true);
    const pauseStart = Date.now();
    const waitArgs = { tabId: 10, selector: "#app", timeoutMs: 2000 };
    const paused = await bridge.callExtension("browser_wait_for", waitArgs);
    assert.equal(paused.paused, true);
    assert.ok(Date.now() - pauseStart < 500, "Ordinary tools should immediately report an active takeover");
    await sendToSw({ type: "TAKEOVER_DONE" });
    assert.equal((await bridge.callExtension("browser_wait_for", waitArgs)).ok, true);

    // 6. KILL_SWITCH during active browser_request_takeover rejects cleanly and clears takeover
    const killWaitPromise = assert.rejects(
      () => bridge.callExtension("browser_request_takeover", { reason: "Confirm", tabId: 10, waitTimeoutMs: 5000 }),
      /Kill Switch/
    );
    await new Promise((r) => setTimeout(r, 30));
    await sendToSw({ type: "KILL_SWITCH" });
    await killWaitPromise;
    assert.equal(sessionStore.runtimeState?.takeover, null);
  } finally {
    await sendToSw({ type: "DISCONNECT_ALL" }).catch(() => {});
    if (prevWebSocket === undefined) delete globalThis.WebSocket;
    else globalThis.WebSocket = prevWebSocket;
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
    await bridge.stop();
  }
});

test("Service Worker: Take Over preserves focus/tabId on re-wait, gates workflows & single tools cleanly, and clears background HUD on disconnect/kill", async () => {
  const token = crypto.randomBytes(32).toString("hex");
  const bridge = new ExtensionBridge({ port: 0, token });
  const port = await bridge.start();

  const listeners = {
    onMessage: null,
    onUpdated: new Set(),
    onRemoved: new Set(),
  };
  const hudCalls = [];
  const clearHudTabs = [];
  const focusCalls = { tabs: 0, windows: 0 };
  const sessionStore = {};
  const localStore = {};
  const liveTabs = new Map([
    [5, { id: 5, windowId: 1, index: 0, active: true, pinned: false, status: "complete", groupId: -1, url: "https://user.example.com", title: "User Tab" }],
    [10, { id: 10, windowId: 1, index: 1, active: false, pinned: false, status: "complete", groupId: 77, url: "https://agent.example.com", title: "Agent Tab" }],
  ]);

  const prevChrome = globalThis.chrome;
  const prevWebSocket = globalThis.WebSocket;
  const prevSetTimeout = globalThis.setTimeout;
  let compressLongTimers = false;

  globalThis.setTimeout = (fn, ms, ...rest) => {
    const effectiveMs = compressLongTimers && Number(ms) >= 15_000 ? 20 : ms;
    return prevSetTimeout(fn, effectiveMs, ...rest);
  };

  globalThis.WebSocket = class TestEdgeWebSocket extends EventTarget {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;
    constructor(rawUrl) {
      super();
      this.readyState = 0;
      const u = new URL(rawUrl);
      let recvBuf = Buffer.alloc(0);
      openRawUpgrade({
        port: Number(u.port),
        host: u.host,
        origin: "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        urlPath: u.pathname,
      }).then(({ upgraded, socket, head }) => {
        if (!upgraded) {
          this.readyState = 3;
          this.dispatchEvent(new Event("error"));
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1006, reason: "Rejected" }));
          return;
        }
        this._socket = socket;
        if (head && head.length > 0) recvBuf = Buffer.from(head);
        socket.on("data", (chunk) => {
          recvBuf = Buffer.concat([recvBuf, chunk]);
          const parsed = decodeServerFrames(recvBuf);
          recvBuf = parsed.remaining;
          for (const frame of parsed.frames) {
            if (frame.opcode === 0x1) {
              this.dispatchEvent(Object.assign(new Event("message"), { data: frame.text }));
            }
          }
        });
        socket.on("close", () => {
          this.readyState = 3;
          this.dispatchEvent(Object.assign(new Event("close"), { code: 1000, reason: "" }));
        });
        this.readyState = 1;
        this.dispatchEvent(new Event("open"));
      });
    }
    send(text) {
      this._socket?.write(makeMaskedClientFrame(String(text)));
    }
    close() {
      this.readyState = 3;
      try {
        const mask = crypto.randomBytes(4);
        this._socket?.write(Buffer.from([0x88, 0x80, mask[0], mask[1], mask[2], mask[3]]));
      } catch {}
      this._socket?.end();
      this._socket?.destroy();
    }
  };

  let slowWaitOnce = false;
  globalThis.chrome = {
    runtime: {
      id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      getManifest: () => ({ name: "Browser MCP", version: "1.3.0" }),
      getContexts: async () => [],
      sendMessage: async () => {},
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onConnect: { addListener: () => {} },
      onMessage: { addListener: (fn) => { listeners.onMessage = fn; } },
    },
    sidePanel: { setPanelBehavior: async () => {} },
    action: {
      setIcon: async () => {},
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
      setBadgeTextColor: async () => {},
      setTitle: async () => {},
    },
    alarms: { create: async () => {}, clear: async () => {}, onAlarm: { addListener: () => {} } },
    storage: {
      local: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...localStore }),
        set: async (patch) => { Object.assign(localStore, patch); },
      },
      session: {
        get: async (defaults) => ({ ...(typeof defaults === "object" ? defaults : {}), ...sessionStore }),
        set: async (patch) => { Object.assign(sessionStore, patch); },
      },
    },
    windows: {
      getLastFocused: async () => ({ id: 1, tabs: Array.from(liveTabs.values()) }),
      update: async () => {
        focusCalls.windows += 1;
        return { id: 1 };
      },
    },
    tabs: {
      query: async (q = {}) => {
        const all = Array.from(liveTabs.values());
        return q.active ? all.filter((t) => t.active) : all;
      },
      get: async (id) => {
        const t = liveTabs.get(id);
        if (!t) throw new Error(`No tab ${id}`);
        return t;
      },
      update: async (id, patch) => {
        const target = liveTabs.get(id);
        if (patch.active) {
          focusCalls.tabs += 1;
          for (const t of liveTabs.values()) t.active = t.id === id;
        }
        Object.assign(target, patch);
        return target;
      },
      group: async () => 77,
      onUpdated: {
        addListener: (fn) => listeners.onUpdated.add(fn),
        removeListener: (fn) => listeners.onUpdated.delete(fn),
      },
      onRemoved: {
        addListener: (fn) => listeners.onRemoved.add(fn),
        removeListener: (fn) => listeners.onRemoved.delete(fn),
      },
    },
    tabGroups: {
      get: async (id) => (id === 77 ? { id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true } : null),
      query: async () => [{ id: 77, windowId: 1, title: "antigravity", color: "purple", collapsed: true }],
      update: async () => {},
    },
    scripting: {
      executeScript: async ({ target, func, args }) => {
        if (func === injectedShowHud) {
          hudCalls.push({ tabId: target.tabId, payload: args?.[0] });
          return [{ result: undefined }];
        }
        if (func === injectedClearHud) {
          clearHudTabs.push(target.tabId);
          return [{ result: undefined }];
        }
        if (slowWaitOnce) {
          slowWaitOnce = false;
          await new Promise((r) => prevSetTimeout(r, 60));
        }
        return [{ result: { matched: true, url: liveTabs.get(target.tabId)?.url || "", title: "Agent Tab" } }];
      },
    },
  };

  const sendToSw = (msg, sender = {}) =>
    new Promise((resolve) => {
      listeners.onMessage(msg, sender, resolve);
    });

  try {
    await import(`../extension/background/service-worker.js?edge=${Date.now()}`);
    await sendToSw({
      type: "CONNECT_HUB",
      hubId: "antigravity",
      payload: { token, port, autoConnect: false },
    });
    const deadline = Date.now() + 2000;
    while (!bridge.getStatus().connected && Date.now() < deadline) {
      await new Promise((r) => prevSetTimeout(r, 15));
    }

    // 1. Re-calling browser_request_takeover after waiting_for_user does NOT re-focus tab/window
    await bridge.callExtension("browser_request_takeover", { reason: "Login", tabId: 10, waitTimeoutMs: 60 }, { timeoutMs: 2000 });
    assert.equal(focusCalls.tabs, 1);
    assert.equal(focusCalls.windows, 1);

    await bridge.callExtension("browser_request_takeover", { reason: "Login", tabId: 10, waitTimeoutMs: 60 }, { timeoutMs: 2000 });
    assert.equal(focusCalls.tabs, 1, "Re-wait slice must not steal tab focus again");
    assert.equal(focusCalls.windows, 1, "Re-wait slice must not steal window focus again");

    // 2. DISCONNECT_ALL clears takeover state & background takeover HUD
    liveTabs.get(5).active = true;
    liveTabs.get(10).active = false;
    clearHudTabs.length = 0;
    const disc1 = await sendToSw({ type: "DISCONNECT_ALL" });
    assert.equal(disc1.ok, true, `DISCONNECT_ALL failed: ${disc1.error}`);
    assert.equal(sessionStore.runtimeState?.takeover, null, "DISCONNECT_ALL must clear takeover state");
    assert.equal(clearHudTabs.includes(10), true, "DISCONNECT_ALL must clear HUD on background takeover tab");
    const dOff1 = Date.now() + 2000;
    while (bridge.getStatus().connected && Date.now() < dOff1) {
      await new Promise((r) => prevSetTimeout(r, 10));
    }

    // Reconnect for remaining tests
    const rec1 = await sendToSw({ type: "CONNECT_HUB", hubId: "antigravity", payload: { token, port, autoConnect: false } });
    assert.equal(rec1.ok, true, `CONNECT_HUB failed: ${rec1.error}`);
    const d2 = Date.now() + 2000;
    while (!bridge.getStatus().connected && Date.now() < d2) {
      await new Promise((r) => prevSetTimeout(r, 15));
    }

    // 3. User-initiated HUD_TAKEOVER on tab 5 is NOT hijacked when agent calls browser_request_takeover({})
    const tab5FocusBefore = focusCalls.tabs;
    const ht1 = await sendToSw({ type: "HUD_TAKEOVER" }, { tab: liveTabs.get(5) });
    assert.equal(ht1.ok, true, `HUD_TAKEOVER failed: ${ht1.error}`);
    const waitUserTab = await bridge.callExtension("browser_request_takeover", { waitTimeoutMs: 60 }, { timeoutMs: 2000 });
    assert.equal(waitUserTab.status, "waiting_for_user");
    assert.equal(waitUserTab.tabId, 5, "Must preserve user takeover tabId instead of overwriting with agent tab 10");
    assert.equal(focusCalls.tabs, tab5FocusBefore, "Must not switch focus away from user's takeover tab");

    // 4. KILL_SWITCH clears HUD on non-active background takeover tab (tab 5 while tab 10 is active)
    liveTabs.get(5).active = false;
    liveTabs.get(10).active = true;
    clearHudTabs.length = 0;
    await sendToSw({ type: "KILL_SWITCH" });
    assert.equal(clearHudTabs.includes(5), true, "KILL_SWITCH must clear HUD on non-active takeover tab");
    const dOff2 = Date.now() + 2000;
    while (bridge.getStatus().connected && Date.now() < dOff2) {
      await new Promise((r) => prevSetTimeout(r, 10));
    }

    // Reconnect
    await sendToSw({ type: "RELEASE_KILL_SWITCH" });
    const rec2 = await sendToSw({ type: "CONNECT_HUB", hubId: "antigravity", payload: { token, port, autoConnect: false } });
    assert.equal(rec2.ok, true, `CONNECT_HUB failed: ${rec2.error}`);
    const d3 = Date.now() + 2000;
    while (!bridge.getStatus().connected && Date.now() < d3) {
      await new Promise((r) => prevSetTimeout(r, 15));
    }

    await exerciseBrowserActions(bridge, liveTabs);
    // 5. browser_run_workflow mid-workflow Take Over resumes on Done (step 1 -> Take Over -> Done -> step 2)
    slowWaitOnce = true;
    const wfResumePromise = bridge.callExtension("browser_run_workflow", {
      tabId: 10,
      steps: [
        { action: "wait_for", params: { selector: "#s1", timeoutMs: 2000 } },
        { action: "wait_for", params: { selector: "#s2", timeoutMs: 2000 } },
      ],
    });
    await new Promise((r) => prevSetTimeout(r, 20));
    await sendToSw({ type: "HUD_TAKEOVER" }, { tab: liveTabs.get(10) });
    await new Promise((r) => prevSetTimeout(r, 50));
    await sendToSw({ type: "TAKEOVER_DONE" });
    const interrupted = await wfResumePromise;
    assert.equal(interrupted.paused, true);
    assert.equal(interrupted.completedSteps, 1);
    assert.equal(interrupted.failedStep, 2);
    assert.deepEqual(interrupted.remainingActions, ["wait_for"]);
    const resumeArgs = { resumeToken: interrupted.resumeToken };
    const wfResumed = await bridge.callExtension("browser_resume_workflow", resumeArgs);
    await assert.rejects(bridge.callExtension("browser_resume_workflow", resumeArgs), /expired resume token/);
    assert.equal(wfResumed.ok, true);
    assert.equal(wfResumed.completedSteps, 1);
    assert.ok(wfResumed.steps[0].durationMs >= 0);

    // A request that runs out of budget must not dispatch the next action.
    let lateClicks = 0;
    const originalScript = chrome.scripting.executeScript;
    chrome.scripting.executeScript = async input => {
      if (input.func.name === "injectedClick") lateClicks++;
      if (input.func.name === "injectedWaitForSlice") await new Promise(resolve => prevSetTimeout(resolve, 340));
      return originalScript(input);
    };
    const expired = await bridge.callExtension("browser_run_workflow", {
      tabId: 10, steps: [{ action: "wait_for", params: { selector: "#late" } },
        { action: "click", params: { selector: "#sentinel" } }],
    }, { timeoutMs: 300 });
    assert.equal(expired.ok, false);
    assert.equal(expired.completedSteps, 0);
    await new Promise(resolve => prevSetTimeout(resolve, 150));
    assert.equal(lateClicks, 0);
    chrome.scripting.executeScript = originalScript;

    // 6. A takeover leaves remaining actions pending until an explicit retry.
    compressLongTimers = true;
    slowWaitOnce = true;
    const wfPausedPromise = bridge.callExtension(
      "browser_run_workflow",
      {
        tabId: 10,
        steps: [
          { action: "wait_for", params: { selector: "#s1", timeoutMs: 2000 } },
          { action: "wait_for", params: { selector: "#s2", timeoutMs: 2000 } },
        ],
      },
      { timeoutMs: 5000 }
    );
    await new Promise((r) => prevSetTimeout(r, 15));
    await sendToSw({ type: "HUD_TAKEOVER" }, { tab: liveTabs.get(10) });
    const wfPaused = await wfPausedPromise;
    assert.equal(wfPaused.ok, false);
    assert.equal(wfPaused.paused, true);
    assert.equal(wfPaused.takeoverActive, true);
    assert.equal(wfPaused.completedSteps, 1);
    assert.equal(wfPaused.failedStep, 2);
    assert.equal(bridge.getStatus().connected, true);

    const singlePaused = await bridge.callExtension(
      "browser_wait_for",
      { tabId: 10, selector: "#x", timeoutMs: 2000 },
      { timeoutMs: 5000 }
    );
    assert.equal(singlePaused.ok, false);
    assert.equal(singlePaused.paused, true);
    assert.equal(singlePaused.takeoverActive, true);
    assert.equal(bridge.getStatus().connected, true);

    compressLongTimers = false;
    await sendToSw({ type: "TAKEOVER_DONE" });

    // 7. In-flight maybeShowHud during HUD_TAKEOVER must not revert HUD back to active mode
    liveTabs.get(10).status = "loading";
    hudCalls.length = 0;
    const navPromise = bridge.callExtension("browser_navigate", { tabId: 10, url: "https://agent.example.com/next" });
    await new Promise((r) => prevSetTimeout(r, 20));
    await sendToSw({ type: "HUD_TAKEOVER" }, { tab: liveTabs.get(10) });
    liveTabs.get(10).status = "complete";
    for (const fn of listeners.onUpdated) {
      await fn(10, { status: "complete" }, liveTabs.get(10));
    }
    await navPromise;
    await new Promise((r) => prevSetTimeout(r, 20));
    assert.equal(
      hudCalls.some((c) => c.payload?.mode !== "takeover"),
      false,
      "maybeShowHud must not overwrite active Take Over HUD with active mode"
    );
    await sendToSw({ type: "TAKEOVER_DONE" });

    // Restart the real loopback endpoint. A manually stopped hub must stay stopped.
    await sendToSw({ type: "SAVE_SETTINGS", payload: {
      autoConnect: true, hubs: { antigravity: { port }, codex: { enabled: false }, opencode: { enabled: false } },
    } });
    const reconnectStart = Date.now();
    await bridge.stop();
    bridge.port = port;
    await bridge.start();
    while (!bridge.getStatus().connected && Date.now() - reconnectStart < 4500) {
      await new Promise(resolve => prevSetTimeout(resolve, 25));
    }
    assert.equal(bridge.getStatus().connected, true, "automatic reconnect");
    console.log("Loopback reconnect ms", Date.now() - reconnectStart);
    await sendToSw({ type: "DISCONNECT_HUB", hubId: "antigravity" });
    await new Promise(resolve => prevSetTimeout(resolve, 650));
    assert.equal(bridge.getStatus().connected, false, "manual disconnect");
  } finally {
    compressLongTimers = false;
    globalThis.setTimeout = prevSetTimeout;
    await sendToSw({ type: "DISCONNECT_ALL" }).catch(() => {});
    if (prevWebSocket === undefined) delete globalThis.WebSocket;
    else globalThis.WebSocket = prevWebSocket;
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
    await bridge.stop();
  }
});


test("Readiness, chat and iframe inputs validate recursively", () => {
  assert.throws(() => validateToolCall("browser_batch_read", { urls: ["https://example.org"], readyTimeoutMs: -1 }));
  assert.throws(() => validateToolCall("browser_run_workflow", { steps: [
    { action: "read_page", params: { selector: "article", conversation: {} } },
  ] }), /Conversation/);
  assert.throws(() => validateToolCall("browser_set_files", { ref: "e1", frameSelector: "iframe" }), /frameSelector/);
  const conversation = { header: "h2", recipient: "Example", outgoing: ".sent" };
  assert.deepEqual(validateToolCall("browser_read_page", { selector: "article", conversation }).conversation, conversation);
});

async function exerciseBrowserActions(bridge, liveTabs) {
  const api = globalThis.chrome;
  const original = api.scripting.executeScript;
  const capture = () => bridge.callExtension("browser_screenshot", { tabId: 10 });
  await api.tabs.update(5, { active: true });
  api.permissions = { contains: async () => false };
  await assert.rejects(capture, /capture grant/);
  assert.equal(liveTabs.get(5).active, true);
  api.permissions.contains = async () => true;
  api.tabs.captureVisibleTab = async () => "data:image/png;base64,YQ==";
  assert.equal((await capture()).dataBase64, "YQ==");
  assert.equal(liveTabs.get(5).active, true);
  api.tabs.captureVisibleTab = async () => {
    await api.tabs.update(5, { active: true });
    return "data:image/png;base64,YQ==";
  };
  await assert.rejects(capture, /target changed/);
  assert.equal(liveTabs.get(5).active, true);

  const frameDoc = { nodeId: 3, documentURL: liveTabs.get(10).url + "/upload" };
  let fileNodes = [4, 5];
  let detached = 0;
  const assigned = [];
  api.debugger = {
    attach: async () => {},
    detach: async () => { detached++; },
    sendCommand: async (_, method, params) => {
      if (method === "DOM.enable") return {};
      if (method === "DOM.getDocument") return { root: { nodeId: 1, children: [
        { nodeId: 2, nodeName: "IFRAME", contentDocument: frameDoc },
      ] } };
      if (method === "DOM.querySelectorAll") return { nodeIds: params.nodeId === 1 ? [2] : fileNodes };
      if (method === "DOM.describeNode") return { node: { nodeName: "INPUT", attributes: ["type", "file"] } };
      if (method === "DOM.setFileInputFiles") return assigned.push(params.nodeId);
      throw Error(method);
    },
  };
  const upload = () => bridge.callExtension("browser_set_files", {
    tabId: 10, frameSelector: "#picker", selector: "input", files: ["/fixture.png"],
  });
  await assert.rejects(upload, /Ambiguous/);
  fileNodes = [4];
  assert.equal((await upload()).ok, true);
  frameDoc.documentURL = "https://different.example.org/upload";
  await assert.rejects(upload, /cross-origin/);
  assert.deepEqual(assigned, [4]);
  assert.equal(detached, 3);

  const calls = [];
  api.tabs.create = async ({ url }) => {
    const tab = { ...liveTabs.get(10), id: 11, url, active: false };
    liveTabs.set(11, tab);
    return tab;
  };
  api.tabs.remove = async id => liveTabs.delete(id);
  api.scripting.executeScript = async input => {
    calls.push(input.func.name);
    if (input.func.name === "injectedReadPage") return [{ result: { text: "done" } }];
    return original(input);
  };
  const batch = await bridge.callExtension("browser_batch_read", {
    urls: ["https://agent.example.com/list"], readySelector: ".ready",
  });
  assert.equal(batch.pages[0].text, "done", JSON.stringify(batch));
  assert.ok(batch.pages[0].timingMs.readiness >= 0);
  assert.deepEqual(calls.filter(x => x !== "injectedShowHud"), ["injectedWaitForSlice", "injectedReadPage"]);
  assert.equal(liveTabs.has(11), false);
  const sent = [];
  api.scripting.executeScript = async input => {
    if (input.func.name === "injectedReadPage") return [{ result: null }];
    if (input.func.name === "injectedClick") sent.push("clicked");
    return original(input);
  };
  const broken = await bridge.callExtension("browser_run_workflow", {
    tabId: 10, steps: [{ action: "read_page", params: { selector: ".missing" } },
      { action: "click", params: { selector: "#send" } }],
  });
  assert.equal(broken.ok, false);
  assert.equal(broken.failedStep, 1);
  assert.deepEqual(sent, []);
  let tries = 0;
  api.scripting.executeScript = async input => {
    if (input.func.name === "injectedReadPage" && !tries++) throw Error("Frame was removed");
    if (input.func.name === "injectedClick") {
      sent.push("attempt");
      throw Error("Frame was removed");
    }
    return original(input);
  };
  await bridge.callExtension("browser_read_page", { tabId: 10 });
  assert.equal(tries, 2);
  await assert.rejects(bridge.callExtension("browser_click", { tabId: 10, selector: "#send" }), /removed/);
  assert.deepEqual(sent, ["attempt"]);
  const metrics = await bridge.callExtension("browser_performance_stats", {});
  assert.ok(metrics.calls && metrics.failures && metrics.outputBytes);
  assert.ok(!JSON.stringify(metrics).includes("#send"));
  api.scripting.executeScript = original;
  await api.tabs.update(10, { active: true });
}


test("New tools enforce read limits and valid workflow verification", () => {
  const extraction = { urls: ["https://example.com"], selector: "li", fields: { label: ":scope" } };
  assert.throws(() => validateToolCall("browser_batch_extract", { ...extraction, urls: ["file:///example"] }));
  assert.throws(() => validateToolCall("browser_batch_extract", { ...extraction, maxRows: 51 }));
  assert.throws(() => validateToolCall("browser_batch_extract", { ...extraction, fields: {} }));
  assert.throws(() => validateToolCall("browser_verify_action", { selector: "#x", checked: "yes" }));
  assert.throws(() => validateToolCall("browser_wait_until_stable", { selector: "#x", quietMs: 400, timeoutMs: 300 }));
  assert.throws(() => validateToolCall("browser_resume_workflow", { resumeToken: "a", steps: [] }));
  const steps = [{ action: "verify_action", params: { selector: "#done", text: "Success" } }];
  assert.deepEqual(validateToolCall("browser_run_workflow", { steps }).steps, steps);
});
