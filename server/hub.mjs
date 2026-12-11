/**
 * Zero-dependency local Multi-Agent Hub IPC server (127.0.0.1 only).
 *
 * Allows multiple local stdio MCP clients (Antigravity, Codex, OpenCode, Claude, Cursor)
 * to share a single Chrome ExtensionBridge WebSocket without EADDRINUSE conflicts.
 *
 * Security invariants:
 * - Binds strictly to 127.0.0.1 (never 0.0.0.0).
 * - Host header check blocks DNS rebinding.
 * - Requires 256-bit Pairing Token in X-Chrome-Mcp-Token header (timingSafeTokenEqual).
 */
import http from "node:http";
import { timingSafeTokenEqual } from "./ws-bridge.mjs";

export function startHubIpcServer({ port, token, handleMessage, logger = () => {} }) {
  const server = http.createServer((req, res) => {
    const rawHost = String(req.headers.host || "").trim().toLowerCase();
    const boundPort = server.address()?.port ?? port;
    if (rawHost !== `127.0.0.1:${boundPort}` && rawHost !== `localhost:${boundPort}`) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid Host header" }));
      return;
    }

    const url = new URL(req.url || "/", `http://127.0.0.1:${boundPort}`);
    if (req.method !== "POST" || url.pathname !== "/rpc") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not Found" }));
      return;
    }

    const clientToken = String(req.headers["x-chrome-mcp-token"] || "");
    if (!timingSafeTokenEqual(clientToken, token)) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > 16 * 1024 * 1024) {
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Payload too large" }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", async () => {
      try {
        const body = Buffer.concat(chunks).toString("utf8");
        const msg = JSON.parse(body);
        const result = await handleMessage(msg);
        if (result === null) {
          res.writeHead(204);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(result));
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message } }));
      }
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      const boundPort = server.address()?.port ?? port;
      logger(`Multi-agent Hub IPC listening on http://127.0.0.1:${boundPort}/rpc`);
      resolve({
        port: boundPort,
        close: () =>
          new Promise((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

export function forwardRpcToHub({ hubPort, token, message }) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(message);
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: hubPort,
        path: "/rpc",
        method: "POST",
        headers: {
          Host: `127.0.0.1:${hubPort}`,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
          "X-Chrome-Mcp-Token": token,
        },
        timeout: 65_000,
      },
      (res) => {
        if (res.statusCode === 204) {
          resolve(null);
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode !== 200) {
            reject(new Error(`Hub returned HTTP ${res.statusCode}: ${text}`));
            return;
          }
          try {
            resolve(JSON.parse(text));
          } catch (err) {
            reject(err);
          }
        });
      }
    );
    req.on("timeout", () => {
      req.destroy(new Error("Hub request timed out"));
    });
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}
