# Security Architecture & Audit Guide

Antigravity-Chrome is designed from day one to be **auditable line-by-line** and **incapable of damaging the host computer**.

## 1. Threat Model & Hard Invariants

| Invariant | Enforcement Mechanism | Verification |
| :--- | :--- | :--- |
| **Host access** | The server uses the filesystem for the pairing token. The `browser_set_files` tool lets Chrome open specified local files for a web page file input. The server has no shell or child-process tools. | `tests/security-and-protocol.test.mjs` static scan |
| **Zero Supply-Chain Bloat** | `package.json` contains **zero third-party runtime dependencies**. The entire MCP server and RFC 6455 WebSocket bridge use only Node.js built-in modules. | Inspect `package.json` |
| **Loopback-Only Transport** | MCP runs strictly over `stdio`. The local bridge binds strictly to `127.0.0.1` (never `0.0.0.0`). No tunnels, no remote relays, no telemetry, no auto-updater. | `server/ws-bridge.mjs` (`server.listen(port, "127.0.0.1")`) |
| **Anti-DNS-Rebinding & Anti-CSWSH** | HTTP Upgrade rejects any `Host` other than `127.0.0.1:<port>` / `localhost:<port>` and any `Origin` not matching `^chrome-extension://[a-p]{32}$` (optionally pinned to `CHROME_MCP_EXTENSION_ID`). | `validateUpgradeHeaders()` + live TCP upgrade tests |
| **256-bit Pairing Token** | Sent only in the first WebSocket JSON frame (URL query params are rejected with HTTP 400), compared with `crypto.timingSafeEqual`, 5-second auth timeout. | `server/ws-bridge.mjs` |
| **No Arbitrary Code Evaluation** | No `eval()`, no `new Function()`, no `browser_eval` tool. Page interactions use fixed DOM helpers and a dedicated file input tool. | `extension/background/dom-actions.js` |
| **MV3 Permissions** | The extension declares `tabs`, `tabGroups`, `scripting`, `storage`, `sidePanel`, `alarms`, `debugger`, and HTTP(S) host permissions. The file input tool attaches the debugger to the target tab and detaches it after the call. | `extension/manifest.json` |
| **Privileged Protocol & Payment Guard** | Both server and extension independently reject `chrome://`, `chrome-extension://`, `edge://`, `file://`, `javascript:`, `data:`, `vbscript:`, `about:`, and `blob:`. Built-in Payment & Checkout Guard blocks major banking/payment gateways and `/checkout`, `/pay/`, `/payment` routes by default. | `assertSafeHttpUrl()` & `assertUrlPermitted()` |
| **Password Non-Echo & Audit Redaction** | `browser_snapshot` never returns plaintext values of `input[type="password"]` (only `masked: true` + `valueLength`). Local audit logs redact password fields, batch forms, and workflow steps automatically. | `dom-actions.js` & `service-worker.js` |
| **Human Control, In-Page `Esc` & Kill Switch** | Red **Kill Switch** (or pressing `Esc` / clicking **Stop** on the active page banner) immediately terminates the WebSocket, rejects pending approvals, disables auto-reconnect, clears the HUD, and blocks all tools. Optional `confirm` and `readonly` modes plus customizable Domain Denylist. | `extension/sidepanel/`, `dom-actions.js` & `service-worker.js` |

## 2. Recommended Hardening for Daily Use

1. **Pin your Extension ID**: Copy the 32-character Extension ID from the Side Panel and set `CHROME_MCP_EXTENSION_ID` in your `mcp_config.json`.
2. **Add High-Value Sites to the Domain Denylist**: Add banking, password manager vaults, and critical admin consoles to the Side Panel denylist so AI cannot access or interact with them even accidentally.
3. **Use `confirm` Mode on Untrusted Pages**: When letting an AI read untrusted websites (where indirect prompt injection may exist), switch the Side Panel mode to **Confirm before interaction** or **Read-Only**.
4. **Rotate Tokens Periodically**: Run `node server/index.mjs --rotate-token` anytime you want to invalidate the previous pairing token.

## 3. Reporting Security Issues

If you discover a security vulnerability, please open a private security advisory on GitHub or contact the repository maintainers before public disclosure.
