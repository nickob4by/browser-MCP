# Browser MCP · Chrome Bridge

A zero-dependency, zero-debugger Chrome Manifest V3 extension and **Shared Multi-Agent MCP Hub** that lets **Antigravity**, **Codex**, **OpenCode**, **Claude**, and **Cursor** control your logged-in desktop Chrome simultaneously.

- **Multi-Agent Hub (`server/hub.mjs` + `server/index.mjs`):** One local hub owns the Chrome WebSocket (`127.0.0.1:18765`), while multiple AI agents connect concurrently over an authenticated local IPC proxy (`127.0.0.1:18766`) with zero `EADDRINUSE` conflicts.
- **Clean 3-Tab English Side Panel:** **Connect** (Pairing Token + 1-click copyable setup prompts for Antigravity, Codex, OpenCode, and Claude), **Safety** (Control Mode, AI Tab Cap & Idle Auto-Close, Payment Guard, Denylist/Allowlist), and **Logs** (Live activity with password redaction), plus **Light / Dark** mode toggle.
- **Zero Dependencies & Hardened Security:** 100% Node.js stdlib, zero `eval()`, zero `child_process`, DNS-rebinding protection, `chrome-extension://` origin checks, and 256-bit Pairing Token auth.

---

## Requirements

- **Google Chrome** (or Edge / Brave)
- **Node.js ≥ 20** (zero `npm install` needed)

---

## Installation

### Option 1: Let Your AI Agent Set It Up
Copy and send this prompt to Antigravity, Codex, OpenCode, or Claude:

```text
Follow https://github.com/nickob4by/browser-MCP/blob/main/AI_SETUP.md to install and configure Browser MCP locally, then give me the full path to the extension folder and my Pairing Token.
```

### Option 2: Manual Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/nickob4by/browser-MCP.git
   cd browser-MCP
   ```
2. **Run built-in security & protocol tests:**
   ```bash
   npm test
   ```
3. **Generate your 256-bit Pairing Token:**
   ```bash
   node server/index.mjs --print-token
   ```
4. **Load the Chrome extension:**
   - Open `chrome://extensions/` in Chrome.
   - Enable **Developer mode** (top-right).
   - Click **Load unpacked** and select the `extension` folder inside your cloned repo.
5. **Connect & add AI agents:**
   - Open the **Browser MCP** Side Panel in Chrome, paste your **Pairing Token**, and click **Connect**.
   - In the **Connect** tab under **Connect Any AI Agent**, pick **Antigravity**, **Codex**, **OpenCode**, or **Claude**, click **Copy Prompt**, and paste it into that agent.

---

## License

MIT — forked and redesigned from `AIFansX/Antigravity-Chrome`.
