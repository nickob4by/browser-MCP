> This guide describes the upstream Antigravity-Chrome project. For the Browser MCP fork, see the [current setup and permissions](../README.md).

<div align="center">

<p>
  <img src="assets/en/banner.svg" alt="Antigravity-Chrome — Antigravity Net.Coffee Edition" width="100%" />
</p>

<h3>Lightweight Chrome Automation for Antigravity · Zero-Dependency, Guarded &amp; Ultra-Low Token</h3>

<p>
  <a href="https://github.com/AIFansX/Antigravity-Chrome/actions/workflows/ci.yml"><img src="https://github.com/AIFansX/Antigravity-Chrome/actions/workflows/ci.yml/badge.svg" alt="Security & Protocol CI" /></a>
  <img src="https://img.shields.io/badge/Lightweight-0%20Deps%20%C2%B7%20%3C1MB-10b981?style=flat-square" alt="Lightweight Zero Dependencies <1MB" />
  <img src="https://img.shields.io/badge/Chrome-MV3%20%C2%B7%20Zero%20Debugger-38bdf8?style=flat-square&logo=googlechrome&logoColor=white" alt="Manifest V3 Zero Debugger" />
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A520-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js >= 20" />
  <img src="https://img.shields.io/badge/Antigravity-Net.Coffee%20Edition-8b5cf6?style=flat-square" alt="Antigravity Net.Coffee Edition" />
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-f59e0b?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="../README.md">简体中文</a> · <strong>English</strong>
</p>

<p>
  <a href="#-overview">Overview</a> ·
  <a href="#-quick-start">Quick Start</a> ·
  <a href="#-pain-points--positioning">Pain Points</a> ·
  <a href="#-token-saving-engine-multi-step-flows-in-one-turn">Token Saving</a> ·
  <a href="#-code-security-built-for-line-by-line-audits">Security</a> ·
  <a href="#-engineering-stability-no-dropouts-no-flaky-clicks">Stability</a> ·
  <a href="#-all-22-structured-mcp-tools">22 Tools</a> ·
  <a href="#-contributors--acknowledgments">Contributors</a>
</p>

<sub>Independent open-source community project, not affiliated with Google LLC · Zero external npm dependencies</sub>

</div>

---

## ✨ Overview

A **<1MB, zero-dependency, no-`npm install`, zero-extra-browser-process** lightweight Chrome automation MCP extension—letting **Antigravity**, **Gemini**, **Codex**, **Claude Desktop**, and **Cursor** safely operate your **already signed-in desktop Google Chrome** without re-typing passwords, scanning 2FA QR codes, or re-configuring proxies inside a blank sandbox browser.

- **Token-Saving Workflows & Compact Snapshots**: Run multi-step sequences (`navigate → wait → fill → click → read`) in **1 turn** via `browser_run_workflow` (with optional `closeTabOnDone: true`), paired with scoped compact snapshots (`compact: true`) and background `browser_batch_read` to dramatically reduce context bloat.
- **Anti-Tab-Sprawl & Background Mode**: Controlled tabs auto-group into a purple **`Antigravity`** Tab Group with a configurable **AI tab cap (default: 3; options `1/2/3/5/Unlimited`)** that recycles the oldest AI-opened tab automatically (never touching your own tabs), plus **1-click Close AI tabs**, optional **idle auto-close (5/15/30 min)**, and **background tab opening (no focus steal)**.
- **Zero `debugger`, Visible & Instantly Stoppable**: Pure Manifest V3 (`scripting` + `tabGroups`) with zero yellow debug bar; glowing viewport border & top **`■ Stop (Esc)`** banner; built-in **banking/checkout guards**, **Denylist / Allowlist** domain modes, password redaction, and scheduled local audit log auto-cleanup (`1h / 8h / 1d / 7d / 30d`).

<p align="center">
  <img src="assets/en/sidepanel-preview.svg" alt="Antigravity-Chrome Tab Group, AI Tab Cap, Background Mode, and Side Panel Preview" width="100%" />
</p>
<p align="center"><sub>Visual Preview: Purple Antigravity Tab Group · Glowing Automation Border &amp; Esc Abort Banner · AI Tab Cap, Idle Cleanup &amp; 1-Click Close · Background Mode · Allowlist/Denylist &amp; Payment Guard</sub></p>

---

## 🚀 Quick Start

> **Requirements**: Google Chrome (or Edge / Brave) + Node.js ≥ 20 (zero dependencies, no `npm install`).

### 🌟 Recommended: Let Antigravity Install It for You (2 Simple Steps)

- **Antigravity handles automatically**: Downloading the repo to a permanent folder, checking Node.js, generating your Pairing Token, and updating `mcp_config.json` (no terminal commands or JSON editing needed).
- **You only click twice in Chrome**: Loading the unpacked `extension` folder and pasting the token (Chrome blocks external apps from silently installing extensions).

#### Step 1: Copy & Paste This Prompt into Antigravity

```text
Please follow https://github.com/AIFansX/Antigravity-Chrome/blob/main/AI_SETUP.md to install and configure Antigravity-Chrome for me (including the optional token-saving skill/SKILL.md), then send me the full path to the extension folder and my Pairing Token.
```

#### Step 2: Load the Extension in Chrome & Pair (30 Seconds)

1. Open `chrome://extensions/` in Chrome and toggle **Developer mode** (top-right).
2. Click **Load unpacked** (top-left), open the `Antigravity-Chrome` folder, **click once on the inner `extension` folder**, and confirm (do not select the outer repo folder):

   <p align="center">
     <img src="assets/en/select-extension-windows.svg" alt="Windows guide: selecting the extension folder" width="100%" />
   </p>
   <p align="center">
     <img src="assets/en/select-extension-macos.svg" alt="macOS guide: selecting the extension folder" width="100%" />
   </p>

3. Pin **Antigravity-Chrome · 反重力 Net.Coffee 优化版** to your toolbar and click it to open the Side Panel.
4. Reload MCP servers in Antigravity (or restart the client).
5. Paste the **Pairing Token** into the Side Panel → click **Connect Local MCP** → once the status badge turns green (**Connected**), you're ready!

> 🔒 **Optional Hardening**: Click **Copy** next to the 32-char Extension ID in the Side Panel and tell Antigravity: *"Pin this Extension ID into `CHROME_MCP_EXTENSION_ID` for `antigravity-chrome`."* (The Extension ID is just an allowlist identifier; only the Pairing Token is secret.)

<details>
<summary><b>🛠️ Expand for Manual Setup / Codex CLI, Claude Desktop & Cursor</b></summary>

#### 1. Download the Project (Pick Either Option)
- **Direct ZIP Download (No Git Needed)**: Click **[Download Antigravity-Chrome.zip](https://github.com/AIFansX/Antigravity-Chrome/archive/refs/heads/main.zip)** (or **`<> Code` → `Download ZIP`**) and extract to a permanent folder you won't move or delete (e.g., `D:\Antigravity-Chrome` or `~/Antigravity-Chrome`).
- **Clone with Git**:
  ```bash
  git clone https://github.com/AIFansX/Antigravity-Chrome.git
  cd Antigravity-Chrome
  ```

#### 2. Load the Chrome Extension
Open `chrome://extensions/` → enable **Developer mode** → click **Load unpacked** → select the **`extension`** folder → pin to toolbar and open the Side Panel (optionally copy the 32-char **Extension ID**).

#### 3. Generate Your Local Pairing Token
Open a terminal inside the `Antigravity-Chrome` folder (Windows: type `cmd` in the folder address bar and press Enter; macOS: right-click folder → **New Terminal at Folder**) and run:
```bash
node server/index.mjs --print-token
```
Copy the printed 64-character random key (saved locally at `~/.antigravity-chrome/pairing-token` with `0600` perms; rotate anytime with `node server/index.mjs --rotate-token`).

#### 4. Configure Your MCP Client

- **Antigravity (`~/.gemini/config/mcp_config.json`) / Claude Desktop / Cursor (`~/.cursor/mcp.json`)**:
  ```json
  {
    "mcpServers": {
      "antigravity-chrome": {
        "command": "node",
        "args": ["/absolute/path/to/Antigravity-Chrome/server/index.mjs"],
        "env": {
          "CHROME_MCP_PORT": "18765",
          "CHROME_MCP_EXTENSION_ID": "<optional but recommended: 32-char extension ID>"
        }
      }
    }
  }
  ```
  > 💡 Set `CHROME_MCP_TOKEN` in `env` for pure in-memory token configuration with zero disk writes.

- **Codex CLI (`~/.codex/config.toml`)**:
  ```toml
  [mcp_servers.antigravity-chrome]
  command = "node"
  args = ["/absolute/path/to/Antigravity-Chrome/server/index.mjs"]

  [mcp_servers.antigravity-chrome.env]
  CHROME_MCP_PORT = "18765"
  CHROME_MCP_EXTENSION_ID = "<optional but recommended: 32-char extension ID>"
  ```

#### 5. Pair & Control
Reload or restart your MCP client → open the Chrome Side Panel (toggle **EN / 中文** in the top-right) → paste your **Pairing Token** → click **Connect Local MCP** until the badge turns green (**Connected**).

</details>

---

## 🎯 Pain Points & Positioning

- **The Reality**: Antigravity ships with an isolated built-in browser ideal for stateless search/testing, and Google's official **Chrome DevTools MCP** excels at deep frontend debugging over CDP. Yet connecting full CDP (`evaluate_script` arbitrary JS, raw network headers/cookies, no payment guard, no domain allowlist/denylist, no multi-step token batching) directly to your daily signed-in Chrome—where enterprise SSO, cloud consoles, banking, and SaaS tabs live—leaves a wide blast radius.
- **The Industry Pain Point**: Third-party workarounds often swing even further—either exposing an unguarded `--remote-debugging-port` or bundling full-disk access, unrestricted shell execution, unsigned silent auto-updaters, and public tunnels.
- **Our Positioning**: **Antigravity-Chrome (Antigravity Net.Coffee Edition)** is purpose-built for **safe, ultra-low-token daily automation on your real Chrome**—**complementary** to Chrome DevTools MCP, with zero CDP, zero `eval`, zero external npm dependencies, and built-in human guardrails.

| Dimension | Isolated Built-in Browser | Official Chrome DevTools MCP | **Antigravity-Chrome** |
| :--- | :---: | :---: | :---: |
| **Primary Focus** | Stateless sandbox browsing | Deep web debugging (Network / LCP / Heap) | **Safe daily automation on live Chrome** |
| **Reuse live Chrome logins** | ✕ Clean-room sandbox | △ Requires remote debugging / `--autoConnect` | **✓ Pure MV3 attach, no debug port** |
| **Privilege & Audit Surface** | ✓ Isolated | ✕ Full CDP (`evaluate_script` + npm deps) | **✓ Zero `debugger` / Zero `eval` / Zero deps** |
| **Guardrails for Daily Profile** | Basic | ✕ No payment guard, allowlist, or approval UI | **✓ Payment Guard + Allowlist/Denylist + Approval + Redacted Logs** |
| **Token-Saving Execution** | ✕ 1 action per turn | ✕ Primarily step-by-step atomic calls | **✓ 15-step workflow + compact snapshots + batch reader** |
| **Tab Hygiene & Focus** | Basic | ✕ No tab cap or auto-cleanup | **✓ Purple group + 3-tab cap + idle cleanup + background mode** |
| **Instant Human Cutoff** | Limited | △ Disconnect from debugger side | **✓ In-page `Esc` stop + Side Panel Kill Switch** |

> 💡 **When to use which (Complementary)**: Use official **Chrome DevTools MCP** for **Network inspection, LCP/performance traces, Heap memory profiling, and CSS debugging**; use **Antigravity-Chrome** for **safe everyday automation on your signed-in Chrome with strict guardrails and minimal token usage**.

---

## ⚡ Token-Saving Engine: Multi-Step Flows in One Turn

Traditional browser agents burn massive context tokens for two reasons: **1-click-per-turn round-trips** (re-sending the full conversation history every step) and **bloated full-page DOM JSON / screenshots**. **Antigravity-Chrome (Net.Coffee Edition)** builds three protocol-level optimizations directly in—working universally across **Antigravity, Codex, Claude Desktop, and Cursor** (paired with [skill/SKILL.md](../skill/SKILL.md)):

<p align="center">
  <img src="assets/en/token-benchmark.svg" alt="Antigravity-Chrome Token-Saving Benchmark Comparison" width="100%" />
</p>

- **Single-Turn Workflow (`browser_run_workflow`)**: Chain up to 15 sequential actions inside Chrome in **1 MCP round-trip**, collapsing a 6-step flow from **6 turns to 1 turn (-83% turns)**.
- **Scoped Compact Snapshot (`browser_snapshot`)**: Pass `selector` (e.g. `"main"`, `"form"`, `"dialog[open]"`) plus `compact: true` to strip nav/footer clutter and redundant JSON keys (**-81% to -93% payload size**).
- **Quiet Batch Reader (`browser_batch_read`)**: Read up to 6 URLs concurrently in background tabs and auto-close them afterward with zero leftover tabs.

> 🧪 Reproduce locally anytime via `npm run bench` (`node scripts/bench-tokens.mjs`).

---

## 🛡 Code Security: Built for Line-by-Line Audits

Security here is enforced as **code-level hard invariants** verified by automated attack tests—not marketing claims.

<p align="center">
  <img src="assets/en/architecture.svg" alt="Antigravity-Chrome Four-Layer Defense-in-Depth Architecture" width="100%" />
</p>

### 1. Zero External Runtime Dependencies (Supply-Chain Immunity)
Inspect [package.json](../package.json): there are **zero third-party runtime dependencies**. The entire JSON-RPC 2.0 MCP server ([server/index.mjs](../server/index.mjs)), RFC 6455 WebSocket bridge ([server/ws-bridge.mjs](../server/ws-bridge.mjs)), and PNG icon generator ([scripts/generate-icons.mjs](../scripts/generate-icons.mjs)) use pure Node.js standard library modules—no `npm install`, no hidden transitive packages, no `postinstall` hooks.

### 2. Zero Host OS Attack Surface (Cannot Damage Your Computer)
- **Zero OS primitives**: No `child_process`, no shell/PowerShell execution, no local file writes, no registry/system edits, no process termination.
- **Strictly Loopback Only**: MCP runs over `stdio` (exits cleanly with Antigravity). The WebSocket bridge binds strictly to `127.0.0.1` (never `0.0.0.0`). Extension CSP enforces `connect-src ws://127.0.0.1:* ws://localhost:*`, blocking external network calls at the browser engine level.
- **Zero Silent Auto-Updater**: What you audit in source is exactly what executes locally.

### 3. Anti-DNS-Rebinding & Anti-CSWSH WebSocket Handshake
Every upgrade request on `/bridge` passes **four mandatory checks**:
1. **Strict `Host` verification**: Accepts only `127.0.0.1:<port>` or `localhost:<port>`.
2. **Strict `Origin` verification**: Accepts only `^chrome-extension://[a-p]{32}$` (rejects all `http://` and `https://` web pages). Optionally pin `CHROME_MCP_EXTENSION_ID` to your single exact extension ID.
3. **Zero query-string secrets**: `/bridge?token=...` is rejected with HTTP `400`.
4. **First-frame 256-bit Pairing Token**: Validated with `crypto.timingSafeEqual` within a strict 5-second authentication window.

### 4. Minimal MV3 Permissions & Zero Arbitrary Code Evaluation
- **Never requests high-risk permissions**: Declares only `tabs`, `tabGroups`, `scripting`, `storage`, `sidePanel`, `alarms`—**never `debugger`, `cookies`, `downloads`, `history`, `bookmarks`, `nativeMessaging`, `userScripts`, or `management`**.
- **Zero dynamic code evaluation**: No `browser_eval`, no `eval()`, no `new Function()`. Every page action uses fixed parameterized DOM helpers in [dom-actions.js](../extension/background/dom-actions.js).
- **Dual-layer protocol blocking, Allowlist/Denylist & Built-in Payment Guard**: Both server and extension hard-block `chrome://`, `chrome-extension://`, `edge://`, `file://`, `javascript:`, `data:`, `about:`, and `blob:`; switch freely between **Denylist mode** (block listed hosts) and **Allowlist mode** (permit ONLY trusted hosts); built-in **Payment & Checkout Guard** stays enabled by default (blocking major banking portals, Stripe/PayPal/Alipay/WeChat Pay, and `/checkout`, `/pay/`, `/payment` routes).
- **AI Tab Cap & Safe Auto-Cleanup**: Limits AI-opened tabs to **3 by default** (`1/2/3/5/Unlimited`, auto-recycling the oldest AI tab when full), with **1-click Close AI tabs** and optional **idle auto-close (`5/15/30 min`)**—automatic cleanup only touches AI-created tabs and never closes user tabs or your Chrome window.
- **In-Page `Esc` Instant Abort**: The glowing top automation banner includes a live **`■ Stop (Esc)`** button—press `Esc` or click it anytime to trigger the Kill Switch immediately without switching to the Side Panel.
- **Two-layer password protection & scheduled audit cleanup**: `browser_snapshot` never echoes password values (`masked: true` + `valueLength`), local audit logs automatically redact password inputs to `•••••• (password)`, and you can configure automatic log retention (`1h` / `8h` / `1d` / `7d` / `30d` / `Manual`).

> ℹ️ **Honest Boundary Note**: Built-in URL rules guard banking/checkout gateways automatically, but cannot identify arbitrary business actions (like refunds or deletions) inside normal admin dashboards. Use **Confirm Before Action** mode or a separate Chrome profile for high-stakes financial accounts. Full threat model: [SECURITY.md](../SECURITY.md).

---

## ⚡ Engineering Stability: No Dropouts, No Flaky Clicks

Manifest V3 extensions often suffer from silent worker termination, stale UI states, and broken form filling on modern SPAs. Antigravity-Chrome solves all five systematically:

| Common Failure Mode | Antigravity-Chrome Solution |
| :--- | :--- |
| **MV3 Service Worker 30s idle disconnect** | **4-layer keepalive & recovery**: 20s WebSocket ping + `chrome.alarms` 0.5-min reconnect watchdog + Side Panel keepalive port + `chrome.runtime.onStartup` auto-reconnect. |
| **Stale "Connected" state after worker restart** | Settings live in `chrome.storage.local` and runtime state in `chrome.storage.session`; every wake-up reconciles against live `socket.readyState` and updates the Aurora Violet toolbar orb & stop indicator. |
| **Runaway tabs opened by AI loops** | Built-in **AI Tab Cap (default: 3; `1/2/3/5/Unlimited`)**, optional **idle auto-close (`5/15/30 min`)**, **1-click Close AI tabs**, and **background tab opening (no focus steal)** keep your workspace clean. |
| **React / Vue / Angular inputs ignore `.value`** | `browser_type` and `browser_fill_form` use native `HTMLInputElement.prototype` value setters plus realistic `focus` → `InputEvent('input')` → `change` → `requestSubmit()` sequences. |
| **Flaky selectors & Shadow DOM elements** | `browser_snapshot` traverses open Shadow DOM, filters hidden elements, assigns deterministic `e1, e2...` refs, and resolves accessible names (`aria-label`, `<label for>`, `placeholder`). |
| **Hung pages freezing the AI session** | Bounded per-tool timeouts (30s/45s), 16MB frame memory cap with RFC 6455 fragmentation support, and immediate rejection of all pending promises on disconnect or Kill Switch. |

---

## 📦 Extension Files & Repository Layout

The ready-to-load Chrome Manifest V3 extension (`extension/`)—including exact 16×16, 48×48, and 128×128 PNG icons—and the zero-dependency MCP server (`server/`) work directly from source with no build step:

```text
Antigravity-Chrome/
├── extension/                       # 🧩 Load this folder directly in chrome://extensions/
│   ├── manifest.json                #    Manifest V3 (Antigravity Net.Coffee Extension · Minimal perms)
│   ├── icons/                       #    Exact 16x16 / 48x48 / 128x128 PNG icons
│   ├── background/
│   │   ├── service-worker.js        #    MV3 worker: loopback WS, watchdog, guardrails, masked audit
│   │   └── dom-actions.js           #    Fixed parameterized DOM primitives (snapshot, click, type, fill_form)
│   └── sidepanel/
│       ├── sidepanel.html           #    Side Panel control center (Kill Switch, pairing, modes, logs)
│       ├── sidepanel.css            #    Native light/dark adaptive stylesheet
│       └── sidepanel.js             #    Bilingual (EN/ZH) zero-inline-script controller
├── server/                          # 🔌 Zero-Dependency Local MCP Server (Node.js >= 20)
│   ├── index.mjs                    #    MCP JSON-RPC 2.0 over stdio entrypoint
│   ├── ws-bridge.mjs                #    Native RFC 6455 hardened WebSocket bridge (127.0.0.1 only)
│   └── tools-schema.mjs             #    22 tool schemas & server-side input/protocol guards
├── skill/
│   └── SKILL.md                     # ⚡ Antigravity token-saving automation skill
├── AI_SETUP.md                      # 🤖 Deterministic AI auto-install runbook
├── tests/
│   └── security-and-protocol.test.mjs # ✅ Live attack simulations + E2E MCP + static MV3 audit
├── scripts/
│   ├── generate-icons.mjs           #    Pure Node.js 4x supersampled Antigravity icon generator
│   └── bench-tokens.mjs             #    Reproducible token & context payload benchmark script
├── docs/assets/                     #    Bilingual (ZH/EN) vector SVG banner, architecture/UI & setup guides
├── SECURITY.md                      #    Security architecture & audit guide
└── CHROMEWEBSTORE.md                #    Chrome Web Store submission metadata & justifications
```

---

## 🧰 All 22 Structured MCP Tools

> Every tool uses strict parameterized schemas with **zero `eval` / zero arbitrary JS execution**; password fields are never echoed and automatically redacted in audit logs.

#### ⚡ Token-Saving Pipelines & Batch Reading (2)

| Tool | Description | Access |
| :--- | :--- | :---: |
| `browser_run_workflow` | Execute up to 15 sequential actions in ONE MCP round-trip (optional `closeTabOnDone: true` auto-closes AI tabs) | Pipeline |
| `browser_batch_read` | Quietly read up to 6 URLs in background tabs and auto-close temporary worker tabs | Read |

#### 📑 Status & Tabs (5)

| Tool | Description | Access |
| :--- | :--- | :---: |
| `browser_status` | Inspect bridge connection, safety/allowlist mode, AI tab cap & count, payment guard & active tab | Read |
| `browser_list_tabs` | List open tabs with allowlist/denylist, payment-guard & protected-page indicators | Read |
| `browser_open_tab` | Open a new tab in purple `Antigravity` group (enforces AI tab cap auto-recycling & background mode) | Action |
| `browser_switch_tab` | Focus an existing tab by ID (respects domain policy) | Action |
| `browser_close_tab` | Close a tab by ID (respects domain policy) | Action |

#### 🧭 Navigation (4)

| Tool | Description | Access |
| :--- | :--- | :---: |
| `browser_navigate` | Navigate to an `http(s)://` URL and wait for page load | Action |
| `browser_go_back` | Navigate back in tab history | Action |
| `browser_go_forward` | Navigate forward in tab history | Action |
| `browser_reload` | Reload the current tab (optional cache bypass) | Action |

#### 👁 Multimodal Observation (3)

| Tool | Description | Access |
| :--- | :--- | :---: |
| `browser_snapshot` | Interactive DOM tree (`selector` scoping + `compact` token-saving mode; passwords never echoed) | Read |
| `browser_read_page` | Extract clean visible page title & body text (scoped & paginated) | Read |
| `browser_screenshot` | Capture visible viewport and return native MCP PNG/JPEG image | Read |

#### 🖱 Interaction & Auto-Login (8)

| Tool | Description | Access |
| :--- | :--- | :---: |
| `browser_click` | Click by `ref` or selector with full pointer/mouse event sequence | Action |
| `browser_type` | Type into inputs/passwords/`contenteditable` (React/Vue/Angular safe, masked logs) | Action |
| `browser_fill_form` | Batch-fill login & multi-field forms (text, password, checkbox, radio, select + submit) | Action |
| `browser_select` | Select a `<select>` option by value or visible label | Action |
| `browser_press_key` | Dispatch keyboard keys & modifiers (`Enter`, `Tab`, `Escape`, etc.) | Action |
| `browser_hover` | Hover an element to reveal menus or tooltips | Read |
| `browser_scroll` | Scroll page by direction/pixels or scroll target element into view | Read |
| `browser_wait_for` | Wait for text to appear/disappear, selector match, or fixed delay | Read |

---

## 🧪 Verify Security Locally

```bash
npm test
```

Every commit automatically runs [Security & Protocol CI](https://github.com/AIFansX/Antigravity-Chrome/actions/workflows/ci.yml) verifying DNS Rebinding rejection, cross-site Origin blocking, query-token rejection, invalid token disconnection, dangerous protocol blocking, end-to-end MCP tool calls, zero dependencies, and zero `eval` / `child_process` compliance.

---

## 🤝 Contributors & Acknowledgments

With gratitude to the platforms and AI engineering ecosystem that made this extension possible:

<div align="center">

| Contributor / Ecosystem | Role |
| :---: | :--- |
| **AIFansX** | Creator, security vision, and open-source maintainer (Antigravity Net.Coffee Extension) |
| **Google** | Chrome Manifest V3 platform, web security standards, and open developer ecosystem |
| **Gemini** | Multimodal intelligence and security architecture reasoning |
| **Antigravity** | Core engineering, zero-dependency MCP implementation, automated security audit & bilingual docs |

</div>

---

## 📄 License

Released under the [MIT License](../LICENSE) (independent community extension, not an official Google product). Security audits, issues, and pull requests are warmly welcome!
